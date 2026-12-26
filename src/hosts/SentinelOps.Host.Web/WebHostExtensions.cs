using System.Security.Claims;
using System.Text.Json;
using System.Web;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.Tokens;
using SentinelOps.Contracts;
using SentinelOps.Policy;
using SentinelOps.ServiceDefaults;
using SentinelOps.Storage;

namespace SentinelOps.Host.Web;

public sealed record DemoTriggerRequest(string ScenarioId, string? Actor = null);

public sealed record DecideApprovalRequest(
    string ApprovalId,
    string IncidentId,
    bool Approved,
    string PayloadSha256,
    string? Actor = null,
    string? Rationale = null);

public static class WebHostExtensions
{
    public const string ServiceName = "sentinelops-web";
    public const string OperatorPolicyName = "SentinelOpsOperator";

    public static WebApplicationBuilder AddWebHostServices(
        this WebApplicationBuilder builder,
        Func<HttpMessageHandler>? primaryHandlerFactory = null)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.AddSentinelOpsDefaults(ServiceName);

        var options = new WebHostOptions(builder.Configuration);
        builder.Services.AddSingleton(options);

        // Official ASP.NET Core JwtBearer authentication & authorization for Clerk session JWTs
        builder.Services
            .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
            .AddJwtBearer(jwt =>
            {
                jwt.MapInboundClaims = false;
                jwt.RequireHttpsMetadata = !builder.Environment.IsDevelopment();

                if (!string.IsNullOrWhiteSpace(options.ClerkJwksJson))
                {
                    var jwks = new JsonWebKeySet(options.ClerkJwksJson);
                    jwt.TokenValidationParameters = new TokenValidationParameters
                    {
                        ValidateIssuer = !string.IsNullOrWhiteSpace(options.ClerkIssuer),
                        ValidIssuer = options.ClerkIssuer,
                        ValidateAudience = false,
                        ValidateLifetime = true,
                        ClockSkew = TimeSpan.FromSeconds(30),
                        ValidateIssuerSigningKey = true,
                        IssuerSigningKeys = jwks.GetSigningKeys(),
                        ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                        NameClaimType = "sub"
                    };
                }
                else if (!string.IsNullOrWhiteSpace(options.ClerkIssuer))
                {
                    jwt.Authority = options.ClerkIssuer;
                    jwt.TokenValidationParameters = new TokenValidationParameters
                    {
                        ValidateIssuer = true,
                        ValidIssuer = options.ClerkIssuer,
                        ValidateAudience = false,
                        ValidateLifetime = true,
                        ClockSkew = TimeSpan.FromSeconds(30),
                        ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                        NameClaimType = "sub"
                    };
                }
            });

        builder.Services.AddAuthorization(auth =>
        {
            auth.AddPolicy(OperatorPolicyName, policy =>
            {
                policy.RequireAuthenticatedUser();
                if (options.ClerkOperatorUserIds.Count > 0)
                {
                    policy.RequireAssertion(ctx =>
                    {
                        var sub = ResolveUserId(ctx.User);
                        return sub is not null && options.ClerkOperatorUserIds.Contains(sub);
                    });
                }
            });
        });

        RegisterHttpClient(builder.Services, AgentsDispatcherClient.HttpClientName, options.HttpTimeout, primaryHandlerFactory);
        RegisterHttpClient(builder.Services, CheckoutFaultClient.HttpClientName, TimeSpan.FromSeconds(15), primaryHandlerFactory);
        RegisterHttpClient(builder.Services, "upstash-redis", TimeSpan.FromSeconds(10), primaryHandlerFactory);

        builder.Services.AddSingleton<AgentsDispatcherClient>();
        builder.Services.AddSingleton<CheckoutFaultClient>();

        if (options.IsRedisConfigured)
        {
            builder.Services.AddSingleton(sp =>
            {
                var client = sp.GetRequiredService<IHttpClientFactory>().CreateClient("upstash-redis");
                return new UpstashRedisClient(client, new UpstashRedisOptions(options.UpstashRedisRestUrl!, options.UpstashRedisRestToken!));
            });
            builder.Services.AddSingleton(sp => new UpstashEventLog(sp.GetRequiredService<UpstashRedisClient>()));
            builder.Services.AddSingleton<IIncidentEventBus>(sp =>
                new CompositeIncidentEventBus(new InProcessIncidentEventBus(), sp.GetRequiredService<UpstashEventLog>()));
        }
        else
        {
            builder.Services.AddSingleton<IIncidentEventBus, InProcessIncidentEventBus>();
        }

        if (options.IsPostgresConfigured)
        {
            builder.Services.AddSingleton(_ => new PostgresConnectionFactory(options.NeonDatabaseUrl!));
            builder.Services.AddSingleton(sp => new IncidentRepository(sp.GetRequiredService<PostgresConnectionFactory>()));
            builder.Services.AddSingleton(sp => new ApprovalRepository(sp.GetRequiredService<PostgresConnectionFactory>()));
            builder.Services.AddSingleton(sp => new PolicyAuditRepository(sp.GetRequiredService<PostgresConnectionFactory>()));
        }

        builder.Services.AddSingleton(sp => new WebStateService(
            sp.GetRequiredService<IIncidentEventBus>(),
            sp.GetRequiredService<ILogger<WebStateService>>(),
            sp.GetService<IncidentRepository>(),
            sp.GetService<ApprovalRepository>(),
            sp.GetService<PolicyAuditRepository>(),
            sp.GetService<UpstashEventLog>()));

        return builder;
    }

    public static WebApplication MapWebHostEndpoints(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);

        app.UseDefaultFiles();
        app.UseStaticFiles();

        // Fail closed with 503 on Clerk-protected operator mutations when Clerk is unconfigured
        app.Use(async (context, next) =>
        {
            var path = context.Request.Path;
            var isProtectedMutation =
                HttpMethods.IsPost(context.Request.Method) &&
                (path.StartsWithSegments("/api/demo/trigger", StringComparison.OrdinalIgnoreCase) ||
                 (path.StartsWithSegments("/api/approvals", StringComparison.OrdinalIgnoreCase) &&
                  path.Value?.EndsWith("/decide", StringComparison.OrdinalIgnoreCase) == true));

            if (isProtectedMutation)
            {
                var options = context.RequestServices.GetRequiredService<WebHostOptions>();
                if (!options.IsClerkConfigured)
                {
                    context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
                    await context.Response.WriteAsJsonAsync(new
                    {
                        error = "Clerk authentication is not configured."
                    }).ConfigureAwait(false);
                    return;
                }
            }

            await next(context).ConfigureAwait(false);
        });

        app.UseAuthentication();
        app.UseAuthorization();

        app.MapSentinelOpsHealthEndpoints(includeDb: true, includeRedis: true, mapRootEndpoint: false);

        // Read APIs for operator dashboard
        app.MapGet("/api/incidents", async (WebStateService state, int? limit, CancellationToken ct) =>
            Results.Json(await state.ListIncidentsAsync(limit ?? 100, ct).ConfigureAwait(false), SentinelOpsJson.DefaultOptions));

        app.MapGet("/api/incidents/{id}", async (string id, WebStateService state, CancellationToken ct) =>
        {
            var incident = await state.GetIncidentAsync(id, ct).ConfigureAwait(false);
            return incident is null
                ? Results.NotFound(new { error = $"Incident '{id}' not found." })
                : Results.Json(incident, SentinelOpsJson.DefaultOptions);
        });

        app.MapGet("/api/agents", async (AgentsDispatcherClient dispatcher, CancellationToken ct) =>
            Results.Json(await dispatcher.GetAgentsAsync(ct).ConfigureAwait(false), SentinelOpsJson.DefaultOptions));

        app.MapGet("/api/audit", async (WebStateService state, int? limit, CancellationToken ct) =>
            Results.Json(await state.ListAuditAsync(limit ?? 200, ct).ConfigureAwait(false), SentinelOpsJson.DefaultOptions));

        // SSE event streams (all incidents or scoped to a single incident)
        app.MapGet("/api/events", (HttpContext ctx, WebStateService state) =>
            StreamSseEventsAsync(ctx, state, incidentFilter: null));

        app.MapGet("/api/incidents/{id}/stream", (string id, HttpContext ctx, WebStateService state) =>
            StreamSseEventsAsync(ctx, state, incidentFilter: id));

        // Clerk-protected operator mutations via official JwtBearer + Authorization policy
        app.MapPost("/api/demo/trigger", async (
            ClaimsPrincipal user,
            DemoTriggerRequest request,
            WebStateService state,
            CheckoutFaultClient faultClient,
            AgentsDispatcherClient dispatcher,
            ILogger<Program> logger,
            CancellationToken ct) =>
        {
            var actor = ResolveActorLabel(user) ?? request.Actor ?? "operator";
            var incident = CreateScenarioIncident(request.ScenarioId, actor);
            await state.SaveIncidentAsync(incident, ct).ConfigureAwait(false);
            await EmitAlertReceivedAsync(state, incident, ct).ConfigureAwait(false);

            var scenarioId = incident.ScenarioId ?? request.ScenarioId;
            _ = Task.Run(async () =>
            {
                try
                {
                    var faultResult = await faultClient.InjectAndGenerateTrafficAsync(scenarioId, CancellationToken.None).ConfigureAwait(false);
                    logger.LogInformation(
                        "Demo fault injection for {IncidentId} ({ScenarioId}): attempted={Attempted}, injected={InjectSucceeded}, traffic={TrafficSent}, errors={ErrorResponses}, note={Note}",
                        incident.Id, scenarioId, faultResult.Attempted, faultResult.InjectSucceeded, faultResult.TrafficSent, faultResult.ErrorResponses, faultResult.Note);

                    if (faultResult.Attempted)
                    {
                        await EmitFaultInjectionEventAsync(state, incident, scenarioId, faultResult, CancellationToken.None).ConfigureAwait(false);
                    }

                    var dispatch = await dispatcher.RunIncidentAsync(incident, CancellationToken.None).ConfigureAwait(false);
                    if (dispatch.Incident is not null)
                    {
                        await state.SaveIncidentAsync(dispatch.Incident, CancellationToken.None).ConfigureAwait(false);
                    }
                    else if (!dispatch.Accepted)
                    {
                        var escalated = incident with { Status = IncidentStatus.EscalatedHuman };
                        await state.SaveIncidentAsync(escalated, CancellationToken.None).ConfigureAwait(false);
                        await EmitEscalatedAsync(state, escalated, dispatch.Error ?? "Agents dispatch failed.", CancellationToken.None).ConfigureAwait(false);
                    }
                    if (dispatch.AuditEntries is { Count: > 0 })
                    {
                        await state.AppendAuditEntriesAsync(dispatch.AuditEntries, CancellationToken.None).ConfigureAwait(false);
                    }
                }
                catch (Exception ex)
                {
                    logger.LogError(ex, "Background demo trigger dispatch failed for incident {IncidentId}.", incident.Id);
                }
            });

            return Results.Json(incident, SentinelOpsJson.DefaultOptions, statusCode: StatusCodes.Status202Accepted);
        }).RequireAuthorization(OperatorPolicyName);

        app.MapPost("/api/approvals/{approvalId}/decide", async (
            string approvalId,
            ClaimsPrincipal user,
            DecideApprovalRequest request,
            WebStateService state,
            AgentsDispatcherClient dispatcher,
            ILogger<Program> logger,
            CancellationToken ct) =>
        {
            var actor = ResolveActorLabel(user) ?? request.Actor ?? ResolveUserId(user) ?? "operator";
            var decision = new ApprovalDecision(
                ApprovalId: approvalId,
                IncidentId: request.IncidentId,
                Approved: request.Approved,
                PayloadSha256: request.PayloadSha256,
                Actor: actor,
                Channel: ContractValues.DecisionChannel.Dashboard,
                DecidedAt: DateTimeOffset.UtcNow,
                Rationale: request.Rationale);

            var (accepted, error, statusCode) = await state.TryRecordApprovalDecisionAsync(decision, ct).ConfigureAwait(false);
            if (!accepted)
            {
                logger.LogWarning("Approval decision rejected for {ApprovalId}: {Error}", approvalId, error);
                return Results.Json(new { accepted = false, error }, statusCode: statusCode);
            }

            var incident = await state.GetIncidentAsync(request.IncidentId, ct).ConfigureAwait(false);
            if (incident is not null)
            {
                var resumed = await dispatcher.ResumeIncidentAsync(incident, decision, ct).ConfigureAwait(false);
                if (resumed.Incident is not null)
                {
                    await state.SaveIncidentAsync(resumed.Incident, ct).ConfigureAwait(false);
                }
                if (resumed.AuditEntries is { Count: > 0 })
                {
                    await state.AppendAuditEntriesAsync(resumed.AuditEntries, ct).ConfigureAwait(false);
                }
            }

            return Results.Json(new { accepted = true, decision }, SentinelOpsJson.DefaultOptions);
        }).RequireAuthorization(OperatorPolicyName);

        // Alertmanager webhook (constant-time X-SentinelOps-Webhook-Secret)
        app.MapPost("/webhooks/alertmanager", async (
            HttpRequest request,
            WebHostOptions options,
            WebStateService state,
            AgentsDispatcherClient dispatcher,
            ILogger<Program> logger,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(options.GrafanaWebhookSecret))
            {
                return Results.Json(new
                {
                    status = "unconfigured",
                    error = "GRAFANA_WEBHOOK_SECRET is not configured."
                }, statusCode: StatusCodes.Status503ServiceUnavailable);
            }

            var providedSecret = request.Headers[WebhookSignatureVerifier.SecretHeaderName].ToString();
            if (!WebhookSignatureVerifier.VerifyConstantTime(options.GrafanaWebhookSecret, providedSecret))
            {
                logger.LogWarning("Rejected alertmanager webhook: invalid or missing {Header}.", WebhookSignatureVerifier.SecretHeaderName);
                return Results.Unauthorized();
            }

            using var buffer = new MemoryStream();
            await request.Body.CopyToAsync(buffer, ct).ConfigureAwait(false);
            var payloadBytes = buffer.ToArray();

            var createdIds = new List<string>();
            if (payloadBytes.Length > 0)
            {
                try
                {
                    using var doc = JsonDocument.Parse(payloadBytes);
                    if (doc.RootElement.TryGetProperty("alerts", out var alerts) && alerts.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var alertEl in alerts.EnumerateArray().Take(5))
                        {
                            var incident = CreateIncidentFromAlertElement(alertEl);
                            await state.SaveIncidentAsync(incident, ct).ConfigureAwait(false);
                            await EmitAlertReceivedAsync(state, incident, ct).ConfigureAwait(false);
                            createdIds.Add(incident.Id);

                            var capturedIncident = incident;
                            _ = Task.Run(async () =>
                            {
                                try
                                {
                                    var dispatched = await dispatcher.RunIncidentAsync(capturedIncident, CancellationToken.None).ConfigureAwait(false);
                                    if (dispatched.Incident is not null)
                                    {
                                        await state.SaveIncidentAsync(dispatched.Incident, CancellationToken.None).ConfigureAwait(false);
                                    }
                                    else if (!dispatched.Accepted)
                                    {
                                        var escalated = capturedIncident with { Status = IncidentStatus.EscalatedHuman };
                                        await state.SaveIncidentAsync(escalated, CancellationToken.None).ConfigureAwait(false);
                                        await EmitEscalatedAsync(state, escalated, dispatched.Error ?? "Agents dispatch failed.", CancellationToken.None).ConfigureAwait(false);
                                    }
                                    if (dispatched.AuditEntries is { Count: > 0 })
                                    {
                                        await state.AppendAuditEntriesAsync(dispatched.AuditEntries, CancellationToken.None).ConfigureAwait(false);
                                    }
                                }
                                catch (Exception ex)
                                {
                                    logger.LogError(ex, "Background Alertmanager dispatch failed for incident {IncidentId}.", capturedIncident.Id);
                                }
                            });
                        }
                    }
                }
                catch (JsonException)
                {
                    // Accept non-JSON diagnostic probes after valid auth.
                }
            }

            return Results.Ok(new
            {
                status = "accepted",
                byteLength = payloadBytes.Length,
                alertCount = createdIds.Count,
                incidentIds = createdIds
            });
        });

        // Slack Block Kit interactivity webhook (HMAC-SHA256 + 5-min replay protection)
        app.MapPost("/webhooks/slack/interactions", async (
            HttpRequest request,
            WebHostOptions options,
            WebStateService state,
            AgentsDispatcherClient dispatcher,
            ILogger<Program> logger,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(options.SlackSigningSecret))
            {
                return Results.Json(new
                {
                    status = "unconfigured",
                    error = "SLACK_SIGNING_SECRET is not configured."
                }, statusCode: StatusCodes.Status503ServiceUnavailable);
            }

            using var reader = new StreamReader(request.Body);
            var rawBody = await reader.ReadToEndAsync(ct).ConfigureAwait(false);

            var ts = request.Headers[WebhookHmacVerifier.SlackTimestampHeader].ToString();
            var sig = request.Headers[WebhookHmacVerifier.SlackSignatureHeader].ToString();
            if (!WebhookHmacVerifier.VerifySlackSignature(options.SlackSigningSecret, ts, sig, rawBody))
            {
                logger.LogWarning("Rejected Slack interaction webhook: invalid signature or stale timestamp.");
                return Results.Unauthorized();
            }

            var form = HttpUtility.ParseQueryString(rawBody);
            var payloadJson = form["payload"];
            if (string.IsNullOrWhiteSpace(payloadJson))
            {
                return Results.BadRequest(new { error = "Missing Slack interaction payload." });
            }

            try
            {
                using var doc = JsonDocument.Parse(payloadJson);
                var root = doc.RootElement;
                var actor = root.TryGetProperty("user", out var u) && u.TryGetProperty("username", out var un)
                    ? un.GetString() ?? "slack-user"
                    : "slack-user";

                if (!root.TryGetProperty("actions", out var actions) || actions.ValueKind != JsonValueKind.Array || actions.GetArrayLength() == 0)
                {
                    return Results.BadRequest(new { error = "Missing actions array." });
                }

                var actionEl = actions[0];
                var actionType = actionEl.TryGetProperty("action_id", out var aid) ? aid.GetString() : null;
                var valueJson = actionEl.TryGetProperty("value", out var val) ? val.GetString() : null;
                if (actionType is not ("approve_remediation" or "reject_remediation") || string.IsNullOrWhiteSpace(valueJson))
                {
                    return Results.BadRequest(new { error = "Unsupported Slack action." });
                }

                using var valDoc = JsonDocument.Parse(valueJson);
                var vr = valDoc.RootElement;
                var incidentId = vr.GetProperty("incidentId").GetString() ?? string.Empty;
                var approvalId = vr.GetProperty("actionId").GetString() ?? string.Empty;
                var payloadSha = vr.GetProperty("payloadSha256").GetString() ?? string.Empty;

                var decision = new ApprovalDecision(
                    ApprovalId: approvalId,
                    IncidentId: incidentId,
                    Approved: string.Equals(actionType, "approve_remediation", StringComparison.Ordinal),
                    PayloadSha256: payloadSha,
                    Actor: actor,
                    Channel: ContractValues.DecisionChannel.Slack,
                    DecidedAt: DateTimeOffset.UtcNow,
                    Rationale: $"Decided via Slack button ({actionType}).");

                var (accepted, error, statusCode) = await state.TryRecordApprovalDecisionAsync(decision, ct).ConfigureAwait(false);
                if (!accepted)
                {
                    return Results.Json(new { response_type = "ephemeral", text = $"Blocked: {error}" }, statusCode: statusCode);
                }

                var incident = await state.GetIncidentAsync(incidentId, ct).ConfigureAwait(false);
                if (incident is not null)
                {
                    var resumed = await dispatcher.ResumeIncidentAsync(incident, decision, ct).ConfigureAwait(false);
                    if (resumed.Incident is not null) await state.SaveIncidentAsync(resumed.Incident, ct).ConfigureAwait(false);
                    if (resumed.AuditEntries is { Count: > 0 }) await state.AppendAuditEntriesAsync(resumed.AuditEntries, ct).ConfigureAwait(false);
                }

                return Results.Ok(new
                {
                    response_type = "in_channel",
                    text = decision.Approved
                        ? $"Approved `{approvalId}` for `{incidentId}` by `{actor}` (SHA-256 verified)."
                        : $"Rejected `{approvalId}` for `{incidentId}` by `{actor}` — escalated to human on-call."
                });
            }
            catch (Exception ex) when (ex is JsonException or KeyNotFoundException)
            {
                return Results.BadRequest(new { error = "Malformed Slack interaction payload." });
            }
        });

        // GitHub demo repo webhook (HMAC-SHA256 using DEMO_GITHUB_WEBHOOK_SECRET)
        app.MapPost("/webhooks/github", async (
            HttpRequest request,
            WebHostOptions options,
            ILogger<Program> logger,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(options.GitHubWebhookSecret))
            {
                return Results.Json(new
                {
                    status = "unconfigured",
                    error = "DEMO_GITHUB_WEBHOOK_SECRET is not configured."
                }, statusCode: StatusCodes.Status503ServiceUnavailable);
            }

            using var buffer = new MemoryStream();
            await request.Body.CopyToAsync(buffer, ct).ConfigureAwait(false);
            var rawBody = buffer.ToArray();

            var sig = request.Headers[WebhookHmacVerifier.GitHubSignatureHeader].ToString();
            if (!WebhookHmacVerifier.VerifyGitHubSignature(options.GitHubWebhookSecret, sig, rawBody))
            {
                logger.LogWarning("Rejected GitHub webhook: invalid {Header}.", WebhookHmacVerifier.GitHubSignatureHeader);
                return Results.Unauthorized();
            }

            var ghEvent = request.Headers["X-GitHub-Event"].ToString();
            return Results.Ok(new { status = "accepted", @event = string.IsNullOrWhiteSpace(ghEvent) ? "unknown" : ghEvent });
        });

        // SPA fallback
        var webRoot = app.Environment.WebRootPath ?? Path.Combine(app.Environment.ContentRootPath, "wwwroot");
        var indexHtmlPath = Path.Combine(webRoot, "index.html");

        app.MapFallback(context =>
        {
            var path = context.Request.Path;
            if (path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase) ||
                path.StartsWithSegments("/health", StringComparison.OrdinalIgnoreCase) ||
                path.StartsWithSegments("/webhooks", StringComparison.OrdinalIgnoreCase) ||
                Path.HasExtension(path.Value))
            {
                context.Response.StatusCode = StatusCodes.Status404NotFound;
                return Task.CompletedTask;
            }

            if (File.Exists(indexHtmlPath))
            {
                context.Response.ContentType = "text/html; charset=utf-8";
                return context.Response.SendFileAsync(indexHtmlPath);
            }

            return Results.Ok(new
            {
                service = ServiceName,
                status = "ok",
                spa = "not-built"
            }).ExecuteAsync(context);
        });

        return app;
    }

    private static string? ResolveUserId(ClaimsPrincipal user) =>
        user.FindFirst("sub")?.Value ?? user.FindFirst(ClaimTypes.NameIdentifier)?.Value;

    private static string? ResolveActorLabel(ClaimsPrincipal user) =>
        user.FindFirst("email")?.Value ?? ResolveUserId(user);

    private static async Task StreamSseEventsAsync(HttpContext ctx, WebStateService state, string? incidentFilter)
    {
        ctx.Response.Headers.ContentType = "text/event-stream; charset=utf-8";
        ctx.Response.Headers.CacheControl = "no-cache";
        ctx.Response.Headers.Connection = "keep-alive";

        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        var ct = ctx.RequestAborted;

        try
        {
            if (state.RedisEventLog is not null)
            {
                try
                {
                    var recent = await state.RedisEventLog.ListRecentAsync(30, ct).ConfigureAwait(false);
                    foreach (var evt in recent)
                    {
                        if (incidentFilter is not null && !string.Equals(evt.IncidentId, incidentFilter, StringComparison.Ordinal))
                            continue;
                        if (seenIds.Add(evt.EventId))
                            await WriteSseFrameAsync(ctx.Response, evt, ct).ConfigureAwait(false);
                    }
                }
                catch { }
            }

            await ctx.Response.WriteAsync(": connected\n\n", ct).ConfigureAwait(false);
            await ctx.Response.Body.FlushAsync(ct).ConfigureAwait(false);

            await using var enumerator = state.EventBus.SubscribeAsync(ct).GetAsyncEnumerator(ct);
            using var pollTimer = new PeriodicTimer(TimeSpan.FromSeconds(3));
            var tickCount = 0;
            var nextLocalTask = enumerator.MoveNextAsync().AsTask();
            var nextTickTask = pollTimer.WaitForNextTickAsync(ct).AsTask();

            while (!ct.IsCancellationRequested)
            {
                var finished = await Task.WhenAny(nextLocalTask, nextTickTask).ConfigureAwait(false);
                if (finished == nextLocalTask)
                {
                    if (!await nextLocalTask.ConfigureAwait(false)) break;
                    var evt = enumerator.Current;
                    if ((incidentFilter is null || string.Equals(evt.IncidentId, incidentFilter, StringComparison.Ordinal)) &&
                        seenIds.Add(evt.EventId))
                    {
                        await WriteSseFrameAsync(ctx.Response, evt, ct).ConfigureAwait(false);
                    }
                    nextLocalTask = enumerator.MoveNextAsync().AsTask();
                }
                else
                {
                    if (!await nextTickTask.ConfigureAwait(false)) break;
                    tickCount++;
                    if (state.RedisEventLog is not null)
                    {
                        try
                        {
                            var polled = await state.RedisEventLog.ListRecentAsync(20, ct).ConfigureAwait(false);
                            foreach (var evt in polled)
                            {
                                if ((incidentFilter is null || string.Equals(evt.IncidentId, incidentFilter, StringComparison.Ordinal)) &&
                                    seenIds.Add(evt.EventId))
                                {
                                    await WriteSseFrameAsync(ctx.Response, evt, ct).ConfigureAwait(false);
                                }
                            }
                        }
                        catch { }
                    }

                    if (tickCount % 5 == 0)
                    {
                        await ctx.Response.WriteAsync(": ping\n\n", ct).ConfigureAwait(false);
                        await ctx.Response.Body.FlushAsync(ct).ConfigureAwait(false);
                    }

                    nextTickTask = pollTimer.WaitForNextTickAsync(ct).AsTask();
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    private static async Task WriteSseFrameAsync(HttpResponse response, SseEvent evt, CancellationToken ct)
    {
        var json = JsonSerializer.Serialize(evt, SentinelOpsJson.DefaultOptions);
        await response.WriteAsync($"data: {json}\n\n", ct).ConfigureAwait(false);
        await response.Body.FlushAsync(ct).ConfigureAwait(false);
    }

    private static async Task EmitAlertReceivedAsync(WebStateService state, IncidentRecord incident, CancellationToken ct)
    {
        var payload = new Dictionary<string, JsonElement>
        {
            ["title"] = JsonSerializer.SerializeToElement(incident.Title),
            ["service"] = JsonSerializer.SerializeToElement(incident.ServiceName)
        };
        var evt = new SseEvent(
            $"evt-{Guid.NewGuid():N}"[..16], incident.Id,
            ContractValues.SseEventType.AlertReceived, IncidentStatus.AlertReceived,
            payload, DateTimeOffset.UtcNow, TraceCorrelationId: incident.Alert.TraceCorrelationId);
        await state.PublishEventAsync(evt, ct).ConfigureAwait(false);
    }

    private static async Task EmitFaultInjectionEventAsync(
        WebStateService state,
        IncidentRecord incident,
        string scenarioId,
        FaultInjectionResult faultResult,
        CancellationToken ct)
    {
        var payload = new Dictionary<string, JsonElement>
        {
            ["source"] = JsonSerializer.SerializeToElement("checkout-fault-client"),
            ["scenarioId"] = JsonSerializer.SerializeToElement(scenarioId),
            ["injectSucceeded"] = JsonSerializer.SerializeToElement(faultResult.InjectSucceeded),
            ["trafficSent"] = JsonSerializer.SerializeToElement(faultResult.TrafficSent),
            ["errorResponses"] = JsonSerializer.SerializeToElement(faultResult.ErrorResponses),
            ["note"] = JsonSerializer.SerializeToElement(faultResult.Note ?? string.Empty)
        };
        var evt = new SseEvent(
            $"evt-{Guid.NewGuid():N}"[..16], incident.Id,
            ContractValues.SseEventType.StageStarted, IncidentStatus.AlertReceived,
            payload, DateTimeOffset.UtcNow, TraceCorrelationId: incident.Alert.TraceCorrelationId);
        await state.PublishEventAsync(evt, ct).ConfigureAwait(false);
    }

    private static async Task EmitEscalatedAsync(WebStateService state, IncidentRecord incident, string error, CancellationToken ct)
    {
        var payload = new Dictionary<string, JsonElement>
        {
            ["error"] = JsonSerializer.SerializeToElement(error),
            ["status"] = JsonSerializer.SerializeToElement(IncidentStatus.EscalatedHuman.ToString())
        };
        var evt = new SseEvent(
            $"evt-{Guid.NewGuid():N}"[..16], incident.Id,
            ContractValues.SseEventType.IncidentEscalated, IncidentStatus.EscalatedHuman,
            payload, DateTimeOffset.UtcNow, TraceCorrelationId: incident.Alert.TraceCorrelationId);
        await state.PublishEventAsync(evt, ct).ConfigureAwait(false);
    }

    public static IncidentRecord CreateScenarioIncident(string? scenarioId, string actor)
    {
        var normalized = (scenarioId ?? ContractValues.ScenarioId.BadDeploy).Trim().ToLowerInvariant();
        var id = $"INC-{DateTimeOffset.UtcNow:MMdd}-{Guid.NewGuid():N}"[..14].ToUpperInvariant();
        var traceId = Guid.NewGuid().ToString("N");
        var now = DateTimeOffset.UtcNow;

        var (title, summary, category, severity) = normalized switch
        {
            ContractValues.ScenarioId.CodeBug => (
                "PromoEvaluator NullReferenceException in v2.3.8",
                "Checkout promo evaluation throwing NullReferenceException on empty promo codes.",
                IncidentCategory.CodeException,
                ContractValues.Severity.Warning),
            ContractValues.ScenarioId.PoolExhaustion => (
                "Checkout DB Pool Exhaustion & Latency Spike",
                "Connection pool contention and p95 latency > 1500ms caused by unbounded-cart-sync.",
                IncidentCategory.ConfigResourceDegradation,
                ContractValues.Severity.Critical),
            _ => (
                "Checkout 5xx Spike after Release v2.3.8",
                "DivideByZeroException in TaxCalculator.cs:14 after deploying v2.3.8.",
                IncidentCategory.DeployRegression,
                ContractValues.Severity.Critical)
        };

        var alert = new AlertEnvelope(
            $"{normalized}-{id}", "sentinelops-checkout", severity, summary, now, traceId,
            new Dictionary<string, string> { ["scenario"] = normalized, ["triggered_by"] = actor, ["service"] = "sentinelops-checkout" });

        return new IncidentRecord(
            id, title, IncidentStatus.AlertReceived, category, severity, "sentinelops-checkout",
            now, 0, 12000, alert,
            [new("alert", ContractValues.DagNodeKind.Alert, "sentinelops-checkout", "Alertmanager", "completed", "WEBHOOK")],
            [], [], ScenarioId: normalized);
    }

    private static IncidentRecord CreateIncidentFromAlertElement(JsonElement alertEl)
    {
        var labels = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (alertEl.TryGetProperty("labels", out var lObj) && lObj.ValueKind == JsonValueKind.Object)
        {
            foreach (var p in lObj.EnumerateObject()) labels[p.Name] = p.Value.ToString();
        }

        var summary = alertEl.TryGetProperty("annotations", out var aObj) && aObj.TryGetProperty("summary", out var sProp)
            ? sProp.GetString() ?? "Grafana Alertmanager firing alert"
            : labels.GetValueOrDefault("alertname", "Grafana Alertmanager firing alert");

        var fingerprint = alertEl.TryGetProperty("fingerprint", out var fp) && fp.ValueKind == JsonValueKind.String
            ? fp.GetString() ?? Guid.NewGuid().ToString("N")[..12]
            : Guid.NewGuid().ToString("N")[..12];

        var service = labels.GetValueOrDefault("service_name", labels.GetValueOrDefault("service", "sentinelops-checkout"));
        var severity = labels.GetValueOrDefault("severity", ContractValues.Severity.Critical).ToLowerInvariant();
        var id = $"INC-{DateTimeOffset.UtcNow:MMdd}-{Guid.NewGuid():N}"[..14].ToUpperInvariant();
        var now = DateTimeOffset.UtcNow;

        var alert = new AlertEnvelope(fingerprint, service, severity, summary, now, Guid.NewGuid().ToString("N"), labels);
        return new IncidentRecord(
            id, labels.GetValueOrDefault("alertname", summary), IncidentStatus.AlertReceived, IncidentCategory.Unknown,
            severity, service, now, 0, 12000, alert,
            [new("alert", ContractValues.DagNodeKind.Alert, service, "Alertmanager", "completed", "WEBHOOK")],
            [], []);
    }

    private static void RegisterHttpClient(
        IServiceCollection services,
        string name,
        TimeSpan timeout,
        Func<HttpMessageHandler>? primaryHandlerFactory)
    {
        var httpBuilder = services.AddHttpClient(name, client => client.Timeout = timeout);
        if (primaryHandlerFactory is not null)
        {
            httpBuilder.ConfigurePrimaryHttpMessageHandler(primaryHandlerFactory);
        }
    }
}
