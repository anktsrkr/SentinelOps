using System.Runtime.InteropServices;
using Microsoft.Agents.AI;
using Microsoft.Agents.AI.Hosting;
using Microsoft.Extensions.AI;
using SentinelOps.A2A.Hosting;
using SentinelOps.Policy;
using SentinelOps.ServiceDefaults;
using SentinelOps.Skills;
using SentinelOps.Storage;

namespace SentinelOps.Host.Agents;

public static class AgentsHostExtensions
{
    public const string ServiceName = "sentinelops-agents";

    public static WebApplicationBuilder AddAgentsHostServices(
        this WebApplicationBuilder builder,
        IChatClient? chatClientOverride = null,
        Func<HttpMessageHandler>? primaryHandlerFactory = null)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.AddSentinelOpsDefaults(ServiceName);

        var options = new AgentsHostOptions(builder.Configuration);
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton<AgentsAuthState>();
        builder.Services.AddSingleton<AgentCardCatalog>();

        // Official Microsoft.Agents.AI.Hosting.AspNetCore claims-based caller isolation
        builder.Services.AddHttpContextAccessor();
        builder.Services.UseClaimsBasedAgentIsolation();

        RegisterHttpClient(builder.Services, McpToolGateway.HttpClientName, options.HttpTimeout, primaryHandlerFactory);
        RegisterHttpClient(builder.Services, OpenAiChatClientFactory.HttpClientName, options.LlmTimeout, primaryHandlerFactory);
        RegisterHttpClient(builder.Services, "upstash-redis", TimeSpan.FromSeconds(10), primaryHandlerFactory);

        if (options.IsRedisConfigured)
        {
            builder.Services.AddSingleton(sp =>
            {
                var client = sp.GetRequiredService<IHttpClientFactory>().CreateClient("upstash-redis");
                return new UpstashRedisClient(client, new UpstashRedisOptions(options.UpstashRedisRestUrl!, options.UpstashRedisRestToken!));
            });
            builder.Services.AddSingleton(sp => new UpstashEventLog(sp.GetRequiredService<UpstashRedisClient>()));
            builder.Services.AddSingleton(sp => new UpstashDedupeStore(sp.GetRequiredService<UpstashRedisClient>()));
            builder.Services.AddSingleton(sp => new UpstashTokenBudgetStore(sp.GetRequiredService<UpstashRedisClient>()));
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
            builder.Services.AddSingleton(sp => new PostgresCheckpointStore(sp.GetRequiredService<PostgresConnectionFactory>()));
        }

        if (chatClientOverride is not null)
        {
            builder.Services.AddSingleton(chatClientOverride);
        }
        else if (options.IsLlmConfigured)
        {
            builder.Services.AddSingleton<IChatClient>(sp =>
            {
                var httpClient = sp.GetRequiredService<IHttpClientFactory>().CreateClient(OpenAiChatClientFactory.HttpClientName);
                return OpenAiChatClientFactory.Create(options, httpClient);
            });
        }

        builder.Services.AddSingleton<McpToolGateway>();
        builder.Services.AddSingleton(sp => new IncidentOrchestrator(
            sp.GetRequiredService<AgentsHostOptions>(),
            sp.GetRequiredService<McpToolGateway>(),
            sp.GetRequiredService<AgentCardCatalog>(),
            sp.GetRequiredService<IIncidentEventBus>(),
            sp.GetRequiredService<ILogger<IncidentOrchestrator>>(),
            sp.GetService<IChatClient>(),
            sp.GetService<IncidentRepository>(),
            sp.GetService<ApprovalRepository>(),
            sp.GetService<PolicyAuditRepository>(),
            sp.GetService<UpstashDedupeStore>(),
            sp.GetService<UpstashTokenBudgetStore>(),
            sp.GetService<PostgresCheckpointStore>()));

        // Register official Microsoft.Agents.AI.Hosting.A2A servers for all 5 specialist agents
        foreach (var def in AgentCardCatalog.Definitions)
        {
            builder.Services.AddKeyedSingleton<AIAgent>(def.AgentId, (sp, _) =>
            {
                var chat = sp.GetService<IChatClient>() ?? new FallbackLocalChatClient(def.AgentId);
                var policyOptions = new PolicyInterceptorOptions(
                    IncidentId: "a2a-direct",
                    AgentId: def.AgentId,
                    Target: options.TargetServiceName,
                    Environment: options.TargetEnvironment);

                var agentOptions = new ChatClientAgentOptions
                {
                    Name = def.AgentId,
                    Description = def.Description,
                    ChatOptions = new ChatOptions
                    {
                        Instructions = $"You are {def.DisplayName} ({def.AgentId}). {def.Description}",
                        MaxOutputTokens = options.OpenAiMaxTokens
                    }
                };

                if (Directory.Exists(options.SkillsDirectory))
                {
                    try
                    {
                        var skillsProvider = SentinelOpsSkillsFactory.BuildProvider(new SentinelOpsSkillsOptions(options.SkillsDirectory));
                        agentOptions.AIContextProviders = [skillsProvider];
                    }
                    catch
                    {
                        // Leave skills optional when working directory has no SKILL.md files.
                    }
                }

                return chat.CreateGuardedAgent(policyOptions, agentOptions);
            });

            builder.Services.AddA2AServer(def.AgentId);
        }

        return builder;
    }

    public static WebApplication MapAgentsHostEndpoints(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);

        app.UseMiddleware<AgentsEs256AuthMiddleware>();
        app.MapSentinelOpsHealthEndpoints(includeDb: false, includeRedis: true, mapRootEndpoint: false);

        app.MapGet("/", (AgentsHostOptions options, AgentsAuthState authState, AgentCardCatalog catalog) =>
        {
            var skillCount = Directory.Exists(options.SkillsDirectory)
                ? Directory.EnumerateFiles(options.SkillsDirectory, "SKILL.md", SearchOption.AllDirectories).Count()
                : 0;

            return Results.Ok(new
            {
                service = ServiceName,
                status = "ok",
                authConfigured = authState.IsInboundConfigured,
                signingConfigured = authState.IsSigningConfigured,
                signingError = authState.SigningError,
                llmConfigured = options.IsLlmConfigured,
                model = options.OpenAiModel,
                maxTokens = options.OpenAiMaxTokens,
                mcpBaseUrl = options.McpBaseUrl,
                redisConfigured = options.IsRedisConfigured,
                postgresConfigured = options.IsPostgresConfigured,
                skillsLoaded = skillCount,
                nativeRuntime = ProbeNativeAgentHooks(),
                framework = "Microsoft.Agents.AI.Hosting.A2A + Workflows + OpenAI",
                agents = catalog.GetStatuses(options).Select(a => new
                {
                    a.AgentId,
                    a.EndpointUrl,
                    a.SignatureAlg,
                    a.KeyId,
                    a.Verified
                })
            });
        });

        app.MapGet("/agents", (AgentsHostOptions options, AgentCardCatalog catalog) =>
            Results.Ok(catalog.GetStatuses(options)));

        // Public ES256-signed AgentCard discovery + official MAF A2A JSON-RPC endpoints
        foreach (var def in AgentCardCatalog.Definitions)
        {
            var routeKey = def.RouteKey;
            app.MapGet($"/a2a/{routeKey}/.well-known/agent-card.json", (AgentCardCatalog catalog) =>
                catalog.TryGetCard(routeKey, out var card)
                    ? Results.Json(card, global::A2A.A2AJsonUtilities.DefaultOptions)
                    : Results.NotFound(new { error = $"Unknown agent '{routeKey}'." }));

            app.MapA2AJsonRpc(def.AgentId, $"/a2a/{routeKey}");
        }

        app.MapPost("/orchestrator/incidents/run", async (
            RunIncidentRequest request,
            IncidentOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            var result = await orchestrator.RunAlertAsync(request.Incident, ct).ConfigureAwait(false);
            return Results.Ok(result);
        });

        app.MapPost("/orchestrator/incidents/resume", async (
            ResumeIncidentRequest request,
            IncidentOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            var result = await orchestrator.ResumeAfterApprovalAsync(request.Incident, request.Decision, ct).ConfigureAwait(false);
            if (!result.Accepted && result.Error?.Contains("mismatch", StringComparison.OrdinalIgnoreCase) == true)
            {
                return Results.Conflict(result);
            }
            return Results.Ok(result);
        });

        return app;
    }

    private static object ProbeNativeAgentHooks()
    {
        var ffiRelPath = Path.Combine("runtimes", "win-x64", "native", "agent_hooks_ffi.dll");
        var ffiFullPath = Path.Combine(AppContext.BaseDirectory, ffiRelPath);
        var ffiExists = File.Exists(ffiFullPath);

        string? vcRuntimeError = null;
        var vcRuntimeLoaded = TryLoadNative("vcruntime140.dll", out vcRuntimeError);

        string? ffiByNameError = null;
        var ffiByNameLoaded = TryLoadNative("agent_hooks_ffi", out ffiByNameError);

        string? ffiByPathError = null;
        var ffiByPathLoaded = ffiExists && TryLoadNative(ffiFullPath, out ffiByPathError);

        return new
        {
            processArchitecture = RuntimeInformation.ProcessArchitecture.ToString(),
            osArchitecture = RuntimeInformation.OSArchitecture.ToString(),
            is64BitProcess = Environment.Is64BitProcess,
            ffiFileExists = ffiExists,
            vcRuntime140Loaded = vcRuntimeLoaded,
            vcRuntime140Error = vcRuntimeError,
            ffiByNameLoaded,
            ffiByNameError,
            ffiByPathLoaded,
            ffiByPathError
        };
    }

    private static bool TryLoadNative(string nameOrPath, out string? error)
    {
        try
        {
            var handle = NativeLibrary.Load(nameOrPath);
            NativeLibrary.Free(handle);
            error = null;
            return true;
        }
        catch (Exception ex)
        {
            error = $"{ex.GetType().Name} (0x{ex.HResult:X8})";
            return false;
        }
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

    private sealed class FallbackLocalChatClient(string agentId) : IChatClient
    {
        public Task<ChatResponse> GetResponseAsync(
            IEnumerable<ChatMessage> messages,
            ChatOptions? options = null,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new ChatResponse(new ChatMessage(ChatRole.Assistant, $"{agentId}: LLM key not configured.")));

        public async IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(
            IEnumerable<ChatMessage> messages,
            ChatOptions? options = null,
            [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            var resp = await GetResponseAsync(messages, options, cancellationToken).ConfigureAwait(false);
            yield return new ChatResponseUpdate(ChatRole.Assistant, resp.Text);
        }

        public object? GetService(Type serviceType, object? serviceKey = null) => null;
        public void Dispose() { }
    }
}
