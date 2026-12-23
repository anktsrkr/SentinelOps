using System.Text.Json;
using SentinelOps.ServiceDefaults;

var builder = WebApplication.CreateBuilder(args);
builder.AddSentinelOpsDefaults("sentinelops-web");

var app = builder.Build();
app.UseDefaultFiles();
app.UseStaticFiles();
app.MapSentinelOpsHealthEndpoints(includeDb: true, includeRedis: true, mapRootEndpoint: false);

app.MapPost("/webhooks/alertmanager", async (HttpRequest request, IConfiguration configuration, ILogger<Program> logger, CancellationToken cancellationToken) =>
{
    var expectedSecret = configuration["GRAFANA_WEBHOOK_SECRET"];
    if (string.IsNullOrWhiteSpace(expectedSecret))
    {
        return Results.Json(new
        {
            status = "unconfigured",
            error = "GRAFANA_WEBHOOK_SECRET is not configured."
        }, statusCode: StatusCodes.Status503ServiceUnavailable);
    }

    var providedSecret = request.Headers[WebhookSignatureVerifier.SecretHeaderName].ToString();
    if (!WebhookSignatureVerifier.VerifyConstantTime(expectedSecret, providedSecret))
    {
        logger.LogWarning("Rejected alertmanager webhook: invalid or missing {Header}.", WebhookSignatureVerifier.SecretHeaderName);
        return Results.Unauthorized();
    }

    using var buffer = new MemoryStream();
    await request.Body.CopyToAsync(buffer, cancellationToken);
    var payloadBytes = buffer.ToArray();

    int? alertCount = null;
    string[]? topLevelKeys = null;
    if (payloadBytes.Length > 0)
    {
        try
        {
            using var doc = JsonDocument.Parse(payloadBytes);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                topLevelKeys = doc.RootElement.EnumerateObject().Select(p => p.Name).Take(20).ToArray();
                if (doc.RootElement.TryGetProperty("alerts", out var alerts) && alerts.ValueKind == JsonValueKind.Array)
                {
                    alertCount = alerts.GetArrayLength();
                }
            }
        }
        catch (JsonException)
        {
            // Keep summary minimal when payload is non-JSON.
        }
    }

    logger.LogInformation(
        "Accepted alertmanager webhook: {ByteLength} bytes, contentType={ContentType}, alertCount={AlertCount}.",
        payloadBytes.Length,
        request.ContentType ?? "unknown",
        alertCount);

    return Results.Ok(new
    {
        status = "accepted",
        byteLength = payloadBytes.Length,
        contentType = request.ContentType,
        alertCount,
        topLevelKeys
    });
});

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
        service = "sentinelops-web",
        status = "ok",
        spa = "not-built"
    }).ExecuteAsync(context);
});

app.Run();
