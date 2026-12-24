using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;
using OpenTelemetry.Exporter;
using OpenTelemetry.Logs;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;

namespace SentinelOps.ServiceDefaults;

public static class ServiceDefaultsExtensions
{
    public static WebApplicationBuilder AddSentinelOpsDefaults(
        this WebApplicationBuilder builder,
        string serviceName,
        IReadOnlyCollection<string>? additionalActivitySources = null,
        IReadOnlyCollection<string>? additionalMeters = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);

        var otlpConfig = ResolveOtlpConfiguration(builder.Configuration);

        builder.Services.AddHttpClient(UpstashRedisProbe.HttpClientName, client =>
        {
            client.Timeout = TimeSpan.FromSeconds(5);
        });
        builder.Services.AddSingleton<UpstashRedisProbe>();
        builder.Services.AddSingleton(new SentinelOpsServiceInfo(serviceName, otlpConfig is not null));

        var otel = builder.Services.AddOpenTelemetry()
            .ConfigureResource(resource => resource.AddService(serviceName));

        otel.WithTracing(tracing =>
        {
            tracing
                .AddAspNetCoreInstrumentation()
                .AddHttpClientInstrumentation();

            if (additionalActivitySources is not null)
            {
                foreach (var source in additionalActivitySources)
                {
                    if (!string.IsNullOrWhiteSpace(source))
                    {
                        tracing.AddSource(source);
                    }
                }
            }

            if (otlpConfig is not null)
            {
                tracing.AddOtlpExporter(options => ConfigureOtlpExporter(options, otlpConfig, "/v1/traces"));
            }
        });

        otel.WithMetrics(metrics =>
        {
            metrics
                .AddAspNetCoreInstrumentation()
                .AddHttpClientInstrumentation()
                .AddRuntimeInstrumentation();

            if (additionalMeters is not null)
            {
                foreach (var meter in additionalMeters)
                {
                    if (!string.IsNullOrWhiteSpace(meter))
                    {
                        metrics.AddMeter(meter);
                    }
                }
            }

            if (otlpConfig is not null)
            {
                metrics.AddOtlpExporter(options => ConfigureOtlpExporter(options, otlpConfig, "/v1/metrics"));
            }
        });

        builder.Logging.AddOpenTelemetry(logging =>
        {
            logging.IncludeFormattedMessage = true;
            logging.IncludeScopes = true;
            logging.SetResourceBuilder(ResourceBuilder.CreateDefault().AddService(serviceName));

            if (otlpConfig is not null)
            {
                logging.AddOtlpExporter(options => ConfigureOtlpExporter(options, otlpConfig, "/v1/logs"));
            }
        });

        return builder;
    }

    public static WebApplication MapSentinelOpsHealthEndpoints(
        this WebApplication app,
        bool includeDb = false,
        bool includeRedis = false,
        bool mapRootEndpoint = true)
    {
        var info = app.Services.GetRequiredService<SentinelOpsServiceInfo>();

        if (mapRootEndpoint)
        {
            app.MapGet("/", () => Results.Ok(new
            {
                service = info.ServiceName,
                status = "ok",
                runtime = Environment.Version.ToString(),
                framework = RuntimeInformation.FrameworkDescription,
                environment = app.Environment.EnvironmentName
            }));
        }

        app.MapGet("/health", () => Results.Ok(new
        {
            status = "ok",
            service = info.ServiceName,
            runtime = Environment.Version.ToString(),
            framework = RuntimeInformation.FrameworkDescription,
            os = RuntimeInformation.OSDescription,
            environment = app.Environment.EnvironmentName,
            otlpConfigured = info.OtlpConfigured,
            timestampUtc = DateTimeOffset.UtcNow
        }));

        if (includeDb)
        {
            app.MapGet("/health/db", async (IConfiguration configuration, CancellationToken cancellationToken) =>
            {
                var raw = configuration["NEON_DATABASE_URL"] ?? configuration.GetConnectionString("Default");
                if (string.IsNullOrWhiteSpace(raw))
                {
                    return Results.Json(new
                    {
                        status = "unconfigured",
                        service = info.ServiceName,
                        error = "NEON_DATABASE_URL is not configured."
                    }, statusCode: StatusCodes.Status503ServiceUnavailable);
                }

                var stopwatch = Stopwatch.StartNew();
                try
                {
                    var npgsqlConnectionString = PostgresConnectionStringParser.ToNpgsqlConnectionString(raw, defaultTimeoutSeconds: 8);
                    await using var conn = new NpgsqlConnection(npgsqlConnectionString);
                    await conn.OpenAsync(cancellationToken);

                    await using var cmd = new NpgsqlCommand("SELECT 1;", conn)
                    {
                        CommandTimeout = 8
                    };
                    var scalar = await cmd.ExecuteScalarAsync(cancellationToken);
                    stopwatch.Stop();

                    return Results.Ok(new
                    {
                        status = "ok",
                        service = info.ServiceName,
                        result = scalar,
                        serverVersion = conn.PostgreSqlVersion.ToString(),
                        latencyMs = stopwatch.ElapsedMilliseconds
                    });
                }
                catch (Exception ex)
                {
                    stopwatch.Stop();
                    return Results.Json(new
                    {
                        status = "error",
                        service = info.ServiceName,
                        latencyMs = stopwatch.ElapsedMilliseconds,
                        errorType = ex.GetType().Name,
                        error = PostgresConnectionStringParser.RedactError(ex, raw)
                    }, statusCode: StatusCodes.Status503ServiceUnavailable);
                }
            });
        }

        if (includeRedis)
        {
            app.MapGet("/health/redis", async (UpstashRedisProbe probe, CancellationToken cancellationToken) =>
            {
                var result = await probe.PingAsync(cancellationToken);
                var payload = new
                {
                    status = result.Ok ? "ok" : (result.Configured ? "error" : "unconfigured"),
                    service = info.ServiceName,
                    result.StatusCode,
                    result.LatencyMs,
                    result.Result,
                    result.Error
                };

                return result.Ok
                    ? Results.Ok(payload)
                    : Results.Json(payload, statusCode: StatusCodes.Status503ServiceUnavailable);
            });
        }

        return app;
    }

    private static OtlpConfig? ResolveOtlpConfiguration(IConfiguration configuration)
    {
        var rawEndpoint = configuration["GRAFANA_OTLP_ENDPOINT"] ?? configuration["OTEL_EXPORTER_OTLP_ENDPOINT"];
        if (string.IsNullOrWhiteSpace(rawEndpoint))
        {
            return null;
        }

        if (!Uri.TryCreate(rawEndpoint.Trim(), UriKind.Absolute, out var endpointUri) ||
            (endpointUri.Scheme != Uri.UriSchemeHttps && endpointUri.Scheme != Uri.UriSchemeHttp))
        {
            return null;
        }

        var rawAuth = configuration["GRAFANA_OTLP_AUTH_HEADER"] ?? configuration["OTEL_EXPORTER_OTLP_HEADERS"];
        string? normalizedHeaders = null;

        if (!string.IsNullOrWhiteSpace(rawAuth))
        {
            var trimmedAuth = rawAuth.Trim();
            if (trimmedAuth.Contains('='))
            {
                normalizedHeaders = trimmedAuth;
            }
            else if (trimmedAuth.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase) ||
                     trimmedAuth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            {
                normalizedHeaders = $"Authorization={trimmedAuth}";
            }
            else
            {
                normalizedHeaders = $"Authorization=Basic {trimmedAuth}";
            }
        }

        return new OtlpConfig(endpointUri, normalizedHeaders);
    }

    private static void ConfigureOtlpExporter(OtlpExporterOptions options, OtlpConfig config, string signalPath)
    {
        options.Protocol = OtlpExportProtocol.HttpProtobuf;
        var baseUrl = config.Endpoint.AbsoluteUri.TrimEnd('/');
        options.Endpoint = baseUrl.EndsWith(signalPath, StringComparison.OrdinalIgnoreCase)
            ? config.Endpoint
            : new Uri($"{baseUrl}{signalPath}");

        if (!string.IsNullOrEmpty(config.Headers))
        {
            options.Headers = config.Headers;
        }
    }

    private sealed record OtlpConfig(Uri Endpoint, string? Headers);
    private sealed record SentinelOpsServiceInfo(string ServiceName, bool OtlpConfigured);
}
