using ModelContextProtocol;
using ModelContextProtocol.AspNetCore;
using ModelContextProtocol.Protocol;
using SentinelOps.Host.Mcp.Clients;
using SentinelOps.ServiceDefaults;

namespace SentinelOps.Host.Mcp;

public static class McpHostExtensions
{
    public const string ServiceName = "sentinelops-mcp";
    public const string McpRoutePattern = "/mcp/{serverName:regex(^(observability|github|runtime-ops|skills|comms)$)}";

    public static WebApplicationBuilder AddMcpHostServices(
        this WebApplicationBuilder builder,
        Func<HttpMessageHandler>? primaryHandlerFactory = null)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.AddSentinelOpsDefaults(
            ServiceName,
            additionalActivitySources: ["Experimental.ModelContextProtocol"],
            additionalMeters: ["Experimental.ModelContextProtocol"]);

        var options = new McpHostOptions(builder.Configuration);
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton<McpAuthState>();

        RegisterClient(builder.Services, ObservabilityClient.HttpClientName, options.HttpTimeout, primaryHandlerFactory);
        RegisterClient(builder.Services, GitHubDemoClient.HttpClientName, options.HttpTimeout, primaryHandlerFactory);
        RegisterClient(builder.Services, RuntimeOpsClient.HttpClientName, options.HttpTimeout, primaryHandlerFactory);
        RegisterClient(builder.Services, CommsClient.HttpClientName, options.HttpTimeout, primaryHandlerFactory);

        builder.Services.AddSingleton<ObservabilityClient>();
        builder.Services.AddSingleton<GitHubDemoClient>();
        builder.Services.AddSingleton<RuntimeOpsClient>();
        builder.Services.AddSingleton<SkillsRegistryClient>();
        builder.Services.AddSingleton<CommsClient>();
        builder.Services.AddSingleton<McpServerRegistry>();

        builder.Services.AddMcpServer(serverOptions =>
            {
                serverOptions.ServerInfo = new Implementation
                {
                    Name = ServiceName,
                    Version = McpServerRegistry.ServerVersion
                };
                serverOptions.Capabilities = new ServerCapabilities
                {
                    Tools = new ToolsCapability()
                };
            })
            .WithHttpTransport(transportOptions =>
            {
                transportOptions.SessionMode = HttpServerSessionMode.Stateless;
                transportOptions.ConfigureSessionOptions = (httpContext, mcpOptions, _) =>
                {
                    var registry = httpContext.RequestServices.GetRequiredService<McpServerRegistry>();
                    var routeSegment = httpContext.Request.RouteValues["serverName"]?.ToString();

                    if (!registry.TryGetByRoute(routeSegment, out var definition))
                    {
                        throw new McpProtocolException(
                            $"Unknown MCP server route '{routeSegment}'.",
                            McpErrorCode.InvalidRequest);
                    }

                    mcpOptions.ServerInfo = new Implementation
                    {
                        Name = definition.ServerName,
                        Version = McpServerRegistry.ServerVersion
                    };
                    mcpOptions.ServerInstructions = definition.Instructions;
                    mcpOptions.Capabilities = new ServerCapabilities
                    {
                        Tools = new ToolsCapability()
                    };
                    mcpOptions.ToolCollection = [.. definition.Tools];
                    return Task.CompletedTask;
                };
            });

        return builder;
    }

    public static WebApplication MapMcpHostEndpoints(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);

        app.UseMiddleware<McpEs256AuthMiddleware>();

        app.MapSentinelOpsHealthEndpoints(includeDb: false, includeRedis: false, mapRootEndpoint: false);

        app.MapGet("/", (McpServerRegistry registry, McpAuthState authState) => Results.Ok(new
        {
            service = ServiceName,
            status = "ok",
            authConfigured = authState.IsInboundConfigured,
            outboundSigningConfigured = authState.IsOutboundSigningConfigured,
            outboundSigningError = authState.OutboundSigningError,
            servers = registry.Servers.Select(s => new
            {
                name = s.ServerName,
                endpoint = $"/mcp/{s.RouteSegment}",
                toolCount = s.Tools.Count
            }).OrderBy(s => s.endpoint, StringComparer.Ordinal)
        }));

        app.MapMcp(McpRoutePattern);

        return app;
    }

    private static void RegisterClient(
        IServiceCollection services,
        string name,
        TimeSpan timeout,
        Func<HttpMessageHandler>? primaryHandlerFactory)
    {
        var httpBuilder = services.AddHttpClient(name, client =>
        {
            client.Timeout = timeout;
        });

        if (primaryHandlerFactory is not null)
        {
            httpBuilder.ConfigurePrimaryHttpMessageHandler(primaryHandlerFactory);
        }
    }
}
