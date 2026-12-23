using A2A;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace SentinelOps.A2A.Hosting;

/// <summary>
/// SentinelOps custom A2A extension URIs and optional gRPC endpoint mapping helper.
/// </summary>
public static class SentinelOpsA2AExtensions
{
    public const string RiskAttestationUri = "urn:sentinelops:ext:risk-attestation:v1";
    public const string RollbackPlanUri = "urn:sentinelops:ext:rollback-plan:v1";

    public static IReadOnlyList<AgentExtension> CreateDefaultExtensions() =>
    [
        new AgentExtension
        {
            Uri = RiskAttestationUri,
            Description = "Attests RiskTier classification and canonical PayloadSha256 digest for remediation actions.",
            Required = false
        },
        new AgentExtension
        {
            Uri = RollbackPlanUri,
            Description = "Carries paired rollback tool name, arguments, and blast radius summary.",
            Required = false
        }
    ];

    public static bool IsGrpcEnabled(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        return string.Equals(configuration["A2A:EnableGrpc"], "true", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Registers A2A gRPC services only when <c>A2A:EnableGrpc=true</c>.</summary>
    public static IServiceCollection AddSentinelOpsA2AGrpcIfEnabled(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        if (IsGrpcEnabled(configuration))
        {
            services.AddA2AGrpc();
        }
        return services;
    }

    /// <summary>Maps A2A gRPC endpoint only when <c>A2A:EnableGrpc=true</c>.</summary>
    public static IEndpointRouteBuilder MapSentinelOpsA2AGrpcIfEnabled(
        this IEndpointRouteBuilder endpoints,
        IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentNullException.ThrowIfNull(configuration);

        if (IsGrpcEnabled(configuration))
        {
            endpoints.MapGrpcA2A();
        }
        return endpoints;
    }

    /// <summary>Adds the ES256 inter-service bearer JWT validation middleware.</summary>
    public static IApplicationBuilder UseSentinelOpsServiceJwt(
        this IApplicationBuilder app,
        Es256KeyRing trustedKeys,
        ServiceJwtValidationOptions options,
        string pathPrefix = "/a2a")
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.UseMiddleware<Es256ServiceJwtMiddleware>(trustedKeys, options, pathPrefix);
    }
}
