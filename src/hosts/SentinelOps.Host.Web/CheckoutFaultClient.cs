using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using SentinelOps.A2A.Hosting;
using SentinelOps.Contracts;

namespace SentinelOps.Host.Web;

public sealed record FaultInjectionResult(
    bool Attempted,
    bool InjectSucceeded,
    int TrafficSent,
    int ErrorResponses,
    string? Note);

/// <summary>
/// Injects live demo faults into <c>SentinelOps.Host.Checkout</c> using signed ES256 service JWTs
/// and sends a bounded sequential burst of checkout traffic so real telemetry is emitted.
/// </summary>
public sealed class CheckoutFaultClient : IDisposable
{
    public const string HttpClientName = "sentinelops-checkout-client";

    private static readonly HashSet<string> SupportedScenarios = new(StringComparer.OrdinalIgnoreCase)
    {
        ContractValues.ScenarioId.BadDeploy,
        ContractValues.ScenarioId.CodeBug,
        ContractValues.ScenarioId.PoolExhaustion
    };

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly WebHostOptions _options;
    private readonly Es256KeyRing? _signingKeyRing;
    private readonly ILogger<CheckoutFaultClient> _logger;

    public CheckoutFaultClient(
        IHttpClientFactory httpClientFactory,
        WebHostOptions options,
        ILogger<CheckoutFaultClient> logger)
    {
        _httpClientFactory = httpClientFactory;
        _options = options;
        _logger = logger;

        if (options.IsSigningConfigured)
        {
            try
            {
                _signingKeyRing = options.BuildSigningKeyRing();
            }
            catch (Exception ex)
            {
                _logger.LogError("Failed to initialize ES256 signing key for checkout fault client ({ErrorType}).", ex.GetType().Name);
            }
        }
    }

    public bool IsSigningConfigured => _signingKeyRing is not null && !string.IsNullOrWhiteSpace(_signingKeyRing.ActiveKeyId);

    public async Task<FaultInjectionResult> InjectAndGenerateTrafficAsync(string scenarioId, CancellationToken ct = default)
    {
        if (!_options.DemoFaultInjectionEnabled)
        {
            return new FaultInjectionResult(false, false, 0, 0, "Demo fault injection is disabled.");
        }

        var normalized = (scenarioId ?? string.Empty).Trim().ToLowerInvariant();
        if (!SupportedScenarios.Contains(normalized))
        {
            return new FaultInjectionResult(false, false, 0, 0, $"Skipped unknown fault scenario '{normalized}'.");
        }

        if (!IsSigningConfigured)
        {
            _logger.LogWarning("Cannot inject fault scenario '{ScenarioId}' into checkout: ES256 signing key is not configured.", normalized);
            return new FaultInjectionResult(true, false, 0, 0, "ES256 signing key is not configured on sentinelops-web.");
        }

        var token = Es256ServiceJwt.IssueToken(
            _signingKeyRing!,
            issuer: _options.OutboundIssuer,
            audience: _options.CheckoutAudience,
            subject: "svc:sentinelops-web",
            lifetime: TimeSpan.FromMinutes(2));

        var client = _httpClientFactory.CreateClient(HttpClientName);

        try
        {
            var injectBody = JsonSerializer.Serialize(new { faultMode = normalized, enabled = true }, SentinelOpsJson.DefaultOptions);
            using var injectReq = new HttpRequestMessage(HttpMethod.Post, $"{_options.CheckoutBaseUrl}/ops/faults/inject");
            injectReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            injectReq.Content = new StringContent(injectBody, Encoding.UTF8, "application/json");

            using var injectResp = await client.SendAsync(injectReq, ct).ConfigureAwait(false);
            if (!injectResp.IsSuccessStatusCode)
            {
                var status = (int)injectResp.StatusCode;
                _logger.LogWarning("Checkout fault inject for '{ScenarioId}' returned HTTP {StatusCode}.", normalized, status);
                return new FaultInjectionResult(true, false, 0, 0, $"Fault inject returned HTTP {status}.");
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            _logger.LogWarning("Checkout fault inject for '{ScenarioId}' failed ({ErrorType}).", normalized, ex.GetType().Name);
            return new FaultInjectionResult(true, false, 0, 0, $"Fault inject failed: {ex.GetType().Name}");
        }

        var trafficSent = 0;
        var errorResponses = 0;
        var targetCount = _options.FaultTrafficCount;

        for (var i = 1; i <= targetCount; i++)
        {
            if (ct.IsCancellationRequested)
            {
                break;
            }

            var taxExempt = string.Equals(normalized, ContractValues.ScenarioId.BadDeploy, StringComparison.Ordinal) && (i % 2 == 0);
            var promoCode = string.Equals(normalized, ContractValues.ScenarioId.CodeBug, StringComparison.Ordinal) && (i % 2 == 0)
                ? "LEGACY_NULL_META"
                : "SAVE10";

            var submitBody = JsonSerializer.Serialize(new
            {
                customerEmail = $"inject-{normalized}-{i}@sentinelops.example",
                amountCents = 2500 + (i * 100),
                currency = "EUR",
                taxExempt,
                promoCode
            }, SentinelOpsJson.DefaultOptions);

            try
            {
                using var submitReq = new HttpRequestMessage(HttpMethod.Post, $"{_options.CheckoutBaseUrl}/api/checkout/submit");
                submitReq.Content = new StringContent(submitBody, Encoding.UTF8, "application/json");

                using var submitResp = await client.SendAsync(submitReq, ct).ConfigureAwait(false);
                trafficSent++;
                if (!submitResp.IsSuccessStatusCode)
                {
                    errorResponses++;
                }
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
            {
                _logger.LogWarning("Checkout fault traffic request {Index}/{Total} for '{ScenarioId}' failed ({ErrorType}).", i, targetCount, normalized, ex.GetType().Name);
            }
        }

        return new FaultInjectionResult(
            Attempted: true,
            InjectSucceeded: true,
            TrafficSent: trafficSent,
            ErrorResponses: errorResponses,
            Note: $"Injected '{normalized}' and sent {trafficSent}/{targetCount} checkout requests ({errorResponses} error responses).");
    }

    public void Dispose() => _signingKeyRing?.Dispose();
}
