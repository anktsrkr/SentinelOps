using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using SentinelOps.A2A.Hosting;
using SentinelOps.Contracts;

namespace SentinelOps.Host.Web;

public sealed record AgentsOrchestratorResponse(
    bool Accepted,
    IncidentRecord? Incident,
    IReadOnlyList<PolicyAuditEntry>? AuditEntries,
    string? Error);

/// <summary>
/// Dispatches signed ES256 requests from <c>SentinelOps.Host.Web</c> to <c>SentinelOps.Host.Agents</c>.
/// </summary>
public sealed class AgentsDispatcherClient : IDisposable
{
    public const string HttpClientName = "sentinelops-agents-client";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly WebHostOptions _options;
    private readonly Es256KeyRing? _signingKeyRing;
    private readonly ILogger<AgentsDispatcherClient> _logger;

    public AgentsDispatcherClient(
        IHttpClientFactory httpClientFactory,
        WebHostOptions options,
        ILogger<AgentsDispatcherClient> logger)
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
                _logger.LogError("Failed to initialize ES256 signing key for agents dispatcher ({ErrorType}).", ex.GetType().Name);
            }
        }
    }

    public bool IsSigningConfigured => _signingKeyRing is not null && !string.IsNullOrWhiteSpace(_signingKeyRing.ActiveKeyId);

    public async Task<IReadOnlyList<AgentCardStatus>> GetAgentsAsync(CancellationToken ct = default)
    {
        try
        {
            var client = _httpClientFactory.CreateClient(HttpClientName);
            using var resp = await client.GetAsync($"{_options.AgentsBaseUrl}/agents", ct).ConfigureAwait(false);
            if (resp.IsSuccessStatusCode)
            {
                var raw = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                var list = JsonSerializer.Deserialize<List<AgentCardStatus>>(raw, SentinelOpsJson.DefaultOptions);
                if (list is { Count: > 0 })
                {
                    return list;
                }
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            _logger.LogWarning("Failed to fetch AgentCards from {AgentsUrl} ({ErrorType}).", _options.AgentsBaseUrl, ex.GetType().Name);
        }

        // Return unverified placeholder metadata so dashboard clearly displays live status.
        var ext = SentinelOpsA2AExtensions.CreateDefaultExtensions().Select(e => e.Uri).ToArray();
        return
        [
            new("a2a-triage", "Triage Classifier", $"{_options.AgentsBaseUrl}/a2a/triage", "ES256", "unreachable", false, ext, 0, "failed"),
            new("a2a-diagnostics", "Diagnostics Investigator", $"{_options.AgentsBaseUrl}/a2a/diagnostics", "ES256", "unreachable", false, ext, 0, "failed"),
            new("a2a-remediation", "Remediation Planner", $"{_options.AgentsBaseUrl}/a2a/remediation", "ES256", "unreachable", false, ext, 0, "failed"),
            new("a2a-verification", "Verification Soak", $"{_options.AgentsBaseUrl}/a2a/verification", "ES256", "unreachable", false, ext, 0, "failed"),
            new("a2a-postmortem", "Blameless Postmortem", $"{_options.AgentsBaseUrl}/a2a/postmortem", "ES256", "unreachable", false, ext, 0, "failed")
        ];
    }

    public Task<AgentsOrchestratorResponse> RunIncidentAsync(IncidentRecord incident, CancellationToken ct = default) =>
        PostSignedAsync("/orchestrator/incidents/run", new { incident }, ct);

    public Task<AgentsOrchestratorResponse> ResumeIncidentAsync(IncidentRecord incident, ApprovalDecision decision, CancellationToken ct = default) =>
        PostSignedAsync("/orchestrator/incidents/resume", new { incident, decision }, ct);

    private async Task<AgentsOrchestratorResponse> PostSignedAsync(string path, object body, CancellationToken ct)
    {
        if (!IsSigningConfigured)
        {
            return new AgentsOrchestratorResponse(false, null, null, "ES256 signing key is not configured on sentinelops-web.");
        }

        var token = Es256ServiceJwt.IssueToken(
            _signingKeyRing!,
            issuer: _options.OutboundIssuer,
            audience: _options.AgentsAudience,
            subject: "svc:sentinelops-web",
            lifetime: TimeSpan.FromMinutes(2));

        try
        {
            var client = _httpClientFactory.CreateClient(HttpClientName);
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{_options.AgentsBaseUrl}{path}");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            req.Content = new StringContent(JsonSerializer.Serialize(body, SentinelOpsJson.DefaultOptions), Encoding.UTF8, "application/json");

            using var resp = await client.SendAsync(req, ct).ConfigureAwait(false);
            var raw = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return new AgentsOrchestratorResponse(false, null, null, $"Agents host returned HTTP {(int)resp.StatusCode}.");
            }

            var parsed = JsonSerializer.Deserialize<AgentsOrchestratorResponse>(raw, SentinelOpsJson.DefaultOptions);
            return parsed ?? new AgentsOrchestratorResponse(false, null, null, "Empty response from agents host.");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            _logger.LogWarning("Signed dispatch to {Path} failed ({ErrorType}).", path, ex.GetType().Name);
            return new AgentsOrchestratorResponse(false, null, null, $"Agents dispatch failed: {ex.GetType().Name}");
        }
    }

    public void Dispose() => _signingKeyRing?.Dispose();
}
