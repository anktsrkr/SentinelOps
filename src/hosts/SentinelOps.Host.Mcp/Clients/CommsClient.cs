using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using ModelContextProtocol.Protocol;

namespace SentinelOps.Host.Mcp.Clients;

public sealed class CommsClient
{
    public const string HttpClientName = "mcp-comms";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly McpHostOptions _options;

    public CommsClient(IHttpClientFactory httpClientFactory, McpHostOptions options)
    {
        _httpClientFactory = httpClientFactory;
        _options = options;
    }

    public async Task<CallToolResult> PostIncidentUpdateAsync(
        string incidentId,
        string summary,
        string? severity = null,
        string? channelId = null,
        string? threadTs = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(incidentId) || string.IsNullOrWhiteSpace(summary))
        {
            return McpToolHelpers.ErrorResult("incidentId and summary are required.");
        }

        var targetChannel = string.IsNullOrWhiteSpace(channelId) ? _options.SlackChannelId : channelId.Trim();
        var sev = string.IsNullOrWhiteSpace(severity) ? "info" : severity.Trim().ToUpperInvariant();
        var safeSummary = McpToolHelpers.ScrubAndTruncate(summary, 2500);
        var text = $"[{sev}] {incidentId.Trim()}: {safeSummary}";

        var payload = new JsonObject
        {
            ["channel"] = targetChannel,
            ["text"] = text,
            ["blocks"] = new JsonArray
            {
                new JsonObject
                {
                    ["type"] = "section",
                    ["text"] = new JsonObject
                    {
                        ["type"] = "mrkdwn",
                        ["text"] = $"*[{sev}] `{incidentId.Trim()}`*\n{safeSummary}"
                    }
                }
            }
        };

        if (!string.IsNullOrWhiteSpace(threadTs))
        {
            payload["thread_ts"] = threadTs.Trim();
        }

        return await PostSlackMessageAsync(payload, targetChannel, cancellationToken).ConfigureAwait(false);
    }

    public async Task<CallToolResult> PostApprovalCardAsync(
        string incidentId,
        string actionId,
        string toolName,
        string target,
        string blastRadiusSummary,
        string payloadSha256,
        string? channelId = null,
        string? threadTs = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(incidentId) ||
            string.IsNullOrWhiteSpace(actionId) ||
            string.IsNullOrWhiteSpace(toolName) ||
            string.IsNullOrWhiteSpace(payloadSha256))
        {
            return McpToolHelpers.ErrorResult("incidentId, actionId, toolName, and payloadSha256 are required.");
        }

        var targetChannel = string.IsNullOrWhiteSpace(channelId) ? _options.SlackChannelId : channelId.Trim();
        var digestPrefix = McpToolHelpers.TruncateDigestPrefix(payloadSha256);
        var safeBlast = McpToolHelpers.ScrubAndTruncate(blastRadiusSummary, 1000);
        var safeTarget = McpToolHelpers.ScrubAndTruncate(target, 200);
        var buttonValue = new JsonObject
        {
            ["incidentId"] = incidentId.Trim(),
            ["actionId"] = actionId.Trim(),
            ["toolName"] = toolName.Trim(),
            ["payloadSha256"] = payloadSha256.Trim()
        }.ToJsonString();

        var blocks = new JsonArray
        {
            new JsonObject
            {
                ["type"] = "header",
                ["text"] = new JsonObject
                {
                    ["type"] = "plain_text",
                    ["text"] = $"Tier 2 Approval Required: {toolName.Trim()}"
                }
            },
            new JsonObject
            {
                ["type"] = "section",
                ["fields"] = new JsonArray
                {
                    new JsonObject { ["type"] = "mrkdwn", ["text"] = $"*Incident*\n`{incidentId.Trim()}`" },
                    new JsonObject { ["type"] = "mrkdwn", ["text"] = $"*Action ID*\n`{actionId.Trim()}`" },
                    new JsonObject { ["type"] = "mrkdwn", ["text"] = $"*Target*\n`{safeTarget}`" },
                    new JsonObject { ["type"] = "mrkdwn", ["text"] = $"*Digest Prefix*\n`{digestPrefix}`" }
                }
            },
            new JsonObject
            {
                ["type"] = "section",
                ["text"] = new JsonObject
                {
                    ["type"] = "mrkdwn",
                    ["text"] = $"*Blast Radius*\n{safeBlast}"
                }
            },
            new JsonObject
            {
                ["type"] = "actions",
                ["block_id"] = $"approval_{actionId.Trim()}",
                ["elements"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["type"] = "button",
                        ["action_id"] = "approve_remediation",
                        ["style"] = "primary",
                        ["text"] = new JsonObject { ["type"] = "plain_text", ["text"] = "Approve" },
                        ["value"] = buttonValue
                    },
                    new JsonObject
                    {
                        ["type"] = "button",
                        ["action_id"] = "reject_remediation",
                        ["style"] = "danger",
                        ["text"] = new JsonObject { ["type"] = "plain_text", ["text"] = "Reject" },
                        ["value"] = buttonValue
                    }
                }
            }
        };

        var payload = new JsonObject
        {
            ["channel"] = targetChannel,
            ["text"] = $"Tier 2 approval required for {incidentId.Trim()} ({toolName.Trim()}, sha256:{digestPrefix})",
            ["blocks"] = blocks
        };

        if (!string.IsNullOrWhiteSpace(threadTs))
        {
            payload["thread_ts"] = threadTs.Trim();
        }

        return await PostSlackMessageAsync(payload, targetChannel, cancellationToken).ConfigureAwait(false);
    }

    private async Task<CallToolResult> PostSlackMessageAsync(
        JsonObject payload,
        string? targetChannel,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(_options.SlackBotToken))
        {
            return McpToolHelpers.ErrorResult("SLACK_BOT_TOKEN is not configured.", statusCode: 503, code: "unconfigured");
        }

        if (string.IsNullOrWhiteSpace(targetChannel))
        {
            return McpToolHelpers.ErrorResult("SLACK_CHANNEL_ID is not configured and no channelId was provided.", statusCode: 400, code: "channel_missing");
        }

        try
        {
            var client = _httpClientFactory.CreateClient(HttpClientName);
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{_options.SlackApiBaseUrl}/chat.postMessage");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _options.SlackBotToken);
            req.Content = new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json");

            using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            var (ok, statusCode, body) = await McpToolHelpers.ReadBoundedAsync(resp, _options.MaxResponseBytes, cancellationToken).ConfigureAwait(false);
            if (!ok)
            {
                return McpToolHelpers.ErrorResult($"Slack API HTTP error: {body}", (int)statusCode, "downstream_error");
            }

            var parsed = TryParseJsonNode(body);
            if (parsed is JsonObject obj && obj["ok"]?.GetValue<bool>() == false)
            {
                var slackErr = obj["error"]?.GetValue<string>() ?? "unknown_slack_error";
                return McpToolHelpers.ErrorResult($"Slack API rejected message: {slackErr}", statusCode: 400, code: slackErr);
            }

            return McpToolHelpers.SuccessJson(new
            {
                ok = true,
                channel = parsed?["channel"]?.GetValue<string>() ?? targetChannel,
                ts = parsed?["ts"]?.GetValue<string>()
            }, _options.MaxResponseBytes);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return McpToolHelpers.ErrorResult($"Failed to reach Slack API: {ex.GetType().Name}", statusCode: 502, code: "network_error");
        }
    }

    private static JsonNode? TryParseJsonNode(string raw)
    {
        try { return JsonNode.Parse(raw); } catch { return null; }
    }
}
