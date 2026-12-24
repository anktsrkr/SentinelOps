using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ModelContextProtocol.Protocol;
using SentinelOps.Contracts;
using SentinelOps.Policy;

namespace SentinelOps.Host.Mcp;

public static class McpToolHelpers
{
    public const int DefaultMaxResponseBytes = 16_384;

    public static string ScrubAndTruncate(string? raw, int maxChars = DefaultMaxResponseBytes)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return string.Empty;
        }

        var scrubbed = SecretScrubber.Scrub(raw);
        if (scrubbed.Length <= maxChars)
        {
            return scrubbed;
        }

        var suffix = $"\n... [TRUNCATED: original {scrubbed.Length} chars, limit {maxChars}]";
        var keep = Math.Max(0, maxChars - suffix.Length);
        return string.Concat(scrubbed.AsSpan(0, keep), suffix);
    }

    public static async Task<(bool Ok, HttpStatusCode StatusCode, string Body)> ReadBoundedAsync(
        HttpResponseMessage response,
        int maxBytes = DefaultMaxResponseBytes,
        CancellationToken cancellationToken = default)
    {
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        var cap = Math.Max(1024, maxBytes);
        var buffer = new byte[Math.Min(cap + 1, 8192)];
        using var ms = new MemoryStream();
        var truncated = false;

        while (true)
        {
            var remaining = (cap + 1) - (int)ms.Length;
            if (remaining <= 0)
            {
                truncated = true;
                break;
            }

            var toRead = Math.Min(buffer.Length, remaining);
            var read = await stream.ReadAsync(buffer.AsMemory(0, toRead), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            ms.Write(buffer, 0, read);
            if (ms.Length > cap)
            {
                truncated = true;
                break;
            }
        }

        var bytes = ms.ToArray();
        if (truncated && bytes.Length > cap)
        {
            bytes = bytes[..cap];
        }

        var text = Encoding.UTF8.GetString(bytes);
        var scrubbed = SecretScrubber.Scrub(text);
        if (truncated)
        {
            scrubbed += $"\n... [TRUNCATED at {cap} bytes]";
        }

        return (response.IsSuccessStatusCode, response.StatusCode, scrubbed);
    }

    public static CallToolResult SuccessJson(object payload, int maxChars = DefaultMaxResponseBytes)
    {
        var json = JsonSerializer.Serialize(payload, SentinelOpsJson.DefaultOptions);
        var text = ScrubAndTruncate(json, maxChars);
        return new CallToolResult
        {
            IsError = false,
            Content = [new TextContentBlock { Text = text }]
        };
    }

    public static CallToolResult ErrorResult(string message, int? statusCode = null, string? code = null)
    {
        var obj = new JsonObject
        {
            ["error"] = ScrubAndTruncate(message, 2048)
        };
        if (statusCode.HasValue)
        {
            obj["statusCode"] = statusCode.Value;
        }
        if (!string.IsNullOrWhiteSpace(code))
        {
            obj["code"] = code;
        }

        return new CallToolResult
        {
            IsError = true,
            Content = [new TextContentBlock { Text = obj.ToJsonString() }]
        };
    }

    public static string SanitizeIdempotencyKey(string? candidate, string prefix)
    {
        if (!string.IsNullOrWhiteSpace(candidate))
        {
            var trimmed = candidate.Trim();
            if (trimmed.Length <= 128)
            {
                return trimmed;
            }
            return trimmed[..128];
        }

        return $"{prefix}-{Guid.NewGuid():N}";
    }

    public static string TruncateDigestPrefix(string? sha256)
    {
        if (string.IsNullOrWhiteSpace(sha256))
        {
            return "none";
        }
        var trimmed = sha256.Trim();
        return trimmed.Length <= 12 ? trimmed : trimmed[..12];
    }
}
