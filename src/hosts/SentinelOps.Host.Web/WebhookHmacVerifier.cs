using System.Security.Cryptography;
using System.Text;

namespace SentinelOps.Host.Web;

/// <summary>
/// Constant-time HMAC-SHA256 verifiers for Slack interactivity callbacks and GitHub webhooks.
/// </summary>
public static class WebhookHmacVerifier
{
    public const string SlackTimestampHeader = "X-Slack-Request-Timestamp";
    public const string SlackSignatureHeader = "X-Slack-Signature";
    public const string GitHubSignatureHeader = "X-Hub-Signature-256";

    private static readonly TimeSpan MaxSlackReplaySkew = TimeSpan.FromMinutes(5);

    public static bool VerifySlackSignature(
        string? signingSecret,
        string? timestampHeader,
        string? signatureHeader,
        string rawBody,
        DateTimeOffset? now = null)
    {
        if (string.IsNullOrWhiteSpace(signingSecret) ||
            string.IsNullOrWhiteSpace(timestampHeader) ||
            string.IsNullOrWhiteSpace(signatureHeader))
        {
            return false;
        }

        if (!long.TryParse(timestampHeader.Trim(), out var unixSeconds))
        {
            return false;
        }

        var current = now ?? DateTimeOffset.UtcNow;
        var requestTime = DateTimeOffset.FromUnixTimeSeconds(unixSeconds);
        if ((current - requestTime).Duration() > MaxSlackReplaySkew)
        {
            return false;
        }

        var baseString = $"v0:{timestampHeader.Trim()}:{rawBody}";
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(signingSecret.Trim()));
        var hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(baseString));
        var expected = $"v0={Convert.ToHexStringLower(hash)}";

        return FixedTimeEqualsUtf8(expected, signatureHeader.Trim().ToLowerInvariant());
    }

    public static bool VerifyGitHubSignature(
        string? webhookSecret,
        string? signatureHeader,
        byte[] rawBody)
    {
        if (string.IsNullOrWhiteSpace(webhookSecret) || string.IsNullOrWhiteSpace(signatureHeader))
        {
            return false;
        }

        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(webhookSecret.Trim()));
        var hash = hmac.ComputeHash(rawBody);
        var expected = $"sha256={Convert.ToHexStringLower(hash)}";

        return FixedTimeEqualsUtf8(expected, signatureHeader.Trim().ToLowerInvariant());
    }

    public static string ComputeSlackSignature(string signingSecret, string timestamp, string rawBody)
    {
        var baseString = $"v0:{timestamp}:{rawBody}";
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(signingSecret));
        return $"v0={Convert.ToHexStringLower(hmac.ComputeHash(Encoding.UTF8.GetBytes(baseString)))}";
    }

    public static string ComputeGitHubSignature(string webhookSecret, byte[] rawBody)
    {
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(webhookSecret));
        return $"sha256={Convert.ToHexStringLower(hmac.ComputeHash(rawBody))}";
    }

    private static bool FixedTimeEqualsUtf8(string expected, string actual)
    {
        Span<byte> expectedHash = stackalloc byte[SHA256.HashSizeInBytes];
        Span<byte> actualHash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(Encoding.UTF8.GetBytes(expected), expectedHash);
        SHA256.HashData(Encoding.UTF8.GetBytes(actual), actualHash);
        return CryptographicOperations.FixedTimeEquals(expectedHash, actualHash);
    }
}
