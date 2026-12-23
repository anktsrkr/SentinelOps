using System.Text.RegularExpressions;

namespace SentinelOps.Policy;

/// <summary>
/// Redacts tokens, API keys, bearer headers, and database credentials from tool outputs and audit logs.
/// </summary>
public static partial class SecretScrubber
{
    private const string Redacted = "[REDACTED]";

    public static string Scrub(string? input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        var result = input;
        result = PostgresUriRegex().Replace(result, "$1***:***@");
        result = BearerHeaderRegex().Replace(result, $"$1{Redacted}");
        result = SlackTokenRegex().Replace(result, Redacted);
        result = GrafanaTokenRegex().Replace(result, Redacted);
        result = GitHubTokenRegex().Replace(result, Redacted);
        result = OpenAiKeyRegex().Replace(result, Redacted);
        result = JsonSecretFieldRegex().Replace(result, $"\"$1\":\"{Redacted}\"");
        return result;
    }

    public static bool ContainsSecret(string? input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return false;
        }

        return !string.Equals(input, Scrub(input), StringComparison.Ordinal);
    }

    [GeneratedRegex(@"(postgres(?:ql)?://)(?!\*\*\*:\*\*\*@)[^/\s@""']+@", RegexOptions.IgnoreCase)]
    private static partial Regex PostgresUriRegex();

    [GeneratedRegex(@"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", RegexOptions.IgnoreCase)]
    private static partial Regex BearerHeaderRegex();

    [GeneratedRegex(@"\b(?:xoxb|xapp)-[A-Za-z0-9\-]{8,}", RegexOptions.CultureInvariant)]
    private static partial Regex SlackTokenRegex();

    [GeneratedRegex(@"\b(?:glsa|glc)_[A-Za-z0-9_\-=]{8,}", RegexOptions.CultureInvariant)]
    private static partial Regex GrafanaTokenRegex();

    [GeneratedRegex(@"\b(?:ghp_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,})", RegexOptions.CultureInvariant)]
    private static partial Regex GitHubTokenRegex();

    [GeneratedRegex(@"\bsk-[A-Za-z0-9_\-]{12,}", RegexOptions.CultureInvariant)]
    private static partial Regex OpenAiKeyRegex();

    [GeneratedRegex(@"""(token|secret|password|apiKey|api_key|authorization)""\s*:\s*""(?!\[REDACTED\])[^""]+""", RegexOptions.IgnoreCase)]
    private static partial Regex JsonSecretFieldRegex();
}
