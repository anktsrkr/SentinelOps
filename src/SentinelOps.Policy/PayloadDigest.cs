using System.Security.Cryptography;
using System.Text;
using SentinelOps.Contracts;

namespace SentinelOps.Policy;

/// <summary>
/// Canonical SHA-256 digest binding Tier 2 approvals to the exact tool name, sorted JSON arguments,
/// target resource, and environment. Verification is constant-time via <see cref="CryptographicOperations.FixedTimeEquals"/>.
/// </summary>
public static class PayloadDigest
{
    public static string Compute(string toolName, string argumentsJson, string target, string env)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(toolName);
        ArgumentException.ThrowIfNullOrWhiteSpace(target);
        ArgumentException.ThrowIfNullOrWhiteSpace(env);

        var canonicalArgs = string.IsNullOrWhiteSpace(argumentsJson)
            ? "{}"
            : SentinelOpsJson.CanonicalizeJson(argumentsJson);

        var envelope = SentinelOpsJson.SerializeCanonical(new
        {
            env = env.Trim(),
            sortedArgsJson = canonicalArgs,
            target = target.Trim(),
            toolName = toolName.Trim()
        });

        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(envelope));
        return Convert.ToHexStringLower(hash);
    }

    public static bool VerifyConstantTime(string? expectedHex, string? actualHex)
    {
        if (string.IsNullOrWhiteSpace(expectedHex) || string.IsNullOrWhiteSpace(actualHex))
        {
            return false;
        }

        Span<byte> expectedHash = stackalloc byte[SHA256.HashSizeInBytes];
        Span<byte> actualHash = stackalloc byte[SHA256.HashSizeInBytes];

        SHA256.HashData(Encoding.UTF8.GetBytes(expectedHex.Trim().ToLowerInvariant()), expectedHash);
        SHA256.HashData(Encoding.UTF8.GetBytes(actualHex.Trim().ToLowerInvariant()), actualHash);

        return CryptographicOperations.FixedTimeEquals(expectedHash, actualHash);
    }
}
