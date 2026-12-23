using System.Security.Cryptography;
using System.Text;

namespace SentinelOps.ServiceDefaults;

/// <summary>
/// Constant-time webhook secret verifier using SHA-256 + <see cref="CryptographicOperations.FixedTimeEquals"/>
/// so neither content nor length leaks via timing side-channels.
/// </summary>
public static class WebhookSignatureVerifier
{
    public const string SecretHeaderName = "X-SentinelOps-Webhook-Secret";

    public static bool VerifyConstantTime(string? expectedSecret, string? providedSecret)
    {
        if (string.IsNullOrEmpty(expectedSecret) || string.IsNullOrEmpty(providedSecret))
        {
            return false;
        }

        Span<byte> expectedHash = stackalloc byte[SHA256.HashSizeInBytes];
        Span<byte> providedHash = stackalloc byte[SHA256.HashSizeInBytes];

        SHA256.HashData(Encoding.UTF8.GetBytes(expectedSecret), expectedHash);
        SHA256.HashData(Encoding.UTF8.GetBytes(providedSecret), providedHash);

        return CryptographicOperations.FixedTimeEquals(expectedHash, providedHash);
    }
}
