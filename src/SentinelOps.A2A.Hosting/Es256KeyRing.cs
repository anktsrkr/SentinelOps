using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using A2A;

namespace SentinelOps.A2A.Hosting;

/// <summary>
/// Manages ES256 (ECDSA P-256) signing keys and pinned public JWKS sets.
/// Never auto-fetches remote <c>jku</c> URLs.
/// </summary>
public sealed class Es256KeyRing : IDisposable
{
    private readonly Dictionary<string, ECDsa> _publicKeys = new(StringComparer.Ordinal);
    private readonly ECDsa? _signingKey;
    private bool _disposed;

    public string? ActiveKeyId { get; }

    public Es256KeyRing(string? activeKeyId = null, ECDsa? signingKey = null, IReadOnlyDictionary<string, ECDsa>? trustedPublicKeys = null)
    {
        ActiveKeyId = activeKeyId;
        _signingKey = signingKey;

        if (trustedPublicKeys is not null)
        {
            foreach (var (kid, key) in trustedPublicKeys)
            {
                _publicKeys[kid] = key;
            }
        }

        if (activeKeyId is not null && signingKey is not null && !_publicKeys.ContainsKey(activeKeyId))
        {
            var pub = ECDsa.Create();
            pub.ImportParameters(signingKey.ExportParameters(includePrivateParameters: false));
            _publicKeys[activeKeyId] = pub;
        }
    }

    public ECDsa SigningKey =>
        _signingKey ?? throw new InvalidOperationException("No private ES256 signing key is loaded in this key ring.");

    public IReadOnlyCollection<string> TrustedKeyIds => _publicKeys.Keys;

    /// <summary>Generates a fresh ephemeral P-256 key pair (for tests, local dev, or CLI keygen).</summary>
    public static (string KeyId, string PrivateKeyPem, string PublicJwksJson) GenerateKeyPairMaterial(string? keyId = null)
    {
        var kid = string.IsNullOrWhiteSpace(keyId) ? $"so-es256-{Guid.NewGuid():N}"[..20] : keyId.Trim();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var privatePem = ecdsa.ExportPkcs8PrivateKeyPem();
        var jwks = ExportJwksJson(new Dictionary<string, ECDsa>(StringComparer.Ordinal) { [kid] = ecdsa });
        return (kid, privatePem, jwks);
    }

    public static Es256KeyRing FromPemAndJwks(string? keyId, string? privateKeyPem, string? pinnedJwksJson)
    {
        ECDsa? signing = null;
        if (!string.IsNullOrWhiteSpace(privateKeyPem))
        {
            if (string.IsNullOrWhiteSpace(keyId))
            {
                throw new ArgumentException("A key ID is required when loading a private ES256 PEM.", nameof(keyId));
            }
            signing = ECDsa.Create();
            signing.ImportFromPem(privateKeyPem);
            ValidateP256(signing);
        }

        var trusted = new Dictionary<string, ECDsa>(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(pinnedJwksJson))
        {
            foreach (var (kid, pub) in ImportJwksPublicKeys(pinnedJwksJson))
            {
                trusted[kid] = pub;
            }
        }

        return new Es256KeyRing(keyId, signing, trusted);
    }

    public static Es256KeyRing FromPinnedJwks(string pinnedJwksJson)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pinnedJwksJson);
        return new Es256KeyRing(trustedPublicKeys: ImportJwksPublicKeys(pinnedJwksJson));
    }

    public bool TryGetPublicKey(string? keyId, out ECDsa key)
    {
        if (string.IsNullOrWhiteSpace(keyId))
        {
            key = null!;
            return false;
        }
        return _publicKeys.TryGetValue(keyId, out key!);
    }

    public string ExportPublicJwksJson() => ExportJwksJson(_publicKeys);

    /// <summary>Signs an <see cref="AgentCard"/> with the active ES256 key (detached JWS).</summary>
    public AgentCardSignature SignAgentCard(AgentCard card)
    {
        ArgumentNullException.ThrowIfNull(card);
        if (string.IsNullOrWhiteSpace(ActiveKeyId))
        {
            throw new InvalidOperationException("ActiveKeyId is required to sign an AgentCard.");
        }

        return AgentCardSigning.Sign(card, SigningKey, ActiveKeyId, new AgentCardSigningOptions
        {
            Algorithm = "ES256"
        });
    }

    /// <summary>
    /// Creates a pinned <see cref="AgentCardVerificationPolicy"/> restricting algorithm to <c>ES256</c>.
    /// Ignores card-provided <c>jku</c> URLs completely.
    /// </summary>
    public AgentCardVerificationPolicy CreateVerificationPolicy()
    {
        AgentCardKeyResolver resolver = (request, _) =>
        {
            if (request.KeyId is null || !TryGetPublicKey(request.KeyId, out var pub))
            {
                return ValueTask.FromResult<AgentCardKey?>(null);
            }
            return ValueTask.FromResult<AgentCardKey?>(pub);
        };

        return new AgentCardVerificationPolicy(resolver, new AgentCardVerificationOptions
        {
            AllowedAlgorithms = ["ES256"]
        });
    }

    public Task<AgentCardSignatureVerificationResult> VerifyAgentCardAsync(
        AgentCard card,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(card);
        var policy = CreateVerificationPolicy();
        return AgentCardSigning.VerifyAsync(card, policy.KeyResolver, policy.Options, cancellationToken).AsTask();
    }

    public static string ExportJwksJson(IReadOnlyDictionary<string, ECDsa> keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        var arr = new JsonArray();
        foreach (var (kid, ecdsa) in keys.OrderBy(k => k.Key, StringComparer.Ordinal))
        {
            var p = ecdsa.ExportParameters(includePrivateParameters: false);
            arr.Add(new JsonObject
            {
                ["kty"] = "EC",
                ["crv"] = "P-256",
                ["use"] = "sig",
                ["alg"] = "ES256",
                ["kid"] = kid,
                ["x"] = Base64Url.Encode(p.Q.X!),
                ["y"] = Base64Url.Encode(p.Q.Y!)
            });
        }

        return new JsonObject { ["keys"] = arr }.ToJsonString(new JsonSerializerOptions { WriteIndented = false });
    }

    public static Dictionary<string, ECDsa> ImportJwksPublicKeys(string jwksJson)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(jwksJson);
        using var doc = JsonDocument.Parse(jwksJson);
        if (!doc.RootElement.TryGetProperty("keys", out var keysProp) || keysProp.ValueKind != JsonValueKind.Array)
        {
            throw new FormatException("JWKS JSON must contain a 'keys' array.");
        }

        var result = new Dictionary<string, ECDsa>(StringComparer.Ordinal);
        foreach (var jwk in keysProp.EnumerateArray())
        {
            if (!jwk.TryGetProperty("kid", out var kidProp) || kidProp.ValueKind != JsonValueKind.String)
            {
                continue;
            }
            var kid = kidProp.GetString();
            if (string.IsNullOrWhiteSpace(kid))
            {
                continue;
            }

            if (jwk.TryGetProperty("kty", out var kty) && !string.Equals(kty.GetString(), "EC", StringComparison.Ordinal))
            {
                continue;
            }

            if (jwk.TryGetProperty("crv", out var crv) && !string.Equals(crv.GetString(), "P-256", StringComparison.Ordinal))
            {
                continue;
            }

            var imported = AgentCardSigning.ImportPublicJsonWebKey(jwk);
            if (imported.AsymmetricAlgorithm is ECDsa ecdsa)
            {
                result[kid] = ecdsa;
            }
            else
            {
                imported.Dispose();
            }
        }

        return result;
    }

    private static void ValidateP256(ECDsa key)
    {
        if (key.KeySize != 256)
        {
            throw new ArgumentException($"ES256 requires a P-256 key (256 bits), got {key.KeySize} bits.");
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;

        var seen = new HashSet<ECDsa>(ReferenceEqualityComparer.Instance);
        if (_signingKey is not null && seen.Add(_signingKey))
        {
            _signingKey.Dispose();
        }
        foreach (var pub in _publicKeys.Values)
        {
            if (seen.Add(pub))
            {
                pub.Dispose();
            }
        }
    }
}

internal static class Base64Url
{
    public static string Encode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static bool TryDecode(string value, out byte[] bytes)
    {
        bytes = [];
        if (string.IsNullOrEmpty(value) || value.Length % 4 == 1)
        {
            return false;
        }

        try
        {
            var padded = value.Replace('-', '+').Replace('_', '/') + new string('=', (4 - (value.Length % 4)) % 4);
            bytes = Convert.FromBase64String(padded);
            return Encode(bytes) == value;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
