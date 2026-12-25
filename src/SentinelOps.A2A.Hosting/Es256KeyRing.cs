using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using A2A;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;

namespace SentinelOps.A2A.Hosting;

/// <summary>
/// Manages ES256 (ECDSA P-256) signing keys and pinned public JWKS sets.
/// Never auto-fetches remote <c>jku</c> URLs.
/// Uses a pure-managed BouncyCastle signing fallback when Windows CNG refuses key import
/// (e.g. IIS shared hosting with LoadUserProfile=false, HRESULT 0x80070002).
/// </summary>
public sealed class Es256KeyRing : IDisposable
{
    private static readonly X9ECParameters P256Curve = ECNamedCurveTable.GetByName("P-256")
        ?? throw new InvalidOperationException("BouncyCastle P-256 curve definition is unavailable.");

    private readonly Dictionary<string, ECDsa> _publicKeys = new(StringComparer.Ordinal);
    private readonly ECDsa? _signingKey;
    private readonly ECPrivateKeyParameters? _managedSigningKey;
    private bool _disposed;

    public string? ActiveKeyId { get; }

    public Es256KeyRing(
        string? activeKeyId = null,
        ECDsa? signingKey = null,
        IReadOnlyDictionary<string, ECDsa>? trustedPublicKeys = null,
        ECPrivateKeyParameters? managedSigningKey = null)
    {
        ActiveKeyId = activeKeyId;
        _signingKey = signingKey;
        _managedSigningKey = managedSigningKey;

        if (trustedPublicKeys is not null)
        {
            foreach (var (kid, key) in trustedPublicKeys)
            {
                _publicKeys[kid] = key;
            }
        }

        if (activeKeyId is not null && !_publicKeys.ContainsKey(activeKeyId))
        {
            if (signingKey is not null)
            {
                var pub = ECDsa.Create();
                pub.ImportParameters(signingKey.ExportParameters(includePrivateParameters: false));
                _publicKeys[activeKeyId] = pub;
            }
            else if (managedSigningKey is not null)
            {
                var q = P256Curve.G.Multiply(managedSigningKey.D).Normalize();
                var pub = ECDsa.Create(new ECParameters
                {
                    Curve = ECCurve.NamedCurves.nistP256,
                    Q = new ECPoint
                    {
                        X = ToFixedLengthUnsigned(q.AffineXCoord.ToBigInteger(), 32),
                        Y = ToFixedLengthUnsigned(q.AffineYCoord.ToBigInteger(), 32)
                    }
                });
                _publicKeys[activeKeyId] = pub;
            }
        }
    }

    public ECDsa SigningKey =>
        _signingKey ?? throw new InvalidOperationException("No native private ES256 signing key is loaded in this key ring.");

    public bool HasSigningKey => _signingKey is not null || _managedSigningKey is not null;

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

    public static Es256KeyRing FromPemAndJwks(
        string? keyId,
        string? privateKeyPem,
        string? pinnedJwksJson,
        bool preferManagedSigning = false)
    {
        ECDsa? signing = null;
        ECPrivateKeyParameters? managedSigning = null;
        if (!string.IsNullOrWhiteSpace(privateKeyPem))
        {
            if (string.IsNullOrWhiteSpace(keyId))
            {
                throw new ArgumentException("A key ID is required when loading a private ES256 PEM.", nameof(keyId));
            }

            if (preferManagedSigning)
            {
                managedSigning = ImportManagedP256PrivateKey(privateKeyPem);
            }
            else
            {
                try
                {
                    signing = ECDsa.Create();
                    signing.ImportFromPem(privateKeyPem);
                    ValidateP256(signing);
                }
                catch (CryptographicException)
                {
                    signing?.Dispose();
                    signing = null;
                    managedSigning = ImportManagedP256PrivateKey(privateKeyPem);
                }
            }
        }

        var trusted = new Dictionary<string, ECDsa>(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(pinnedJwksJson))
        {
            foreach (var (kid, pub) in ImportJwksPublicKeys(pinnedJwksJson))
            {
                trusted[kid] = pub;
            }
        }

        return new Es256KeyRing(keyId, signing, trusted, managedSigning);
    }

    /// <summary>
    /// Signs <paramref name="data"/> using ES256 (SHA-256 + P-256 ECDSA, IEEE P1363 64-byte r||s).
    /// Uses pure-managed BouncyCastle signing when loaded without a native CNG handle.
    /// </summary>
    public byte[] SignDataEs256(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (_signingKey is not null)
        {
            return _signingKey.SignData(
                data,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        if (_managedSigningKey is not null)
        {
            var hash = SHA256.HashData(data);
            var signer = new ECDsaSigner(new HMacDsaKCalculator(new Sha256Digest()));
            signer.Init(forSigning: true, _managedSigningKey);
            var components = signer.GenerateSignature(hash);
            var r = ToFixedLengthUnsigned(components[0], 32);
            var s = ToFixedLengthUnsigned(components[1], 32);
            var sig = new byte[64];
            Buffer.BlockCopy(r, 0, sig, 0, 32);
            Buffer.BlockCopy(s, 0, sig, 32, 32);
            return sig;
        }

        throw new InvalidOperationException("No private ES256 signing key is loaded in this key ring.");
    }

    private static ECPrivateKeyParameters ImportManagedP256PrivateKey(string privateKeyPem)
    {
        var pemFields = PemEncoding.Find(privateKeyPem);
        var label = privateKeyPem.AsSpan(pemFields.Label);
        var base64 = privateKeyPem.AsSpan(pemFields.Base64Data);
        var der = new byte[pemFields.DecodedDataLength];
        if (!Convert.TryFromBase64Chars(base64, der, out var written))
        {
            throw new FormatException("Invalid base64 encoding in ES256 private key PEM.");
        }

        var derBytes = written == der.Length ? der : der[..written];
        if (label.SequenceEqual("PRIVATE KEY"))
        {
            var keyParam = PrivateKeyFactory.CreateKey(derBytes);
            if (keyParam is not ECPrivateKeyParameters ecPriv)
            {
                throw new ArgumentException("ES256 PKCS#8 PEM does not contain an EC private key.");
            }
            if (!ecPriv.Parameters.N.Equals(P256Curve.N))
            {
                throw new ArgumentException("ES256 requires a P-256 (secp256r1) private key.");
            }
            return ecPriv;
        }

        throw new ArgumentException($"Unsupported PEM label '{label.ToString()}'; expected PKCS#8 'PRIVATE KEY'.");
    }

    private static byte[] ToFixedLengthUnsigned(BigInteger value, int length)
    {
        var raw = value.ToByteArrayUnsigned();
        if (raw.Length == length)
        {
            return raw;
        }
        if (raw.Length > length)
        {
            throw new CryptographicException($"EC integer exceeds expected {length}-byte length.");
        }
        var padded = new byte[length];
        Buffer.BlockCopy(raw, 0, padded, length - raw.Length, raw.Length);
        return padded;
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

        if (_signingKey is not null)
        {
            return AgentCardSigning.Sign(card, _signingKey, ActiveKeyId, new AgentCardSigningOptions
            {
                Algorithm = "ES256"
            });
        }

        if (_managedSigningKey is not null)
        {
            using var managed = new ManagedEs256ECDsa(_managedSigningKey);
            return AgentCardSigning.Sign(card, managed, ActiveKeyId, new AgentCardSigningOptions
            {
                Algorithm = "ES256"
            });
        }

        throw new InvalidOperationException("No private ES256 signing key is loaded in this key ring.");
    }

    /// <summary>
    /// Pure-managed P-256 <see cref="ECDsa"/> adapter backed by BouncyCastle so
    /// <see cref="AgentCardSigning.Sign"/> works on IIS shared hosting where CNG rejects private key import (0x80070002).
    /// </summary>
    private sealed class ManagedEs256ECDsa : ECDsa
    {
        private readonly ECPrivateKeyParameters _privateKey;
        private readonly ECPoint _publicPoint;

        public ManagedEs256ECDsa(ECPrivateKeyParameters privateKey)
        {
            _privateKey = privateKey;
            KeySizeValue = 256;
            LegalKeySizesValue = [new KeySizes(256, 256, 0)];

            var q = P256Curve.G.Multiply(privateKey.D).Normalize();
            _publicPoint = new ECPoint
            {
                X = ToFixedLengthUnsigned(q.AffineXCoord.ToBigInteger(), 32),
                Y = ToFixedLengthUnsigned(q.AffineYCoord.ToBigInteger(), 32)
            };
        }

        public override ECParameters ExportParameters(bool includePrivateParameters) =>
            new()
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint
                {
                    X = (byte[])_publicPoint.X!.Clone(),
                    Y = (byte[])_publicPoint.Y!.Clone()
                },
                D = includePrivateParameters ? ToFixedLengthUnsigned(_privateKey.D, 32) : null
            };

        protected override byte[] HashData(byte[] data, int offset, int count, HashAlgorithmName hashAlgorithm)
        {
            if (hashAlgorithm != HashAlgorithmName.SHA256)
            {
                throw new CryptographicException($"Managed ES256 fallback only supports SHA256, got '{hashAlgorithm.Name}'.");
            }
            return SHA256.HashData(data.AsSpan(offset, count));
        }

        protected override bool TryHashData(ReadOnlySpan<byte> data, Span<byte> destination, HashAlgorithmName hashAlgorithm, out int bytesWritten)
        {
            if (hashAlgorithm != HashAlgorithmName.SHA256)
            {
                bytesWritten = 0;
                return false;
            }
            return SHA256.TryHashData(data, destination, out bytesWritten);
        }

        public override byte[] SignHash(byte[] hash)
        {
            ArgumentNullException.ThrowIfNull(hash);
            var signer = new ECDsaSigner(new HMacDsaKCalculator(new Sha256Digest()));
            signer.Init(forSigning: true, _privateKey);
            var components = signer.GenerateSignature(hash);
            var r = ToFixedLengthUnsigned(components[0], 32);
            var s = ToFixedLengthUnsigned(components[1], 32);
            var sig = new byte[64];
            Buffer.BlockCopy(r, 0, sig, 0, 32);
            Buffer.BlockCopy(s, 0, sig, 32, 32);
            return sig;
        }

        public override bool TrySignHash(ReadOnlySpan<byte> hash, Span<byte> destination, out int bytesWritten)
        {
            if (destination.Length < 64)
            {
                bytesWritten = 0;
                return false;
            }

            var sig = SignHash(hash.ToArray());
            sig.CopyTo(destination);
            bytesWritten = 64;
            return true;
        }

        public override bool VerifyHash(byte[] hash, byte[] signature)
        {
            using var pub = ECDsa.Create(ExportParameters(includePrivateParameters: false));
            return pub.VerifyHash(hash, signature);
        }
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
