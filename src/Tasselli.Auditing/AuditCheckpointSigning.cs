using System.Collections.Immutable;
using System.Security.Cryptography;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

/// <summary>A published verification key: SubjectPublicKeyInfo DER in base64.</summary>
public sealed record AuditPublicKey(
    string KeyId,
    string Algorithm,
    string PublicKey
)
{
    public DateTimeOffset? ValidFrom { get; init; }

    public DateTimeOffset? ValidUntil { get; init; }
}

/// <summary>
/// The keys exports publish and verification trusts: configured public keys
/// plus the signer's, so a node that exports but never seals still states
/// them.
/// </summary>
public sealed class AuditVerificationKeys
{
    public ImmutableArray<AuditPublicKey> Keys { get; }

    /// <summary>
    /// Keys that verify retirements only; a checkpoint key never verifies a
    /// retirement and a retention key never verifies a checkpoint.
    /// </summary>
    public ImmutableArray<AuditPublicKey> RetentionKeys { get; init; } = [];

    /// <summary>
    /// Minimum retention per retention class ("" for partitions without
    /// one); a retirement of a class without a value is RetirementInvalid.
    /// </summary>
    public ImmutableDictionary<
        string,
        TimeSpan
    > MinimumRetention { get; init; } = [];

    public AuditVerificationKeys(
        IEnumerable<AuditPublicKey> configured,
        IAuditCheckpointSigner? signer = null
    )
    {
        ArgumentNullException.ThrowIfNull(configured);
        Keys =
        [
            .. configured
                .Concat(signer?.PublicKeys ?? [])
                .DistinctBy(key => key.KeyId, StringComparer.Ordinal),
        ];
    }
}

/// <summary>
/// Signs checkpoints. Default: PEM keys from options; a product can plug in a
/// key vault or HSM. KeyId and Algorithm are part of the signed bytes.
/// </summary>
public interface IAuditCheckpointSigner
{
    /// <summary>The preferred key; SigningKeyId decides which key signs at a given time.</summary>
    string KeyId { get; }

    /// <summary>"ES256": P-256, SHA-256, IEEE P1363 r||s.</summary>
    string Algorithm { get; }

    /// <summary>Every key an export manifest publishes, the signing one included.</summary>
    ImmutableArray<AuditPublicKey> PublicKeys { get; }

    ValueTask<byte[]> SignAsync(
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken
    );

    /// <summary>The key that signs at now, or null when none is valid then (the checkpoint is skipped).</summary>
    string? SigningKeyId(DateTimeOffset now) => KeyId;

    /// <summary>Signs with the given key, as returned by SigningKeyId.</summary>
    ValueTask<byte[]> SignAsync(
        string keyId,
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken
    ) => SignAsync(payload, cancellationToken);
}

/// <summary>
/// Stores a signed checkpoint outside the database (time-stamping authority,
/// WORM storage, a log service) after commit. None ships by default.
/// </summary>
public interface IAuditCheckpointAnchor
{
    /// <summary>The receipt to store in ExternalReceipt (max 16384), or null.</summary>
    ValueTask<string?> AnchorAsync(
        AuditCheckpoint checkpoint,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Anchors the final checkpoint of a legacy unprefixed chain, which exists
    /// in several tenant databases: databaseIndex names the one it closes in.
    /// Record it with the receipt to tell the copies apart. The default
    /// anchors the checkpoint alone.
    /// </summary>
    ValueTask<string?> AnchorAsync(
        AuditCheckpoint checkpoint,
        short databaseIndex,
        CancellationToken cancellationToken
    ) => AnchorAsync(checkpoint, cancellationToken);

    /// <summary>
    /// The receipt of a retirement, stored once on its row (max 16384), or
    /// null. A time-stamping receipt is the only proof of RetiredUtcTicks
    /// inside an export bundle.
    /// </summary>
    ValueTask<string?> AnchorRetirementAsync(
        AuditRetirement retirement,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult<string?>(null);
}

public sealed record AuditSigningKey(string KeyId, string PrivateKeyPem)
{
    public DateTimeOffset? ValidFrom { get; init; }

    public DateTimeOffset? ValidUntil { get; init; }

    public override string ToString() => "[audit signing key]";
}

public sealed class AuditCheckpointSigningOptions
{
    /// <summary>
    /// The first key valid at the time of a checkpoint signs it (ValidFrom
    /// inclusive, ValidUntil exclusive); every key stays published for
    /// verification. At most 8.
    /// </summary>
    public ImmutableArray<AuditSigningKey> Keys { get; set; } = [];

    /// <summary>Retired public keys (base64 SubjectPublicKeyInfo) still published in manifests.</summary>
    public ImmutableArray<AuditPublicKey> RetiredKeys { get; set; } = [];

    public bool IsValid() => PemAuditCheckpointSigner.IsValid(this);
}

/// <summary>ES256 with BCL ECDsa over named P-256 PEM keys.</summary>
public sealed class PemAuditCheckpointSigner
    : IAuditCheckpointSigner,
        IDisposable
{
    public const string Es256 = "ES256";

    private const string P256 = "1.2.840.10045.3.1.7";

    private readonly (AuditSigningKey Options, ECDsa Key)[] _keys;

    public string KeyId { get; }

    public string Algorithm => Es256;

    public ImmutableArray<AuditPublicKey> PublicKeys { get; }

    public PemAuditCheckpointSigner(AuditCheckpointSigningOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!IsValid(options))
        {
            throw new ArgumentException(
                "Invalid audit checkpoint signing keys.",
                nameof(options)
            );
        }
        _keys =
        [
            .. options.Keys.Select(key => (key, Load(key.PrivateKeyPem)!)),
        ];
        KeyId = options.Keys[0].KeyId;
        PublicKeys =
        [
            .. options.Keys.Select(key =>
            {
                using ECDsa loaded = Load(key.PrivateKeyPem)!;
                return new AuditPublicKey(
                    key.KeyId,
                    Es256,
                    Convert.ToBase64String(loaded.ExportSubjectPublicKeyInfo())
                )
                {
                    ValidFrom = key.ValidFrom,
                    ValidUntil = key.ValidUntil,
                };
            }),
            .. options.RetiredKeys,
        ];
    }

    public ValueTask<byte[]> SignAsync(
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken
    ) => SignAsync(KeyId, payload, cancellationToken);

    public ValueTask<byte[]> SignAsync(
        string keyId,
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken
    ) =>
        ValueTask.FromResult(
            _keys
                .Single(item => item.Options.KeyId == keyId)
                .Key.SignData(
                    payload.Span,
                    HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation
                )
        );

    public string? SigningKeyId(DateTimeOffset now) =>
        _keys
            .Select(item => item.Options)
            .FirstOrDefault(key => IsValidAt(key, now))
            ?.KeyId;

    /// <summary>ValidFrom inclusive, ValidUntil exclusive; unset bounds are open.</summary>
    public static bool IsValidAt(AuditSigningKey key, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(key);
        return (key.ValidFrom is null || key.ValidFrom <= now)
            && (key.ValidUntil is null || now < key.ValidUntil);
    }

    public void Dispose()
    {
        foreach ((_, ECDsa key) in _keys)
        {
            key.Dispose();
        }
    }

    public static bool IsValid(AuditCheckpointSigningOptions options)
    {
        if (
            options is null
            || options.Keys.IsDefaultOrEmpty
            || options.Keys.Length > 8
            || options.RetiredKeys.IsDefault
        )
        {
            return false;
        }
        IEnumerable<string> ids =
        [
            .. options.Keys.Select(key => key?.KeyId ?? ""),
            .. options.RetiredKeys.Select(key => key?.KeyId ?? ""),
        ];
        if (!ids.All(IsKeyId) || ids.Distinct().Count() != ids.Count())
        {
            return false;
        }
        foreach (AuditSigningKey key in options.Keys)
        {
            using ECDsa? loaded = Load(key.PrivateKeyPem);
            if (loaded is null)
            {
                return false;
            }
        }
        return options.RetiredKeys.All(key =>
            key.Algorithm == Es256 && ImportPublic(key.PublicKey) is not null
        );
    }

    public static bool IsKeyId(string? value) =>
        value is { Length: >= 1 and <= 64 }
        && value.All(item =>
            char.IsAsciiLetterOrDigit(item) || item is '.' or '_' or '-'
        );

    /// <summary>Verifies an ES256 signature against a base64 SubjectPublicKeyInfo P-256 key.</summary>
    public static bool Verify(
        string publicKey,
        ReadOnlySpan<byte> payload,
        ReadOnlySpan<byte> signature
    )
    {
        using ECDsa? key = ImportPublic(publicKey);
        return key is not null
            && signature.Length == 64
            && key.VerifyData(
                payload,
                signature,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation
            );
    }

    // The same P-256 point, whatever text encodes it: base64 decoding skips
    // whitespace, so two different strings can carry one key.
    internal static bool SameKey(string? first, string? second)
    {
        if (first == second)
        {
            return true;
        }
        using ECDsa? one = ImportPublic(first);
        using ECDsa? other = ImportPublic(second);
        if (one is null || other is null)
        {
            return false;
        }
        ECPoint a = one.ExportParameters(false).Q;
        ECPoint b = other.ExportParameters(false).Q;
        return a.X.AsSpan().SequenceEqual(b.X)
            && a.Y.AsSpan().SequenceEqual(b.Y);
    }

    private static ECDsa? ImportPublic(string? publicKey)
    {
        if (string.IsNullOrEmpty(publicKey) || publicKey.Length > 1024)
        {
            return null;
        }
        var key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(
                Convert.FromBase64String(publicKey),
                out _
            );
            if (IsP256(key.ExportParameters(false).Curve))
            {
                return key;
            }
        }
        catch (Exception error)
            when (error is FormatException or CryptographicException) { }
        key.Dispose();
        return null;
    }

    // A named P-256 private key, checked by curve OID, not by key size.
    private static ECDsa? Load(string? pem)
    {
        if (string.IsNullOrWhiteSpace(pem) || pem.Length > 8192)
        {
            return null;
        }
        var key = ECDsa.Create();
        try
        {
            key.ImportFromPem(pem);
            ECParameters parameters = key.ExportParameters(true);
            if (IsP256(parameters.Curve) && parameters.D is { Length: 32 })
            {
                return key;
            }
        }
        catch (Exception error)
            when (error is ArgumentException or CryptographicException) { }
        key.Dispose();
        return null;
    }

    private static bool IsP256(ECCurve curve) =>
        curve.IsNamed
        && (
            curve.Oid.Value == P256
            || curve.Oid.FriendlyName
                is "nistP256"
                    or "ECDSA_P256"
                    or "secp256r1"
        );
}
