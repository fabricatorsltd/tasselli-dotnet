using System.Buffers.Binary;
using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Microsoft.AspNetCore.DataProtection;

namespace Tasselli.Security.DataProtection;

/// <summary>The fixed bounds of every opaque token.</summary>
public static class OpaqueTokenLimits
{
    /// <summary>The longest token in characters, 2048: the default cursor bound of PaginationPolicy.</summary>
    public const int MaximumLength = 2048;

    /// <summary>The longest lifetime, 365 days. The key ring must keep its old keys at least as long as the tokens live.</summary>
    public static readonly TimeSpan MaximumLifetime = TimeSpan.FromDays(365);
}

/// <summary>What reading an opaque token found.</summary>
public enum OpaqueTokenStatus
{
    /// <summary>Malformed, tampered, of another kind or binding, or protected by a key that is not readable. The cause is not told apart.</summary>
    Invalid = 0,

    /// <summary>Authentic, for this kind and binding, and not expired.</summary>
    Valid = 1,

    /// <summary>Authentic and for this kind and binding, but its expiry has passed.</summary>
    Expired = 2,
}

/// <summary>The result of reading an opaque token; it holds the record only when the token is valid.</summary>
public sealed class OpaqueTokenResult<T>
    where T : class
{
    /// <summary>What the read found.</summary>
    public OpaqueTokenStatus Status { get; }

    /// <summary>The record of a valid token; null when the token is expired or invalid.</summary>
    public T? Value { get; }

    /// <summary>True only for a valid token.</summary>
    [MemberNotNullWhen(true, nameof(Value))]
    public bool IsValid => Status == OpaqueTokenStatus.Valid;

    internal OpaqueTokenResult(OpaqueTokenStatus status, T? value = null)
    {
        Status = status;
        Value = value;
    }

    public override string ToString() => "[opaque token result]";
}

/// <summary>
/// Issues and reads encrypted, URL-safe tokens that carry one record until an expiry. The purpose, the version and the
/// record type separate the kinds of token: none reads the tokens of another. A token can be used any number of times
/// and cannot be revoked on its own. Safe for concurrent use; create one per kind.
/// </summary>
public sealed class OpaqueTokenProtector<T>
    where T : class
{
    private const int ExpiryBytes = sizeof(long);
    private const int MaximumPurposeLength = 128;

    // The format label of these tokens: never change it.
    private const string Format = "tasselli.opaque-tokens.v1";

    private readonly IDataProtector _protector;
    private readonly TimeProvider _clock;
    private readonly JsonTypeInfo<T> _typeInfo;

    /// <summary>Creates the protector of one kind of token.</summary>
    /// <param name="provider">The Data Protection provider of the host.</param>
    /// <param name="clock">The clock that sets and checks the expiry.</param>
    /// <param name="purpose">What the tokens are for, such as "orders.cursor": 1 to 128 ASCII letters, digits, dots, hyphens and underscores.</param>
    /// <param name="version">The version of the record, from 1. Raise it when the shape or the meaning of the record changes; older tokens then read as invalid.</param>
    /// <param name="typeInfo">The JSON metadata of the record, from a source-generated context.</param>
    public OpaqueTokenProtector(
        IDataProtectionProvider provider,
        TimeProvider clock,
        string purpose,
        int version,
        JsonTypeInfo<T> typeInfo
    )
    {
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(clock);
        ArgumentNullException.ThrowIfNull(purpose);
        ArgumentOutOfRangeException.ThrowIfLessThan(version, 1);
        ArgumentNullException.ThrowIfNull(typeInfo);
        if (
            purpose.Length is 0 or > MaximumPurposeLength
            || !purpose.All(value =>
                char.IsAsciiLetterOrDigit(value) || value is '.' or '-' or '_'
            )
        )
        {
            throw new ArgumentException(
                "Invalid opaque token purpose.",
                nameof(purpose)
            );
        }
        // Type.ToString, unlike FullName, has no assembly version inside the
        // arguments of a generic type, so an upgrade keeps the tokens.
        _protector = provider
            .CreateProtector(Format)
            .CreateProtector(purpose)
            .CreateProtector(version.ToString(CultureInfo.InvariantCulture))
            .CreateProtector(typeof(T).ToString());
        _clock = clock;
        _typeInfo = typeInfo;
    }

    /// <summary>
    /// Issues a token for the binding. Throws when the lifetime is not positive or is longer than MaximumLifetime, and when the
    /// record makes the token longer than MaximumLength.
    /// </summary>
    public string Issue(T value, OpaqueTokenBinding binding, TimeSpan lifetime)
    {
        ArgumentNullException.ThrowIfNull(value);
        ArgumentNullException.ThrowIfNull(binding);
        if (
            lifetime <= TimeSpan.Zero
            || lifetime > OpaqueTokenLimits.MaximumLifetime
        )
        {
            throw new ArgumentOutOfRangeException(nameof(lifetime));
        }
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(value, _typeInfo);
        byte[] payload = new byte[ExpiryBytes + json.Length];
        BinaryPrimitives.WriteInt64BigEndian(
            payload,
            (_clock.GetUtcNow() + lifetime).UtcTicks
        );
        json.CopyTo(payload, ExpiryBytes);
        string token = Base64Url.EncodeToString(
            _protector.CreateProtector(binding.Segment).Protect(payload)
        );
        return token.Length <= OpaqueTokenLimits.MaximumLength
            ? token
            : throw new ArgumentException(
                "The record is too large for an opaque token.",
                nameof(value)
            );
    }

    /// <summary>
    /// Reads a token for the binding the caller expects. No token text makes it throw: a token of another binding
    /// is invalid like a tampered one, also after its expiry. An exception of the record's own constructor or setter
    /// reaches the caller.
    /// </summary>
    public OpaqueTokenResult<T> Read(string? token, OpaqueTokenBinding binding)
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (
            token is not { Length: > 0 and <= OpaqueTokenLimits.MaximumLength }
            || !IsBase64Url(token)
        )
        {
            return new(OpaqueTokenStatus.Invalid);
        }
        try
        {
            byte[] payload = _protector
                .CreateProtector(binding.Segment)
                .Unprotect(Base64Url.DecodeFromChars(token));
            long expiry = BinaryPrimitives.ReadInt64BigEndian(payload);
            if (expiry <= _clock.GetUtcNow().UtcTicks)
            {
                return new(OpaqueTokenStatus.Expired);
            }
            T? value = JsonSerializer.Deserialize(
                payload.AsSpan(ExpiryBytes),
                _typeInfo
            );
            return value is null
                ? new(OpaqueTokenStatus.Invalid)
                : new(OpaqueTokenStatus.Valid, value);
        }
        catch (Exception error)
            when (error
                    is FormatException
                        or CryptographicException
                        or JsonException
            )
        {
            return new(OpaqueTokenStatus.Invalid);
        }
    }

    // The decoder skips white space and accepts padding, which would give one
    // token several spellings.
    private static bool IsBase64Url(string token) =>
        token.All(value =>
            char.IsAsciiLetterOrDigit(value) || value is '-' or '_'
        );
}
