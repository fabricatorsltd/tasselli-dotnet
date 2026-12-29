using System.Buffers;
using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Net.Http.Headers;

namespace Tasselli.Authentication.AspNetCore;

// The signature of a call between services (RFC 0025): a fixed profile of HTTP
// Message Signatures (RFC 9421) with ECDSA P-256. Each value has one accepted
// form, and both sides build the signature base with the same code.
internal static class SignedCallFormat
{
    public const string DigestHeader = "Content-Digest";
    public const string ReceiverHeader = "X-Tasselli-Receiver";
    public const string UserHeader = "X-Tasselli-User";
    public const string AccountHeader = "X-Tasselli-Account";
    public const string ContextHeader = "X-Tasselli-Context";
    public const string InputHeader = "Signature-Input";
    public const string SignatureHeader = "Signature";

    // The Content-Digest of a request without a body.
    public const string EmptyDigest =
        "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:";

    // The largest body of a command.
    public const int MaximumBodyBytes = 65_536;
    public const int MaximumTargetLength = 4096;
    public const int MaximumContextBytes = 4096;
    public const int SignatureBytes = 64;
    public const int ThumbprintLength = 43;
    public const int RequestIdLength = 32;

    internal const string Label = "tasselli=";
    internal const string DigestPrefix = "sha-256=:";
    internal const string ContextPrefix = ":";
    internal const string SignaturePrefix = Label + ":";

    private static readonly SearchValues<char> NameCharacters =
        SearchValues.Create(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
        );

    private static readonly SearchValues<char> AccountCharacters =
        SearchValues.Create(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:-"
        );

    private static readonly SearchValues<char> Base64Characters =
        SearchValues.Create(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        );

    private static readonly SearchValues<char> HexCharacters =
        SearchValues.Create("0123456789abcdef");

    // The seven headers, to remove them from a request.
    public static ImmutableArray<string> Headers { get; } =
    [
        DigestHeader,
        ReceiverHeader,
        UserHeader,
        AccountHeader,
        ContextHeader,
        InputHeader,
        SignatureHeader,
    ];

    // The JSON of a call without a context.
    public static ReadOnlySpan<byte> NoContext => "{}"u8;

    // Exact, as the method is signed.
    public static bool IsRead(string method) => method is "GET" or "HEAD";

    // The methods that may have a body.
    public static bool IsCommand(string method) =>
        method is "POST" or "PUT" or "PATCH" or "DELETE";

    // UTF-8 JSON and nothing else: no signature covers the content type, so no
    // other value may give the signed bytes another meaning.
    public static bool IsJson(string? contentType) =>
        MediaTypeHeaderValue.TryParse(
            contentType,
            out MediaTypeHeaderValue? type
        )
        && type.MediaType.Equals(
            "application/json",
            StringComparison.OrdinalIgnoreCase
        )
        && type.Parameters.Count <= 1
        && type.Parameters.All(parameter =>
            parameter.Name.Equals("charset", StringComparison.OrdinalIgnoreCase)
            && HeaderUtilities
                .RemoveQuotes(parameter.Value)
                .Equals("utf-8", StringComparison.OrdinalIgnoreCase)
        );

    public static string DigestOf(ReadOnlySpan<byte> body)
    {
        if (body.IsEmpty)
        {
            return EmptyDigest;
        }
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(body, hash);
        return string.Concat(DigestPrefix, Convert.ToBase64String(hash), ":");
    }

    // The name of a caller or a receiver.
    public static bool IsName(ReadOnlySpan<char> value) =>
        value.Length is >= 1 and <= 64
        && !value.ContainsAnyExcept(NameCharacters);

    public static bool IsAccount(ReadOnlySpan<char> value) =>
        value.Length is >= 1 and <= 128
        && !value.ContainsAnyExcept(AccountCharacters);

    // A target whose only "?" is its last character would give the same text
    // as one without a query.
    public static bool IsTarget(ReadOnlySpan<char> value) =>
        value.Length is >= 1 and <= MaximumTargetLength
        && value[0] == '/'
        && !value.ContainsAnyExceptInRange('!', '~')
        && value.IndexOf('?') != value.Length - 1;

    public static bool IsMethod(ReadOnlySpan<char> value) =>
        value.Length is >= 1 and <= 32
        && !value.ContainsAnyExceptInRange('A', 'Z');

    public static bool IsRequestId(ReadOnlySpan<char> value) =>
        value.Length == RequestIdLength
        && !value.ContainsAnyExcept(HexCharacters);

    // New for each attempt.
    public static string NewRequestId() =>
        RandomNumberGenerator.GetHexString(RequestIdLength, lowercase: true);

    // Throws InvalidOperationException for a value that no receiver accepts;
    // the message names the value and never shows it.
    public static SignedCallHeaders Sign(
        SignedCallSigningKey key,
        string method,
        string target,
        string receiver,
        Guid user,
        string account,
        ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> body,
        DateTimeOffset now,
        string requestId
    )
    {
        Require(
            IsMethod(method),
            "The method of a signed call has uppercase letters only."
        );
        Require(
            IsTarget(target),
            "The target of a signed call starts with a slash, has 4096 printable ASCII characters at most and no question mark at its end that starts no query."
        );
        Require(
            IsName(receiver),
            "The receiver of a signed call has 1 to 64 characters of A-Z a-z 0-9 . _ -"
        );
        Require(user != Guid.Empty, "A signed call needs a user.");
        Require(
            IsAccount(account),
            "The account id of a signed call has 1 to 128 characters of A-Z a-z 0-9 . _ : -"
        );
        Require(
            context.Length is >= 1 and <= MaximumContextBytes,
            "The context of a signed call has 4096 bytes of JSON at most."
        );
        var parameters = new SignedCallParameters(
            now.ToUnixTimeSeconds(),
            key.KeyId,
            requestId
        );
        string input = parameters.ToHeader();
        Require(
            SignedCallParameters.TryParse(input, out _),
            "The time or the request id of a signed call is not in its form."
        );
        var headers = new SignedCallHeaders(
            DigestOf(body),
            receiver,
            user.ToString("D"),
            account,
            string.Concat(ContextPrefix, Convert.ToBase64String(context), ":"),
            input,
            ""
        );
        Span<byte> signature = stackalloc byte[SignatureBytes];
        byte[] text = RentBase(method, target, headers, out int length);
        try
        {
            key.Sign(text.AsSpan(0, length), signature);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(text, clearArray: true);
        }
        return headers with
        {
            Signature = string.Concat(
                SignaturePrefix,
                Convert.ToBase64String(signature),
                ":"
            ),
        };
    }

    // The signature base of RFC 9421: nine lines, one LF between them and none
    // at the end. The caller returns the buffer to the shared pool.
    internal static byte[] RentBase(
        string method,
        string target,
        in SignedCallHeaders headers,
        out int length
    )
    {
        int query = target.IndexOf('?', StringComparison.Ordinal);
        ReadOnlySpan<char> path = query < 0 ? target : target.AsSpan(0, query);
        // 256 covers the names of the nine lines and an absent query.
        byte[] buffer = ArrayPool<byte>.Shared.Rent(
            256
                + method.Length
                + target.Length
                + headers.ContentDigest.Length
                + headers.Receiver.Length
                + headers.User.Length
                + headers.Account.Length
                + headers.Context.Length
                + headers.SignatureInput.Length
        );
        length = 0;
        Append(buffer, ref length, "\"@method\": "u8, method);
        Append(buffer, ref length, "\n\"@path\": "u8, path);
        Append(
            buffer,
            ref length,
            "\n\"@query\": "u8,
            query < 0 ? "?" : target.AsSpan(query)
        );
        Append(
            buffer,
            ref length,
            "\n\"content-digest\": "u8,
            headers.ContentDigest
        );
        Append(
            buffer,
            ref length,
            "\n\"x-tasselli-receiver\": "u8,
            headers.Receiver
        );
        Append(buffer, ref length, "\n\"x-tasselli-user\": "u8, headers.User);
        Append(
            buffer,
            ref length,
            "\n\"x-tasselli-account\": "u8,
            headers.Account
        );
        Append(
            buffer,
            ref length,
            "\n\"x-tasselli-context\": "u8,
            headers.Context
        );
        Append(
            buffer,
            ref length,
            "\n\"@signature-params\": "u8,
            headers.SignatureInput.AsSpan(Label.Length)
        );
        return buffer;
    }

    // The prefix, base64 of minimum to maximum bytes and a colon. Base64 has
    // one form only: no white space, and no bits set that decode to nothing.
    internal static bool IsBinary(
        ReadOnlySpan<char> value,
        string prefix,
        int minimum,
        int maximum
    )
    {
        if (
            value.Length <= prefix.Length
            || !value.StartsWith(prefix, StringComparison.Ordinal)
            || value[^1] != ':'
        )
        {
            return false;
        }
        ReadOnlySpan<char> text = value[prefix.Length..^1];
        if (text.IsEmpty || text.Length % 4 != 0)
        {
            return false;
        }
        int padding =
            text[^1] != '=' ? 0
            : text[^2] != '=' ? 1
            : 2;
        ReadOnlySpan<char> digits = text[..^padding];
        int bytes = text.Length / 4 * 3 - padding;
        return bytes >= minimum
            && bytes <= maximum
            && !digits.ContainsAnyExcept(Base64Characters)
            && padding switch
            {
                0 => true,
                1 => "AEIMQUYcgkosw048".Contains(
                    digits[^1],
                    StringComparison.Ordinal
                ),
                _ => "AQgw".Contains(digits[^1], StringComparison.Ordinal),
            };
    }

    // Every value was checked before. One that is not ASCII throws here, so
    // it can never be signed or verified as something else.
    private static void Append(
        byte[] buffer,
        ref int length,
        ReadOnlySpan<byte> name,
        ReadOnlySpan<char> value
    )
    {
        name.CopyTo(buffer.AsSpan(length));
        length += name.Length;
        if (
            Ascii.FromUtf16(value, buffer.AsSpan(length), out int written)
            != OperationStatus.Done
        )
        {
            throw new InvalidOperationException(
                "A value of a signed call is not ASCII."
            );
        }
        length += written;
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }
}

// The seven headers, as they stand in a request.
internal readonly record struct SignedCallHeaders(
    string ContentDigest,
    string Receiver,
    string User,
    string Account,
    string Context,
    string SignatureInput,
    string Signature
)
{
    public override string ToString() => "[signed call headers]";
}

// What Signature-Input says: the time, the key id (caller/thumbprint) and the
// nonce, which is the request id. Nobody has checked a signature yet.
internal readonly record struct SignedCallParameters(
    long Created,
    string KeyId,
    string RequestId
)
{
    private const string Start =
        SignedCallFormat.Label
        + "(\"@method\" \"@path\" \"@query\" \"content-digest\" \"x-tasselli-receiver\" \"x-tasselli-user\" \"x-tasselli-account\" \"x-tasselli-context\");created=";

    private const string KeyStart = ";keyid=\"";
    private const string NonceStart = "\";nonce=\"";
    private const string End = "\";tag=\"tasselli-call-v1\"";
    private const int MaximumLength = 512;

    // The name of the caller in the key id.
    public string Caller =>
        KeyId[..KeyId.IndexOf('/', StringComparison.Ordinal)];

    // Negative when the clock of the caller is ahead. A long, because a
    // created of 12 digits is more than a DateTimeOffset or a TimeSpan holds.
    public long AgeSeconds(DateTimeOffset now) =>
        now.ToUnixTimeSeconds() - Created;

    // Reads the three values at their places, writes the whole header again
    // from them and compares the two texts.
    public static bool TryParse(
        string? value,
        out SignedCallParameters parameters
    )
    {
        parameters = default;
        if (
            value is null
            || value.Length > MaximumLength
            || !value.StartsWith(Start, StringComparison.Ordinal)
        )
        {
            return false;
        }
        ReadOnlySpan<char> rest = value.AsSpan(Start.Length);
        int digits = rest.IndexOf(';');
        if (
            digits is < 1 or > 12
            || !long.TryParse(
                rest[..digits],
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out long created
            )
            || rest.Length < digits + KeyStart.Length
        )
        {
            return false;
        }
        rest = rest[(digits + KeyStart.Length)..];
        int quote = rest.IndexOf('"');
        if (
            quote < 0
            || !IsKeyId(rest[..quote])
            || rest.Length
                < quote + NonceStart.Length + SignedCallFormat.RequestIdLength
        )
        {
            return false;
        }
        ReadOnlySpan<char> keyId = rest[..quote];
        ReadOnlySpan<char> nonce = rest.Slice(
            quote + NonceStart.Length,
            SignedCallFormat.RequestIdLength
        );
        if (!SignedCallFormat.IsRequestId(nonce))
        {
            return false;
        }
        Span<char> again = stackalloc char[MaximumLength];
        int length = Write(again, created, keyId, nonce);
        if (!value.AsSpan().SequenceEqual(again[..length]))
        {
            return false;
        }
        parameters = new(created, keyId.ToString(), nonce.ToString());
        return true;
    }

    public string ToHeader()
    {
        Span<char> text = stackalloc char[MaximumLength];
        return text[..Write(text, Created, KeyId, RequestId)].ToString();
    }

    private static bool IsKeyId(ReadOnlySpan<char> value)
    {
        int slash = value.IndexOf('/');
        return slash > 0
            && SignedCallFormat.IsName(value[..slash])
            && value.Length - slash - 1 == SignedCallFormat.ThumbprintLength
            && SignedCallFormat.IsName(value[(slash + 1)..])
            && !value[slash..].Contains('.');
    }

    private static int Write(
        Span<char> destination,
        long created,
        ReadOnlySpan<char> keyId,
        ReadOnlySpan<char> nonce
    ) =>
        destination.TryWrite(
            CultureInfo.InvariantCulture,
            $"{Start}{created}{KeyStart}{keyId}{NonceStart}{nonce}{End}",
            out int length
        )
            ? length
            : throw new InvalidOperationException(
                "The parameters of a signed call are too long."
            );
}

// A request whose parts all have their form. IsSignedBy decides whether the
// values can be trusted: before it they are only what somebody sent.
internal sealed class SignedCallMessage
{
    private readonly string _method;
    private readonly string _target;
    private readonly SignedCallHeaders _headers;

    public SignedCallParameters Parameters { get; }

    public string Receiver => _headers.Receiver;

    public Guid User { get; }

    public string Account => _headers.Account;

    private SignedCallMessage(
        string method,
        string target,
        in SignedCallHeaders headers,
        SignedCallParameters parameters,
        Guid user
    )
    {
        _method = method;
        _target = target;
        _headers = headers;
        Parameters = parameters;
        User = user;
    }

    // target is the request target as sent, with percent-encoding untouched.
    public static bool TryRead(
        string method,
        string target,
        in SignedCallHeaders headers,
        [NotNullWhen(true)] out SignedCallMessage? message
    )
    {
        message = null;
        if (
            !SignedCallParameters.TryParse(
                headers.SignatureInput,
                out SignedCallParameters parameters
            )
            || !SignedCallFormat.IsMethod(method)
            || !SignedCallFormat.IsTarget(target)
            || !SignedCallFormat.IsBinary(
                headers.ContentDigest,
                SignedCallFormat.DigestPrefix,
                SHA256.HashSizeInBytes,
                SHA256.HashSizeInBytes
            )
            || !SignedCallFormat.IsName(headers.Receiver)
            || !TryReadUser(headers.User, out Guid user)
            || !SignedCallFormat.IsAccount(headers.Account)
            || !SignedCallFormat.IsBinary(
                headers.Context,
                SignedCallFormat.ContextPrefix,
                1,
                SignedCallFormat.MaximumContextBytes
            )
            || !SignedCallFormat.IsBinary(
                headers.Signature,
                SignedCallFormat.SignaturePrefix,
                SignedCallFormat.SignatureBytes,
                SignedCallFormat.SignatureBytes
            )
        )
        {
            return false;
        }
        message = new(method, target, headers, parameters, user);
        return true;
    }

    // False too for a key that the call does not name.
    public bool IsSignedBy(SignedCallPublicKey key)
    {
        if (key.KeyId != Parameters.KeyId)
        {
            return false;
        }
        // Three more: the decoder may ask for whole groups of three bytes.
        Span<byte> signature =
            stackalloc byte[SignedCallFormat.SignatureBytes + 3];
        if (
            !Convert.TryFromBase64Chars(
                _headers.Signature.AsSpan(
                    SignedCallFormat.SignaturePrefix.Length
                )[..^1],
                signature,
                out int written
            )
        )
        {
            return false;
        }
        byte[] text = SignedCallFormat.RentBase(
            _method,
            _target,
            _headers,
            out int length
        );
        try
        {
            return key.Verify(text.AsSpan(0, length), signature[..written]);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(text, clearArray: true);
        }
    }

    // False for a body other than the signed one.
    public bool HasDigestOf(ReadOnlySpan<byte> body) =>
        _headers.ContentDigest == SignedCallFormat.DigestOf(body);

    // The context as UTF-8 JSON, which nobody has read yet.
    public byte[] DecodeContext() =>
        Convert.FromBase64String(
            _headers.Context[SignedCallFormat.ContextPrefix.Length..^1]
        );

    public override string ToString() => "[signed call message]";

    // Lowercase D form only: the parser alone also takes other texts.
    private static bool TryReadUser(string? value, out Guid user)
    {
        Span<char> again = stackalloc char[36];
        return Guid.TryParseExact(value, "D", out user)
            && user != Guid.Empty
            && user.TryFormat(again, out _, "D")
            && again.SequenceEqual(value);
    }
}
