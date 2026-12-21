using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

public static class AuthenticationRules
{
    private const int StackBytes = 512;

    public static string Token()
    {
        Span<byte> secret = stackalloc byte[32];
        RandomNumberGenerator.Fill(secret);
        string token = Base64Url.EncodeToString(secret);
        CryptographicOperations.ZeroMemory(secret);
        return token;
    }

    public static string Hash(string value)
    {
        int count = Encoding.UTF8.GetByteCount(value);
        Span<byte> bytes =
            count <= StackBytes ? stackalloc byte[StackBytes] : new byte[count];
        bytes = bytes[..Encoding.UTF8.GetBytes(value, bytes)];
        return Digest(bytes);
    }

    /// <summary>
    /// The account key K: lowercase hex SHA-256 of the UTF-8 authority, a
    /// 0x00 byte and the lowercase "D" text of the user id. Throws
    /// Authentication.InvalidInput for an invalid authority or Guid.Empty.
    /// </summary>
    public static string SubjectKey(AuthenticationSubject subject)
    {
        string authority = Text(subject.Authority, 128);
        if (subject.UserId == Guid.Empty)
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
        // At most three bytes for each of the 128 characters.
        Span<byte> bytes = stackalloc byte[StackBytes];
        int length = Encoding.UTF8.GetBytes(authority, bytes);
        bytes[length++] = 0;
        subject.UserId.TryFormat(bytes[length..], out int written, "D");
        return Digest(bytes[..(length + written)]);
    }

    /// <summary>The lowercase "D" text of a user id; throws Authentication.InvalidInput for Guid.Empty.</summary>
    public static string UserId(Guid userId) =>
        userId == Guid.Empty
            ? throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            )
            : userId.ToString("D");

    public static string Text(string value, int maximum)
    {
        if (
            string.IsNullOrWhiteSpace(value)
            || value.Length > maximum
            || HasControl(value)
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
        return value;
    }

    /// <summary>Validates an opaque audit actor key: 1-128 ASCII letters, digits, '.', '_', ':' or '-'.</summary>
    public static string ActorKey(string value)
    {
        if (
            string.IsNullOrEmpty(value)
            || value.Length > 128
            || value.Any(c =>
                !char.IsAsciiLetterOrDigit(c)
                && c is not ('.' or '_' or ':' or '-')
            )
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
        return value;
    }

    public static bool Meets(
        AuthenticationAssurance actual,
        AuthenticationAssurance required
    ) =>
        required switch
        {
            AuthenticationAssurance.None => true,
            AuthenticationAssurance.Primary => actual
                is AuthenticationAssurance.Primary
                    or AuthenticationAssurance.MultiFactor
                    or AuthenticationAssurance.PhishingResistant,
            AuthenticationAssurance.Recovery => actual
                is AuthenticationAssurance.Recovery
                    or AuthenticationAssurance.MultiFactor
                    or AuthenticationAssurance.PhishingResistant,
            AuthenticationAssurance.MultiFactor => actual
                is AuthenticationAssurance.MultiFactor
                    or AuthenticationAssurance.PhishingResistant,
            AuthenticationAssurance.PhishingResistant => actual
                == AuthenticationAssurance.PhishingResistant,
            _ => false,
        };

    public static AuthenticationAccount Empty(AuthenticationSubject subject) =>
        new(subject, -1, 0, [], null, [], []);

    // A user id from a request body: any TasselliUserIds.TryParse form,
    // else Authentication.InvalidInput.
    internal static Guid ParseUserId(string? text) =>
        TasselliUserIds.TryParse(text, out Guid userId)
            ? userId
            : throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );

    // Legacy migration hooks (WP-7 prior-key erasure). Up to 0.28 the user id
    // was any text and K hashed it as given: the exact text, no trimming, no
    // parsing, names the old rows of a re-enrolled subject.
    internal static string LegacySubjectKey(
        string authority,
        string legacyUserId
    ) => Hash(Text(authority, 128) + "\0" + Text(legacyUserId, 256));

    // True when the text is the canonical form of a user id, so its K is the
    // one SubjectKey derives: such a subject is current, not legacy.
    internal static bool IsCanonicalUserIdText(string legacyUserId) =>
        Guid.TryParseExact(legacyUserId, "D", out Guid userId)
        && userId != Guid.Empty
        && string.Equals(
            legacyUserId,
            userId.ToString("D"),
            StringComparison.Ordinal
        );

    // The lowercase hex SHA-256; clears the input, which can be a token.
    private static string Digest(Span<byte> value)
    {
        Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(value, digest);
        CryptographicOperations.ZeroMemory(value);
        return Convert.ToHexStringLower(digest);
    }

    private static bool HasControl(string value)
    {
        foreach (char character in value)
        {
            if (char.IsControl(character))
            {
                return true;
            }
        }
        return false;
    }
}
