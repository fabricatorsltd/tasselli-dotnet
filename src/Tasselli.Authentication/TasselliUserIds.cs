namespace Tasselli.Authentication;

/// <summary>
/// Issues user ids. The product calls it once, server-side, when it inserts a
/// user, and never changes or reuses the id; decoy accounts draw from the
/// same registered generator. Register one as a singleton; the default is
/// TasselliUserIds.Random.
/// </summary>
public interface IUserIdGenerator
{
    /// <summary>A new user id for an account created at createdAt; never Guid.Empty.</summary>
    Guid New(DateTimeOffset createdAt);
}

/// <summary>
/// The user id rules: a user is a Guid, never Guid.Empty, written as
/// lowercase "D" text (36 characters, hyphens, no braces) wherever Tasselli
/// hashes, stores or sends it.
/// </summary>
public static class TasselliUserIds
{
    private static readonly string[] Formats = ["D", "N", "B", "P", "X"];

    /// <summary>Random version 4 ids (122 random bits). The default generator.</summary>
    public static IUserIdGenerator Random { get; } = new RandomGenerator();

    /// <summary>
    /// Version 7 ids: createdAt to the millisecond, then 74 random bits. Sorted
    /// inserts suit a B-tree key, but every copy of the id (a URL, an export,
    /// a session assertion) tells when the account was created.
    /// </summary>
    public static IUserIdGenerator TimeOrdered { get; } =
        new TimeOrderedGenerator();

    /// <summary>
    /// A new random version 4 user id, whatever generator is registered: a
    /// product that registers another one creates its users through it.
    /// </summary>
    public static Guid New() => Random.New(DateTimeOffset.UtcNow);

    /// <summary>The canonical text: lowercase "D". Throws ArgumentException for Guid.Empty.</summary>
    public static string Format(Guid userId) =>
        userId == Guid.Empty
            ? throw new ArgumentException(
                "A user id cannot be Guid.Empty.",
                nameof(userId)
            )
            : userId.ToString("D");

    /// <summary>
    /// Parses the "D", "N", "B", "P" or "X" text of a Guid, any letter case,
    /// with no surrounding whitespace. False for Guid.Empty and anything else.
    /// </summary>
    public static bool TryParse(string? text, out Guid userId)
    {
        userId = Guid.Empty;
        if (
            string.IsNullOrEmpty(text)
            || text.Length > 68
            || char.IsWhiteSpace(text[0])
            || char.IsWhiteSpace(text[^1])
        )
        {
            return false;
        }
        foreach (string format in Formats)
        {
            if (Guid.TryParseExact(text, format, out Guid value))
            {
                userId = value;
                return value != Guid.Empty;
            }
        }
        return false;
    }

    /// <summary>TryParse that throws FormatException on a refused text.</summary>
    public static Guid Parse(string text) =>
        TryParse(text, out Guid userId)
            ? userId
            : throw new FormatException("The text is not a user id.");

    private sealed class RandomGenerator : IUserIdGenerator
    {
        public Guid New(DateTimeOffset createdAt)
        {
            Guid id;
            do
            {
                id = Guid.NewGuid();
            } while (id == Guid.Empty);
            return id;
        }
    }

    private sealed class TimeOrderedGenerator : IUserIdGenerator
    {
        public Guid New(DateTimeOffset createdAt) =>
            Guid.CreateVersion7(createdAt);
    }
}
