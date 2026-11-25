using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace Tasselli.Infrastructure.Security.Persistence;

// The legacy session tables keep their text column: a user id is written as
// its lowercase "D" text, so the stored value and the claim text match. Any
// other stored text (a pre-0.29 id that is no Guid, or another spelling of
// one) reads as Guid.Empty: revocation matches only the lowercase text, so
// such a row must never redeem.
internal static class UserIdText
{
    public static readonly ValueConverter<Guid, string> Converter = new(
        static id => id.ToString("D"),
        static text => Read(text)
    );

    private static Guid Read(string text) =>
        Guid.TryParseExact(text, "D", out Guid id)
        && string.Equals(text, id.ToString("D"), StringComparison.Ordinal)
            ? id
            : Guid.Empty;
}
