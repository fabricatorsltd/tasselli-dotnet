using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace Tasselli.Infrastructure.Security.Persistence;

// The legacy session tables keep their text column: a user id is written as
// its lowercase "D" text, so the stored value and the claim text match.
internal static class UserIdText
{
    public static readonly ValueConverter<Guid, string> Converter = new(
        static id => id.ToString("D"),
        static text => Guid.ParseExact(text, "D")
    );
}
