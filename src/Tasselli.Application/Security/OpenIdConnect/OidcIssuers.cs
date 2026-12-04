namespace Tasselli.Application.Security.OpenIdConnect;

/// <summary>
/// Google signs ID tokens with either of two issuer spellings, both in its
/// documentation: https://accounts.google.com and accounts.google.com. Only
/// these two exact strings are equivalent; every other issuer compares as it
/// is, ordinal, with no prefix, case or trailing-slash folding.
/// </summary>
internal static class OidcIssuers
{
    internal const string Google = "https://accounts.google.com";
    internal const string GoogleBare = "accounts.google.com";

    /// <summary>The https spelling for Google's bare issuer; any other issuer unchanged.</summary>
    internal static string Canonical(string issuer) =>
        string.Equals(issuer, GoogleBare, StringComparison.Ordinal)
            ? Google
            : issuer;
}
