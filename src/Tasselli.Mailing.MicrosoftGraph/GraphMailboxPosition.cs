namespace Tasselli.Mailing.MicrosoftGraph;

/// <summary>
/// The state of a cursor: the one parameter of a link of Graph, a skip token
/// within a round and a delta token after it. Nothing else of a link is kept,
/// so no cursor can send a bearer token to another address.
/// </summary>
internal sealed record GraphMailboxPosition(bool Delta, string Token)
{
    // The first field is the version of this form.
    private const string Version = "1";
    private const string SkipKind = "skip";
    private const string DeltaKind = "delta";

    // Escaped, a longer one would not fit an address.
    private const int MaximumTokenLength = 16_000;

    /// <summary>The query that continues from this position.</summary>
    public string Query =>
        $"${(Delta ? DeltaKind : SkipKind)}token={Uri.EscapeDataString(Token)}";

    public string Write() =>
        $"{Version}.{(Delta ? DeltaKind : SkipKind)}.{Token}";

    /// <summary>Null for anything Write did not give.</summary>
    public static GraphMailboxPosition? Parse(string state) =>
        state.Split('.', 3)
            is [Version, (SkipKind or DeltaKind) and var kind, var token]
        && IsToken(token)
            ? new(kind == DeltaKind, token)
            : null;

    /// <summary>The token of a next or delta link; null when it has not exactly one.</summary>
    public static GraphMailboxPosition? FromLink(string? link)
    {
        if (!Uri.TryCreate(link, UriKind.Absolute, out Uri? address))
        {
            return null;
        }
        GraphMailboxPosition? found = null;
        foreach (string part in address.Query.TrimStart('?').Split('&'))
        {
            if (part.Split('=', 2) is not [var name, var value])
            {
                continue;
            }
            string parameter = Uri.UnescapeDataString(name);
            if (parameter is not ("$skiptoken" or "$deltatoken"))
            {
                continue;
            }
            string token = Uri.UnescapeDataString(value);
            if (found is not null || !IsToken(token))
            {
                return null;
            }
            found = new(parameter == "$deltatoken", token);
        }
        return found;
    }

    public override string ToString() => "[Graph mailbox position]";

    private static bool IsToken(string token) =>
        token.Length is > 0 and <= MaximumTokenLength;
}
