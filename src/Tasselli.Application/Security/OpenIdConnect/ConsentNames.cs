namespace Tasselli.Application.Security.OpenIdConnect;

// Every name of one feature whose accounts people connect by consent, made
// from its word, so that two features of a host share none: a cookie, a seal
// or a table of one means nothing to the other. The names are stored and sent
// to browsers, so a word never changes.
internal sealed class ConsentNames
{
    // In the texts, in the query of the return page and in the answer of the
    // finish.
    public string Word { get; }

    // The participant of the erasure and the step of the recovery.
    public string Store => "tasselli." + Word + "-grants";
    public string StoreKeys => Store + ".keys";
    public string SealAuthority => Word + "-grants";
    public string GrantTable => Word + "_grants";
    public string RevocationTable => Word + "_revocations";

    public string Action => "tasselli." + Word + "-connect";
    public string IntentPurpose => Word + ".consent";
    public string StateProperty => "tasselli." + Word;

    // No other site under the same domain can set these.
    public string StateCookie => "__Host-tasselli." + Word + ".";
    public string FinishCookie => "__Host-tasselli." + Word + "-finish";
    public string FinishPurpose =>
        "Tasselli."
        + char.ToUpperInvariant(Word[0])
        + Word[1..]
        + "Consent.Finish";
    public string BlockedScheme => "tasselli." + Word + ".no-session";

    public ConsentNames(string word)
    {
        if (
            string.IsNullOrEmpty(word)
            || word.Length > 32
            || !word.All(char.IsAsciiLetterLower)
        )
        {
            throw new ArgumentException("Invalid consent name.", nameof(word));
        }
        Word = word;
    }

    public override string ToString() => "[consent names]";
}
