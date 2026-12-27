namespace Tasselli.Authentication.OpenIdConnect;

/// <summary>What a host can ask for when it begins a sign-in or a link at a provider.</summary>
public sealed record OidcBeginOptions
{
    /// <summary>
    /// Asks the provider to let the person choose the account. Null: yes for a
    /// link, where the provider supports it, and no for a sign-in. True at a
    /// provider without SupportsAccountChoice throws InvalidOperationException.
    /// A reauthentication ignores it. It is a request, not a proof: no provider
    /// says in its answer that the person chose.
    /// </summary>
    public bool? ChooseAccount { get; init; }

    internal static OidcBeginOptions Default { get; } = new();
}
