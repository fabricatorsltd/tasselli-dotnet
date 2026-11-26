using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Security.OneTimeIntents;

/// <summary>How an email confirmation proves the mailbox: a link with a 256-bit token, or a short code typed back with the challenge id.</summary>
public enum EmailConfirmationMode
{
    /// <summary>A single-use link; the token is mailed and never returned to the requester.</summary>
    Link = 0,

    /// <summary>A six-character code shown as two groups of three; it redeems only with the challenge id returned to the requester.</summary>
    Code = 1,
}

/// <summary>The characters of a six-character one-time code.</summary>
public enum OneTimeCodeFormat
{
    /// <summary>Six digits 0-9: 10^6 values.</summary>
    Numeric = 0,

    /// <summary>Six characters from A-Z and 0-9: 36^6 values.</summary>
    Alphanumeric = 1,
}

/// <summary>
/// An email confirmation for the product to deliver to Address. Link mode
/// sets Token; Code mode sets Code and DisplayCode ("123 456"), which mail
/// templates show. None of them is stored; only keyed digests are.
/// </summary>
public sealed record EmailConfirmationMessage(
    AuthenticationSubject Subject,
    string Address,
    EmailConfirmationMode Mode,
    DateTimeOffset ExpiresAt
)
{
    /// <summary>Link mode: the token to put in the URL fragment of the confirmation link.</summary>
    public string? Token { get; init; }

    /// <summary>Code mode: the six characters without separator.</summary>
    public string? Code { get; init; }

    /// <summary>Code mode: the code as two groups of three separated by one ASCII space.</summary>
    public string? DisplayCode { get; init; }

    public override string ToString() => "[email confirmation message]";
}

/// <summary>
/// Product delivery of email confirmations. It runs inside the padded
/// request window, so it must only enqueue; an exception is swallowed and
/// counted, and the request answers as if the mail was sent.
/// </summary>
public interface IEmailConfirmationMailer
{
    Task SendAsync(
        EmailConfirmationMessage message,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// Product port of the email confirmation routes: which address the signed-in
/// subject is confirming, and the record of a confirmed one. The client never
/// names the address, so the routes reveal nothing about other addresses.
/// </summary>
public interface IEmailConfirmationTarget
{
    /// <summary>The subject's pending address, or null when there is none; the request route then answers as for a sent mail and mails nothing.</summary>
    Task<string?> PendingAddressAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    );

    /// <summary>Marks address verified for subject. It runs after the confirmation is spent, so make it idempotent and check that address is still the subject's pending one; an exception leaves the confirmation spent and reaches the host exception handler.</summary>
    Task ConfirmedAsync(
        AuthenticationSubject subject,
        string address,
        CancellationToken cancellationToken
    );
}
