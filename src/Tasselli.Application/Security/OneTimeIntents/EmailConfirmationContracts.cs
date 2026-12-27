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

/// <summary>Which address of the account a confirmation is for. Each reason has its own limits, and a confirmation of one never redeems as the other.</summary>
public enum EmailConfirmationReason
{
    /// <summary>The address the account already has.</summary>
    CurrentAddress = 0,

    /// <summary>An address the account asks to move to.</summary>
    NewAddress = 1,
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
    /// <summary>Why the address is confirmed, so the mail can say whether the account moves to it; CurrentAddress unless the request named another reason.</summary>
    public EmailConfirmationReason Reason { get; init; }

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

/// <summary>The address a subject is confirming and why.</summary>
public sealed record PendingEmailAddress(
    string Address,
    EmailConfirmationReason Reason
)
{
    public override string ToString() => "[pending email address]";
}

/// <summary>
/// Product port of the email confirmation routes: which address the signed-in
/// subject is confirming, and the record of a confirmed one. The client never
/// names the address, so the routes reveal nothing about other addresses.
/// </summary>
public interface IEmailConfirmationTarget
{
    /// <summary>True when this target handles NewAddress in PendingAsync and in ConfirmedAsync with a reason. While it is false, the default, the routes answer a confirmation of a new address as an invalid one and leave it unspent.</summary>
    bool SupportsNewAddress => false;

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

    /// <summary>The address the subject is confirming and why, or null when there is none. The routes call this member; the default answers PendingAddressAsync as CurrentAddress. Naming NewAddress while SupportsNewAddress is false makes the request route throw InvalidOperationException and mail nothing.</summary>
    async Task<PendingEmailAddress?> PendingAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    ) =>
        await PendingAddressAsync(subject, cancellationToken) is { } address
            ? new(address, EmailConfirmationReason.CurrentAddress)
            : null;

    /// <summary>As ConfirmedAsync without a reason, which the default calls for CurrentAddress; for NewAddress the default throws NotSupportedException. The routes call this member. For NewAddress, move the account to address only while it is still the one the subject asked for.</summary>
    Task ConfirmedAsync(
        AuthenticationSubject subject,
        string address,
        EmailConfirmationReason reason,
        CancellationToken cancellationToken
    ) =>
        reason == EmailConfirmationReason.CurrentAddress
            ? ConfirmedAsync(subject, address, cancellationToken)
            : throw new NotSupportedException(
                "The target must implement the confirmation of a new address."
            );
}
