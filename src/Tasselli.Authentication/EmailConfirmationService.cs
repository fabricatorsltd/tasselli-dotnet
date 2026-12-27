using System.Buffers.Text;
using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication;

/// <summary>Email confirmation settings: the mode, the code format, lifetimes, attempts per code and the mail limits.</summary>
public sealed class TasselliEmailConfirmationOptions
{
    /// <summary>The smallest CodeKey, in bytes.</summary>
    public const int MinimumCodeKeyBytes = 32;

    internal const string CodeKeyRequired =
        "Tasselli email confirmation in Code mode needs a CodeKey of at least 32 random bytes from the secret store.";

    /// <summary>Link (default) mails a single-use link; Code mails a six-character code that redeems only with the challenge id.</summary>
    public EmailConfirmationMode Mode { get; set; } =
        EmailConfirmationMode.Link;

    /// <summary>Code mode: Numeric (default, 10^6 values) or Alphanumeric (A-Z and 0-9, 36^6 values).</summary>
    public OneTimeCodeFormat CodeFormat { get; set; } =
        OneTimeCodeFormat.Numeric;

    /// <summary>Code lifetime, 2 to 30 minutes; 10 minutes by default.</summary>
    public TimeSpan CodeLifetime { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>Link lifetime, 5 minutes to 7 days; 1 day by default.</summary>
    public TimeSpan LinkLifetime { get; set; } = TimeSpan.FromDays(1);

    /// <summary>Code redemptions per challenge, 1 to 10; 5 by default. The call after the last one burns the challenge.</summary>
    public int MaxAttempts { get; set; } = 5;

    /// <summary>
    /// Key: the account the subject belongs to; 10 per hour and 30 per day by
    /// default, and empty disables it. A full key ends the request silently:
    /// no mail, same answer. At most 4 limits with distinct windows. It counts
    /// only requests for CurrentAddress.
    /// </summary>
    public ImmutableArray<AttemptLimit> AccountLimits { get; set; } =
    [new(TimeSpan.FromHours(1), 10), new(TimeSpan.FromDays(1), 30)];

    /// <summary>
    /// Key: the address, from any account; 5 per hour and 10 per day by
    /// default, and empty disables it. It bounds the codes, and so the
    /// guesses, any number of accounts can aim at one address. A full key
    /// ends the request silently. At most 4 limits with distinct windows. It
    /// counts only requests for CurrentAddress.
    /// </summary>
    public ImmutableArray<AttemptLimit> AddressLimits { get; set; } =
    [new(TimeSpan.FromHours(1), 5), new(TimeSpan.FromDays(1), 10)];

    /// <summary>
    /// As AccountLimits, for requests for NewAddress, which have a key of
    /// their own: the account that asks; 5 per hour and 10 per day by default.
    /// </summary>
    public ImmutableArray<AttemptLimit> NewAddressAccountLimits { get; set; } =
    [new(TimeSpan.FromHours(1), 5), new(TimeSpan.FromDays(1), 10)];

    /// <summary>
    /// As AddressLimits, for requests for NewAddress, which have a key of
    /// their own: the new address, from any account; 3 per hour and 5 per day
    /// by default.
    /// </summary>
    public ImmutableArray<AttemptLimit> NewAddressLimits { get; set; } =
    [new(TimeSpan.FromHours(1), 3), new(TimeSpan.FromDays(1), 5)];

    /// <summary>Every request takes at least this long, 0 to 2 seconds, so a sent, throttled or failed request answers alike.</summary>
    public TimeSpan MinimumDuration { get; set; } =
        TimeSpan.FromMilliseconds(400);

    /// <summary>
    /// Host secret of at least 32 bytes, from the secret store, never from
    /// configuration files in source control. Required in Code mode; Link mode
    /// ignores it. The stored code digest needs it, so a database reader
    /// cannot test codes offline, not even the requester, who holds the
    /// challenge id. Every replica must use the same key; changing it
    /// invalidates outstanding codes.
    /// </summary>
    public ImmutableArray<byte> CodeKey { get; set; } = [];

    public override string ToString() => "[email confirmation options]";

    internal bool IsValid() =>
        Enum.IsDefined(Mode)
        && Enum.IsDefined(CodeFormat)
        && CodeLifetime >= TimeSpan.FromMinutes(2)
        && CodeLifetime <= TimeSpan.FromMinutes(30)
        && LinkLifetime >= TimeSpan.FromMinutes(5)
        && LinkLifetime <= TimeSpan.FromDays(7)
        && MaxAttempts is >= 1 and <= 10
        && PasswordCredentialOptions.ValidOptionalLimits(AccountLimits)
        && PasswordCredentialOptions.ValidOptionalLimits(AddressLimits)
        && PasswordCredentialOptions.ValidOptionalLimits(
            NewAddressAccountLimits
        )
        && PasswordCredentialOptions.ValidOptionalLimits(NewAddressLimits)
        && MinimumDuration >= TimeSpan.Zero
        && MinimumDuration <= TimeSpan.FromSeconds(2)
        && !CodeKey.IsDefault
        && (CodeKey.IsEmpty || CodeKey.Length >= MinimumCodeKeyBytes)
        && HasCodeKey();

    // Code mode stores a digest only a holder of this key can recompute.
    internal bool HasCodeKey() =>
        Mode != EmailConfirmationMode.Code
        || !CodeKey.IsDefault && CodeKey.Length >= MinimumCodeKeyBytes;
}

/// <summary>
/// The answer to a confirmation request. Code mode carries ChallengeId,
/// which the product returns only to the client that asked, for example in
/// the response body or an HttpOnly cookie; Link mode carries none. The
/// answer has the same shape whether the mail was sent, throttled or failed.
/// </summary>
public sealed record EmailConfirmationChallenge(
    EmailConfirmationMode Mode,
    DateTimeOffset ExpiresAt
)
{
    /// <summary>Code mode: the opaque id the code redeems with, 66 characters.</summary>
    public string? ChallengeId { get; init; }

    public override string ToString() => "[email confirmation challenge]";
}

public enum EmailConfirmationStatus
{
    /// <summary>This call consumed the confirmation; Subject and Address are set.</summary>
    Confirmed,

    /// <summary>Malformed input, unknown, revoked or burned challenge, another subject, reason or purpose, or credentials changed since the request.</summary>
    Invalid,

    /// <summary>The challenge matched and the code did not; an attempt was spent.</summary>
    WrongCode,

    /// <summary>The challenge matched but it expired.</summary>
    Expired,

    /// <summary>The challenge matched but it was consumed before.</summary>
    AlreadyUsed,

    /// <summary>The challenge matched but its attempts were spent; this call deleted it.</summary>
    Exhausted,
}

/// <summary>Subject, Address and Reason are set only when Status is Confirmed.</summary>
public sealed record EmailConfirmationResult(EmailConfirmationStatus Status)
{
    public AuthenticationSubject? Subject { get; init; }

    /// <summary>The address the confirmation was mailed to, as the request gave it, trimmed.</summary>
    public string? Address { get; init; }

    /// <summary>The reason of the request that mailed the confirmation.</summary>
    public EmailConfirmationReason? Reason { get; init; }

    public override string ToString() => "[email confirmation " + Status + "]";
}

/// <summary>
/// Scoped. Proves that a subject controls an email address, by link or by a
/// six-character code shown as "123 456". The product supplies the subject
/// and the address and marks the address verified on Confirmed. A code is
/// never a bearer: it redeems only with the challenge id, for the same
/// subject and purpose, within CodeLifetime and MaxAttempts. Requests for a
/// new address have their own purposes, limits and audit events. Intents live
/// in one_time_intents and attempts in action_limits: no schema change.
/// </summary>
public sealed class EmailConfirmationService
{
    /// <summary>The one-time intent purpose of links that confirm the current address; RevokeForSubjectAsync with it also revokes the codes, but no confirmation of a new address.</summary>
    public const string Purpose = "tasselli.email-confirmation";

    /// <summary>The one-time intent purpose of codes that confirm the current address.</summary>
    public const string CodePurpose = Purpose + ".code";

    // Not below Purpose: a request revokes its purpose and the ones below it,
    // and each reason must leave the other's confirmation outstanding.
    /// <summary>The one-time intent purpose of links that confirm a new address; RevokeForSubjectAsync with it also revokes the codes.</summary>
    public const string NewAddressPurpose = "tasselli.email-change";

    /// <summary>The one-time intent purpose of codes that confirm a new address.</summary>
    public const string NewAddressCodePurpose = NewAddressPurpose + ".code";

    /// <summary>Audit event of a redeemed confirmation of the current address.</summary>
    public const string ConfirmedEvent = "Authentication.EmailConfirmed";

    /// <summary>Audit event of a code challenge for the current address burned after its attempts.</summary>
    public const string ExhaustedEvent =
        "Authentication.EmailConfirmationExhausted";

    /// <summary>Audit event of a redeemed confirmation of a new address.</summary>
    public const string NewAddressConfirmedEvent =
        "Authentication.EmailChangeConfirmed";

    /// <summary>Audit event of a code challenge for a new address burned after its attempts.</summary>
    public const string NewAddressExhaustedEvent =
        "Authentication.EmailChangeConfirmationExhausted";

    // The limit keys of requests for a new address; the subject erasure
    // recomputes their rows.
    internal const string NewAddressAccountKey = "email-change.account";
    internal const string NewAddressKey = "email-change.address";

    // Longer than the longest code lifetime, so no attempt leaves the
    // sliding window while its challenge can still redeem.
    internal static readonly TimeSpan AttemptWindow = TimeSpan.FromHours(1);

    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> DeliveryFailures =
        Telemetry.CreateCounter<long>(
            "tasselli.email_confirmation.delivery_failures",
            description: "Email confirmation requests whose confirmation could not be issued or handed to the mailer."
        );

    private static readonly Counter<long> Limited =
        Telemetry.CreateCounter<long>(
            "tasselli.email_confirmation.limited",
            description: "Email confirmation requests that ended silently on a full account or address key."
        );

    private static readonly Counter<long> Unaddressed =
        Telemetry.CreateCounter<long>(
            "tasselli.email_confirmation.unaddressed",
            description: "Email confirmation route requests whose subject had no usable pending address; nothing was mailed."
        );

    private static readonly Counter<long> Exhausted =
        Telemetry.CreateCounter<long>(
            "tasselli.email_confirmation.exhausted",
            description: "Code challenges deleted after their attempts were spent."
        );

    private static readonly Counter<long> RevocationFailures =
        Telemetry.CreateCounter<long>(
            "tasselli.email_confirmation.revocation_failures",
            description: "Revocations that failed after a confirmed new address: the outstanding confirmations of the current address, the sign-in links or the reset links."
        );

    private readonly IOneTimeIntentStore _store;
    private readonly OneTimeIntentService _intents;
    private readonly IAuthenticationAttemptLimiter _limiter;
    private readonly IEmailConfirmationMailer _mailer;
    private readonly TasselliEmailConfirmationOptions _options;
    private readonly TimeProvider _clock;
    private readonly IStrongAuthenticationStore? _audit;

    // The request route reports it beside the challenge id.
    internal OneTimeCodeFormat CodeFormat => _options.CodeFormat;

    /// <summary>audit receives the Confirmed and Exhausted events and gives the credential version a confirmation is bound to; null writes none and binds to none.</summary>
    public EmailConfirmationService(
        IOneTimeIntentStore store,
        IAuthenticationAttemptLimiter limiter,
        IEmailConfirmationMailer mailer,
        IOptions<TasselliEmailConfirmationOptions> options,
        TimeProvider clock,
        IStrongAuthenticationStore? audit = null
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _limiter = limiter ?? throw new ArgumentNullException(nameof(limiter));
        _mailer = mailer ?? throw new ArgumentNullException(nameof(mailer));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _options = options.Value.IsValid()
            ? options.Value
            : throw new OptionsValidationException(
                nameof(TasselliEmailConfirmationOptions),
                typeof(TasselliEmailConfirmationOptions),
                [
                    options.Value.HasCodeKey()
                        ? "Invalid Tasselli email confirmation configuration."
                        : TasselliEmailConfirmationOptions.CodeKeyRequired,
                ]
            );
        _intents = new OneTimeIntentService(store, clock);
        _audit = audit;
    }

    /// <summary>
    /// Mails a confirmation of address, the current one of the account, to
    /// subject, revoking the subject's outstanding ones for that reason in the
    /// same store transaction, so a resend invalidates the previous code or
    /// link and concurrent requests leave one outstanding. A full account or address key, or a failure to issue or
    /// mail, ends silently: the answer has the same shape (in Code mode a
    /// well-formed challenge id that redeems nothing) and every request takes
    /// at least MinimumDuration. With an account store the confirmation is
    /// bound to the subject's credential version, so a password write or a
    /// factor change before the redemption invalidates it. An address that is
    /// empty, longer than 256 characters or holds control characters throws
    /// Authentication.InvalidInput.
    /// </summary>
    public Task<EmailConfirmationChallenge> RequestAsync(
        AuthenticationSubject subject,
        string address,
        CancellationToken cancellationToken = default
    ) =>
        RequestAsync(
            subject,
            address,
            EmailConfirmationReason.CurrentAddress,
            cancellationToken
        );

    /// <summary>
    /// As RequestAsync(subject, address), for the reason given: NewAddress
    /// counts on NewAddressAccountLimits and NewAddressLimits and leaves an
    /// outstanding confirmation of the current address as it is.
    /// </summary>
    public async Task<EmailConfirmationChallenge> RequestAsync(
        AuthenticationSubject subject,
        string address,
        EmailConfirmationReason reason,
        CancellationToken cancellationToken = default
    )
    {
        RequireReason(reason);
        ArgumentNullException.ThrowIfNull(subject);
        AuthenticationRules.Text(subject.Authority, 128);
        AuthenticationRules.UserId(subject.UserId);
        string normalized = PasswordCredentialService.Login(address)
            ?? throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        return await RequestCoreAsync(
            subject,
            normalized,
            reason,
            cancellationToken
        );
    }

    /// <summary>
    /// Redeems a code with the challenge id of its request, for subject only.
    /// Statuses other than Invalid are reported only after the challenge id
    /// matched a challenge of subject. Each call after that spends one
    /// attempt; the call that finds them spent deletes the challenge and
    /// answers Exhausted. The right code answers Invalid when the subject's
    /// credentials changed since the request. Under concurrent redemption
    /// exactly one caller gets Confirmed. An exception from the audit store
    /// after Confirmed leaves the confirmation spent.
    /// </summary>
    public Task<EmailConfirmationResult> ConfirmCodeAsync(
        AuthenticationSubject subject,
        string challengeId,
        string code,
        CancellationToken cancellationToken = default
    ) =>
        ConfirmCodeAsync(
            subject,
            challengeId,
            code,
            EmailConfirmationReason.CurrentAddress,
            cancellationToken
        );

    /// <summary>
    /// As ConfirmCodeAsync(subject, challengeId, code), for a challenge
    /// requested with reason: one of the other reason answers Invalid and
    /// spends no attempt. A confirmed NewAddress also revokes the subject's
    /// outstanding confirmations of the current address, sign-in links and
    /// password reset links; a failure of a revocation is counted and the
    /// answer stays Confirmed.
    /// </summary>
    public Task<EmailConfirmationResult> ConfirmCodeAsync(
        AuthenticationSubject subject,
        string challengeId,
        string code,
        EmailConfirmationReason reason,
        CancellationToken cancellationToken = default
    )
    {
        RequireReason(reason);
        return ConfirmCodeCoreAsync(
            subject,
            challengeId,
            code,
            reason,
            cancellationToken
        );
    }

    /// <summary>
    /// Redeems a confirmation link token. The token carries the subject, so
    /// the link works from any device; it answers Invalid when the credentials
    /// of that subject changed since the request. Expired and AlreadyUsed are
    /// reported only after the token matched; a code challenge id and a link
    /// for a new address answer Invalid.
    /// </summary>
    public Task<EmailConfirmationResult> ConfirmLinkAsync(
        string token,
        CancellationToken cancellationToken = default
    ) => ConfirmLinkAsync(token, null, cancellationToken);

    /// <summary>
    /// As ConfirmLinkAsync(token), and with subject set the link redeems only
    /// for that subject, for example the signed-in session that opens it: a
    /// link of another subject answers Invalid, whether it is active, expired
    /// or spent, and an active one stays unspent. Use it when
    /// someone else could have requested a confirmation of the reader's
    /// address for their own account.
    /// </summary>
    public Task<EmailConfirmationResult> ConfirmLinkAsync(
        string token,
        AuthenticationSubject? subject,
        CancellationToken cancellationToken = default
    ) =>
        ConfirmLinkCoreAsync(
            token,
            subject,
            EmailConfirmationReason.CurrentAddress,
            cancellationToken
        );

    /// <summary>
    /// As ConfirmLinkAsync(token, subject), for a link requested with reason:
    /// one of the other reason answers Invalid and stays unspent. A confirmed
    /// NewAddress also revokes the subject's outstanding confirmations of the
    /// current address, sign-in links and password reset links; a failure of a
    /// revocation is counted and the answer stays Confirmed.
    /// </summary>
    public Task<EmailConfirmationResult> ConfirmLinkAsync(
        string token,
        AuthenticationSubject subject,
        EmailConfirmationReason reason,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        RequireReason(reason);
        return ConfirmLinkCoreAsync(token, subject, reason, cancellationToken);
    }

    /// <summary>Revokes the subject's outstanding confirmations, links and codes for both reasons, for example when the address changes. Returns how many.</summary>
    public async Task<int> RevokeAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken = default
    ) =>
        await RevokeAsync(
            subject,
            EmailConfirmationReason.CurrentAddress,
            cancellationToken
        )
        + await RevokeAsync(
            subject,
            EmailConfirmationReason.NewAddress,
            cancellationToken
        );

    /// <summary>Revokes the subject's outstanding confirmations for one reason, links and codes, for example NewAddress when a person gives up a change. Returns how many.</summary>
    public Task<int> RevokeAsync(
        AuthenticationSubject subject,
        EmailConfirmationReason reason,
        CancellationToken cancellationToken = default
    )
    {
        RequireReason(reason);
        return _intents.RevokeForSubjectAsync(
            subject,
            LinkPurpose(reason),
            cancellationToken
        );
    }

    // Without expected, a challenge of either reason redeems and the result
    // names the one it had: the code route, whose client never names it.
    internal async Task<EmailConfirmationResult> ConfirmCodeCoreAsync(
        AuthenticationSubject subject,
        string challengeId,
        string code,
        EmailConfirmationReason? expected,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        var invalid = new EmailConfirmationResult(
            EmailConfirmationStatus.Invalid
        );
        if (
            !OneTimeIntentService.TryParse(
                challengeId,
                out Guid id,
                out string secret
            ) || !OneTimeCodes.TryNormalize(code, out string normalized)
        )
        {
            return invalid;
        }
        return await RedeemCodeAsync(
            subject,
            id,
            secret,
            normalized,
            expected,
            cancellationToken
        );
    }

    // Without expected, as ConfirmCodeCoreAsync.
    internal async Task<EmailConfirmationResult> ConfirmLinkCoreAsync(
        string token,
        AuthenticationSubject? subject,
        EmailConfirmationReason? expected,
        CancellationToken cancellationToken
    )
    {
        // The subject is checked before the state, so a link of another
        // subject answers Invalid whether it is active, expired or spent.
        OneTimeIntentRedemption pending = await _intents.FindRedeemableAsync(
            token,
            purpose => Accepts(LinkReason(purpose), expected),
            subject,
            cancellationToken
        );
        if (pending.Intent is not { } found)
        {
            return new(Map(pending.Status));
        }
        OneTimeIntentRedemption redemption = await _intents.ConsumeAsync(
            found,
            CredentialVersionAsync,
            cancellationToken
        );
        if (redemption.Status != OneTimeIntentStatus.Redeemed)
        {
            return new(Map(redemption.Status));
        }
        return await ConfirmedAsync(
            found,
            LinkReason(found.Purpose),
            _clock.GetUtcNow(),
            cancellationToken
        );
    }

    // The request route: the product's pending address, or none. Without a
    // usable address nothing is issued or mailed, and the answer and its
    // duration are those of any request.
    internal async Task<EmailConfirmationChallenge> RequestPendingAsync(
        AuthenticationSubject subject,
        PendingEmailAddress? pending,
        CancellationToken cancellationToken
    )
    {
        EmailConfirmationReason reason = pending?.Reason
            ?? EmailConfirmationReason.CurrentAddress;
        RequireReason(reason);
        ArgumentNullException.ThrowIfNull(subject);
        AuthenticationRules.Text(subject.Authority, 128);
        AuthenticationRules.UserId(subject.UserId);
        return await RequestCoreAsync(
            subject,
            PasswordCredentialService.Login(pending?.Address),
            reason,
            cancellationToken
        );
    }

    // The address key of the mail limits; the subject erasure recomputes it
    // from the addresses it is given.
    internal static string AddressPartition(string address) =>
        AuthenticationRules.Hash(address.ToUpperInvariant());

    private async Task<EmailConfirmationChallenge> RequestCoreAsync(
        AuthenticationSubject subject,
        string? normalized,
        EmailConfirmationReason reason,
        CancellationToken cancellationToken
    )
    {
        long started = _clock.GetTimestamp();
        DateTimeOffset now = _clock.GetUtcNow();
        EmailConfirmationMode mode = _options.Mode;
        EmailConfirmationChallenge answer =
            mode == EmailConfirmationMode.Code
                ? new(mode, now + _options.CodeLifetime)
                {
                    ChallengeId = Challenge(Guid.NewGuid(), Secret()),
                }
                : new(mode, now + _options.LinkLifetime);
        try
        {
            if (normalized is null)
            {
                Unaddressed.Add(1);
            }
            else if (
                await AdmittedAsync(
                    subject,
                    normalized,
                    reason,
                    now,
                    cancellationToken
                )
            )
            {
                long version = await CredentialVersionAsync(
                    subject,
                    cancellationToken
                );
                EmailConfirmationMessage message;
                if (mode == EmailConfirmationMode.Code)
                {
                    (answer, message) = await IssueCodeAsync(
                        subject,
                        version,
                        normalized,
                        reason,
                        now,
                        cancellationToken
                    );
                }
                else
                {
                    IssuedOneTimeIntent issued = await _intents.IssueAsync(
                        LinkPurpose(reason),
                        subject,
                        version,
                        _options.LinkLifetime,
                        normalized,
                        LinkPurpose(reason),
                        cancellationToken
                    );
                    answer = new(mode, issued.ExpiresAt);
                    message = new(subject, normalized, mode, issued.ExpiresAt)
                    {
                        Token = issued.Token,
                        Reason = reason,
                    };
                }
                await _mailer.SendAsync(message, cancellationToken);
            }
            else
            {
                Limited.Add(1);
            }
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            DeliveryFailures.Add(1);
        }
        TimeSpan elapsed = _clock.GetElapsedTime(started);
        if (elapsed < _options.MinimumDuration)
        {
            await ResponsePadding.UntilAsync(
                _clock,
                started,
                _options.MinimumDuration,
                cancellationToken
            );
        }
        return answer;
    }

    private async Task<EmailConfirmationResult> RedeemCodeAsync(
        AuthenticationSubject subject,
        Guid id,
        string secret,
        string normalized,
        EmailConfirmationReason? expected,
        CancellationToken cancellationToken
    )
    {
        var invalid = new EmailConfirmationResult(
            EmailConfirmationStatus.Invalid
        );
        OneTimeIntent? intent = await _store.FindAsync(id, cancellationToken);
        if (
            intent is null
            || !Accepts(CodeReason(intent.Purpose), expected)
            || intent.TokenHash.Length != 64
            || !Equal(intent.TokenHash[..32], ChallengeDigest(secret))
            || intent.Subject != subject
        )
        {
            return invalid;
        }
        DateTimeOffset now = _clock.GetUtcNow();
        if (intent.ConsumedAt is not null)
        {
            return new(EmailConfirmationStatus.AlreadyUsed);
        }
        if (intent.ExpiresAt <= now)
        {
            return new(EmailConfirmationStatus.Expired);
        }
        Result attempt = await _limiter.TryAcquireAsync(
            [
                new(
                    "email-confirmation.attempt",
                    id.ToString("N"),
                    AttemptWindow,
                    _options.MaxAttempts
                ),
            ],
            now,
            cancellationToken
        );
        if (attempt.IsFailure)
        {
            if (await _store.TryRevokeAsync(id, cancellationToken))
            {
                Exhausted.Add(1);
                await AuditAsync(
                    subject,
                    CodeReason(intent.Purpose)
                    == EmailConfirmationReason.NewAddress
                        ? NewAddressExhaustedEvent
                        : ExhaustedEvent,
                    now,
                    cancellationToken
                );
            }
            return new(EmailConfirmationStatus.Exhausted);
        }
        string hash =
            intent.TokenHash[..32]
            + Verifier(intent.Purpose, secret, normalized);
        if (!Equal(intent.TokenHash, hash))
        {
            return new(EmailConfirmationStatus.WrongCode);
        }
        if (
            await _store.TryConsumeAsync(
                id,
                hash,
                intent.Purpose,
                await CredentialVersionAsync(subject, cancellationToken),
                now,
                cancellationToken
            )
        )
        {
            return await ConfirmedAsync(
                intent,
                CodeReason(intent.Purpose),
                now,
                cancellationToken
            );
        }
        OneTimeIntent? current = await _store.FindAsync(id, cancellationToken);
        return new(
            current is null ? EmailConfirmationStatus.Invalid
            : current.ConsumedAt is not null
                ? EmailConfirmationStatus.AlreadyUsed
            : current.ExpiresAt <= now ? EmailConfirmationStatus.Expired
            : EmailConfirmationStatus.Invalid
        );
    }

    // After the confirmation is spent. The links mailed so far went to the
    // address the person leaves. Never every purpose: the others belong to the
    // product. The product moves the address after this answer and revokes
    // again then, so no failure here changes the answer.
    private async Task<EmailConfirmationResult> ConfirmedAsync(
        OneTimeIntent intent,
        EmailConfirmationReason? reason,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        bool moved = reason == EmailConfirmationReason.NewAddress;
        await AuditAsync(
            intent.Subject,
            moved ? NewAddressConfirmedEvent : ConfirmedEvent,
            now,
            cancellationToken
        );
        if (moved)
        {
            foreach (
                string purpose in (string[])
                    [
                        Purpose,
                        EmailLinkLoginService.Purpose,
                        PasswordResetService.Purpose,
                    ]
            )
            {
                try
                {
                    await _intents.RevokeForSubjectAsync(
                        intent.Subject,
                        purpose,
                        cancellationToken
                    );
                }
                catch (Exception)
                {
                    RevocationFailures.Add(1);
                }
            }
        }
        return new(EmailConfirmationStatus.Confirmed)
        {
            Subject = intent.Subject,
            Address = intent.Login,
            Reason = reason,
        };
    }

    private async Task<bool> AdmittedAsync(
        AuthenticationSubject subject,
        string address,
        EmailConfirmationReason reason,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        string account = AuthenticationRules.SubjectKey(subject);
        string partition = AddressPartition(address);
        bool moves = reason == EmailConfirmationReason.NewAddress;
        ActionLimitKey[] keys =
        [
            .. (
                moves
                    ? _options.NewAddressAccountLimits
                    : _options.AccountLimits
            ).Select(limit =>
                PasswordCredentialService.Key(
                    moves ? NewAddressAccountKey : "email-confirmation.account",
                    account,
                    limit
                )
            ),
            .. (
                moves ? _options.NewAddressLimits : _options.AddressLimits
            ).Select(limit =>
                PasswordCredentialService.Key(
                    moves ? NewAddressKey : "email-confirmation.address",
                    partition,
                    limit
                )
            ),
        ];
        return keys.Length == 0
            || (
                await _limiter.TryAcquireAsync(keys, now, cancellationToken)
            ).IsSuccess;
    }

    private async Task<(
        EmailConfirmationChallenge,
        EmailConfirmationMessage
    )> IssueCodeAsync(
        AuthenticationSubject subject,
        long version,
        string address,
        EmailConfirmationReason reason,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        var id = Guid.NewGuid();
        string family = LinkPurpose(reason);
        string purpose = family + ".code";
        string secret = Secret();
        string code = OneTimeCodes.Generate(_options.CodeFormat);
        DateTimeOffset expires = now + _options.CodeLifetime;
        await _store.ReplaceForSubjectAsync(
            new(
                id,
                purpose,
                subject,
                version,
                ChallengeDigest(secret) + Verifier(purpose, secret, code),
                now,
                expires
            )
            {
                Login = address,
            },
            family,
            cancellationToken
        );
        return (
            new(EmailConfirmationMode.Code, expires)
            {
                ChallengeId = Challenge(id, secret),
            },
            new(subject, address, EmailConfirmationMode.Code, expires)
            {
                Code = code,
                DisplayCode = OneTimeCodes.Display(code),
                Reason = reason,
            }
        );
    }

    // 0 without an account store, and for a subject without an account row.
    private async ValueTask<long> CredentialVersionAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    ) =>
        _audit is null
            ? 0
            : (
                await _audit.ReadAsync(subject, cancellationToken)
            )?.CredentialVersion
                ?? 0;

    private Task AuditAsync(
        AuthenticationSubject subject,
        string eventCode,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        _audit?.RecordSubjectEventAsync(
            subject.Authority,
            subject,
            eventCode,
            now,
            cancellationToken
        ) ?? Task.CompletedTask;

    private static void RequireReason(EmailConfirmationReason reason)
    {
        if (!Enum.IsDefined(reason))
        {
            throw new ArgumentOutOfRangeException(nameof(reason));
        }
    }

    private static string LinkPurpose(EmailConfirmationReason reason) =>
        reason == EmailConfirmationReason.NewAddress
            ? NewAddressPurpose
            : Purpose;

    // The reason of a stored link purpose; null is no confirmation link.
    private static EmailConfirmationReason? LinkReason(string purpose) =>
        purpose switch
        {
            Purpose => EmailConfirmationReason.CurrentAddress,
            NewAddressPurpose => EmailConfirmationReason.NewAddress,
            _ => null,
        };

    private static EmailConfirmationReason? CodeReason(string purpose) =>
        purpose switch
        {
            CodePurpose => EmailConfirmationReason.CurrentAddress,
            NewAddressCodePurpose => EmailConfirmationReason.NewAddress,
            _ => null,
        };

    private static bool Accepts(
        EmailConfirmationReason? found,
        EmailConfirmationReason? expected
    ) => found is not null && (expected is null || found == expected);

    private static string Secret() => AuthenticationRules.Token();

    private static string Challenge(Guid id, string secret) =>
        Base64Url.EncodeToString(id.ToByteArray()) + "." + secret;

    // 128 bits: proves the caller holds the challenge id before an attempt
    // is spent.
    private static string ChallengeDigest(string secret) =>
        AuthenticationRules.Hash("one-time-code-challenge:" + secret)[..32];

    // 128 bits of HMAC-SHA256 keyed by the 256-bit challenge secret, which is
    // never stored, mixed with CodeKey (required in Code mode; a Link mode
    // service can still redeem codes issued earlier, with the key it has).
    private string Verifier(string purpose, string secret, string code)
    {
        byte[] key = Base64Url.DecodeFromChars(secret);
        try
        {
            if (!_options.CodeKey.IsEmpty)
            {
                byte[] mixed = HMACSHA256.HashData(
                    _options.CodeKey.AsSpan(),
                    key
                );
                CryptographicOperations.ZeroMemory(key);
                key = mixed;
            }
            return Convert.ToHexStringLower(
                HMACSHA256.HashData(
                    key,
                    Encoding.UTF8.GetBytes(purpose + "\n" + code)
                )
            )[..32];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static bool Equal(string left, string right) =>
        CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(left),
            Encoding.ASCII.GetBytes(right)
        );

    private static EmailConfirmationStatus Map(OneTimeIntentStatus status) =>
        status switch
        {
            OneTimeIntentStatus.Expired => EmailConfirmationStatus.Expired,
            OneTimeIntentStatus.AlreadyUsed =>
                EmailConfirmationStatus.AlreadyUsed,
            _ => EmailConfirmationStatus.Invalid,
        };
}

public static class EmailConfirmationRegistration
{
    /// <summary>
    /// Registers EmailConfirmationService and its options. The host also
    /// registers an IOneTimeIntentStore (AddTasselliOneTimeIntentStore), an
    /// IAuthenticationAttemptLimiter (AddTasselliPasswordStore with
    /// AddTasselliActionLimiter) and an IEmailConfirmationMailer; start fails
    /// without them. An IStrongAuthenticationStore, when registered, receives
    /// the audit events and binds each confirmation to the credential version
    /// of its subject.
    /// </summary>
    public static IServiceCollection AddTasselliEmailConfirmation(
        this IServiceCollection services,
        Action<TasselliEmailConfirmationOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<TasselliEmailConfirmationOptions>()
            .Configure(configure ?? (_ => { }))
            .Validate(
                options => options.HasCodeKey(),
                TasselliEmailConfirmationOptions.CodeKeyRequired
            )
            .Validate(
                options => !options.HasCodeKey() || options.IsValid(),
                "Invalid Tasselli email confirmation configuration."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(IOneTimeIntentStore))
                    && registered.IsService(
                        typeof(IAuthenticationAttemptLimiter)
                    )
                    && registered.IsService(typeof(IEmailConfirmationMailer)),
                "Tasselli email confirmation needs an IOneTimeIntentStore, an IAuthenticationAttemptLimiter and an IEmailConfirmationMailer, for example AddTasselliOneTimeIntentStore and AddTasselliPasswordStore."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddScoped(provider => new EmailConfirmationService(
            provider.GetRequiredService<IOneTimeIntentStore>(),
            provider.GetRequiredService<IAuthenticationAttemptLimiter>(),
            provider.GetRequiredService<IEmailConfirmationMailer>(),
            provider.GetRequiredService<
                IOptions<TasselliEmailConfirmationOptions>
            >(),
            provider.GetRequiredService<TimeProvider>(),
            provider.GetService<IStrongAuthenticationStore>()
        ));
        return services;
    }
}
