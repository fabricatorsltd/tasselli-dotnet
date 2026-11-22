using System.Diagnostics.Metrics;
using Fabricators.Application.Security.ActionLimits;
using Fabricators.Application.Security.Passwords;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Kernel.Common;
using Microsoft.Extensions.Options;

namespace Fabricators.Authentication;

public enum PasswordResetStatus
{
    Completed,
    Invalid,
    Expired,
    AlreadyUsed,
    CredentialChanged,
    PolicyRejected,
}

/// <summary>
/// Emailed password reset over one-time intents. A request answers the same,
/// and takes at least ResetMinimumDuration, whether or not the login exists;
/// only the network limit is reported. A link is single use, bound to the
/// credential version at issue, and stored as a digest.
/// </summary>
public sealed class PasswordResetService
{
    /// <summary>The one-time intent purpose of reset links.</summary>
    internal const string Purpose = "foundation.password-reset";

    private const string ActorKey = "foundation.password-reset";

    // The Authentication package has no logging dependency; operators read
    // these through the "Fabricators.Authentication" meter.
    private static readonly Meter Telemetry = new("Fabricators.Authentication");

    private static readonly Counter<long> DeliveryFailures =
        Telemetry.CreateCounter<long>(
            "fabricators.password_reset.delivery_failures",
            description: "Reset requests whose link could not be issued or handed to the mailer."
        );

    private static readonly Histogram<double> Overruns =
        Telemetry.CreateHistogram<double>(
            "fabricators.password_reset.overruns",
            "ms",
            "Reset requests that took longer than ResetMinimumDuration, by duration."
        );

    private readonly PasswordVerifier _verifier;
    private readonly IPasswordCredentialStore _passwords;
    private readonly IAuthenticationAttemptLimiter _limiter;
    private readonly IAuthenticationAccountResolver _resolver;
    private readonly IStrongAuthenticationStore _accounts;
    private readonly OneTimeIntentService _intents;
    private readonly IPasswordResetMailer _mailer;
    private readonly ISessionPrincipalSource _principals;
    private readonly string _applicationId;
    private readonly string _authority;
    private readonly PasswordCredentialOptions _options;
    private readonly TimeProvider _clock;

    internal PasswordResetService(
        PasswordVerifier verifier,
        IPasswordCredentialStore passwords,
        IAuthenticationAttemptLimiter limiter,
        IAuthenticationAccountResolver resolver,
        IStrongAuthenticationStore accounts,
        OneTimeIntentService intents,
        IPasswordResetMailer mailer,
        ISessionPrincipalSource principals,
        IOptions<InteractiveSessionOptions> sessions,
        IOptions<StrongAuthenticationOptions> strong,
        PasswordCredentialOptions options,
        TimeProvider clock
    )
    {
        _verifier = verifier;
        _passwords = passwords;
        _limiter = limiter;
        _resolver = resolver;
        _accounts = accounts;
        _intents = intents;
        _mailer = mailer;
        _principals = principals;
        _applicationId = sessions.Value.ApplicationId;
        _authority = strong.Value.Authority;
        _options = options.IsValid()
            ? options
            : throw new OptionsValidationException(
                nameof(PasswordCredentialOptions),
                typeof(PasswordCredentialOptions),
                ["Invalid password configuration."]
            );
        _clock = clock;
    }

    /// <summary>
    /// Sends a reset link when the login resolves, through IPasswordResetMailer.
    /// Unknown, ineligible and throttled logins and delivery failures end
    /// silently and take as long. A full network limit throws
    /// Authentication.AttemptsExceeded with RetryAfterSeconds.
    /// </summary>
    public async Task RequestAsync(
        string login,
        string? networkPartition,
        CancellationToken cancellationToken = default
    )
    {
        long started = _clock.GetTimestamp();
        string? normalized = PasswordCredentialService.Login(login);
        if (normalized is not null)
        {
            DateTimeOffset now = _clock.GetUtcNow();
            string? network = PasswordCredentialService.Network(
                networkPartition
            );
            if (network is not null)
            {
                Result networkAdmitted = await _limiter.TryAcquireAsync(
                    [
                        PasswordCredentialService.Key(
                            "password.reset.network",
                            AuthenticationRules.Hash(network),
                            _options.ResetNetworkLimit
                        ),
                    ],
                    now,
                    cancellationToken
                );
                if (networkAdmitted.IsFailure)
                {
                    throw new StrongAuthenticationException(
                        "Authentication.AttemptsExceeded"
                    )
                    {
                        RetryAfterSeconds =
                            PasswordCredentialService.RetryAfter(
                                networkAdmitted.Error
                            ),
                    };
                }
            }
            string partition = AuthenticationRules.Hash(
                normalized.ToUpperInvariant()
            );
            List<ActionLimitKey> keys =
            [
                .. _options.ResetLoginLimits.Select(limit =>
                    PasswordCredentialService.Key(
                        "password.reset.login",
                        partition,
                        limit
                    )
                ),
            ];
            if (network is not null)
            {
                keys.Add(
                    PasswordCredentialService.Key(
                        "password.reset.pair",
                        AuthenticationRules.Hash(partition + "\0" + network),
                        _options.ResetPairLimit
                    )
                );
            }
            Result admitted = await _limiter.TryAcquireAsync(
                keys,
                now,
                cancellationToken
            );
            if (admitted.IsSuccess)
            {
                await DeliverAsync(normalized, cancellationToken);
            }
        }
        TimeSpan elapsed = _clock.GetElapsedTime(started);
        if (elapsed < _options.ResetMinimumDuration)
        {
            await Task.Delay(
                _options.ResetMinimumDuration - elapsed,
                _clock,
                cancellationToken
            );
        }
        else if (_options.ResetMinimumDuration > TimeSpan.Zero)
        {
            Overruns.Record(elapsed.TotalMilliseconds);
        }
    }

    /// <summary>
    /// Sets the new password from a reset link under the account lock, as a
    /// Reset write bound to the link's credential version, with
    /// ResetSessionEffect. The length policy is checked before the link is
    /// spent; eligibility is checked again after.
    /// </summary>
    public async Task<PasswordResetStatus> CompleteAsync(
        string token,
        string newPassword,
        CancellationToken cancellationToken = default
    )
    {
        if (
            newPassword is null
            || newPassword.Length < _options.MinimumLength
            || newPassword.Length > _options.MaximumLength
        )
        {
            return PasswordResetStatus.PolicyRejected;
        }
        OneTimeIntentRedemption redemption = await _intents.ConsumeAsync(
            token,
            Purpose,
            CredentialVersionAsync,
            cancellationToken
        );
        if (
            redemption.Status != OneTimeIntentStatus.Redeemed
            || redemption.Intent is not { } intent
        )
        {
            return redemption.Status switch
            {
                OneTimeIntentStatus.Expired => PasswordResetStatus.Expired,
                OneTimeIntentStatus.AlreadyUsed =>
                    PasswordResetStatus.AlreadyUsed,
                OneTimeIntentStatus.CredentialChanged =>
                    PasswordResetStatus.CredentialChanged,
                _ => PasswordResetStatus.Invalid,
            };
        }
        if (
            intent.Subject.Authority != _authority
            || await _principals.ResolveAsync(
                intent.Subject,
                _applicationId,
                cancellationToken
            )
                is null
        )
        {
            return PasswordResetStatus.Invalid;
        }
        // Hashed only after a valid link was spent, so an anonymous caller
        // cannot reach the hash cost with made-up tokens.
        string hash = await _verifier.HashAsync(newPassword, cancellationToken)
            ?? throw new StrongAuthenticationException(
                "Authentication.AttemptsExceeded"
            )
            {
                RetryAfterSeconds = 1,
            };
        PasswordWriteStatus status = await _passwords.WriteAsync(
            new(
                intent.Subject,
                PasswordWriteKind.Reset,
                hash,
                _clock.GetUtcNow()
            )
            {
                ExpectedCredentialVersion = intent.CredentialVersion,
                SessionEffect = _options.ResetSessionEffect,
                ActorKey = ActorKey,
            },
            cancellationToken
        );
        if (status != PasswordWriteStatus.Written)
        {
            return PasswordResetStatus.CredentialChanged;
        }
        await _intents.FinishAsync(intent.Id, cancellationToken);
        return PasswordResetStatus.Completed;
    }

    // Every failure after the limits is swallowed: an exception only on the
    // known-login path would tell the caller the login exists.
    private async Task DeliverAsync(
        string login,
        CancellationToken cancellationToken
    )
    {
        try
        {
            AuthenticationSubject? subject = await _resolver.FindByLoginAsync(
                login,
                cancellationToken
            );
            if (subject is null || subject.Authority != _authority)
            {
                return;
            }
            long version = await CredentialVersionAsync(
                subject,
                cancellationToken
            );
            IssuedOneTimeIntent issued = await _intents.IssueAsync(
                Purpose,
                subject,
                version,
                _options.ResetLifetime,
                cancellationToken
            );
            await _mailer.SendAsync(
                new(subject, issued.Token, issued.ExpiresAt),
                cancellationToken
            );
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            DeliveryFailures.Add(1);
        }
    }

    private async ValueTask<long> CredentialVersionAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    ) =>
        (
            await _accounts.ReadAsync(subject, cancellationToken)
            ?? AuthenticationRules.Empty(subject)
        ).CredentialVersion;
}
