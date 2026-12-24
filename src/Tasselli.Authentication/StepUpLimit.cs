using System.Diagnostics.Metrics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication;

// The attempts of the TOTP codes given at step-up, over every challenge: a
// session's and, wider, its subject's. The names are not those of the
// sign-in, so a session never spends the attempts its owner signs in with.
internal sealed class StepUpLimit(
    IAuthenticationAttemptLimiter limiter,
    TasselliIdentityOptions limits,
    DeviceKeySignalState state,
    ISecuritySignalWriter? signals
)
{
    internal const string SessionKey = "mfa.step-up.session";
    internal const string SubjectKey = "mfa.step-up.subject";
    internal const string Rule = "tasselli.step-up.limit";

    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> ReleaseFailures =
        Telemetry.CreateCounter<long>(
            "tasselli.step_up.release_failures",
            description: "Correct step-up codes whose session and subject attempts could not be given back."
        );

    // Null without a limiter, where step-up codes have only the attempts of
    // their challenge.
    internal static StepUpLimit? From(IServiceProvider services) =>
        services.GetService<IAuthenticationAttemptLimiter>() is { } limiter
            ? new(
                limiter,
                services
                    .GetRequiredService<IOptions<TasselliIdentityOptions>>()
                    .Value,
                services.GetService<DeviceKeySignalState>() ?? new(),
                services.GetService<ISecuritySignalWriter>()
            )
            : null;

    // Both budgets in one step, so concurrent requests admit exactly the
    // limit. Returns the keys to give back when the code is right.
    internal async Task<ActionLimitKey[]> AcquireAsync(
        AuthenticationActor actor,
        AuthenticationSubject subject,
        DateTimeOffset now,
        CancellationToken token
    )
    {
        string subjectKey = AuthenticationRules.SubjectKey(subject);
        ActionLimitKey[] keys =
        [
            PasswordCredentialService.Key(
                SessionKey,
                AuthenticationRules.Hash(
                    subjectKey
                        + "\0"
                        + (
                            actor.SessionId?.ToString("N")
                            ?? actor.SessionBinding
                        )
                ),
                limits.SecondFactorPairLimit
            ),
            .. limits.SecondFactorSubjectLimits.Select(limit =>
                PasswordCredentialService.Key(SubjectKey, subjectKey, limit)
            ),
        ];
        Result admitted = await limiter.TryAcquireAsync(keys, now, token);
        if (admitted.IsSuccess)
        {
            return keys;
        }
        Exhausted(subjectKey, now);
        throw new StrongAuthenticationException(
            "Authentication.AttemptsExceeded"
        )
        {
            RetryAfterSeconds = PasswordCredentialService.RetryAfter(
                admitted.Error
            ),
        };
    }

    // Best effort and not cancellable: a right code keeps its outcome, and a
    // failed release only leaves the attempt counted.
    internal async Task ReleaseAsync(
        ActionLimitKey[] keys,
        DateTimeOffset acquiredAt
    )
    {
        try
        {
            await limiter.ReleaseAsync(
                keys,
                acquiredAt,
                CancellationToken.None
            );
        }
        catch (Exception)
        {
            ReleaseFailures.Add(1);
        }
    }

    // One signal per subject and clock hour, best effort: a broken writer
    // never changes the answer.
    private void Exhausted(string subjectKey, DateTimeOffset now)
    {
        if (signals is null || !state.TryClaim(subjectKey, Rule, now))
        {
            return;
        }
        try
        {
            signals.TryWrite(
                new SecuritySignal(
                    Guid.NewGuid(),
                    Rule,
                    SecuritySeverity.Medium,
                    now
                )
                {
                    SubjectKey = subjectKey,
                    Detail =
                        "The step-up codes of a signed-in session reached their limit.",
                }
            );
        }
#pragma warning disable CA1031 // A broken writer never changes the answer; the writer counts what it refuses.
        catch (Exception)
#pragma warning restore CA1031
        { }
    }
}

/// <summary>Logs once per container, since options can be validated again.</summary>
internal sealed partial class StepUpLimitNotice
{
    private int _reported;

    /// <summary>Always true: a host without a limiter is told, not refused.</summary>
    internal static bool Report(
        StrongAuthenticationOptions options,
        IServiceProvider provider
    )
    {
        if (
            (options.Methods & StrongAuthenticationMethods.Totp) != 0
            && provider.GetService<IServiceProviderIsService>()
                is { } registered
            && !registered.IsService(typeof(IAuthenticationAttemptLimiter))
            && provider.GetService<ILoggerFactory>() is { } loggers
        )
        {
            provider.GetRequiredService<StepUpLimitNotice>().Log(loggers);
        }
        return true;
    }

    private void Log(ILoggerFactory loggers)
    {
        if (Interlocked.Exchange(ref _reported, 1) == 0)
        {
            Unlimited(loggers.CreateLogger("Tasselli.Authentication.StepUp"));
        }
    }

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "No IAuthenticationAttemptLimiter is registered, so the TOTP codes of a step-up are limited per challenge only, and a session can begin any number of challenges. Register one, for example with AddTasselliPasswordStore, or limit the requests to the step-up endpoints."
    )]
    private static partial void Unlimited(ILogger logger);
}
