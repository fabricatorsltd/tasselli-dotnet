namespace Fabricators.Application.Security.StrongAuthentication;

public interface IStrongAuthenticationAuthority
{
    Task<AuthenticationActor> GetActorAsync(
        CancellationToken cancellationToken
    );

    Task<AuthenticationPolicy> AuthorizeAsync(
        AuthenticationActor actor,
        AuthenticationSubject? subject,
        AuthenticationOperation operation,
        CancellationToken cancellationToken
    );
}

public interface IStrongAuthenticationStore
{
    Task<AuthenticationAccount?> ReadAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    );

    Task<AuthenticationAccount?> FindByPasskeyAsync(
        string authority,
        string credentialId,
        CancellationToken cancellationToken
    );

    Task CreateChallengeAsync(
        AuthenticationChallenge challenge,
        CancellationToken cancellationToken
    );

    Task<AuthenticationChallenge?> ReadChallengeAsync(
        string challengeId,
        CancellationToken cancellationToken
    );

    Task<AuthenticationChallenge?> TryReserveAttemptAsync(
        AuthenticationChallenge challenge,
        DateTimeOffset now,
        int maximumAttempts,
        CancellationToken cancellationToken
    );

    // Account CAS, challenge consumption, unique credential ownership and audit
    // are one transaction. False is a stale/concurrent decision, not success.
    Task<bool> TryCommitAsync(
        AuthenticationCommit commit,
        CancellationToken cancellationToken
    );

    Task RegisterFailureAsync(
        AuthenticationChallenge challenge,
        DateTimeOffset now,
        int maximumAttempts,
        CancellationToken cancellationToken
    );

    /// <summary>Returns one summary per distinct user ID, at most AuthenticationFactorSummary.MaximumBatchSize, in one query; users without state report no factors.</summary>
    Task<IReadOnlyList<AuthenticationFactorSummary>> ReadFactorSummariesAsync(
        string authority,
        IReadOnlyCollection<string> userIds,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement factor summaries."
        );

    /// <summary>One Authentication.LoginBlocked audit row for a passkey or email link sign-in of a blocked account. The default writes nothing.</summary>
    Task RecordLoginBlockedAsync(
        string authority,
        AuthenticationSubject subject,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => Task.CompletedTask;

    /// <summary>Removes the scoped factors in one account commit, bumps both versions once and writes one audit. False means the event ID was already applied or the subject has no state; nothing is written then.</summary>
    Task<bool> ResetFactorsAsync(
        AuthenticationFactorReset reset,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement trusted factor reset."
        );
}

public interface IAuthenticationStateProtector
{
    string Protect(string purpose, string plaintext);
    string Unprotect(string purpose, string protectedValue);
}

public interface IPasskeyVerifier
{
    Task<PasskeyOptions> CreateRegistrationAsync(
        AuthenticationAccount account,
        CancellationToken cancellationToken
    );

    Task<PasskeyCredential> VerifyRegistrationAsync(
        AuthenticationAccount account,
        string state,
        string credentialJson,
        CancellationToken cancellationToken
    );

    Task<PasskeyOptions> CreateAssertionAsync(
        string authority,
        AuthenticationAccount? account,
        CancellationToken cancellationToken
    );

    Task<VerifiedPasskey> VerifyAssertionAsync(
        string authority,
        AuthenticationAccount? account,
        string state,
        string credentialJson,
        CancellationToken cancellationToken
    );
}

/// <summary>Names an authenticator shows for a new passkey. Untrusted: each is trimmed and replaced by its default when empty, over 64 UTF-8 bytes, or holding control, format, private-use, unassigned or lone surrogate characters.</summary>
public sealed record PasskeyUserEntityNames(string Name, string DisplayName)
{
    public override string ToString() => "[passkey user entity names]";
}

/// <summary>
/// Optional product names for the WebAuthn user entity at passkey
/// registration, resolved per request. Without a registration, or with a null
/// result, the name is the subject's UserId and the display name "Account".
/// The user handle stays the Foundation subject key. Unlike
/// IIdentityPolicyProvider, an invalid name falls back to its default; an
/// exception propagates.
/// </summary>
public interface IPasskeyUserEntitySource
{
    ValueTask<PasskeyUserEntityNames?> DescribeAsync(
        AuthenticationAccount account,
        CancellationToken cancellationToken
    );
}
