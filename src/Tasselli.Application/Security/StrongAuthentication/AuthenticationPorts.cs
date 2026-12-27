namespace Tasselli.Application.Security.StrongAuthentication;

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
    /// <summary>TryCommitAsync honors AuthenticationCommit.KeepSessionId. Without it a Recovery-level factor replacement bumps the security version instead, which ends every session.</summary>
    bool SupportsRevokeOthers => false;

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

    /// <summary>
    /// One conditional rewrite of a stored challenge, for the state moves of a
    /// device key approval. On the row of challenge.Id at expectedVersion, not
    /// consumed, not claimed and not expired at now, it stores challenge with
    /// its Attempts and ExpiresAt (CreatedAt must be the stored one) and
    /// raises the version by one. An expectedVersion of -1 stores a challenge
    /// under an id the caller derived: it inserts the row or takes over one
    /// that has expired, consumed or not, and leaves a live row as it is.
    /// eventCode, when given, is one audit row of the challenge's subject in
    /// the same transaction. False is a stale or concurrent decision: nothing
    /// was written. A store that does not implement it cannot serve device
    /// key approvals.
    /// </summary>
    Task<bool> UpdateChallengeAsync(
        AuthenticationChallenge challenge,
        long expectedVersion,
        DateTimeOffset now,
        string? eventCode,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement challenge updates."
        );

    /// <summary>
    /// Account CAS, challenge consumption, unique credential ownership and
    /// audit are one transaction. False is a stale or concurrent decision,
    /// not success. A commit that adds, removes or replaces a factor (TOTP,
    /// passkey, device key or recovery codes) must also raise
    /// CredentialVersion, as Tasselli's own factor changes do: a login in
    /// progress relies on it to stop.
    /// </summary>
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

    /// <summary>Whether any account of the authority holds a device key with this id, on any client. Only the foreign device key signal reads it. The default is false, so a store that does not index device keys across accounts never raises that signal for another subject's key.</summary>
    Task<bool> HoldsDeviceKeyAsync(
        string authority,
        string keyId,
        CancellationToken cancellationToken
    ) => Task.FromResult(false);

    /// <summary>Returns one summary per distinct user ID, at most AuthenticationFactorSummary.MaximumBatchSize, in one query; users without state report no factors.</summary>
    Task<IReadOnlyList<AuthenticationFactorSummary>> ReadFactorSummariesAsync(
        string authority,
        IReadOnlyCollection<Guid> userIds,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement factor summaries."
        );

    /// <summary>One Authentication.LoginBlocked audit row for a passkey or email link sign-in, or a password reset completion, of a blocked account. The default writes nothing.</summary>
    Task RecordLoginBlockedAsync(
        string authority,
        AuthenticationSubject subject,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => Task.CompletedTask;

    /// <summary>One audit row for a login whose proof was matched and then refused (Authentication.EmailLinkRejected, Authentication.ExternalLoginRejected); subject is null when no account is known. The default writes nothing.</summary>
    Task RecordLoginFailureAsync(
        string authority,
        AuthenticationSubject? subject,
        string eventCode,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => Task.CompletedTask;

    /// <summary>One Authentication.AccessEvaluated audit row with its access detail, for a login, refresh or step-up decision whose outcome was not Allow. The default writes nothing.</summary>
    Task RecordAccessEvaluatedAsync(
        string authority,
        AuthenticationSubject subject,
        AccessEvaluation evaluation,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => Task.CompletedTask;

    /// <summary>One audit row for a subject event that carries no secret and no address (Authentication.EmailConfirmed, Authentication.EmailConfirmationExhausted, Authentication.EmailChangeConfirmed, Authentication.EmailChangeConfirmationExhausted). The default writes nothing.</summary>
    Task RecordSubjectEventAsync(
        string authority,
        AuthenticationSubject subject,
        string eventCode,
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

/// <summary>What an AccessEvaluated audit row records of a decision. The values are the names the access metrics use; no address, network or zone network is ever in it.</summary>
/// <param name="Point">The access point: login, refresh, tenant_entry, step_up or anonymous.</param>
/// <param name="Outcome">allow, require_multi_factor, require_fresh_step_up or deny.</param>
/// <param name="Reason">none, outside_zone, unknown_address, rule, block or country.</param>
/// <param name="RuleId">The rule that decided, or null.</param>
/// <param name="ZoneId">The zone reference that decided, or null for none.</param>
/// <param name="TenantId">The tenant of the point, or null.</param>
/// <param name="Country">For a country reason, the code, unknown or unresolved; otherwise null.</param>
public sealed record AccessEvaluation(
    string Point,
    string Outcome,
    string Reason,
    string? RuleId,
    string? ZoneId,
    string? TenantId,
    string? Country
);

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

/// <summary>
/// Product port: ways to sign in that Tasselli does not count, such as email
/// links, or a password, passkey or provider that only the application checks.
/// The routes that remove a factor or unlink a provider ask it before they
/// take the last way to sign in. With a registration, a stored password or
/// passkey counts only while its login is on. An exception propagates and
/// nothing is removed.
/// </summary>
public interface IOtherLoginMethods
{
    /// <summary>True when the subject has at least one of these ways now.</summary>
    Task<bool> AnyAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    );
}

/// <summary>Names that identify an account to its owner in an authenticator. Untrusted: each is trimmed and replaced by its default when empty, over 64 UTF-8 bytes, or holding control, format, private-use, unassigned or lone surrogate characters.</summary>
public sealed record AccountDisplayNames(string Name, string DisplayName)
{
    public override string ToString() => "[account display names]";
}

/// <summary>
/// Optional product names for an account, resolved per request. Passkey
/// registration uses Name and DisplayName for the WebAuthn user entity; the
/// TOTP enrollment URI uses Name as the account part of its label. Without a
/// registration, or with a null result, the passkey name and the TOTP account
/// are the subject's UserId and the passkey display name is "Account". A TOTP
/// Name holding ':' also falls back. The passkey user handle stays the
/// Tasselli subject key. Unlike IIdentityPolicyProvider, an invalid name
/// falls back to its default; an exception propagates.
/// </summary>
public interface IAccountDisplayNameSource
{
    ValueTask<AccountDisplayNames?> DescribeAsync(
        AuthenticationAccount account,
        CancellationToken cancellationToken
    );
}
