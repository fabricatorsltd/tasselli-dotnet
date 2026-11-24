using Fabricators.Application.Security.Detection;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;

namespace Fabricators.Detection.Decoys;

// Turns a decoy attempt into a signal (design 5.3 and plan item 5). It runs
// on the request path, so it only maps and enqueues through
// ISecuritySignalWriter.TryWrite: no sealing, no I/O, no logging, never a
// throw. A full queue refuses the signal and the writer counts it. Critical
// rules fire only for a verified proof or a matched planted secret; the
// rows that cannot be reached with an invalid proof (second factor, email
// link and reset redemption, passkey) keep the single severity of 5.3.
// SubjectKey of a decoy account is AuthenticationRules.SubjectKey of its
// UserId under StrongAuthenticationOptions.Authority, whatever subject the
// path reported: that is the AccountKey of the account's
// authentication_audit rows, so the sweep finds the signal of a
// PasswordRejected row and does not recover it again. Without a known
// entry the reported subject is used. Attempts that are not decoy matches
// are ignored. The drill flag is never copied from the entry: the drill's
// signal writer decorator stamps it, with the run id, inside a run only.
internal sealed class DecoyAttemptObserver : IAuthenticationAttemptObserver
{
    private readonly ISecuritySignalWriter _writer;
    private readonly Func<Guid, DecoyEntry?> _find;
    private readonly Func<string?> _authority;

    public DecoyAttemptObserver(
        ISecuritySignalWriter writer,
        Func<Guid, DecoyEntry?> find,
        Func<string?> authority
    )
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(find);
        ArgumentNullException.ThrowIfNull(authority);
        _writer = writer;
        _find = find;
        _authority = authority;
    }

    public void OnAttempt(AuthenticationAttempt attempt)
    {
        try
        {
            if (
                attempt is not { Decoy: true }
                || Rule(attempt) is not { } mapped
            )
            {
                return;
            }
            DecoyEntry? entry = attempt.DecoyEntryId is { } id
                ? _find(id)
                : null;
            _writer.TryWrite(
                new SecuritySignal(
                    Guid.NewGuid(),
                    mapped.Rule,
                    mapped.Severity,
                    attempt.OccurredAt
                )
                {
                    PlacementKey = entry?.PlacementKey,
                    SourcePartition = attempt.NetworkPartition,
                    SubjectKey = SubjectKey(attempt.Subject, entry),
                    ActorKey = attempt.ActorKey,
                    DecoyEntryId = attempt.DecoyEntryId,
                }
            );
        }
        catch (Exception)
        {
            // A broken writer or catalog never reaches the login path; the
            // writer counts what it refuses.
        }
    }

    public override string ToString() => "[decoy attempt observer]";

    // The rule and severity of one attempt; null for a method this version
    // does not know.
    internal static (string Rule, SecuritySeverity Severity)? Rule(
        AuthenticationAttempt attempt
    ) =>
        attempt.Method switch
        {
            AuthenticationAttemptMethod.Password => attempt.Outcome
            == AuthenticationAttemptOutcome.ProofVerified
                ? (SecurityRules.DecoyLoginVerified, SecuritySeverity.Critical)
                : (SecurityRules.DecoyLoginAttempt, SecuritySeverity.High),
            AuthenticationAttemptMethod.SecondFactor => (
                SecurityRules.DecoySecondFactorAttempt,
                SecuritySeverity.Critical
            ),
            AuthenticationAttemptMethod.EmailLinkRequest => (
                SecurityRules.DecoyEmailLinkRequest,
                SecuritySeverity.High
            ),
            AuthenticationAttemptMethod.EmailLinkComplete => (
                SecurityRules.DecoyEmailLinkRedeemed,
                SecuritySeverity.Critical
            ),
            AuthenticationAttemptMethod.ResetRequest => (
                SecurityRules.DecoyResetRequest,
                SecuritySeverity.High
            ),
            AuthenticationAttemptMethod.ResetComplete => (
                SecurityRules.DecoyResetRedeemed,
                SecuritySeverity.Critical
            ),
            AuthenticationAttemptMethod.StaffReset => (
                SecurityRules.DecoyStaffReset,
                SecuritySeverity.High
            ),
            AuthenticationAttemptMethod.Impersonation => (
                SecurityRules.DecoyStaffImpersonation,
                SecuritySeverity.High
            ),
            AuthenticationAttemptMethod.ExternalProvider => attempt.Subject
                is null
                ? (SecurityRules.DecoyOidcEmail, SecuritySeverity.Medium)
                : (SecurityRules.DecoyOidcResolved, SecuritySeverity.High),
            AuthenticationAttemptMethod.Passkey => (
                SecurityRules.DecoyPasskeyResolved,
                SecuritySeverity.Critical
            ),
            AuthenticationAttemptMethod.ApiCredential => (
                SecurityRules.DecoyCredentialPresented,
                attempt.SecretMatched
                    ? SecuritySeverity.Critical
                    : SecuritySeverity.High
            ),
            AuthenticationAttemptMethod.SessionStart => attempt.Outcome
            == AuthenticationAttemptOutcome.ProofVerified
                ? (SecurityRules.DecoySessionRefused, SecuritySeverity.Critical)
                : (SecurityRules.DecoySessionProbe, SecuritySeverity.High),
            _ => null,
        };

    private string? SubjectKey(
        AuthenticationSubject? subject,
        DecoyEntry? entry
    )
    {
        try
        {
            if (
                entry is { Kind: DecoyKind.Account, UserId: { } userId }
                && _authority() is { Length: > 0 } authority
            )
            {
                return AuthenticationRules.SubjectKey(new(authority, userId));
            }
            return subject is null
                ? null
                : AuthenticationRules.SubjectKey(subject);
        }
        catch (StrongAuthenticationException)
        {
            return null;
        }
    }
}
