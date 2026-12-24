using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Detection.Drill;
using Tasselli.Detection.Signals;

namespace Tasselli.Detection.Decoys;

// Turns a decoy attempt into a signal (design 5.3 and plan item 5). It runs
// on the request path, so it only maps and enqueues: no sealing, no I/O, no
// logging, never a throw. A writer that takes a RawSignal queues the fields
// and the drain adds the id and hashes the subject key; any other writer
// gets a built SecuritySignal. A full queue refuses the signal and the
// writer counts it. Critical rules fire only for a verified proof or a
// matched planted secret; the rows that cannot be reached with an invalid
// proof (second factor, email link and reset redemption, passkey) keep the
// single severity of 5.3.
// SubjectKey of a decoy account is AuthenticationRules.SubjectKey of its
// UserId under StrongAuthenticationOptions.Authority, whatever subject the
// path reported: that is the AccountKey of the account's
// authentication_audit rows, so the sweep finds the signal of a
// PasswordRejected row and does not recover it again. Without a known
// entry the reported subject is used. Attempts that are not decoy matches
// are ignored. The drill flag is never copied from the entry: the drill's
// signal writer decorator stamps it, with the run id, inside a run only.
// The sweep needs a signal for each login attempt. An API credential raises
// its signal once per decoy, severity, client network and hour, except in a
// drill run.
internal sealed class DecoyAttemptObserver : IAuthenticationAttemptObserver
{
    private readonly ISecuritySignalWriter _writer;
    private readonly IRawSignalWriter? _raw;
    private readonly Func<Guid, DecoyEntry?> _find;
    private readonly Func<string?> _authority;
    private readonly SourceSignalState _credentials = new();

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
        _raw = writer as IRawSignalWriter;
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
            if (
                attempt.Method != AuthenticationAttemptMethod.ApiCredential
                || DrillRunScope.Current is not null
            )
            {
                Raise(attempt, mapped.Rule, mapped.Severity);
                return;
            }
            var signal = new SourceSignal(
                attempt.NetworkPartition,
                mapped.Rule,
                mapped.Severity,
                attempt.DecoyEntryId
            );
            if (!_credentials.TryClaim(signal, attempt.OccurredAt))
            {
                return;
            }
            bool raised = false;
            try
            {
                raised = Raise(attempt, mapped.Rule, mapped.Severity);
            }
            finally
            {
                if (!raised)
                {
                    _credentials.Release(signal);
                }
            }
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

    // False when the writer refused the signal.
    private bool Raise(
        AuthenticationAttempt attempt,
        string rule,
        SecuritySeverity severity
    )
    {
        DecoyEntry? entry = attempt.DecoyEntryId is { } id ? _find(id) : null;
        (string? authority, Guid? userId) = Subject(attempt.Subject, entry);
        var signal = new RawSignal(rule, severity, attempt.OccurredAt)
        {
            PlacementKey = entry?.PlacementKey,
            SourcePartition = attempt.NetworkPartition,
            SubjectAuthority = authority,
            SubjectUserId = userId,
            ActorKey = attempt.ActorKey,
            DecoyEntryId = attempt.DecoyEntryId,
        };
        return _raw is not null
            ? _raw.TryWriteRaw(signal)
            : _writer.TryWrite(signal.ToSignal(Guid.NewGuid()));
    }

    // The subject whose account key the signal carries: the key is hashed
    // when the queue is drained. An authority longer than
    // AuthenticationRules.SubjectKey accepts (128 characters) or Guid.Empty
    // has no key, so it is not queued.
    private (string?, Guid?) Subject(
        AuthenticationSubject? subject,
        DecoyEntry? entry
    )
    {
        (string? authority, Guid? userId) =
            entry is { Kind: DecoyKind.Account, UserId: { } account }
            && _authority() is { Length: > 0 } configured
                ? (configured, account)
                : (subject?.Authority, subject?.UserId);
        return
            authority is { Length: <= 128 }
            && userId is { } id
            && id != Guid.Empty
            ? (authority, userId)
            : (null, null);
    }
}
