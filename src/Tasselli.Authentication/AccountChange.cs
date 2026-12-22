using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

// RFC 0010: in FreshFactor mode only an account change proof, redeemed for
// the request or carried from an enrollment begin, authorizes a password
// change or a factor change of a subject that has a factor.
public sealed partial class StrongAuthenticationService
{
    // The account change rule source of the request scope; null without
    // Tasselli identity, where every account change keeps the session rule.
    internal AccountChangeSupport? AccountChanges { get; set; }

    // The rule source set by Tasselli, or for a service the host resolved
    // from the container the one of the request's actor scope, which
    // Tasselli identity registers, or of Tasselli's session authority.
    private AccountChangeSupport? ChangeSupport =>
        AccountChanges
        ?? _actorScope?.ChangeRules?.Value
        ?? (authority as IAccountChangeAuthority)?.AccountChanges;

    // The subject's rule; null keeps the session rule.
    internal async Task<AccountChangeRule?> AccountChangeRuleAsync(
        AuthenticationSubject subject,
        CancellationToken token
    ) =>
        ChangeSupport is { } support
            ? await support.Policies.AccountChangeAsync(subject, token)
            : null;

    // The accountChange purpose exists only for a subject whose rule is
    // FreshFactor; elsewhere it is Authentication.InvalidInput and nothing
    // is minted or stored, so Session mode stays as it was.
    internal async Task RequireAccountChangePurposeAsync(
        AuthenticationSubject subject,
        CancellationToken token
    )
    {
        if (
            await AccountChangeRuleAsync(subject, token)
            is not { FreshFactor: true }
        )
        {
            throw Error("Authentication.InvalidInput");
        }
    }

    // For an account change route in FreshFactor mode: the step-up header
    // must hold an account change proof of this session at the account's
    // versions, which is spent here whatever its level and age, so a weak or
    // old proof is spent and the change refused afterwards. Anything else is
    // Authentication.InvalidProof and stays unspent.
    internal async Task<AccountChangeProof> RedeemAccountChangeAsync(
        string token,
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        AuthenticationRules.Text(token, 128);
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        RefuseImpersonation(actor, AuthenticationPurpose.StepUp);
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            subject,
            AuthenticationOperation.StepUp,
            cancellationToken
        );
        AuthenticationAccount account = await AccountAsync(
            subject,
            cancellationToken
        );
        DateTimeOffset now = clock.GetUtcNow();
        string hash = AuthenticationRules.Hash(token);
        AuthenticationCompletion? completion =
            account.Completions.FirstOrDefault(item =>
                item.TokenHash == hash
                && item.ApplicationId == policy.ApplicationId
                && item.SessionBinding == actor.SessionBinding
                && item.Purpose == AuthenticationPurpose.StepUp
                && item.AuthenticatedAt <= now
                && item.ExpiresAt > now
                && item.SecurityVersion == account.SecurityVersion
                && item.SessionVersion == account.SessionVersion
            );
        if (
            completion is not { AccountChange: true, ActionChallengeId: null }
            || actor.SessionId is null
            || completion.SessionId != actor.SessionId
            || actor.SecurityVersion != account.SecurityVersion
        )
        {
            throw Error("Authentication.InvalidProof");
        }
        RequireMethod(policy, completion.Method);
        await CommitAsync(
            account with
            {
                Completions = account.Completions.Remove(completion),
            },
            account.Version,
            account.SecurityVersion,
            null,
            // Audit rows are code-only, so the method is in the code.
            completion.Method switch
            {
                StrongAuthenticationMethods.Totp =>
                    "Authentication.AccountChangeProofTotp",
                StrongAuthenticationMethods.Passkey =>
                    "Authentication.AccountChangeProofPasskey",
                StrongAuthenticationMethods.DeviceKey =>
                    "Authentication.AccountChangeProofDeviceKey",
                StrongAuthenticationMethods.DeviceKeyApproval =>
                    "Authentication.AccountChangeProofDeviceKeyApproval",
                StrongAuthenticationMethods.Recovery =>
                    "Authentication.AccountChangeProofRecovery",
                _ => "Authentication.AccountChangeProofPrimary",
            },
            cancellationToken,
            stored: account
        );
        return new(
            subject,
            new(
                completion.Assurance,
                completion.AuthenticatedAt,
                completion.SecurityVersion,
                completion.SessionVersion
            )
            {
                Method = completion.Method,
                SessionId = completion.SessionId,
                AccountChange = true,
                FactorId = completion.FactorId,
            }
        );
    }

    // Whether challengeId names a step-up challenge begun with the
    // accountChange purpose; read before the completion reserves an attempt.
    internal async Task<bool> AccountChangeChallengeAsync(
        string challengeId,
        CancellationToken token
    ) =>
        !string.IsNullOrWhiteSpace(challengeId)
        && challengeId.Length <= 128
        && !challengeId.Any(char.IsControl)
        && await store.ReadChallengeAsync(challengeId, token)
            is { AccountChange: true };

    // The password change in FreshFactor mode: a subject with a factor needs
    // a MultiFactor account change proof; one without needs only the current
    // password, which the change checks itself.
    internal async Task RequirePasswordChangeAsync(
        AuthenticationActor actor,
        CancellationToken token
    )
    {
        AuthenticationSubject subject = RequireSubject(actor);
        if (
            await AccountChangeRuleAsync(subject, token)
            is not { FreshFactor: true } rule
        )
        {
            return;
        }
        AuthenticationAccount account = await AccountAsync(subject, token);
        if (!HoldsFactor(account))
        {
            return;
        }
        await RequireChangeProofAsync(
            CurrentProof(actor, account),
            AuthenticationAssurance.MultiFactor,
            actor,
            account,
            rule,
            "password",
            true,
            token
        );
    }

    // The account change proof redeemed for this request, when it belongs to
    // this actor's subject and session at the account's versions; an actor
    // without a session holds none.
    private ChallengeStepUp? CurrentProof(
        AuthenticationActor actor,
        AuthenticationAccount account
    ) =>
        _actorScope?.AccountChange is { } redeemed
        && actor.SessionId is not null
        && redeemed.Subject == actor.Subject
        && redeemed.Proof.SessionId == actor.SessionId
        && redeemed.Proof.SecurityVersion == account.SecurityVersion
        && redeemed.Proof.SessionVersion == account.SessionVersion
        && actor.SecurityVersion == account.SecurityVersion
            ? redeemed.Proof
            : null;

    // The proof must meet level and the floor a StepUp access rule raised,
    // within the rule's age; otherwise AccountChangeProofRequired names the
    // level and the methods that can reach it here. A pass is counted when
    // final, as no later check of the operation can refuse it.
    private async Task RequireChangeProofAsync(
        ChallengeStepUp? proof,
        AuthenticationAssurance level,
        AuthenticationActor actor,
        AuthenticationAccount account,
        AccountChangeRule rule,
        string operation,
        bool final,
        CancellationToken token
    )
    {
        DateTimeOffset now = clock.GetUtcNow();
        AssuranceRequirement? floor = _actorScope?.Floor;
        if (floor is not null && !AuthenticationRules.Meets(level, floor.Level))
        {
            level = floor.Level;
        }
        TimeSpan age =
            floor is not null && floor.MaximumAge < rule.MaximumAge
                ? floor.MaximumAge
                : rule.MaximumAge;
        if (
            proof is not null
            && proof.AuthenticatedAt <= now
            && now - proof.AuthenticatedAt <= age
            && AuthenticationRules.Meets(proof.Assurance, level)
        )
        {
            if (final)
            {
                AccountChangeTelemetry.Checked(operation, "allowed");
            }
            return;
        }
        AccountChangeTelemetry.Checked(operation, "proof_required");
        if (proof is null)
        {
            ChangeSupport?.Refused(account.Subject, rule, now);
        }
        throw StrongAuthenticationException.AccountChangeProofRequired(
            Name(level),
            await ChangeMethodsAsync(level, actor, account, token)
        );
    }

    // The step-up methods this account holds that the service and the
    // step-up policy accept and that can reach level on this client: a
    // passkey only when one is user-verified, a device key only on its own
    // client. On a browser a subject whose only factor is a device key gets the
    // approval when its policy allows one, and otherwise none.
    private async Task<IReadOnlyList<string>> ChangeMethodsAsync(
        AuthenticationAssurance level,
        AuthenticationActor actor,
        AuthenticationAccount account,
        CancellationToken token
    )
    {
        AuthenticationPolicy stepUp = await PolicyAsync(
            actor,
            account.Subject,
            AuthenticationOperation.StepUp,
            token
        );
        StrongAuthenticationMethods allowed = _options.Methods & stepUp.Methods;
        bool multiFactor = AuthenticationRules.Meets(
            AuthenticationAssurance.MultiFactor,
            level
        );
        List<string> methods = [];
        if (
            multiFactor
            && account.Totp is not null
            && (allowed & StrongAuthenticationMethods.Totp) != 0
        )
        {
            methods.Add("totp");
        }
        if (
            (allowed & StrongAuthenticationMethods.Passkey) != 0
            && account.Passkeys.Any(key => key.IsUserVerified)
        )
        {
            methods.Add("passkey");
        }
        if (
            multiFactor
            && ListedKeyOn(account, actor.ClientId)
            && (allowed & StrongAuthenticationMethods.DeviceKey) != 0
        )
        {
            methods.Add("deviceKey");
        }
        if (
            multiFactor
            && actor.ClientId is null
            && (allowed & StrongAuthenticationMethods.DeviceKeyApproval) != 0
            && await HoldsApprovalAsync(account, token)
        )
        {
            methods.Add("deviceKeyApproval");
        }
        return methods;
    }

    // The level removing factorId asks: PhishingResistant for a
    // user-verified passkey that counts for the subject under MatchRemoved,
    // MultiFactor otherwise.
    private static AuthenticationAssurance RemovalLevel(
        AuthenticationAccount account,
        string factorId,
        AccountChangeRule rule
    ) =>
        rule.RemovalLevel == AccountChangeRemovalLevel.MatchRemoved
        && (rule.AllowedFactors & StrongAuthenticationMethods.Passkey) != 0
        && account.Passkeys.Any(key => key.Id == factorId && key.IsUserVerified)
            ? AuthenticationAssurance.PhishingResistant
            : AuthenticationAssurance.MultiFactor;

    // A removal of factorId at level: a proof from another factor still
    // within its cooldown must have been enrolled at level at least, and a
    // Recovery replacement session is held to the recovery codes' provenance
    // the same way. A Recovery session signed in before the current codes
    // were issued used a code of a set that is gone: the provenance it would
    // be held to is not its own, so it removes nothing.
    private void RequireOutsideCooldown(
        ManagementContext context,
        string factorId,
        AuthenticationAssurance level
    )
    {
        if (context.Rule is not { FreshFactor: true } rule)
        {
            return;
        }
        if (
            Replacing(context)
            && context.Account.RecoveryIssuedAt is { } issued
            && context.Actor.AuthenticatedAt < issued
        )
        {
            // Terminal: no step-up or reauthentication makes its code current
            // again; a new Recovery login with a current code does.
            throw Error("Authentication.SessionRestricted");
        }
        if (rule.Cooldown <= TimeSpan.Zero)
        {
            return;
        }
        (AuthenticationAssurance? enrolled, DateTimeOffset? start) =
            Replacing(context)
                ? (
                    context.Account.RecoveryIssueAssurance,
                    context.Account.RecoveryCooldownStartsAt
                )
            : context.Proof?.FactorId is { } proving && proving != factorId
                ? Provenance(context.Account, proving)
            : (null, null);
        if (
            start is { } from
            && clock.GetUtcNow() < from + rule.Cooldown
            && !AuthenticationRules.Meets(
                enrolled ?? AuthenticationAssurance.None,
                level
            )
        )
        {
            AccountChangeTelemetry.Checked("remove", "cooldown");
            throw StrongAuthenticationException.RecentFactorCooldown(
                from + rule.Cooldown
            );
        }
    }

    // What a factor or the recovery codes enrolled in this context record:
    // the proof's level and now, or the proving factor's lower level and its
    // start while that factor is within its cooldown. A Recovery replacement
    // records Recovery, a bootstrap the session's level; Session mode records
    // nothing.
    private (AuthenticationAssurance? Level, DateTimeOffset? Start) Enrolled(
        ManagementContext context
    )
    {
        if (context.Rule is not { FreshFactor: true } rule)
        {
            return (null, null);
        }
        DateTimeOffset now = clock.GetUtcNow();
        if (Replacing(context))
        {
            return (AuthenticationAssurance.Recovery, now);
        }
        if (context.Proof is not { } proof)
        {
            return (context.Actor.Assurance, now);
        }
        if (
            proof.FactorId is { } proving
            && Provenance(context.Account, proving) is ({ } level, { } start)
            && rule.Cooldown > TimeSpan.Zero
            && now < start + rule.Cooldown
        )
        {
            return (Lower(proof.Assurance, level), start);
        }
        return (proof.Assurance, now);
    }

    private static (
        AuthenticationAssurance? Level,
        DateTimeOffset? Start
    ) Provenance(AuthenticationAccount account, string factorId) =>
        account.Totp is { } totp && totp.Id == factorId
            ? (totp.EnrollmentAssurance, totp.CooldownStartsAt)
        : account.Passkeys.FirstOrDefault(key => key.Id == factorId)
            is { } passkey
            ? (passkey.EnrollmentAssurance, passkey.CooldownStartsAt)
        : account.DeviceKeys.FirstOrDefault(key => key.Id == factorId)
            is { } deviceKey
            ? (deviceKey.EnrollmentAssurance, deviceKey.CooldownStartsAt)
        : (null, null);

    // The lower of two levels; Primary and Recovery meet neither each other
    // nor MultiFactor, so either one stands for both.
    private static AuthenticationAssurance Lower(
        AuthenticationAssurance left,
        AuthenticationAssurance right
    ) => AuthenticationRules.Meets(left, right) ? right : left;

    private static string Name(AuthenticationAssurance level) =>
        level switch
        {
            AuthenticationAssurance.Primary => "primary",
            AuthenticationAssurance.Recovery => "recovery",
            AuthenticationAssurance.MultiFactor => "multiFactor",
            AuthenticationAssurance.PhishingResistant => "phishingResistant",
            _ => "none",
        };
}
