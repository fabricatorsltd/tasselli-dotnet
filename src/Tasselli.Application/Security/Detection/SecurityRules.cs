namespace Tasselli.Application.Security.Detection;

/// <summary>
/// Rule names of the signals Tasselli raises. Rule names are lowercase
/// dotted identifiers of at most 64 characters. Tasselli reserves the
/// prefixes "tasselli.", "fab.", "decoy." and "honeypot."; product rules use other
/// prefixes, except DecoyCollision, which the product writes.
/// </summary>
public static class SecurityRules
{
    private const int MaximumLength = 64;

    /// <summary>A wrong password for a decoy account. High.</summary>
    public const string DecoyLoginAttempt = "decoy.login.attempt";

    /// <summary>A correct password for a decoy account. Critical.</summary>
    public const string DecoyLoginVerified = "decoy.login.verified";

    /// <summary>A second factor for a decoy account. Critical.</summary>
    public const string DecoySecondFactorAttempt =
        "decoy.second-factor.attempt";

    /// <summary>An email link requested for a decoy login. High.</summary>
    public const string DecoyEmailLinkRequest = "decoy.email-link.request";

    /// <summary>An email link redeemed for a decoy account. Critical.</summary>
    public const string DecoyEmailLinkRedeemed = "decoy.email-link.redeemed";

    /// <summary>A password reset requested for a decoy login. High.</summary>
    public const string DecoyResetRequest = "decoy.reset.request";

    /// <summary>A password reset link redeemed for a decoy account. Critical.</summary>
    public const string DecoyResetRedeemed = "decoy.reset.redeemed";

    /// <summary>Staff issued a password reset for a decoy account. High.</summary>
    public const string DecoyStaffReset = "decoy.staff.reset";

    /// <summary>Staff tried to impersonate a decoy account. High.</summary>
    public const string DecoyStaffImpersonation = "decoy.staff.impersonation";

    /// <summary>An external provider login resolved to a decoy account. High.</summary>
    public const string DecoyOidcResolved = "decoy.oidc.resolved";

    /// <summary>An external provider email claim matched a decoy login. Medium.</summary>
    public const string DecoyOidcEmail = "decoy.oidc.email";

    /// <summary>A passkey login resolved to a decoy account. Critical.</summary>
    public const string DecoyPasskeyResolved = "decoy.passkey.resolved";

    /// <summary>A planted credential was presented. Critical when the secret matched, else High.</summary>
    public const string DecoyCredentialPresented = "decoy.credential.presented";

    /// <summary>A session start with a valid decoy proof was refused. Critical.</summary>
    public const string DecoySessionRefused = "decoy.session.refused";

    /// <summary>A session start for a decoy subject with an invalid proof. High.</summary>
    public const string DecoySessionProbe = "decoy.session.probe";

    /// <summary>A subject erasure named a decoy account. High; nothing was erased.</summary>
    public const string DecoyErasureAttempt = "decoy.erasure.attempt";

    /// <summary>A product write collided with a decoy login. High; written by the product.</summary>
    public const string DecoyCollision = "decoy.collision";

    /// <summary>A source crossed the honeypot threshold. Low.</summary>
    public const string HoneypotHits = "honeypot.hits";

    /// <summary>The hourly global honeypot aggregate. Low.</summary>
    public const string HoneypotSummary = "honeypot.summary";

    /// <summary>Alerts suppressed by a cap; the severity of the suppressed class.</summary>
    public const string AlertsSuppressed = "tasselli.alerts.suppressed";

    /// <summary>The drill's own cap rule. Low, drill only.</summary>
    public const string DrillCap = "tasselli.drill.cap";

    /// <summary>An action ticket with a matching secret came from another session or subject. High.</summary>
    public const string ActionTicketForeign = "tasselli.action.ticket.foreign";

    /// <summary>A consumed action ticket came back with another request digest. High.</summary>
    public const string ActionTicketReplay = "tasselli.action.ticket.replay";

    /// <summary>An action ticket named a known challenge with a wrong secret. Medium.</summary>
    public const string ActionTicketSecret = "tasselli.action.ticket.secret";

    /// <summary>Phrase mismatches locked an action challenge. Medium.</summary>
    public const string ActionLocked = "tasselli.action.locked";

    /// <summary>A confirmed action's handler returned without consuming its ticket. High.</summary>
    public const string ActionUnconsumed = "tasselli.action.unconsumed";

    /// <summary>The action-expected header reached an endpoint without an action to confirm. Medium.</summary>
    public const string ActionNotConfigured = "tasselli.action.not-configured";

    /// <summary>A subject reached the challenge limit of an action; at most one per subject and action per hour. Low.</summary>
    public const string ActionChallengeLimit =
        "tasselli.action.challenge.limit";

    /// <summary>A valid factor was followed by an access policy Deny. Medium.</summary>
    public const string AccessDeny = "tasselli.access.deny";

    /// <summary>A zone change added more than one IPv4 /24 or one IPv6 /48, used AllowWideZones, or a tenant accepted host relaxations. High.</summary>
    public const string AccessZoneWidened = "tasselli.access.zone.widened";

    /// <summary>The share of requests without an address stayed above 5% over 10 minutes. High.</summary>
    public const string AccessAddressUnknown =
        "tasselli.access.address.unknown";

    /// <summary>One address outside every host zone and BffPeers carried more than half of the distinct subjects over 10 minutes. High.</summary>
    public const string AccessAddressDominant =
        "tasselli.access.address.dominant";

    /// <summary>A block matched; at most one per block and hour, on its first hit. Low.</summary>
    public const string AccessBlockHit = "tasselli.access.block.hit";

    /// <summary>The daily count and list hash of standing blocks. Low.</summary>
    public const string AccessBlockStanding = "tasselli.access.block.standing";

    /// <summary>The weekly list of Permanent runtime blocks, for review. Low.</summary>
    public const string AccessBlockPermanent =
        "tasselli.access.block.permanent";

    /// <summary>A country level denied a request; at most one per country and level per hour, on its first denial. Low.</summary>
    public const string AccessCountryDenied = "tasselli.access.country.denied";

    /// <summary>The access gate ran after routing, authentication or a started response; once per process. Medium.</summary>
    public const string AccessGateLate = "tasselli.access.gate.late";

    /// <summary>An evaluation point saw no gate feature; once per process. High.</summary>
    public const string AccessGateMissing = "tasselli.access.gate.missing";

    /// <summary>A remembered factor was presented from an address outside the zone it was granted in, or a session it admitted was refreshed from outside that zone. Medium.</summary>
    public const string AccessRememberedOutside =
        "tasselli.access.remembered.outside";

    /// <summary>A tenant rule references a zone that no longer resolves; once per tenant and hour. High.</summary>
    public const string AccessZoneDangling = "tasselli.access.zone.dangling";

    /// <summary>A well-formed signature that does not verify for an enrolled device key at step-up or login; at most one per subject and hour. Medium.</summary>
    public const string DeviceKeySignature = "tasselli.device-key.signature";

    /// <summary>A step-up or login named a device key id of another subject or client; at most one per subject and hour. High.</summary>
    public const string DeviceKeyForeign = "tasselli.device-key.foreign";

    /// <summary>The attestation evidence of a device key enrollment was missing under Required or rejected; at most one per subject and hour. Medium.</summary>
    public const string DeviceKeyAttestation =
        "tasselli.device-key.attestation";

    /// <summary>The attestation verifier of a device key enrollment threw, ran over its budget or returned an invalid verdict; at most one per subject and hour. Low.</summary>
    public const string DeviceKeyAttestationUnavailable =
        "tasselli.device-key.attestation-unavailable";

    /// <summary>The person refused a device key approval as not theirs, so their password is very likely known to someone else; at most one per subject and hour. High.</summary>
    public const string DeviceKeyApprovalReported =
        "tasselli.device-key-approval.reported";

    /// <summary>The last wrong number refused a device key approval; at most one per subject and hour. Medium.</summary>
    public const string DeviceKeyApprovalMismatch =
        "tasselli.device-key-approval.mismatch";

    /// <summary>A session named the device key approval of another subject; at most one per subject of the session and hour. Low.</summary>
    public const string DeviceKeyApprovalForeign =
        "tasselli.device-key-approval.foreign";

    /// <summary>A provider refused the client authentication of a provider token revocation (invalid_client). Medium; once per provider and hour.</summary>
    public const string ProviderTokenRevocationRejected =
        "tasselli.provider-token.revocation-rejected";

    /// <summary>A native authorization code redeemed to an ID token whose issuer or subject differs from the validated native one, a code injected from another account. High; written for each occurrence.</summary>
    public const string ProviderTokenSubjectMismatch =
        "tasselli.provider-token.subject-mismatch";

    /// <summary>The provider grant store deleted a grant it did not revoke (Unsupported, unreadable in an erasure, unlink attempts exhausted, or DeleteUnrevokedOnErasure), or the pruner found a row it cannot read. Medium.</summary>
    public const string ProviderTokenAbandoned =
        "tasselli.provider-token.abandoned";

    /// <summary>An account change came without an account change proof in FreshFactor mode, the stolen session pattern; off until TasselliAccountChangeOptions.SignalAfter, at most one per subject and hour. Low.</summary>
    public const string AccountChangeRefused =
        "tasselli.account-change.refused";

    /// <summary>True for [a-z0-9]+(\.[a-z0-9-]+)+ of at most 64 characters.</summary>
    public static bool IsValid(string rule)
    {
        if (string.IsNullOrEmpty(rule) || rule.Length > MaximumLength)
        {
            return false;
        }
        int segments = 0;
        int length = 0;
        foreach (char c in rule)
        {
            if (c == '.')
            {
                if (length == 0)
                {
                    return false;
                }
                segments++;
                length = 0;
            }
            else if (
                char.IsAsciiLetterLower(c)
                || char.IsAsciiDigit(c)
                || c == '-' && segments > 0
            )
            {
                length++;
            }
            else
            {
                return false;
            }
        }
        return segments > 0 && length > 0;
    }

    /// <summary>True for a name under a Tasselli prefix other than DecoyCollision.</summary>
    public static bool IsReserved(string rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        return !string.Equals(rule, DecoyCollision, StringComparison.Ordinal)
            && (
                rule.StartsWith("tasselli.", StringComparison.Ordinal)
                || rule.StartsWith("fab.", StringComparison.Ordinal)
                || rule.StartsWith("decoy.", StringComparison.Ordinal)
                || rule.StartsWith("honeypot.", StringComparison.Ordinal)
            );
    }
}
