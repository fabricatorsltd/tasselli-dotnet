using System.Collections.Immutable;
using Tasselli.Application.Security.Erasure;

namespace Tasselli.Authentication;

// The identity stage of an erasure, implemented over the identity tables by
// AddTasselliIdentityErasure. It also answers the read-only checks of step 1
// and the recreation check of step 8, so the orchestrator never reads the
// identity tables itself.
internal interface ISubjectErasureIdentity
{
    // Read only. Conflict: authentication_audit holds a row with
    // Id = ErasureId that is not this erasure's event. EventAccountKey is
    // the subject key when audit rows already hold it, else null. Kept
    // counts the subject's audit rows. EventAt is when this erasure's own
    // event was written, null before the first run that wrote it.
    Task<SubjectErasurePreflight> PreflightAsync(
        SubjectErasureScope scope,
        CancellationToken cancellationToken
    );

    // Challenge scan, then one transaction: every identity row of the scope
    // and the one erasure event. A probe scope writes only the event.
    Task<SubjectErasureIdentityResult> EraseAsync(
        SubjectErasureScope scope,
        string actorKey,
        SubjectErasurePreflight preflight,
        CancellationToken cancellationToken
    );

    Task<bool> AccountExistsAsync(
        string accountKey,
        CancellationToken cancellationToken
    );

    // Read only: the identity and tenant bindings of a legacy key.
    Task<LegacySubjectBinding> BindLegacyAsync(
        string authority,
        string legacyUserId,
        string accountKey,
        string? tenantPartition,
        CancellationToken cancellationToken
    );
}

internal sealed record SubjectErasurePreflight(
    bool Conflict,
    string? EventAccountKey,
    int Kept
)
{
    public DateTimeOffset? EventAt { get; init; }

    public override string ToString() => "[subject erasure preflight]";
}

internal sealed record SubjectErasureIdentityResult(
    ImmutableArray<SubjectErasureStoreReport> Stores,
    bool EventWritten
)
{
    // Logins left out of the attempt limit digests because another account
    // resolves them now, or the resolver could not tell.
    public int LoginsSkipped { get; init; }

    public override string ToString() => "[subject erasure identity result]";
}

internal enum LegacySubjectProof
{
    // An account row or other rows prove the exact pair.
    Proven = 1,

    // No row proves the pair: nothing to erase.
    NothingFound = 2,

    // The account row under the key names another subject or does not
    // decrypt.
    IdentityMismatch = 3,

    // The access chain or the partition resolver names another tenant.
    TenantMismatch = 4,
}

internal sealed record LegacySubjectBinding(
    LegacySubjectProof Proof,
    bool TenantVerified
)
{
    public override string ToString() => "[legacy subject binding]";
}

// Names shared by both erasures.
internal static class SubjectErasureNames
{
    public const string EventCode = "Authentication.SubjectErased";
    public const string Identity = "tasselli.identity";
    public const string Decoys = "tasselli.decoys";
}
