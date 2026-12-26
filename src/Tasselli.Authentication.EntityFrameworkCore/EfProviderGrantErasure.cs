using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.EntityFrameworkCore;

// The subject erasure participant of the provider grant store (RFC 0009),
// stage Product: it revokes every grant bound to the subject, every client of
// every account, and deletes the rows the provider revoked or that cannot be
// revoked. A row the provider rejected or could not be reached for is kept
// and reported Partial with Pending and RerunAfter, never thrown: a throw
// would be Failed and, under StopProductsAfterFailure, would hold back every
// later product participant for an outage that concerns only this store. The
// run is Incomplete and the product reruns it with the same ErasureId.
internal sealed class EfProviderGrantErasure<TContext>(
    EfProviderGrantStore<TContext> store,
    IProviderTokenRevocation revocation
) : ISubjectErasureParticipant
    where TContext : DbContext
{
    internal const string ParticipantName = "tasselli.provider-grants";
    internal const string StoreName = "provider_grants";

    public string Name => ParticipantName;

    public SubjectErasureStage Stage => SubjectErasureStage.Product;

    public ImmutableArray<string> Stores => [StoreName];

    public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
        SubjectErasureContext context,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        ProviderGrantErasure result = await store.EraseSubjectAsync(
            context.Request.Subject,
            revocation,
            context.Now,
            cancellationToken
        );
        return
        [
            new(
                ParticipantName,
                StoreName,
                result.Kept == 0
                    ? SubjectErasureOutcome.Done
                    : SubjectErasureOutcome.Partial
            )
            {
                Deleted = result.Deleted,
                Pending = result.Kept,
                Unreadable = result.Unreadable,
                RerunAfter = result.RerunAfter,
            },
        ];
    }

    public override string ToString() => "[provider grant erasure]";
}
