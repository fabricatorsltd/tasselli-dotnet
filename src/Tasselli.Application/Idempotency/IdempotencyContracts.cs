namespace Tasselli.Application.Idempotency;

// One keyed request, as the store sees it. KeyHash is the lowercase hex
// SHA-256 of the tenant, the caller, the operation and the key, so a row
// answers nobody else; Fingerprint is the one of the request, mixed with the
// key, which is stored nowhere: whoever reads the table cannot guess a short
// body from it.
internal sealed record IdempotencyRequest(
    string KeyHash,
    string Fingerprint,
    string Operation
)
{
    // The tenant the request runs in: it chooses the database.
    public string? TenantId { get; init; }

    // The account key of the person, for the erasure; null for a client.
    public string? SubjectKey { get; init; }

    public override string ToString() => "[idempotency request]";
}

internal enum IdempotencyOutcome
{
    // The caller holds the lease and runs the operation.
    Claimed = 0,

    // The same request runs under a live lease.
    InProgress = 1,

    // The same request succeeded within the window.
    Completed = 2,

    // The key belongs to another request.
    Mismatch = 3,
}

// Response is null for a completed request whose response was not recorded or
// can no longer be read.
internal sealed record IdempotencyClaim(IdempotencyOutcome Outcome)
{
    public Guid LeaseToken { get; init; }

    public byte[]? Response { get; init; }

    public override string ToString() => "[idempotency claim]";
}

// Records which keyed requests succeeded, and with what response. Complete
// and release are conditioned on the lease token, so a request whose lease
// was taken over changes nothing. The store protects the response at rest.
internal interface IIdempotencyStore
{
    // More than the largest response the filter records, encoded.
    const int MaximumResponseBytes = 2 * 1024 * 1024;

    Task<IdempotencyClaim> ClaimAsync(
        IdempotencyRequest request,
        TimeSpan lease,
        CancellationToken cancellationToken
    );

    Task CompleteAsync(
        IdempotencyRequest request,
        Guid leaseToken,
        byte[]? response,
        DateTimeOffset expires,
        CancellationToken cancellationToken
    );

    Task ReleaseAsync(
        IdempotencyRequest request,
        Guid leaseToken,
        CancellationToken cancellationToken
    );
}
