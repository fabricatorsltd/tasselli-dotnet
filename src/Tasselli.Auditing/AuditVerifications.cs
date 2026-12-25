using System.Collections.Immutable;
using System.Text.Json.Serialization;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

/// <summary>How far a verification in the background is; in JSON its lower case name.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<AuditVerificationState>))]
public enum AuditVerificationState
{
    [JsonStringEnumMemberName("waiting")]
    Waiting = 1,

    [JsonStringEnumMemberName("running")]
    Running = 2,

    /// <summary>The check ended; the report says whether the chain is valid.</summary>
    [JsonStringEnumMemberName("done")]
    Done = 3,

    /// <summary>The check did not end, which says nothing about the chain.</summary>
    [JsonStringEnumMemberName("failed")]
    Failed = 4,
}

/// <summary>One verification in the background, as its owner reads it.</summary>
public sealed record AuditVerificationStatus(
    Guid Id,
    AuditVerificationState State,
    DateTimeOffset CreatedAt
)
{
    /// <summary>Audit.VerificationTimedOut or Audit.VerificationFailed, when the state is Failed.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Error { get; init; }

    /// <summary>The report, when the state is Done.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AuditVerificationReport? Report { get; init; }
}

/// <summary>
/// Who starts or reads a verification: the person whom the audit event names,
/// with the impersonated account if there is one.
/// </summary>
public sealed record AuditVerificationOwner(
    string PersonKey,
    string? OnBehalfOfKey
);

/// <summary>A range of one chain to verify in the background.</summary>
public sealed record AuditVerificationRequest(
    string ChainId,
    AuditVerificationOwner Owner
)
{
    public long? FromSequence { get; init; }

    public long? ToSequence { get; init; }

    public ImmutableArray<AuditCheckpoint> TrustedCheckpoints { get; init; } =
    [];
}

/// <summary>
/// The answer to a start: Status, or ActiveId and ActiveChainId when the
/// owner already has another verification waiting or running.
/// </summary>
public sealed record AuditVerificationStart(
    AuditVerificationStatus? Status,
    Guid? ActiveId = null,
    string? ActiveChainId = null
);

/// <summary>
/// Starts, reads and deletes verifications in the background; implemented by
/// AddTasselliAuditVerifications for the routes of
/// MapTasselliAuditVerifications. It checks neither permissions nor the
/// request: its caller does.
/// </summary>
public interface IAuditVerifications
{
    Task<AuditVerificationStart> StartAsync(
        AuditVerificationRequest request,
        CancellationToken cancellationToken
    );

    /// <summary>Null when the id is unknown, expired, or of another owner or chain.</summary>
    Task<AuditVerificationStatus?> FindAsync(
        Guid id,
        string chainId,
        AuditVerificationOwner owner,
        CancellationToken cancellationToken
    );

    /// <summary>False where FindAsync gives null; the row is then left.</summary>
    Task<bool> DeleteAsync(
        Guid id,
        string chainId,
        AuditVerificationOwner owner,
        CancellationToken cancellationToken
    );
}

// What the synchronous route and the worker share, so both give one report.
internal static class AuditVerificationRun
{
    public static async Task<AuditVerificationReport> VerifyAsync(
        AuditChainVerifier verifier,
        IAuditChainSource source,
        string chainId,
        AuditVerificationKeys keys,
        IAuditChainSources? chains,
        AuditVerificationOptions options,
        CancellationToken cancellationToken
    )
    {
        // A retired chain's origin is checked with the retention keys and
        // minimum retention, and its time against the Audit.Retired seal in
        // the access chain.
        IAuditChainSource? access =
            chains is not null
            && AuditChains.TryParse(chainId, out _, out string partition)
                ? await chains.ForChainAsync(
                    AuditChains.ChainId(AuditStream.Access, partition),
                    cancellationToken
                )
                : null;
        return await verifier.VerifySourceAsync(
            source,
            chainId,
            keys.Keys,
            options with
            {
                RetentionKeys = keys.RetentionKeys,
                MinimumRetention = keys.MinimumRetention,
                AccessSource = access,
            },
            cancellationToken
        );
    }
}
