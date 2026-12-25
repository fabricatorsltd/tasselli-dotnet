using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing.EntityFrameworkCore;

internal sealed class AuditVerificationRecord
{
    public Guid Id { get; set; }

    // The hash of the owner while the row waits or runs, the id of the row
    // after that: the unique index then allows one active row for each owner.
    public string ActiveKey { get; set; } = "";

    public string PersonKey { get; set; } = "";

    public string? OnBehalfOfKey { get; set; }

    public string ChainId { get; set; } = "";

    public string RequestHash { get; set; } = "";

    public string? Input { get; set; }

    public string? Report { get; set; }

    public AuditVerificationState State { get; set; }

    public string? Error { get; set; }

    public long CreatedUtcTicks { get; set; }

    public long ExpiresUtcTicks { get; set; }

    public long DueUtcTicks { get; set; }

    public int Attempts { get; set; }

    public Guid? LeaseToken { get; set; }

    public long? LeaseExpiresUtcTicks { get; set; }
}

internal sealed class AuditVerificationConfiguration(string? schema)
    : IEntityTypeConfiguration<AuditVerificationRecord>
{
    public void Configure(EntityTypeBuilder<AuditVerificationRecord> builder)
    {
        AuditTables.Table(builder, schema, "audit_verifications");
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder.Property(row => row.ActiveKey).IsRequired().HasMaxLength(64);
        builder.Property(row => row.PersonKey).IsRequired().HasMaxLength(128);
        builder.Property(row => row.OnBehalfOfKey).HasMaxLength(128);
        builder.Property(row => row.ChainId).IsRequired().HasMaxLength(160);
        builder.Property(row => row.RequestHash).IsRequired().HasMaxLength(64);
        builder.Property(row => row.Error).HasMaxLength(64);
        builder.HasIndex(row => row.ActiveKey).IsUnique();
        builder.HasIndex(row => row.PersonKey);
        builder.HasIndex(row => row.OnBehalfOfKey);
        builder.HasIndex(row => new { row.State, row.CreatedUtcTicks });
        builder.HasIndex(row => row.ExpiresUtcTicks);
    }
}

// What a waiting or running row holds of its request.
internal sealed record AuditVerificationInput(
    long FromSequence,
    long? ToSequence,
    ImmutableArray<AuditCheckpoint> TrustedCheckpoints
);

// SQL Server can compare text without regard to case, so ownership is always
// compared here, in ordinal order, and rows are then reached by their id.
internal sealed class EfAuditVerifications<TContext>(
    IDbContextFactory<TContext> factory,
    IOptions<AuditVerificationWorkerOptions> options,
    TimeProvider clock
) : IAuditVerifications
    where TContext : DbContext
{
    internal const int FinishedKept = 10;

    internal static readonly JsonSerializerOptions Json = new(
        JsonSerializerDefaults.Web
    );

    private const int StartAttempts = 5;

    public async Task<AuditVerificationStart> StartAsync(
        AuditVerificationRequest request,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        AuditVerificationOwner owner = request.Owner;
        // External receipts are not used by the check and are not stored.
        var input = new AuditVerificationInput(
            request.FromSequence ?? 1,
            request.ToSequence,
            request.TrustedCheckpoints.IsDefault
                ? []
                :
                [
                    .. request.TrustedCheckpoints.Select(checkpoint =>
                        checkpoint with
                        {
                            ExternalReceipt = null,
                        }
                    ),
                ]
        );
        string json = JsonSerializer.Serialize(input, Json);
        string requestHash = Hash(request.ChainId, json);
        string activeKey = Hash(owner.PersonKey, owner.OnBehalfOfKey);
        for (int attempt = 1; ; attempt++)
        {
            await using TContext context = await factory.CreateDbContextAsync(
                cancellationToken
            );
            DbSet<AuditVerificationRecord> set =
                context.Set<AuditVerificationRecord>();
            long now = clock.GetUtcNow().UtcTicks;
            await PruneAsync(set, owner.PersonKey, now, cancellationToken);
            AuditVerificationRecord? active = await set.AsNoTracking()
                .SingleOrDefaultAsync(
                    row => row.ActiveKey == activeKey,
                    cancellationToken
                );
            if (active is not null)
            {
                if (active.ExpiresUtcTicks > now)
                {
                    return active.RequestHash == requestHash
                        ? new(Status(active))
                        : new(null, active.Id, active.ChainId);
                }
                // Expired between the two reads.
                await set.Where(row =>
                        row.Id == active.Id && row.ExpiresUtcTicks <= now
                    )
                    .ExecuteDeleteAsync(cancellationToken);
            }
            var added = new AuditVerificationRecord
            {
                Id = Guid.CreateVersion7(),
                ActiveKey = activeKey,
                PersonKey = owner.PersonKey,
                OnBehalfOfKey = owner.OnBehalfOfKey,
                ChainId = request.ChainId,
                RequestHash = requestHash,
                Input = json,
                State = AuditVerificationState.Waiting,
                CreatedUtcTicks = now,
                DueUtcTicks = now,
                ExpiresUtcTicks = now + options.Value.Retention.Ticks,
            };
            set.Add(added);
            try
            {
                await context.SaveChangesAsync(cancellationToken);
                return new(Status(added));
            }
            catch (DbUpdateException) when (attempt < StartAttempts)
            {
                // Another start of this owner won the unique key; read it.
            }
        }
    }

    public async Task<AuditVerificationStatus?> FindAsync(
        Guid id,
        string chainId,
        AuditVerificationOwner owner,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return
            await OwnedAsync(context, id, chainId, owner, cancellationToken)
                is { } row
            ? Status(row)
            : null;
    }

    public async Task<bool> DeleteAsync(
        Guid id,
        string chainId,
        AuditVerificationOwner owner,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await OwnedAsync(context, id, chainId, owner, cancellationToken)
                is not null
            && await context
                .Set<AuditVerificationRecord>()
                .Where(row => row.Id == id)
                .ExecuteDeleteAsync(cancellationToken) == 1;
    }

    private async Task<AuditVerificationRecord?> OwnedAsync(
        TContext context,
        Guid id,
        string chainId,
        AuditVerificationOwner owner,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(owner);
        long now = clock.GetUtcNow().UtcTicks;
        AuditVerificationRecord? row = await context
            .Set<AuditVerificationRecord>()
            .AsNoTracking()
            .SingleOrDefaultAsync(
                item => item.Id == id && item.ExpiresUtcTicks > now,
                cancellationToken
            );
        return
            row is not null
            && row.ChainId == chainId
            && row.PersonKey == owner.PersonKey
            && row.OnBehalfOfKey == owner.OnBehalfOfKey
            ? row
            : null;
    }

    // The expired rows of this person, and all but the newest finished ones.
    private static async Task PruneAsync(
        DbSet<AuditVerificationRecord> set,
        string person,
        long now,
        CancellationToken cancellationToken
    )
    {
        var rows = await set.AsNoTracking()
            .Where(row => row.PersonKey == person)
            .OrderByDescending(row => row.CreatedUtcTicks)
            .ThenByDescending(row => row.Id)
            .Select(row => new
            {
                row.Id,
                row.PersonKey,
                row.State,
                row.ExpiresUtcTicks,
            })
            .ToListAsync(cancellationToken);
        var own = rows.Where(row => row.PersonKey == person).ToList();
        Guid[] gone =
        [
            .. own.Where(row => row.ExpiresUtcTicks <= now)
                .Concat(
                    own.Where(row =>
                            row.ExpiresUtcTicks > now
                            && row.State
                                is AuditVerificationState.Done
                                    or AuditVerificationState.Failed
                        )
                        .Skip(FinishedKept)
                )
                .Select(row => row.Id),
        ];
        foreach (Guid id in gone)
        {
            // Again as read: another node may have claimed it meanwhile.
            await set.Where(row =>
                    row.Id == id
                    && (
                        row.ExpiresUtcTicks <= now
                        || row.State == AuditVerificationState.Done
                        || row.State == AuditVerificationState.Failed
                    )
                )
                .ExecuteDeleteAsync(cancellationToken);
        }
    }

    private static AuditVerificationStatus Status(
        AuditVerificationRecord row
    ) =>
        new(
            row.Id,
            row.State,
            new DateTimeOffset(row.CreatedUtcTicks, TimeSpan.Zero)
        )
        {
            Error = row.Error,
            Report = row.Report is { } report
                ? JsonSerializer.Deserialize<AuditVerificationReport>(
                    report,
                    Json
                )
                : null,
        };

    // Each part with its length, and -1 for an absent one, so that no two
    // lists of parts read the same.
    private static string Hash(params ReadOnlySpan<string?> parts)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> length = stackalloc byte[sizeof(int)];
        foreach (string? part in parts)
        {
            byte[] bytes = part is null ? [] : Encoding.UTF8.GetBytes(part);
            BinaryPrimitives.WriteInt32BigEndian(
                length,
                part is null ? -1 : bytes.Length
            );
            hash.AppendData(length);
            hash.AppendData(bytes);
        }
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }
}
