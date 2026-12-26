using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MailKit;

namespace Tasselli.Integrations.Tests;

/// <summary>One folder of one connection that the application imports.</summary>
public sealed class ImportedFolder
{
    public int Id { get; set; }
    public required string ConnectionId { get; init; }
    public short? DatabaseIndex { get; init; }
    public required string FolderId { get; init; }

    /// <summary>The oldest time the next first round asks for.</summary>
    public DateTimeOffset? ReceivedSince { get; set; }

    /// <summary>The whole MailboxReadCursor as JSON; it never leaves the server.</summary>
    public string? Cursor { get; set; }
    public DateTimeOffset? RoundStartedAt { get; set; }
    public DateTimeOffset? CompletedRoundStartedAt { get; set; }

    /// <summary>Set when a person has to decide; the job waits until it is cleared.</summary>
    public MailboxRestart? Stopped { get; set; }

    /// <summary>Set after a failure that waiting does not fix.</summary>
    public MailFailure? Failure { get; set; }

    /// <summary>Changes with every save, so that a second run cannot overwrite the first.</summary>
    public int Version { get; set; }
}

public sealed class ImportedMessage
{
    public long Id { get; set; }
    public int FolderImportId { get; init; }
    public required string ConnectionId { get; init; }
    public required string Identity { get; init; }

    /// <summary>The whole MailboxItemKey as JSON, to read the message again.</summary>
    public required string Key { get; init; }
    public string? InternetMessageId { get; init; }
    public string? Subject { get; init; }
    public string? SenderName { get; init; }
    public string? SenderAddress { get; init; }
    public DateTimeOffset? ReceivedAt { get; init; }

    /// <summary>The server could not describe it: subject, sender and time are empty.</summary>
    public bool Unreadable { get; init; }
    public bool Incomplete { get; set; }

    /// <summary>MailboxContent as JSON: untrusted text of the sender.</summary>
    public required string Content { get; set; }
    public int AttemptsLeft { get; set; }
}

public sealed class MailboxImportContext(
    DbContextOptions<MailboxImportContext> options
) : DbContext(options)
{
    public DbSet<ImportedFolder> Folders => Set<ImportedFolder>();
    public DbSet<ImportedMessage> Messages => Set<ImportedMessage>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        modelBuilder.Entity<ImportedFolder>(folder =>
        {
            folder.Property(row => row.ConnectionId).HasMaxLength(200);
            folder.Property(row => row.FolderId).HasMaxLength(2048);
            folder.Property(row => row.Version).IsConcurrencyToken();
        });
        modelBuilder.Entity<ImportedMessage>(message =>
        {
            message.Property(row => row.ConnectionId).HasMaxLength(200);
            message.Property(row => row.Identity).HasMaxLength(64);
            message.Property(row => row.InternetMessageId).HasMaxLength(998);
            message.Property(row => row.Subject).HasMaxLength(998);
            message.Property(row => row.SenderName).HasMaxLength(998);
            message.Property(row => row.SenderAddress).HasMaxLength(320);
            message
                .HasIndex(row => new { row.ConnectionId, row.Identity })
                .IsUnique();
            message.HasIndex(row => new
            {
                row.FolderImportId,
                row.AttemptsLeft,
            });
            message
                .HasOne<ImportedFolder>()
                .WithMany()
                .HasForeignKey(row => row.FolderImportId);
        });
    }
}

public sealed class MailboxImportJob(
    IMailboxReader reader,
    IDbContextFactory<MailboxImportContext> databases,
    TimeProvider clock
)
{
    // A page is saved whole, and each new message is one more sign-in.
    private const int PageSize = 10;
    private const int PagesPerRun = 20;
    private const int RetriesPerRun = 20;
    private const int AttemptsToReadAgain = 3;

    /// <summary>
    /// Imports what is new. Null means run again at the usual time, a value
    /// means run again after it. A run that overlaps another one fails with
    /// DbUpdateConcurrencyException or on the unique index and stores nothing
    /// of its page; a DbUpdateException that comes back is not a race.
    /// </summary>
    public async Task<TimeSpan?> RunAsync(
        int folderImportId,
        CancellationToken cancellationToken = default
    )
    {
        try
        {
            for (int page = 0; page < PagesPerRun; page++)
            {
                if (!await ReadPageAsync(folderImportId, cancellationToken))
                {
                    await ReadAgainAsync(folderImportId, cancellationToken);
                    return null;
                }
            }
            return TimeSpan.Zero;
        }
        catch (MailboxReadException error)
            when (error.Failure
                    is MailFailure.Unavailable
                        or MailFailure.Throttled
            )
        {
            // The saved cursor is still valid. IMAP names no wait of its own.
            return error.RetryAfter ?? TimeSpan.FromMinutes(5);
        }
        catch (MailboxReadException error)
        {
            await StopAsync(folderImportId, error.Failure, cancellationToken);
            return null;
        }
    }

    // True when there is more to read now.
    private async Task<bool> ReadPageAsync(
        int folderImportId,
        CancellationToken cancellationToken
    )
    {
        await using MailboxImportContext database =
            await databases.CreateDbContextAsync(cancellationToken);
        ImportedFolder folder = await database.Folders.SingleAsync(
            row => row.Id == folderImportId,
            cancellationToken
        );
        if (folder.Stopped is not null || folder.Failure is not null)
        {
            return false;
        }
        MailboxReadCursor? cursor = folder.Cursor is null
            ? null
            : JsonSerializer.Deserialize<MailboxReadCursor>(folder.Cursor);
        // Taken before the first call of a round, and kept until it ends.
        DateTimeOffset started = folder.RoundStartedAt ?? clock.GetUtcNow();
        MailboxReadPage page = await reader.ReadAsync(
            new(
                folder.ConnectionId,
                folder.DatabaseIndex,
                folder.FolderId,
                cursor,
                PageSize
            )
            {
                // The cursor already holds the bound of its round.
                ReceivedSince = cursor is null ? folder.ReceivedSince : null,
            },
            cancellationToken
        );
        folder.Version++;
        if (page.Restart is { } reason)
        {
            await RestartAsync(database, folder, reason, cancellationToken);
            await database.SaveChangesAsync(cancellationToken);
            return folder.Stopped is null;
        }
        await AddNewAsync(database, folder, page, cancellationToken);
        // Also for an empty page: its position is further on.
        folder.Cursor = JsonSerializer.Serialize(page.Next);
        folder.RoundStartedAt = page.HasMore ? started : null;
        if (!page.HasMore)
        {
            folder.CompletedRoundStartedAt = started;
        }
        // One transaction: the messages and the position that follows them.
        await database.SaveChangesAsync(cancellationToken);
        return page.HasMore;
    }

    private async Task AddNewAsync(
        MailboxImportContext database,
        ImportedFolder folder,
        MailboxReadPage page,
        CancellationToken cancellationToken
    )
    {
        string[] identities =
        [
            .. page.Messages.Select(message => message.Key.Identity),
        ];
        List<string> known = await database
            .Messages.Where(row =>
                row.ConnectionId == folder.ConnectionId
                && identities.Contains(row.Identity)
            )
            .Select(row => row.Identity)
            .ToListAsync(cancellationToken);
        foreach (MailboxMessage message in page.Messages)
        {
            if (known.Contains(message.Key.Identity))
            {
                continue;
            }
            MailboxContent? content = await reader.GetContentAsync(
                folder.ConnectionId,
                folder.DatabaseIndex,
                message.Key,
                cancellationToken
            );
            if (content is null)
            {
                // Deleted or moved since the list was read.
                continue;
            }
            database.Messages.Add(
                new ImportedMessage
                {
                    FolderImportId = folder.Id,
                    ConnectionId = folder.ConnectionId,
                    Identity = message.Key.Identity,
                    Key = JsonSerializer.Serialize(message.Key),
                    InternetMessageId = message.InternetMessageId,
                    Subject = message.Subject,
                    SenderName = message.From?.Name,
                    SenderAddress = message.From?.Address,
                    // PostgreSQL takes UTC only, and a server sends any offset.
                    ReceivedAt = message.ReceivedAt?.ToUniversalTime(),
                    Unreadable = message.Unreadable,
                    Incomplete = content.Incomplete,
                    Content = JsonSerializer.Serialize(content),
                    AttemptsLeft = content.Incomplete ? AttemptsToReadAgain : 0,
                }
            );
        }
    }

    private static async Task RestartAsync(
        MailboxImportContext database,
        ImportedFolder folder,
        MailboxRestart reason,
        CancellationToken cancellationToken
    )
    {
        folder.Cursor = null;
        folder.RoundStartedAt = null;
        switch (reason)
        {
            case MailboxRestart.CursorExpired:
                // Identities stay the same, so read everything and lose nothing.
                folder.ReceivedSince = null;
                break;
            case MailboxRestart.FolderReplaced:
                // Without a completed round the first bound stays.
                if (folder.CompletedRoundStartedAt is { } completed)
                {
                    folder.ReceivedSince = completed.AddDays(-1);
                }
                break;
            default:
                // Another account: a person chooses where to begin.
                folder.Stopped = reason;
                folder.ReceivedSince = null;
                folder.CompletedRoundStartedAt = null;
                // The keys of the old account can no longer be opened.
                foreach (
                    ImportedMessage waiting in await database
                        .Messages.Where(row =>
                            row.FolderImportId == folder.Id
                            && row.AttemptsLeft > 0
                        )
                        .ToListAsync(cancellationToken)
                )
                {
                    waiting.AttemptsLeft = 0;
                }
                break;
        }
    }

    // Comes back to messages that were stored with a part missing.
    private async Task ReadAgainAsync(
        int folderImportId,
        CancellationToken cancellationToken
    )
    {
        await using MailboxImportContext database =
            await databases.CreateDbContextAsync(cancellationToken);
        ImportedFolder folder = await database.Folders.SingleAsync(
            row => row.Id == folderImportId,
            cancellationToken
        );
        if (folder.Stopped is not null || folder.Failure is not null)
        {
            return;
        }
        List<ImportedMessage> waiting = await database
            .Messages.Where(row =>
                row.FolderImportId == folderImportId && row.AttemptsLeft > 0
            )
            .OrderByDescending(row => row.AttemptsLeft)
            .ThenBy(row => row.Id)
            .Take(RetriesPerRun)
            .ToListAsync(cancellationToken);
        foreach (ImportedMessage row in waiting)
        {
            MailboxContent? content = await reader.GetContentAsync(
                folder.ConnectionId,
                folder.DatabaseIndex,
                JsonSerializer.Deserialize<MailboxItemKey>(row.Key)!,
                cancellationToken
            );
            if (content is { Incomplete: false })
            {
                row.Content = JsonSerializer.Serialize(content);
                row.Incomplete = false;
            }
            // Gone or whole ends it; a part that stays missing ends it later.
            row.AttemptsLeft = content is { Incomplete: true }
                ? row.AttemptsLeft - 1
                : 0;
            await database.SaveChangesAsync(cancellationToken);
        }
    }

    private async Task StopAsync(
        int folderImportId,
        MailFailure failure,
        CancellationToken cancellationToken
    )
    {
        await using MailboxImportContext database =
            await databases.CreateDbContextAsync(cancellationToken);
        ImportedFolder folder = await database.Folders.SingleAsync(
            row => row.Id == folderImportId,
            cancellationToken
        );
        folder.Failure = failure;
        folder.Version++;
        await database.SaveChangesAsync(cancellationToken);
    }
}

/// <summary>The server and sign-in of a connection, here from configuration.</summary>
public sealed class ImportImapSettings(IConfiguration configuration)
    : IImapConnectionSettingsSource
{
    public Task<ImapConnectionSettings> ResolveAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(connection);
        // With tenant databases, add connection.DatabaseIndex to the path.
        IConfigurationSection server = configuration.GetSection(
            "Mailboxes:" + connection.Id
        );
        return Task.FromResult(
            new ImapConnectionSettings(server["Host"]!)
            {
                UserName = server["UserName"],
                Password = server["Password"],
            }
        );
    }
}

public static class MailboxImportRegistration
{
    // The host also registers IMailConnectionAuthority and the context factory.
    public static IServiceCollection AddMailboxImport(
        this IServiceCollection services
    )
    {
        services.AddTasselliImapMailboxReader<ImportImapSettings>();
        services.AddScoped<MailboxImportJob>();
        return services;
    }
}
