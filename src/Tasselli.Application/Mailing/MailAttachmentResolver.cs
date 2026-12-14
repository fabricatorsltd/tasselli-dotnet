using System.Collections.Immutable;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Tasselli.Application.Mailing;

/// <summary>
/// Where a resolution comes from. The outbox dispatcher names the item and
/// bounds its wait for the memory budget; a direct send leaves both null and
/// waits at most SourceTimeout.
/// </summary>
public sealed record MailAttachmentResolveContext
{
    public Guid? OutboxItemId { get; init; }

    public string? AppId { get; init; }

    /// <summary>
    /// The longest wait for the memory budget before MailAttachmentBusyException;
    /// null waits SourceTimeout and then fails with Unavailable.
    /// </summary>
    public TimeSpan? ReleaseAfter { get; init; }

    public override string ToString() => "[mail attachment resolve context]";
}

/// <summary>
/// A mail whose references are replaced by verified bytes. Dispose it after
/// the transport returns or throws: that returns the memory budget.
/// </summary>
public sealed class MailAttachmentResolution : IDisposable
{
    private readonly IDisposable? _reservation;

    public OutgoingMail Mail { get; }

    internal MailAttachmentResolution(
        OutgoingMail mail,
        IDisposable? reservation
    )
    {
        Mail = mail;
        _reservation = reservation;
    }

    public void Dispose() => _reservation?.Dispose();

    public override string ToString() => "[mail attachment resolution]";
}

public static class MailAttachments
{
    /// <summary>
    /// Turns the references of a direct send into verified content, waiting
    /// at most SourceTimeout for the node's memory budget.
    /// </summary>
    public static Task<MailAttachmentResolution> ResolveAsync(
        OutgoingMail mail,
        IMailAttachmentSource? source,
        MailAttachmentPolicy policy,
        short? databaseIndex,
        CancellationToken cancellationToken
    ) =>
        ResolveAsync(
            mail,
            source,
            policy,
            databaseIndex,
            new MailAttachmentResolveContext(),
            cancellationToken
        );

    /// <summary>
    /// Checks the attachments, reserves the whole length of every reference
    /// from the node's budget in one step, then reads each one and compares
    /// its length and SHA-256 with the reference. Every attempt resolves
    /// again, so a retry sends the pinned bytes or nothing. A mail without
    /// references is returned as it is.
    /// </summary>
    public static async Task<MailAttachmentResolution> ResolveAsync(
        OutgoingMail mail,
        IMailAttachmentSource? source,
        MailAttachmentPolicy policy,
        short? databaseIndex,
        MailAttachmentResolveContext context,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await ResolveCoreAsync(
                mail,
                source,
                policy,
                databaseIndex,
                context,
                cancellationToken
            );
        }
        catch (MailAttachmentException error)
        {
            MailTelemetry.AttachmentsFailed.Add(
                1,
                new KeyValuePair<string, object?>(
                    "reason",
                    error.Failure.ToString()
                )
            );
            throw;
        }
        catch (MailAttachmentBusyException)
        {
            MailTelemetry.AttachmentsFailed.Add(
                1,
                new KeyValuePair<string, object?>("reason", "Busy")
            );
            throw;
        }
    }

    private static async Task<MailAttachmentResolution> ResolveCoreAsync(
        OutgoingMail mail,
        IMailAttachmentSource? source,
        MailAttachmentPolicy policy,
        short? databaseIndex,
        MailAttachmentResolveContext context,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(mail);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(context);
        if (mail.Attachments.IsDefault)
        {
            throw new ArgumentException("Mail exceeds its submission bounds.");
        }
        if (!policy.TryValidate(mail.Attachments, true, out _))
        {
            throw new MailAttachmentException(MailAttachmentFailure.NotAllowed);
        }
        long total = mail.Attachments.Sum(attachment =>
            attachment.Reference?.Length ?? 0
        );
        if (total == 0)
        {
            return new(mail, null);
        }
        if (source is null)
        {
            throw new MailAttachmentException(MailAttachmentFailure.Missing)
            {
                NoSource = true,
            };
        }
        MailAttachmentBudget.Reservation reservation = await ReserveAsync(
            total,
            policy,
            context,
            cancellationToken
        );
        try
        {
            ImmutableArray<MailAttachment>.Builder resolved =
                ImmutableArray.CreateBuilder<MailAttachment>(
                    mail.Attachments.Length
                );
            foreach (MailAttachment attachment in mail.Attachments)
            {
                if (attachment.Reference is not { } reference)
                {
                    resolved.Add(attachment);
                    continue;
                }
                resolved.Add(
                    MailAttachment.FromContent(
                        attachment.FileName,
                        attachment.MediaType,
                        await ReadAsync(
                            source,
                            new(
                                reference,
                                databaseIndex,
                                context.OutboxItemId,
                                context.AppId
                            ),
                            policy.SourceTimeout,
                            cancellationToken
                        )
                    )
                );
                MailTelemetry.AttachmentsResolved.Add(1);
                MailTelemetry.AttachmentBytes.Record(reference.Length);
            }
            ImmutableArray<MailAttachment> files = resolved.MoveToImmutable();
            if (!policy.TryValidate(files, false, out _))
            {
                throw new MailAttachmentException(
                    MailAttachmentFailure.NotAllowed
                );
            }
            return new(mail with { Attachments = files }, reservation);
        }
        catch
        {
            reservation.Dispose();
            throw;
        }
    }

    private static async Task<MailAttachmentBudget.Reservation> ReserveAsync(
        long total,
        MailAttachmentPolicy policy,
        MailAttachmentResolveContext context,
        CancellationToken cancellationToken
    )
    {
        TimeSpan wait = context.ReleaseAfter ?? policy.SourceTimeout;
        MailAttachmentBudget.Reservation? reservation =
            await policy.Budget.ReserveAsync(
                total,
                wait < TimeSpan.Zero ? TimeSpan.Zero : wait,
                context.OutboxItemId,
                cancellationToken
            );
        return reservation
            ?? (
                context.ReleaseAfter is null
                    ? throw new MailAttachmentException(
                        MailAttachmentFailure.Unavailable
                    )
                    : throw new MailAttachmentBusyException()
            );
    }

    // One buffer of exactly Length bytes, hashed while it fills. The timeout
    // covers the open call and the whole read, and a source that ignores its
    // token is abandoned rather than awaited.
    private static async Task<ImmutableArray<byte>> ReadAsync(
        IMailAttachmentSource source,
        MailAttachmentRequest request,
        TimeSpan timeout,
        CancellationToken cancellationToken
    )
    {
        MailAttachmentReference reference = request.Reference;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        limit.CancelAfter(timeout);
        try
        {
            Task<Stream?> opening = source.OpenAsync(request, limit.Token);
            Stream? stream;
            try
            {
                stream = await opening.WaitAsync(limit.Token);
            }
            catch (OperationCanceledException)
            {
                _ = opening.ContinueWith(
                    static task =>
                    {
                        if (task.IsCompletedSuccessfully)
                        {
                            task.Result?.Dispose();
                        }
                    },
                    TaskScheduler.Default
                );
                throw;
            }
            if (stream is null)
            {
                throw new MailAttachmentException(
                    MailAttachmentFailure.Missing
                );
            }
            bool abandoned = false;
            try
            {
                int length = checked((int)reference.Length);
                byte[] buffer = new byte[length];
                using var hash = IncrementalHash.CreateHash(
                    HashAlgorithmName.SHA256
                );
                int filled = 0;
                while (filled < length)
                {
                    int read = await stream
                        .ReadAsync(buffer.AsMemory(filled), limit.Token)
                        .AsTask()
                        .WaitAsync(limit.Token);
                    if (read == 0)
                    {
                        break;
                    }
                    hash.AppendData(buffer, filled, read);
                    filled += read;
                }
                byte[] probe = new byte[1];
                if (
                    filled != length
                    || await stream
                        .ReadAsync(probe, limit.Token)
                        .AsTask()
                        .WaitAsync(limit.Token) > 0
                    || !string.Equals(
                        Convert.ToHexStringLower(hash.GetHashAndReset()),
                        reference.Sha256,
                        StringComparison.Ordinal
                    )
                )
                {
                    throw new MailAttachmentException(
                        MailAttachmentFailure.Mismatch
                    );
                }
                return ImmutableCollectionsMarshal.AsImmutableArray(buffer);
            }
            catch (OperationCanceledException)
            {
                abandoned = true;
                throw;
            }
            finally
            {
                // A source stuck in DisposeAsync must not hold the caller
                // past its timeout either.
                if (abandoned)
                {
                    _ = stream.DisposeAsync().AsTask();
                }
                else
                {
                    await stream.DisposeAsync();
                }
            }
        }
        catch (OperationCanceledException)
            when (!cancellationToken.IsCancellationRequested)
        {
            throw new MailAttachmentException(
                MailAttachmentFailure.Unavailable
            );
        }
        catch (Exception error)
            when (error
                    is not MailAttachmentException
                        and not OperationCanceledException
            )
        {
            throw new MailAttachmentException(
                MailAttachmentFailure.Unavailable,
                error
            );
        }
    }
}
