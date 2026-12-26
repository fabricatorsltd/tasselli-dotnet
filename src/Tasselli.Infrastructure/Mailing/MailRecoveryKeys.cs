using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Mailing;
using Tasselli.Application.Recovery;

namespace Tasselli.Infrastructure.Mailing;

// Reads the newest protected rows of the outbox before anything changes: a
// key ring that is too old fails on those first. It writes nothing.
internal sealed class MailKeysRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open,
    Func<IMailOutbox> outbox
) : IRecoveryStep, IRecoveryTables
{
    private const int Sample = 100;

    public string Name => "tasselli.mail.keys";

    public RecoveryStage Stage => RecoveryStage.Keys;

    public async ValueTask<bool> AppliesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return context.Model.FindEntityType(typeof(MailOutboxRecord))
            is not null;
    }

    public async ValueTask<string[]> TablesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return
            context
                .Model.FindEntityType(typeof(MailOutboxRecord))
                ?.GetSchemaQualifiedTableName()
                is { } table
            ? [table]
            : [];
    }

    public async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        await context.ContinueAsync(cancellationToken);
        MailKeyRingProbe probe = await outbox()
            .ProbeKeyRingAsync(Sample, cancellationToken);
        RecoveryStepResult result = RecoveryWork.Result(
            context,
            ("read", probe.Sampled - probe.Failed),
            ("unreadable", probe.Failed)
        );
        return
            probe.Sampled > 0
            && probe.Failed == probe.Sampled
            && !context.Request.AcceptUnreadableKeys
            ? result with
            {
                Outcome = RecoveryOutcome.Failed,
            }
            : result;
    }
}
