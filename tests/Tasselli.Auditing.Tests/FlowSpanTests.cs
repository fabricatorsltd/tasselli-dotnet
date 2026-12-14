using System.Diagnostics;
using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The seal, checkpoint and verify spans over a real chain: each appears with
// its counts, an idle seal pass leaves none, and no tag carries the chain,
// the actor or an entry text.
[Collection(FlowSpanCollection.Name)]
public sealed class FlowSpanTests
{
    [Fact]
    public async Task SealCheckpointAndVerifySpansCarryCountsOnly()
    {
        using var spans = new FlowSpans();
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b", "c", "d", "e", "f", "g");

        Assert.Equal(7, await f.SealAsync());
        Assert.Equal(0, await f.SealAsync());
        AuditVerificationReport report = await f.VerifyAsync();

        Activity seal = Assert.Single(spans.Named("tasselli.audit.seal"));
        Assert.Equal("7", spans.Tag(seal, "tasselli.audit.sealed"));
        int size = f.Settings.BatchSize;
        Assert.Equal(
            ((7 + size - 1) / size).ToString(CultureInfo.InvariantCulture),
            spans.Tag(seal, "tasselli.audit.batches")
        );
        // The two checkpoints of the seal run inside it.
        Activity[] checkpoints = spans.Named("tasselli.audit.checkpoint");
        Assert.Equal(2, checkpoints.Length);
        Assert.All(checkpoints, span =>
        {
            Assert.Equal(seal.Id, span.ParentId);
            Assert.Equal("True", spans.Tag(span, "tasselli.audit.written"));
        });
        Activity verify = Assert.Single(spans.Named("tasselli.audit.verify"));
        Assert.Equal(
            report.EntriesChecked.ToString(CultureInfo.InvariantCulture),
            spans.Tag(verify, "tasselli.audit.entries_checked")
        );
        Assert.Equal(
            "2",
            spans.Tag(verify, "tasselli.audit.checkpoints_verified")
        );
        // The report the caller receives: the entry after the last
        // checkpoint is consistent but not authenticated.
        Assert.Equal("source", spans.Tag(verify, "tasselli.audit.input"));
        Assert.Equal("1", spans.Tag(verify, "tasselli.audit.issues"));
        Assert.Equal(
            "Unauthenticated",
            spans.Tag(verify, "tasselli.audit.first_issue")
        );
        spans.AssertClean(
            "Records:default",
            "Records",
            "staff-1",
            AuditFixture.Staff.DisplayName!,
            AuditFixture.Staff.ContextKey!
        );
    }

    [Fact]
    public async Task AVerificationThatFindsAnIssueNamesItsKindOnly()
    {
        using var spans = new FlowSpans();
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b", "c");
        Guid edited = (await f.EntriesAsync())[1].Id;
        await using (AuditTestContext db = f.CreateDbContext())
        {
            await db.Set<AuditEntryRecord>()
                .Where(row => row.Id == edited)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.DisplayName, "Mallory")
                );
        }

        await f.SealAsync();
        await f.VerifyAsync();

        Activity verify = Assert.Single(spans.Named("tasselli.audit.verify"));
        Assert.Equal("1", spans.Tag(verify, "tasselli.audit.issues"));
        Assert.Equal(
            "ContentMismatch",
            spans.Tag(verify, "tasselli.audit.first_issue")
        );
        spans.AssertClean(
            "Mallory",
            edited.ToString("D"),
            edited.ToString("N")
        );
    }
}
