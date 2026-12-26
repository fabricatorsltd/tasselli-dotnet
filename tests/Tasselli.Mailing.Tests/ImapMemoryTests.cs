using Tasselli.Application.Mailing;

namespace Tasselli.Integrations.Tests;

/// <summary>Runs alone, because it counts what the whole process allocates.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class ImapMemoryCollection
{
    public const string Name = "Memory of the IMAP reader";
}

/// <summary>Structures that would take more than 500 MB without the limits.</summary>
[Collection(ImapMemoryCollection.Name)]
public sealed class ImapMemoryTests
{
    [Theory]
    [InlineData("(", 3)]
    [InlineData("(\"a\" ", 4)]
    public async Task AStructureOfAMillionLevelsTakesLittleMemory(
        string part,
        int connections
    )
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver(
            "Auto-Submitted: no\nContent-Type: text/plain\n\nbody"
        );
        MailboxItemKey key = await mailbox.KeyAsync(1);
        string levels = string.Concat(Enumerable.Repeat(part, 1_000_000));
        mailbox.Server.On = async exchange =>
        {
            if (
                !exchange.Command.Contains(
                    "BODYSTRUCTURE",
                    StringComparison.Ordinal
                )
            )
            {
                return false;
            }
            await exchange.CompleteAsync(
                $"* 1 FETCH (UID 1 BODYSTRUCTURE {levels})\r\n"
            );
            return true;
        };
        long before = GC.GetTotalAllocatedBytes(precise: true);
        MailboxContent content = (await mailbox.ContentAsync(key))!;
        long allocated = GC.GetTotalAllocatedBytes(precise: true) - before;
        // The server of the test takes a part of it, once as a string and once
        // as bytes for each attempt.
        Assert.InRange(allocated, 0, 30_000_000 + 8L * levels.Length);
        Assert.True(content.Incomplete);
        Assert.False(content.Headers.IsAutomatic);
        Assert.Null(content.Text);
        // One attempt when it passed a limit, which it would do again, and two
        // when MailKit refused it first.
        Assert.Equal(connections, mailbox.Server.Connections);
    }
}
