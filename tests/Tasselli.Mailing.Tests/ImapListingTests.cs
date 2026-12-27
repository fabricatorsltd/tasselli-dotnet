using System.Globalization;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MailKit;

namespace Tasselli.Integrations.Tests;

/// <summary>Pages of an IMAP folder with gaps, broken messages and a server that lies.</summary>
public sealed class ImapListingTests
{
    // An answer MailKit cannot read, which costs the connection.
    private const string Broken =
        "UID 3 RFC822.SIZE server-text-canary INTERNALDATE \"";

    [Fact]
    public async Task ALargeGapCostsFewSearchesAndAFullFolderBehindItIsRead()
    {
        await using var mailbox = new ImapFixture();
        ScriptedFolder folder = mailbox.Server.Folders[ImapFixture.Folder];
        Deliver(mailbox, 1);
        folder.LastUid = 3_999_999_999;
        Deliver(mailbox, 2);

        MailboxReadPage page = await mailbox.ReadAsync();
        Assert.Equal(["1", "4000000000", "4000000001"], Uids(page));
        Assert.False(page.HasMore);
        Assert.InRange(Count(mailbox, "UID SEARCH"), 2, 12);
    }

    [Fact]
    public async Task AWindowWhoseAnswerIsTooLongIsMadeSmaller()
    {
        await using var mailbox = new ImapFixture();
        ScriptedFolder folder = mailbox.Server.Folders[ImapFixture.Folder];
        folder.LastUid = 100_000;
        Deliver(mailbox, 60_000);

        MailboxReadPage page = await mailbox.ReadAsync(pageSize: 5);
        Assert.Equal(
            ["100001", "100002", "100003", "100004", "100005"],
            Uids(page)
        );
        Assert.True(page.HasMore);
        Assert.Equal(2, mailbox.Server.Connections);
    }

    [Fact]
    public async Task OnlyMessagesThatWereAskedForAreListedAndEachOnce()
    {
        await using var mailbox = new ImapFixture();
        Deliver(mailbox, 3);
        mailbox.Server.On = async exchange =>
        {
            if (IsList(exchange))
            {
                // Another UID, none at all, a repeated one and a sequence
                // number nobody has.
                await exchange.CompleteAsync(
                    $"* 9 FETCH ({List(mailbox, 1).Replace("UID 1", "UID 77", StringComparison.Ordinal)})\r\n"
                        + $"* 8 FETCH ({List(mailbox, 1)["UID 1 ".Length..]})\r\n"
                        + $"* 1 FETCH ({List(mailbox, 1)})\r\n"
                        + $"* 2 FETCH ({List(mailbox, 1)})\r\n"
                        + $"* 3 FETCH ({List(mailbox, 2)})\r\n"
                        + $"* 4 FETCH ({List(mailbox, 3)})\r\n"
                );
                return true;
            }
            if (Is(exchange, "UID SEARCH"))
            {
                // The last message again, as for a range that ends in a star.
                await exchange.CompleteAsync("* SEARCH 3 2 1 1 78 79\r\n");
                return true;
            }
            return false;
        };
        MailboxReadPage page = await mailbox.ReadAsync();
        Assert.Equal(["1", "2", "3"], Uids(page));
        Assert.All(page.Messages, message => Assert.False(message.Unreadable));
        Assert.False(page.HasMore);
    }

    // FIRST and LAST are the ends of what was searched, and MIDDLE is between.
    [Theory]
    [InlineData("FIRST:LAST")]
    [InlineData("LAST:FIRST")]
    [InlineData("MIDDLE:LAST,FIRST:MIDDLE")]
    [InlineData("LAST:MIDDLE,MIDDLE:FIRST")]
    [InlineData("FIRST:MIDDLE,MIDDLE:LAST")]
    [InlineData("FIRST:MIDDLE,MIDDLE,FIRST:LAST,LAST,LAST")]
    [InlineData("MIDDLE:4294967295,1:MIDDLE")]
    [InlineData("4294967295:1")]
    public async Task ASearchAnswerInAnyOrderLosesNoMessage(string answer)
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Capabilities += " ESEARCH";
        Deliver(mailbox, 120);
        mailbox.Server.On = async exchange =>
        {
            if (!Is(exchange, "UID SEARCH"))
            {
                return false;
            }
            uint[] ends =
            [
                .. exchange
                    .Command.Split(' ')[^1]
                    .Split(':')
                    .Select(end =>
                        uint.Parse(end, CultureInfo.InvariantCulture)
                    ),
            ];
            string uids = answer
                .Replace("FIRST", $"{ends[0]}", StringComparison.Ordinal)
                .Replace("LAST", $"{ends[^1]}", StringComparison.Ordinal)
                .Replace(
                    "MIDDLE",
                    $"{(ends[0] + ends[^1]) / 2}",
                    StringComparison.Ordinal
                );
            await exchange.CompleteAsync(
                $"* ESEARCH (TAG \"{exchange.Tag}\") UID ALL {uids}\r\n"
            );
            return true;
        };
        (List<MailboxMessage> messages, int pages) = await mailbox.RoundAsync();
        Assert.Equal(
            Enumerable.Range(1, 120).Select(uid => $"{uid}"),
            messages.Select(message => message.Key.ItemId)
        );
        Assert.Equal(3, pages);
        Assert.All(messages, message => Assert.False(message.Unreadable));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(5000)]
    public async Task ARangeWithoutAnEndIsNotWalked(uint start)
    {
        await using var mailbox = new ImapFixture();
        ScriptedFolder folder = mailbox.Server.Folders[ImapFixture.Folder];
        mailbox.Server.Capabilities += " ESEARCH";
        folder.LastUid = start - 1;
        Deliver(mailbox, 1);
        MailboxReadCursor cursor = (await mailbox.ReadAsync()).Next!;
        Deliver(mailbox, 1);
        mailbox.Server.On = async exchange =>
        {
            if (!Is(exchange, "UID SEARCH"))
            {
                return false;
            }
            await exchange.CompleteAsync(
                $"* ESEARCH (TAG \"{exchange.Tag}\") UID ALL 1:4294967295\r\n"
            );
            return true;
        };
        Assert.Equal([$"{start + 1}"], Uids(await mailbox.ReadAsync(cursor)));
    }

    [Theory]
    [InlineData("answer")]
    [InlineData("silent")]
    [InlineData("closed")]
    [InlineData("unterminated")]
    public async Task AMessageThatBreaksTheListIsUnreadableAndTheRestIsRead(
        string how
    )
    {
        await using var mailbox = new ImapFixture();
        Deliver(mailbox, 5);
        mailbox.Server.On = async exchange =>
        {
            if (!IsList(exchange) || !Asks(exchange, 3))
            {
                return false;
            }
            // The messages before it arrive, and the reader has them before it
            // takes the next piece.
            string before = string.Concat(
                new uint[] { 1, 2 }
                    .Where(uid => Asks(exchange, uid))
                    .Select(uid => $"* {uid} FETCH ({List(mailbox, uid)})\r\n")
            );
            if (before.Length > 0)
            {
                await mailbox.SendAfterAsync(TimeSpan.Zero, exchange, before);
            }
            await mailbox.SendAfterAsync(
                TimeSpan.Zero,
                exchange,
                how == "unterminated"
                    // The rest of the answer is inside the quotes, and the
                    // client waits for more.
                    ? $"* 3 FETCH (UID 3 INTERNALDATE \"01-Dec-2026)\r\n{exchange.Tag} OK done\r\n"
                    : $"* 3 FETCH ({Broken}"
            );
            switch (how)
            {
                case "silent" or "unterminated":
                    await exchange.FallSilentAsync();
                    break;
                case "closed":
                    throw new IOException();
                default:
                    await exchange.CompleteAsync(")\r\n");
                    break;
            }
            return true;
        };
        (List<MailboxMessage> messages, int pages) = await mailbox.WaitOutAsync(
            mailbox.RoundAsync(),
            ImapTimeouts.Default.Stall
        );
        Assert.Equal(
            ["1", "2", "3", "4", "5"],
            messages.Select(message => message.Key.ItemId)
        );
        MailboxMessage bad = messages[2];
        Assert.True(bad.Unreadable);
        Assert.Null(bad.Subject);
        Assert.Equal(64, bad.Key.Identity.Length);
        Assert.Equal(1, messages.Count(message => message.Unreadable));
        Assert.Equal(1, pages);
    }

    [Fact]
    public async Task AFolderFullOfBrokenMessagesIsReadToItsEnd()
    {
        await using var mailbox = new ImapFixture();
        Deliver(mailbox, 4);
        mailbox.Server.On = async exchange =>
        {
            if (!IsList(exchange))
            {
                return false;
            }
            await exchange.CompleteAsync($"* 1 FETCH ({Broken})\r\n");
            return true;
        };
        (List<MailboxMessage> messages, int pages) = await mailbox.RoundAsync();
        Assert.Equal(
            ["1", "2", "3", "4"],
            messages.Select(message => message.Key.ItemId)
        );
        Assert.All(messages, message => Assert.True(message.Unreadable));
        // Three new connections are the most for one page.
        Assert.Equal(2, pages);
    }

    [Fact]
    public async Task LongSubjectsAreReadAndAHeaderPastTheLimitIsUnreadable()
    {
        await using var mailbox = new ImapFixture();
        // Together they are more than one command may bring.
        for (int index = 0; index < 40; index++)
        {
            mailbox.Server.Deliver(
                $"Subject: {string.Concat(Enumerable.Repeat("0123456789\n ", 1000))}\n\nbody"
            );
        }
        // One field too long for MailKit, and one header for a whole command.
        mailbox.Server.Deliver(
            $"Subject: {string.Concat(Enumerable.Repeat("0123456789\n ", 4000))}\n\nbody"
        );
        mailbox.Server.Deliver(
            $"Subject: {string.Concat(Enumerable.Repeat("0123456789\n ", 40_000))}\n\nbody"
        );
        mailbox.Server.Deliver("Subject: last\n\nbody");

        (List<MailboxMessage> messages, _) = await mailbox.RoundAsync();
        Assert.Equal(43, messages.Count);
        Assert.Equal(
            ["41", "42"],
            messages
                .Where(message => message.Unreadable)
                .Select(message => message.Key.ItemId)
        );
        Assert.Equal(998, messages[0].Subject!.Length);
        Assert.Equal("last", messages[^1].Subject);
    }

    [Fact]
    public async Task AMessageTheServerLeavesOutIsUnreadableAndADeletedOneIsNot()
    {
        await using var mailbox = new ImapFixture();
        Deliver(mailbox, 4);
        ScriptedFolder folder = mailbox.Server.Folders[ImapFixture.Folder];
        mailbox.Server.On = async exchange =>
        {
            if (!IsList(exchange))
            {
                return false;
            }
            folder.Messages.RemoveAll(message => message.Uid == 2);
            await exchange.CompleteAsync(
                $"* 1 FETCH ({List(mailbox, 1)})\r\n* 3 FETCH ({List(mailbox, 4)})\r\n"
            );
            return true;
        };
        MailboxReadPage page = await mailbox.ReadAsync();
        Assert.Equal(["1", "3", "4"], Uids(page));
        Assert.Equal(
            [false, true, false],
            page.Messages.Select(message => message.Unreadable)
        );
        Assert.False(page.HasMore);
    }

    [Fact]
    public async Task ANumberingThatChangesDuringACallEndsIt()
    {
        await using var mailbox = new ImapFixture();
        Deliver(mailbox, 2);
        MailboxReadPage saved = await mailbox.ReadAsync();
        MailboxItemKey key = saved.Messages[0].Key;
        Deliver(mailbox, 1);
        mailbox.Server.On = async exchange =>
        {
            if (!Is(exchange, "UID SEARCH"))
            {
                return false;
            }
            await exchange.CompleteAsync(
                "* OK [UIDVALIDITY 8] new\r\n* SEARCH 1 2 3\r\n"
            );
            return true;
        };
        Assert.Equal(
            MailboxRestart.FolderReplaced,
            (await mailbox.ReadAsync(saved.Next)).Restart
        );
        Assert.Null(await mailbox.ContentAsync(key));
        // Without a position there is nothing to restart.
        await ImapFixture.FailsAsync(
            MailFailure.Unavailable,
            MailTransportCause.Protocol,
            () => mailbox.ReadAsync()
        );
    }

    [Fact]
    public async Task ABoundIsSearchedTwoDaysEarlierAndABadDateDoesNotHideAMessage()
    {
        await using var mailbox = new ImapFixture();
        var old = new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero);
        mailbox.Server.Deliver("Subject: old\n\nbody", old);
        mailbox.Server.Deliver("Subject: older\n\nbody", old);
        var bound = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);

        // Nothing matches, and the position is the end of the folder.
        MailboxReadPage empty = await mailbox.ReadAsync(since: bound);
        Assert.True(empty.Messages.IsEmpty);
        Assert.False(empty.HasMore);
        Assert.Contains(mailbox.Server.Commands, command =>
            command.EndsWith("SINCE 29-Nov-2026", StringComparison.Ordinal)
        );

        mailbox.Server.Deliver("Subject: new\n\nbody", old);
        Assert.Equal(["3"], Uids(await mailbox.ReadAsync(empty.Next)));

        mailbox.Server.Deliver("Subject: undated\n\nbody", bound);
        mailbox.Server.On = async exchange =>
        {
            if (!IsList(exchange))
            {
                return false;
            }
            await exchange.CompleteAsync(
                $"* 4 FETCH ({List(mailbox, 4).Replace("01-Dec-2026", "99-Foo-2026", StringComparison.Ordinal)})\r\n"
            );
            return true;
        };
        MailboxMessage undated = Assert.Single(
            (await mailbox.ReadAsync(since: bound)).Messages
        );
        Assert.Equal("undated", undated.Subject);
        Assert.Null(undated.ReceivedAt);
    }

    [Fact]
    public async Task ACallThatRunsOutOfTimeReturnsWhatItHas()
    {
        await using var mailbox = new ImapFixture();
        Deliver(mailbox, 3);
        ScriptedFolder folder = mailbox.Server.Folders[ImapFixture.Folder];
        folder.LastUid = 2000;
        Deliver(mailbox, 1);
        int searches = 0;
        mailbox.Server.On = async exchange =>
        {
            if (Is(exchange, "UID SEARCH") && ++searches == 2)
            {
                await exchange.FallSilentAsync();
            }
            return false;
        };
        MailboxReadPage page = await mailbox.WaitOutAsync(
            mailbox.ReadAsync(),
            ImapTimeouts.Default.Hard
        );
        Assert.Equal(["1", "2", "3"], Uids(page));
        Assert.True(page.HasMore);
        Assert.Equal(["2001"], Uids(await mailbox.ReadAsync(page.Next)));
    }

    [Fact]
    public async Task AMessageWithLittleMoreThanADateIsRead()
    {
        await using var mailbox = new ImapFixture();
        var received = new DateTimeOffset(2026, 12, 1, 10, 0, 0, TimeSpan.Zero);
        mailbox.Server.Deliver(
            "Date: Tue, 1 Dec 2026 10:00:00 +0000\nTo: a@example.test\n\nbody",
            received
        );
        mailbox.Server.Deliver("X-Other: a\n\nbody", received);
        mailbox.Server.Deliver("X-Other: a\n\nbody", received.AddYears(-1));

        MailboxReadPage page = await mailbox.ReadAsync(since: received);
        // The last one is older than the bound, also without its fields.
        Assert.Equal(["1", "2"], Uids(page));
        Assert.Equal(
            [false, true],
            page.Messages.Select(message => message.Unreadable)
        );
        Assert.All(page.Messages, message =>
            Assert.Equal(received, message.ReceivedAt)
        );
    }

    [Fact]
    public async Task ASlowListReturnsTheMessagesThatArrived()
    {
        await using var mailbox = new ImapFixture();
        Deliver(mailbox, 50);
        var slow = new TaskCompletionSource<ImapExchange>();
        mailbox.Server.On = async exchange =>
        {
            if (IsList(exchange) && slow.TrySetResult(exchange))
            {
                await exchange.FallSilentAsync();
            }
            return false;
        };
        Task<MailboxReadPage> call = mailbox.ReadAsync();
        ImapExchange exchange = await slow.Task;
        await mailbox.SendAfterAsync(
            TimeSpan.FromSeconds(1),
            exchange,
            string.Concat(
                new uint[] { 1, 2, 4 }.Select(uid =>
                    $"* {uid} FETCH ({List(mailbox, uid)})\r\n"
                )
            )
        );
        // The reader takes this only after it has read what came before.
        await mailbox.SendAfterAsync(
            TimeSpan.FromSeconds(1),
            exchange,
            "* 3 FETCH (UID 3 INTERNALDATE \""
        );
        await mailbox.TrickleAsync(
            exchange,
            "0",
            ImapTimeouts.Default.Hard - TimeSpan.FromSeconds(2)
        );
        MailboxReadPage page = await call;
        // The third is not lost behind the fourth.
        Assert.Equal(["1", "2"], Uids(page));
        Assert.True(page.HasMore);
        Assert.Equal(
            Enumerable.Range(3, 48).Select(uid => $"{uid}"),
            Uids(await mailbox.ReadAsync(page.Next))
        );
    }

    [Fact]
    public async Task ABrokenListWithoutANewConnectionReturnsWhatArrived()
    {
        await using var mailbox = new ImapFixture();
        Deliver(mailbox, 4);
        int signIns = 0;
        bool broken = false;
        mailbox.Server.On = async exchange =>
        {
            if (exchange.Verb == "AUTHENTICATE" && ++signIns == 2)
            {
                mailbox.Clock.Advance(ImapTimeouts.Default.Hard);
            }
            if (!IsList(exchange) || broken)
            {
                return false;
            }
            broken = true;
            await mailbox.SendAfterAsync(
                TimeSpan.Zero,
                exchange,
                $"* 1 FETCH ({List(mailbox, 1)})\r\n* 2 FETCH ({List(mailbox, 2)})\r\n"
            );
            await exchange.SendAsync($"* 3 FETCH ({Broken}");
            return true;
        };
        MailboxReadPage page = await mailbox.ReadAsync();
        Assert.Equal(["1", "2"], Uids(page));
        Assert.True(page.HasMore);
        Assert.Equal(["3", "4"], Uids(await mailbox.ReadAsync(page.Next)));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACallThatBeginsLateMovesThePosition(bool signIn)
    {
        await using var mailbox = new ImapFixture();
        Deliver(mailbox, 2);
        TimeSpan late = ImapTimeouts.Default.Soft + TimeSpan.FromSeconds(1);
        if (signIn)
        {
            mailbox.Server.On = exchange =>
            {
                if (exchange.Verb == "AUTHENTICATE")
                {
                    mailbox.Clock.Advance(late);
                }
                return Task.FromResult(false);
            };
            MailboxReadPage slow = await mailbox.ReadAsync();
            Assert.Equal(["1", "2"], Uids(slow));
            return;
        }
        MailboxItemKey key = await mailbox.KeyAsync(1);
        await using MailboxDownload first = (await mailbox.OriginalAsync(key))!;
        using IDisposable second = await mailbox.Places.TakeAsync(
            "fixture",
            null,
            download: false,
            CancellationToken.None
        );
        Task<MailboxReadPage> call = mailbox.ReadAsync();
        mailbox.Clock.Advance(late);
        second.Dispose();
        Assert.Equal(["1", "2"], Uids(await call));
    }

    [Fact]
    public async Task ASilentMessageDoesNotBlockTheFolderOfASlowServer()
    {
        await using var mailbox = new ImapFixture();
        Deliver(mailbox, 3);
        mailbox.Server.On = async exchange =>
        {
            if (exchange.Verb == "AUTHENTICATE")
            {
                mailbox.Clock.Advance(TimeSpan.FromSeconds(4.5));
            }
            if (IsList(exchange) && Asks(exchange, 1))
            {
                await exchange.FallSilentAsync();
            }
            return false;
        };
        (List<MailboxMessage> messages, _) = await mailbox.WaitOutAsync(
            mailbox.RoundAsync(),
            ImapTimeouts.Default.Stall
        );
        Assert.Equal(
            [("1", true), ("2", false), ("3", false)],
            messages.Select(message => (message.Key.ItemId, message.Unreadable))
        );
    }

    [Theory]
    [InlineData("* 0 EXISTS")]
    [InlineData("* 4294967295 EXISTS")]
    [InlineData("* OK [UIDNEXT 4294967295] ok")]
    [InlineData("* OK [UIDNEXT 0] ok")]
    public async Task WhatTheServerForeseesIsNotThePosition(string line)
    {
        await using var mailbox = new ImapFixture();
        Deliver(mailbox, 2);
        mailbox.Server.On = async exchange =>
        {
            if (exchange.Verb == "EXAMINE")
            {
                await exchange.SendAsync(line + "\r\n");
            }
            return false;
        };
        MailboxReadPage page = await mailbox.ReadAsync();
        Assert.Equal(["1", "2"], Uids(page));
        Deliver(mailbox, 1);
        Assert.Equal(["3"], Uids(await mailbox.ReadAsync(page.Next)));
    }

    [Theory]
    [InlineData("1.x.7.1.1")]
    [InlineData("2.ACCOUNT.7.1.1")]
    [InlineData("1.ACCOUNT.0.1.1")]
    [InlineData("1.ACCOUNT.7.2.1")]
    [InlineData("1.ACCOUNT.7.01.1")]
    [InlineData("1.ACCOUNT.7.1.4294967296")]
    [InlineData("1.ACCOUNT.7.1")]
    public void ADamagedPositionIsRefused(string state)
    {
        string text = state.Replace(
            "ACCOUNT",
            new string('a', 64),
            StringComparison.Ordinal
        );
        MailboxReadException error = Assert.Throws<MailboxReadException>(() =>
            ImapPosition.Parse(text)
        );
        Assert.Equal(MailFailure.InvalidConfiguration, error.Failure);
    }

    [Fact]
    public async Task TheListReadsWhatASenderWrote()
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver(
            """
            Subject: =?windows-1252?Q?L=92offerta_=80_5?= =?koi8-r?B?8NLJ18XU?=
            From: =?iso-8859-1?Q?Caff=E8?= <sales@example.test>
            Message-ID: <one@example.test> (comment)
            Content-Type: multipart/mixed; boundary=x

            body
            """
        );
        // One character in two words, as many senders divide it.
        mailbox.Server.Deliver(
            "Subject: =?utf-8?Q?caff=C3?= =?utf-8?Q?=A8?=\nContent-Type: text/plain\n\nbody"
        );
        mailbox.Server.Deliver(
            "Subject: =?x-unknown?B?////?=\nFrom: broken <<<\nContent-Type: text/plain\n\nbody"
        );
        MailboxReadPage page = await mailbox.ReadAsync();
        MailboxMessage first = page.Messages[0];
        Assert.Equal(
            "L\u2019offerta \u20AC 5\u041F\u0440\u0438\u0432\u0435\u0442",
            first.Subject
        );
        Assert.Equal(new("Caff\u00E8", "sales@example.test"), first.From);
        Assert.Equal("one@example.test", first.InternetMessageId);
        Assert.True(first.HasAttachments);
        Assert.Equal(
            new(2026, 12, 1, 10, 30, 0, TimeSpan.Zero),
            first.ReceivedAt
        );
        Assert.Equal("caff\u00E8", page.Messages[1].Subject);
        Assert.False(page.Messages[2].Unreadable);
        Assert.False(page.Messages[1].HasAttachments);
    }

    private static void Deliver(ImapFixture mailbox, int count)
    {
        for (int index = 0; index < count; index++)
        {
            mailbox.Server.Deliver("Subject: a\n\nbody");
        }
    }

    private static string[] Uids(MailboxReadPage page) =>
        [.. page.Messages.Select(message => message.Key.ItemId)];

    private static int Count(ImapFixture mailbox, string command) =>
        mailbox.Server.Commands.Count(line =>
            line.Contains(command, StringComparison.Ordinal)
        );

    private static bool Is(ImapExchange exchange, string command) =>
        exchange.Command.StartsWith(command, StringComparison.Ordinal);

    private static bool IsList(ImapExchange exchange) =>
        exchange.Command.Contains("HEADER.FIELDS", StringComparison.Ordinal);

    private static bool Asks(ImapExchange exchange, uint uid) =>
        exchange
            .Command.Split(' ')[2]
            .Split(',')
            .Select(range =>
                range
                    .Split(':')
                    .Select(number =>
                        uint.Parse(number, CultureInfo.InvariantCulture)
                    )
                    .ToArray()
            )
            .Any(range => uid >= range[0] && uid <= range[^1]);

    // The honest answer about one message.
    private static string List(ImapFixture mailbox, uint uid) =>
        ScriptedImapServer.Items(
            mailbox
                .Server.Folders[ImapFixture.Folder]
                .Messages.Single(message => message.Uid == uid),
            "INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER.FIELDS (SUBJECT FROM MESSAGE-ID CONTENT-TYPE)]"
        );
}
