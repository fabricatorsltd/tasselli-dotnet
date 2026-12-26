using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Net.Sockets;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Mailing;

namespace Tasselli.Integrations.Tests;

public sealed class ConnectedMailboxReaderTests
{
    private static readonly DateTimeOffset Bound = new(
        2026,
        12,
        1,
        10,
        30,
        0,
        TimeSpan.FromHours(2)
    );

    [Fact]
    public async Task AConnectionOfAnotherDatabaseIsRefused()
    {
        var stub = new StubMailboxReader();
        // The authority answers from database 1, or without an index.
        foreach (short? index in new short?[] { 1, null })
        {
            var authority = new MailboxTestAuthority(
                StubMailboxReader.Connection() with
                {
                    DatabaseIndex = index,
                }
            );
            ConnectedMailboxReader reader = stub.Reader(authority);
            await FailsAsync(MailFailure.InvalidConfiguration, () =>
                reader.ReadAsync(new("fixture", 2, "INBOX"))
            );
        }
        Assert.Empty(stub.Requests);
    }

    [Fact]
    public async Task AnUnknownConnectionOrProviderIsUnavailable()
    {
        var stub = new StubMailboxReader();
        ConnectedMailboxReader reader = stub.Reader();
        await FailsAsync(MailFailure.Unavailable, () =>
            reader.ReadAsync(new("another", null, "INBOX"))
        );
        var graph = new StubMailboxReader
        {
            Provider = MailProvider.MicrosoftGraph,
        };
        await FailsAsync(MailFailure.Unavailable, () =>
            graph.Reader().ReadAsync(new("fixture", null, "INBOX"))
        );
        Assert.Empty(stub.Requests);
        Assert.Empty(graph.Requests);
    }

    [Fact]
    public async Task ACapabilityTheConnectionLacksStopsTheCallBeforeTheReader()
    {
        // The authority hands the connection over for any capability, and the
        // provider reader checks nothing.
        var stub = new StubMailboxReader();
        MailConnection connection = StubMailboxReader.Connection();
        ConnectedMailboxReader reader = stub.Reader(
            new MailboxTestAuthority(
                connection with
                {
                    Capabilities = MailCapability.Send,
                }
            )
        );
        await FailsAsync(MailFailure.AccessDenied, () =>
            reader.ReadAsync(new("fixture", null, "INBOX"))
        );
        await FailsAsync(MailFailure.AccessDenied, () =>
            reader.ListFoldersAsync("fixture", null)
        );
        Assert.Empty(stub.Requests);
    }

    [Fact]
    public async Task ArgumentsOutsideTheirBoundsReachNoReader()
    {
        const string canary = "canary\u0001";
        var stub = new StubMailboxReader();
        ConnectedMailboxReader reader = stub.Reader();
        MailboxItemKey key = StubMailboxReader.Key;
        var request = new MailboxReadRequest("fixture", null, "INBOX");
        MailboxReadCursor cursor = (await reader.ReadAsync(request)).Next!;
        stub.Requests.Clear();
        foreach (
            Func<Task> call in new Func<Task>[]
            {
                () => reader.ReadAsync(request with { PageSize = 0 }),
                () => reader.ReadAsync(request with { PageSize = 201 }),
                () => reader.ReadAsync(request with { FolderId = canary }),
                () =>
                    reader.ReadAsync(
                        request with
                        {
                            FolderId = MailConnection.EveryFolder,
                        }
                    ),
                () => reader.ReadAsync(request with { ConnectionId = canary }),
                () =>
                    reader.ReadAsync(
                        request with
                        {
                            Cursor = cursor,
                            ReceivedSince = Bound,
                        }
                    ),
                () => reader.ListFoldersAsync(canary, null),
                () =>
                    reader.GetContentAsync(
                        "fixture",
                        null,
                        key with
                        {
                            ItemId = canary,
                        }
                    ),
                () =>
                    reader.GetContentAsync(
                        "fixture",
                        null,
                        key with
                        {
                            Epoch = canary,
                        }
                    ),
                () =>
                    reader.OpenAttachmentAsync("fixture", null, key, canary, 1),
                () => reader.OpenAttachmentAsync("fixture", null, key, "1", 0),
                () =>
                    reader.OpenOriginalAsync("fixture", null, key, 150_000_001),
            }
        )
        {
            ArgumentException error =
                await Assert.ThrowsAnyAsync<ArgumentException>(call);
            Assert.DoesNotContain(
                "canary",
                error.Message,
                StringComparison.Ordinal
            );
        }
        Assert.Empty(stub.Requests);
        await reader.ReadAsync(request with { PageSize = 200 });
        Assert.Null(
            await reader.OpenOriginalAsync("fixture", null, key, 150_000_000)
        );
    }

    [Fact]
    public async Task AFolderThatWouldStandForEveryFolderIsNotOffered()
    {
        var stub = new StubMailboxReader
        {
            Folders =
            [
                new(MailConnection.EveryFolder, "Invoices"),
                new("a\r\nb", "Invoices"),
                new("Archive", "Arch\u0007ive"),
            ],
        };
        MailboxFolder folder = Assert.Single(
            await stub.Reader().ListFoldersAsync("fixture", null)
        );
        Assert.Equal(new("Archive", "Archive"), folder);
    }

    [Fact]
    public async Task TheBoundReachesEveryPageOfTheFirstRoundOnly()
    {
        var stub = new StubMailboxReader();
        int page = 0;
        stub.Page = (_, _) =>
            Task.FromResult(
                new MailboxProviderPage(
                    [
                        Message("1", Bound.AddTicks(-1)),
                        Message("2", Bound),
                        Message("3", null),
                        Message("4", null) with
                        {
                            Unreadable = true,
                        },
                        Message("2", Bound),
                    ],
                    // A position may hold the separator of the saved state.
                    "|" + ++page + "|",
                    page < 2
                )
            );
        ConnectedMailboxReader reader = stub.Reader();
        var request = new MailboxReadRequest("fixture", null, "INBOX");
        MailboxReadPage first = await reader.ReadAsync(
            request with
            {
                ReceivedSince = Bound,
            }
        );
        // What has no time is given, since leaving it out would lose it.
        Assert.Equal(
            ["2", "3", "4"],
            first.Messages.Select(message => message.Key.ItemId)
        );
        MailboxReadPage second = await reader.ReadAsync(
            request with
            {
                Cursor = first.Next,
            }
        );
        Assert.Equal(3, second.Messages.Length);
        MailboxReadPage third = await reader.ReadAsync(
            request with
            {
                Cursor = second.Next,
            }
        );
        Assert.Equal(4, third.Messages.Length);
        Assert.Equal<DateTimeOffset?>(
            [Bound, Bound, null],
            stub.Requests.Select(sent => sent.ReceivedSince)
        );
        Assert.Equal(
            [null, "|1|", "|2|"],
            stub.Requests.Select(sent => sent.State)
        );
    }

    [Fact]
    public async Task AStateLongerThanAllowedIsNeitherGivenNorTaken()
    {
        var stub = new StubMailboxReader();
        ConnectedMailboxReader reader = stub.Reader();
        var request = new MailboxReadRequest("fixture", null, "INBOX");
        string position = new('x', MailboxReadCursor.MaximumStateBytes - 3);
        stub.Page = (_, _) =>
            Task.FromResult(new MailboxProviderPage([], position, false));
        MailboxReadCursor cursor = (await reader.ReadAsync(request)).Next!;
        Assert.Equal(MailboxReadCursor.MaximumStateBytes, cursor.State.Length);
        await reader.ReadAsync(request with { Cursor = cursor });

        position += "x";
        await FailsAsync(MailFailure.Unavailable, () =>
            reader.ReadAsync(request)
        );
        await FailsAsync(MailFailure.InvalidConfiguration, () =>
            reader.ReadAsync(
                request with
                {
                    Cursor = cursor with { State = cursor.State + "x" },
                }
            )
        );
        foreach (
            string state in new[] { "", "1", "1|", "1||", "2||x", "1|-1|x" }
        )
        {
            await FailsAsync(MailFailure.InvalidConfiguration, () =>
                reader.ReadAsync(
                    request with
                    {
                        Cursor = cursor with { State = state },
                    }
                )
            );
        }
    }

    [Fact]
    public async Task APageThatBreaksTheContractIsRefused()
    {
        MailboxMessage message = Message("1", Bound);
        var restart = new MailboxProviderPage([], null, false)
        {
            Restart = MailboxRestart.CursorExpired,
        };
        foreach (
            MailboxProviderPage page in new[]
            {
                new([], null, false),
                new(default, "position", false),
                new([OfKey(key => key with { FolderId = "A" })], "p", false),
                new([OfKey(key => key with { MailboxId = "A" })], "p", false),
                new(
                    [OfKey(key => key with { Provider = MailProvider.Smtp })],
                    "p",
                    false
                ),
                // Without a cursor there is no position to lose.
                restart,
            }
        )
        {
            var stub = new StubMailboxReader
            {
                Page = (_, _) => Task.FromResult(page),
            };
            await FailsAsync(MailFailure.InvalidConfiguration, () =>
                stub.Reader().ReadAsync(new("fixture", null, "INBOX"))
            );
        }

        MailboxMessage OfKey(Func<MailboxItemKey, MailboxItemKey> change) =>
            message with
            {
                Key = change(message.Key),
            };
    }

    [Fact]
    public async Task AFailureOfASharedPartIsConvertedWithItsSafeFields()
    {
        MailboxReadException error = await ThrownAsync(
            new MailSubmissionException(
                MailFailure.Throttled,
                TimeSpan.FromSeconds(9),
                429
            )
            {
                Diagnostics = new(MailTransportCause.Protocol),
                ProviderErrorCode = "TooManyRequests",
            }
        );
        Assert.Equal(MailFailure.Throttled, error.Failure);
        Assert.Equal(TimeSpan.FromSeconds(9), error.RetryAfter);
        Assert.Equal(429, error.StatusCode);
        Assert.Equal(MailTransportCause.Protocol, error.Diagnostics!.Cause);
        Assert.Equal("TooManyRequests", error.ProviderErrorCode);
        // Nothing was sent, so no outcome is unknown.
        Assert.Equal(
            MailFailure.Unavailable,
            (
                await ThrownAsync(
                    new MailSubmissionException(MailFailure.UnknownOutcome)
                )
            ).Failure
        );
    }

    [Fact]
    public async Task ANetworkErrorKeepsItsCauseAndLosesItsText()
    {
        foreach (
            (Exception thrown, MailTransportCause cause) in new (
                Exception,
                MailTransportCause
            )[]
            {
                (new IOException("canary"), MailTransportCause.Io),
                (new TimeoutException("canary"), MailTransportCause.Timeout),
                (
                    new TaskCanceledException("canary"),
                    MailTransportCause.Timeout
                ),
                (
                    new HttpRequestException(
                        "canary",
                        new SocketException((int)SocketError.HostNotFound)
                    ),
                    MailTransportCause.Socket
                ),
                (
                    new IOException(
                        "canary",
                        new System.Security.Authentication.AuthenticationException(
                            "canary"
                        )
                    ),
                    MailTransportCause.Tls
                ),
            }
        )
        {
            MailboxReadException error = await ThrownAsync(thrown);
            Assert.Equal(MailFailure.Unavailable, error.Failure);
            Assert.Equal(cause, error.Diagnostics!.Cause);
            Assert.DoesNotContain(
                "canary",
                error.ToString(),
                StringComparison.Ordinal
            );
        }
        // A bug stays visible as one.
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            Throwing(new InvalidOperationException())
                .ReadAsync(new("fixture", null, "INBOX"))
        );
    }

    [Fact]
    public async Task ACallEndsAtItsDeadline()
    {
        var stub = new StubMailboxReader
        {
            Page = async (_, token) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
                throw new InvalidOperationException();
            },
        };
        ConnectedMailboxReader reader = stub.Reader(
            timeouts: MailboxTimeouts.Default with
            {
                Call = TimeSpan.FromMilliseconds(50),
            }
        );
        MailboxReadException error =
            await Assert.ThrowsAsync<MailboxReadException>(() =>
                reader
                    .ReadAsync(new("fixture", null, "INBOX"))
                    // Without the deadline it would go on.
                    .WaitAsync(TimeSpan.FromSeconds(10))
            );
        Assert.Equal(MailFailure.Unavailable, error.Failure);
        Assert.Equal(MailTransportCause.Timeout, error.Diagnostics!.Cause);
    }

    [Fact]
    public async Task ADownloadFromAFolderOutOfReachIsClosed()
    {
        var content = new MemoryStream([1]);
        var stub = new StubMailboxReader
        {
            CurrentFolder = "Private",
            Download = () => new(content),
        };
        Assert.Null(
            await stub.Reader()
                .OpenOriginalAsync("fixture", null, StubMailboxReader.Key, 10)
        );
        Assert.False(content.CanRead);
    }

    [Fact]
    public void ASecondReaderOfOneProviderFailsAtStart()
    {
        ServiceCollection services = [];
        services.AddTasselliConnectedMail();
        // Sending alone brings no reader.
        Assert.DoesNotContain(services, service =>
            service.ServiceType == typeof(IMailboxReader)
        );
        services
            .AddSingleton<IMailConnectionAuthority>(
                new MailboxTestAuthority(StubMailboxReader.Connection())
            )
            .AddSingleton<IMailboxProviderReader>(new StubMailboxReader())
            .AddSingleton<IMailboxProviderReader>(
                new StubMailboxReader { Provider = MailProvider.MicrosoftGraph }
            )
            // As the registrations of two readers do.
            .AddTasselliMailboxReader()
            .AddTasselliMailboxReader();
        using (ServiceProvider provider = services.BuildServiceProvider())
        {
            provider.GetRequiredService<IStartupValidator>().Validate();
            Assert.NotNull(provider.GetRequiredService<IMailboxReader>());
        }
        services.AddSingleton<IMailboxProviderReader>(new StubMailboxReader());
        using ServiceProvider twice = services.BuildServiceProvider();
        Assert.Throws<OptionsValidationException>(() =>
            twice.GetRequiredService<IStartupValidator>().Validate()
        );
    }

    [Fact]
    public async Task TheCountersNameTheProviderAndNothingOfTheMailbox()
    {
        using var listener = new MeterListener();
        ConcurrentQueue<(string Name, long Value, string Tags)> seen = [];
        listener.InstrumentPublished = (instrument, listening) =>
        {
            if (
                instrument.Name.StartsWith(
                    "tasselli.mail.mailbox.",
                    StringComparison.Ordinal
                )
            )
            {
                listening.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (instrument, value, tags, _) =>
                seen.Enqueue(
                    (
                        instrument.Name["tasselli.mail.mailbox.".Length..],
                        value,
                        string.Join(',', tags.ToArray())
                    )
                )
        );
        listener.Start();
        // The meter is shared by every test of the process; this provider is
        // used by no other test of the reader.
        const MailProvider provider = MailProvider.Smtp;
        MailboxItemKey key = StubMailboxReader.Key with { Provider = provider };
        var stub = new StubMailboxReader
        {
            Provider = provider,
            Page = (_, _) =>
                Task.FromResult(
                    new MailboxProviderPage(
                        [
                            Message("1", null) with
                            {
                                Key = key,
                            },
                            Message("1", null) with
                            {
                                Key = key,
                            },
                        ],
                        "position",
                        false
                    )
                ),
            Download = () => new(new MemoryStream([1, 2, 3])),
        };
        ConnectedMailboxReader reader = stub.Reader(
            new MailboxTestAuthority(
                StubMailboxReader.Connection() with
                {
                    Provider = provider,
                }
            )
        );
        await reader.ReadAsync(new("fixture", null, "INBOX"));
        await FailsAsync(MailFailure.AccessDenied, () =>
            reader.ReadAsync(new("fixture", null, "Private"))
        );
        await using (
            MailboxDownload? file = await reader.OpenOriginalAsync(
                "fixture",
                null,
                key,
                3
            )
        )
        {
            await file!.Content.CopyToAsync(Stream.Null);
        }
        Assert.Equal(
            [
                ("bytes", 3, "[provider, Smtp]"),
                ("calls", 3, "[provider, Smtp]"),
                ("failures", 1, "[provider, Smtp],[failure, AccessDenied]"),
                ("messages", 1, "[provider, Smtp]"),
            ],
            seen.Where(item =>
                    item.Tags.Contains("Smtp", StringComparison.Ordinal)
                )
                .GroupBy(item => (item.Name, item.Tags))
                .Select(group =>
                    (
                        group.Key.Name,
                        group.Sum(item => item.Value),
                        group.Key.Tags
                    )
                )
                .OrderBy(item => item.Name, StringComparer.Ordinal)
        );
    }

    private static MailboxMessage Message(
        string id,
        DateTimeOffset? receivedAt
    ) =>
        new(
            StubMailboxReader.Key with
            {
                ItemId = id,
            },
            null,
            null,
            null,
            receivedAt,
            null,
            false
        );

    private static ConnectedMailboxReader Throwing(Exception error) =>
        new StubMailboxReader
        {
            Page = (_, _) => Task.FromException<MailboxProviderPage>(error),
        }.Reader();

    private static Task<MailboxReadException> ThrownAsync(Exception error) =>
        Assert.ThrowsAsync<MailboxReadException>(() =>
            Throwing(error).ReadAsync(new("fixture", null, "INBOX"))
        );

    private static async Task FailsAsync(MailFailure failure, Func<Task> call)
    {
        MailboxReadException error =
            await Assert.ThrowsAsync<MailboxReadException>(call);
        Assert.Equal(failure, error.Failure);
    }
}
