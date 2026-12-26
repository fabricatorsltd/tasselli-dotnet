using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Mailing;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

public sealed class GraphConsentedMailTests
{
    private const long Ceiling = 4_000_000;

    [Theory]
    [InlineData(null, false, false)]
    [InlineData(null, true, true)]
    [InlineData(true, false, true)]
    [InlineData(true, true, true)]
    [InlineData(false, false, false)]
    [InlineData(false, true, false)]
    public async Task TheAnswerOfTheTokenSourceComesBeforeTheOption(
        bool? answer,
        bool option,
        bool sent
    )
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        var source = new Source { Allows = () => answer };
        using GraphMailTransport transport = Transport(server, source, option);
        if (sent)
        {
            await transport.SubmitAsync(source.Host.Connection, Large());
            Assert.StartsWith("list drafts,", server.Steps);
            Assert.EndsWith(",send", server.Steps);
            Assert.Equal(["allows", "token"], source.Asked.Take(2));
            Assert.Single(source.Asked, asked => asked == "allows");
            return;
        }
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(source.Host.Connection, Large())
            );
        Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
        Assert.Equal(
            MailSizeLimitKind.ProviderRequest,
            error.SizeViolation?.Kind
        );
        Assert.Equal(["allows"], source.Asked);
        Assert.Empty(server.Calls);
    }

    [Fact]
    public async Task AMailThatFitsOneRequestAsksForItsTokenOnly()
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        var source = new Source { Allows = () => false };
        using GraphMailTransport transport = Transport(server, source, true);
        await transport.SubmitAsync(
            source.Host.Connection,
            Mail(LargeGraphServer.Pdf("a.pdf", 100_000))
        );
        Assert.Equal("sendMail", server.Steps);
        Assert.Equal(["token"], source.Asked);
    }

    [Fact]
    public async Task ASmallMailboxWhoseConsentEndedDoesNotHoldALargeMail()
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        var source = new Source
        {
            Allows = () => false,
            Token = () =>
                throw new MailSubmissionException(
                    MailFailure.AuthenticationRequired
                )
                {
                    Hold = true,
                },
        };
        using GraphMailTransport transport = Transport(server, source, true);
        MailSubmissionException large =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(source.Host.Connection, Large())
            );
        Assert.Equal(MailFailure.MessageTooLarge, large.Failure);
        Assert.False(large.Hold);
        Assert.Equal(["allows"], source.Asked);

        MailSubmissionException small =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(source.Host.Connection, Mail())
            );
        Assert.True(small.Hold);
        Assert.Equal(MailTransportNames.Graph, small.Transport);
        Assert.Empty(server.Calls);
    }

    [Theory]
    [InlineData("error", MailFailure.Unavailable)]
    [InlineData("cancelled", MailFailure.Unavailable)]
    [InlineData("unknown", MailFailure.Unavailable)]
    [InlineData("throttled", MailFailure.Throttled)]
    public async Task ASourceThatCannotAnswerNeverLeavesAnUnknownOutcome(
        string cause,
        MailFailure expected
    )
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        var source = new Source
        {
            Allows = () =>
                throw cause switch
                {
                    "error" => new InvalidOperationException(),
                    "cancelled" => new OperationCanceledException(),
                    "unknown" => new MailSubmissionException(
                        MailFailure.UnknownOutcome
                    ),
                    _ => new MailSubmissionException(MailFailure.Throttled),
                },
        };
        using GraphMailTransport transport = Transport(server, source, true);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(source.Host.Connection, Large())
            );
        Assert.Equal(expected, error.Failure);
        Assert.Equal(["allows"], source.Asked);
        Assert.Empty(server.Calls);
    }

    [Theory]
    [InlineData(true, 3_999_999, false)]
    [InlineData(true, 4_000_000, true)]
    [InlineData(false, 3_999_999, true)]
    public void ConsentedMailboxesNeedTheWholeRequestCeiling(
        bool consented,
        long requestBytes,
        bool valid
    )
    {
        foreach (bool first in new[] { true, false })
        {
            var services = new ServiceCollection();
            if (consented && first)
            {
                services.AddSingleton<MailboxTokensEnabled>();
            }
            services.AddTasselliGraphMail(options =>
                options.MaximumRequestBytes = requestBytes
            );
            if (consented && !first)
            {
                services.AddSingleton<MailboxTokensEnabled>();
            }
            using ServiceProvider provider = services.BuildServiceProvider();
            Exception? error = Record.Exception(() =>
                provider.GetRequiredService<IStartupValidator>().Validate()
            );
            if (valid)
            {
                Assert.Null(error);
                continue;
            }
            Assert.IsType<OptionsValidationException>(error);
        }
    }

    private static GraphMailTransport Transport(
        LargeGraphServer server,
        Source source,
        bool option
    ) =>
        new(
            Options.Create(
                new GraphMailOptions
                {
                    ServiceRoot = server.Root,
                    AllowUnencryptedLoopback = true,
                    MaximumRequestBytes = Ceiling,
                    LargeMessages = option,
                }
            ),
            source.Host,
            source,
            TimeProvider.System
        );

    private static OutgoingMail Large() =>
        Mail(LargeGraphServer.Pdf("l.pdf", 3_200_000));

    private static OutgoingMail Mail(params MailAttachment[] files) =>
        new(
            "consented@example.test",
            "sender@example.test",
            ["recipient@example.test"],
            "Subject",
            "Plain body"
        )
        {
            Attachments = [.. files],
        };

    private sealed class Source : IMailAccessTokenSource
    {
        public MailAuthority Host { get; } = new();
        public List<string> Asked { get; } = [];
        public Func<bool?> Allows { get; init; } = () => null;
        public Action? Token { get; init; }

        public Task<MailAccessToken> GetAsync(
            MailConnection connection,
            MailTokenAudience audience,
            CancellationToken cancellationToken
        )
        {
            Asked.Add("token");
            Token?.Invoke();
            return Host.GetAsync(connection, audience, cancellationToken);
        }

        public Task<bool?> AllowsLargeMessagesAsync(
            MailConnection connection,
            CancellationToken cancellationToken
        )
        {
            Asked.Add("allows");
            return Task.FromResult(Allows());
        }
    }
}
