using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Mailing.MailKit;

namespace Tasselli.Integrations.Tests;

public sealed class MailOutboxRefusedMailTests
{
    [Fact]
    public async Task AMailRefusedBeforeItIsSentEndsFailedWithoutItsContent()
    {
        await using var fixture = new MailOutboxFixture();
        await RunAsync(fixture);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresAMailRefusedBeforeItIsSentEndsFailedWithoutItsContent()
    {
        await using var fixture = new MailOutboxFixture(postgres: true);
        await RunAsync(fixture);
    }

    private static async Task RunAsync(MailOutboxFixture fixture)
    {
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        // Nothing listens there, and no connection is tried.
        var smtp = new SmtpMailTransport(
            Options.Create(
                new SmtpOptions
                {
                    Host = "127.0.0.1",
                    Port = 1,
                    Security = SmtpSecurity.UnencryptedLoopback,
                }
            ),
            fixture.Clock
        );
        var transport = new RecordingTransport
        {
            Behavior = (mail, token) =>
                smtp.SubmitAsync(
                    mail with
                    {
                        To = ["ada@example.test, eve@example.test"],
                    },
                    token
                ),
        };
        await using ServiceProvider provider = fixture.Services(transport);
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        Assert.Equal(
            1,
            await provider
                .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
                .DispatchOnceAsync()
        );

        await using MailOutboxContext context = fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(MailOutboxState.Failed, row.State);
        Assert.Null(row.Payload);
        Assert.Null(row.RenderedPayload);
        MailDeliveryLogRecord log = await context
            .Set<MailDeliveryLogRecord>()
            .SingleAsync();
        Assert.Equal(MailDeliveryStatus.Failed, log.Status);
        Assert.Equal(MailFailure.Rejected, log.Failure);
    }
}
