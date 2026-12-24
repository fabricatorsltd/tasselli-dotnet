using System.Collections.Immutable;
using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.Secrets;
using Tasselli.Authentication;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Security.DataProtection;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

public sealed class MailOutboxProtectorTests
{
    private const string Subject = "ada@example.test";

    // The registered protector refuses every call, so a place that still used
    // it would fail here.
    [Fact]
    public async Task EveryMailPathUsesTheProtectorOfTheOutbox()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var shared = new RefusingProtector();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
            {
                services.AddTasselliMailOutboxProtector(_ => Own());
                services.AddTasselliMailErasure<MailOutboxContext>();
            },
            previews: options =>
            {
                options.Enabled = true;
                options.MaskPersonalData = false;
            },
            protector: shared
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        Guid sent = (
            await outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item(Subject, model: new { Name = Subject })
            )
        ).ItemId;

        Assert.Equal(1, await DispatchAsync(provider));

        Assert.Single(transport.Sent);
        IMailPreviewReader previews =
            provider.GetRequiredService<IMailPreviewReader>();
        Assert.Contains(
            Subject,
            (await previews.ReadAsync(sent))!.TextBody,
            StringComparison.Ordinal
        );
        Guid copied = await CopyAsync(outbox);
        Assert.Equal(
            new MailKeyRingProbe(1, 0),
            await outbox.ProbeKeyRingAsync(10)
        );

        ImmutableArray<SubjectErasureStoreReport> reports = await EraseAsync(
            provider
        );

        Assert.All(reports, report => Assert.Equal(0, report.Unreadable));
        Assert.Equal(
            1,
            reports.Single(report => report.Store == "mail_previews").Redacted
        );
        Assert.DoesNotContain(
            Subject,
            (await previews.ReadAsync(sent))!.TextBody,
            StringComparison.Ordinal
        );
        Assert.Equal(1, await DispatchAsync(provider));
        OutgoingMail copy = transport.Sent.Single(mail =>
            mail.MessageId.StartsWith(
                copied.ToString("N"),
                StringComparison.Ordinal
            )
        );
        Assert.Empty(copy.Cc);
        Assert.Equal(0, shared.Calls);
    }

    [Fact]
    public async Task EveryTenantMailPathUsesTheProtectorOfTheOutbox()
    {
        await using var fixture = new MailTenantFixture(2);
        await fixture.InitializeAsync();
        var shared = new RefusingProtector();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
            {
                services.AddSingleton<IBinarySecretProtector>(shared);
                services.AddTasselliMailOutboxProtector(_ => Own());
                services.AddTasselliTenantMailErasure();
            }
        );
        TenantDatabase database = fixture.Database(1);
        IMailOutbox outbox = provider
            .GetRequiredService<ITenantMailOutbox>()
            .For(database);
        await CopyAsync(outbox);
        Assert.Equal(
            new MailKeyRingProbe(1, 0),
            await outbox.ProbeKeyRingAsync(10)
        );

        ImmutableArray<SubjectErasureStoreReport> reports = await EraseAsync(
            provider
        );
        await provider
            .GetRequiredService<MailOutboxTenantDispatcher>()
            .PassAsync(database, default);

        Assert.All(reports, report => Assert.Equal(0, report.Unreadable));
        Assert.Empty(Assert.Single(transport.Sent).Cc);
        Assert.Equal(0, shared.Calls);
    }

    [Fact]
    public async Task AnItemWrittenBeforeTheOutboxHadItsProtectorIsLost()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        await using (ServiceProvider before = fixture.Services(new()))
        {
            await before
                .GetRequiredService<IMailOutbox>()
                .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        }
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
                services.AddTasselliMailOutboxProtector(_ => Own())
        );
        Assert.Equal(
            new MailKeyRingProbe(1, 1),
            await provider
                .GetRequiredService<IMailOutbox>()
                .ProbeKeyRingAsync(10)
        );

        Assert.Equal(1, await DispatchAsync(provider));

        Assert.Empty(transport.Sent);
        await using MailOutboxContext context = fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(MailOutboxState.Failed, row.State);
        Assert.Equal("PayloadUnreadable", row.LastError);
        Assert.Null(row.Payload);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheProtectorCanBeRegisteredBeforeOrAfterTheOutbox(
        bool before
    )
    {
        IBinarySecretProtector own = Own();
        var services = new ServiceCollection();
        services.AddSingleton<IBinarySecretProtector>(new RefusingProtector());
        if (before)
        {
            services.AddTasselliMailOutboxProtector(_ => own);
        }
        services.AddTasselliMailOutbox<MailOutboxContext>(_ => { });
        if (!before)
        {
            services.AddTasselliMailOutboxProtector(_ => own);
        }
        await using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Same(own, Resolve(provider));
        Assert.IsType<RefusingProtector>(
            provider.GetRequiredService<IBinarySecretProtector>()
        );
    }

    [Fact]
    public async Task WithoutItsOwnTheOutboxUsesTheRegisteredProtector()
    {
        var shared = new RefusingProtector();
        var services = new ServiceCollection();
        services.AddSingleton<IBinarySecretProtector>(shared);
        services.AddTasselliMailOutbox<MailOutboxContext>(_ => { });
        await using ServiceProvider provider = services.BuildServiceProvider();
        IBinarySecretProtector protector = Resolve(provider);

        Assert.Throws<CryptographicException>(() =>
            protector.Protect(new("mail", ["x"]), [1], 1)
        );
        Assert.Throws<CryptographicException>(() =>
            protector.Unprotect(new("mail", ["x"]), [1], 1)
        );

        Assert.Equal(2, shared.Calls);
    }

    // A host that registers the public types itself has only one protector.
    [Fact]
    public async Task TypesRegisteredByHandUseTheRegisteredProtector()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        Guid sent;
        await using (
            ServiceProvider seed = fixture.Services(new(), previews: options =>
                options.Enabled = true
            )
        )
        {
            IMailOutbox writer = seed.GetRequiredService<IMailOutbox>();
            sent = (
                await writer.EnqueueAndSaveAsync(MailOutboxFixture.Item())
            ).ItemId;
            Assert.Equal(1, await DispatchAsync(seed));
            await writer.EnqueueAndSaveAsync(MailOutboxFixture.Item());
        }
        var shared = new RefusingProtector();
        var services = new ServiceCollection();
        services.AddLogging();
        services.Configure<MailOutboxOptions>(options =>
        {
            options.MessageIdDomain = "mail.test";
            options.DefaultFrom = "noreply@app.test";
        });
        services.AddSingleton<TimeProvider>(fixture.Clock);
        services.AddSingleton<IDbContextFactory<MailOutboxContext>>(fixture);
        services.AddSingleton<IBinarySecretProtector>(shared);
        services.AddSingleton<IMailOutboxWriter, UnusedWriter>();
        services.AddSingleton<IMailOutbox, EfMailOutbox<MailOutboxContext>>();
        services.AddSingleton<
            IMailPreviewReader,
            EfMailPreviewStore<MailOutboxContext>
        >();
        services.AddSingleton<MailOutboxDispatcher<MailOutboxContext>>();
        await using ServiceProvider provider = services.BuildServiceProvider(
            new ServiceProviderOptions { ValidateOnBuild = true }
        );

        Assert.Equal(
            new MailKeyRingProbe(1, 1),
            await provider
                .GetRequiredService<IMailOutbox>()
                .ProbeKeyRingAsync(10)
        );
        Assert.Equal(1, shared.Calls);
        Assert.Null(
            await provider
                .GetRequiredService<IMailPreviewReader>()
                .ReadAsync(sent)
        );
        Assert.Equal(2, shared.Calls);
        Assert.Equal(1, await DispatchAsync(provider));
        Assert.Equal(3, shared.Calls);
    }

    [Fact]
    public async Task AMissingProtectorIsStillFoundWhenTheContainerIsBuilt()
    {
        await using var fixture = new MailOutboxFixture();
        var services = new ServiceCollection();
        services.AddSingleton<IDbContextFactory<MailOutboxContext>>(fixture);
        services.AddTasselliMailOutbox<MailOutboxContext>(_ => { });

        AggregateException error = Assert.Throws<AggregateException>(() =>
            services.BuildServiceProvider(
                new ServiceProviderOptions { ValidateOnBuild = true }
            )
        );

        Assert.Contains(error.InnerExceptions, inner =>
            inner.Message.Contains(
                nameof(IBinarySecretProtector),
                StringComparison.Ordinal
            )
        );
    }

    [Fact]
    public async Task AFactoryThatReturnsNullIsRefused()
    {
        var services = new ServiceCollection();
        services.AddTasselliMailOutboxProtector(_ => null!);
        await using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Throws<InvalidOperationException>(() => Resolve(provider));
    }

    private static IBinarySecretProtector Resolve(ServiceProvider provider) =>
        provider.GetRequiredKeyedService<IBinarySecretProtector>(
            MailOutboxRegistration.ProtectorKey
        );

    private static DataProtectionSecretProtector Own() =>
        new(new EphemeralDataProtectionProvider());

    // Another person's queued mail that names the subject in copy.
    private static async Task<Guid> CopyAsync(IMailOutbox outbox) =>
        (
            await outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item("bob@example.test") with
                {
                    Cc = [Subject],
                }
            )
        ).ItemId;

    private static Task<int> DispatchAsync(ServiceProvider provider) =>
        provider
            .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
            .DispatchOnceAsync();

    private static Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
        ServiceProvider provider
    ) =>
        Assert
            .Single(provider.GetServices<ISubjectErasureStore>())
            .EraseAsync(
                new(
                    Guid.NewGuid(),
                    "cloud",
                    TestUserIds.Of("user-1").ToString("D"),
                    AuthenticationRules.SubjectKey(
                        new("cloud", TestUserIds.Of("user-1"))
                    ),
                    MailOutboxFixture.Start
                )
                {
                    MailAddresses = [Subject],
                },
                default
            );

    private sealed class UnusedWriter : IMailOutboxWriter
    {
        public Task<MailOutboxEnqueueResult> EnqueueAsync(
            MailOutboxItem item,
            DbContext context,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<bool> AddMarkerAsync(
            string key,
            DbContext context,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<IReadOnlySet<string>> ExistingMarkersAsync(
            IReadOnlyList<string> keys,
            DbContext context,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();
    }

    private sealed class RefusingProtector : IBinarySecretProtector
    {
        public int Calls { get; private set; }

        public byte[] Protect(
            SecretProtectionScope scope,
            ReadOnlySpan<byte> plaintext,
            int maximumPlaintextBytes
        ) => throw Refuse();

        public byte[] Unprotect(
            SecretProtectionScope scope,
            byte[] ciphertext,
            int maximumPlaintextBytes
        ) => throw Refuse();

        private CryptographicException Refuse()
        {
            Calls++;
            return new("The shared protector was used.");
        }
    }
}
