using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// The retention host holds neither the checkpoint signing key nor a sealer
// (AT 8.2); the registration the docs show must start as written.
public sealed class AuditRetentionHostTests
{
    [Fact]
    public async Task TheDocumentedRetentionHostStarts()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        using IHost host = Build(f, _ => { });

        await host.StartAsync();
        await host.StopAsync();
    }

    [Fact]
    public async Task RetentionWithTheAuditSealerFailsToStart()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        using IHost host = Build(
            f,
            services =>
                services.AddTasselliAuditSealer<RetentionContext>(options =>
                    options.Signing.Keys = [new("k1", AuditFixture.Pem())]
                )
        );

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync()
            );
        Assert.Contains("without a checkpoint signer or sealer", error.Message);
    }

    [Fact]
    public async Task RetentionWithTheSealingAccessChainFailsToStart()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        using IHost host = Build(
            f,
            services =>
            {
                services.AddSingleton<IAuditCheckpointSigner>(f.Signer);
                services.AddTasselliAccessChain<RetentionContext>();
            }
        );

        await Assert.ThrowsAnyAsync<Exception>(() => host.StartAsync());
    }

    [Fact]
    public async Task RetentionWithoutTheAccessChainRecorderFailsToStart()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        using IHost host = Build(f, _ => { }, recorder: false);

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync()
            );
        Assert.Contains("AddTasselliAccessChainRecorder", error.Message);
    }

    [Fact]
    public void ARetentionKeySharedWithACheckpointKeyIsRefused()
    {
        string pem = AuditFixture.Pem();
        using var checkpoint = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions { Keys = [new("k1", pem)] }
        );
        var options = new AuditRetentionOptions
        {
            Signing = new AuditCheckpointSigningOptions
            {
                Keys = [new("r1", AuditFixture.Pem())],
            },
            Classes = new(StringComparer.Ordinal) { [""] = AuditRetentionFixture.Year },
            CheckpointKeys = checkpoint.PublicKeys,
        };
        Assert.True(options.IsValid());

        // Same key id, another key.
        options.Signing = new AuditCheckpointSigningOptions
        {
            Keys = [new("k1", AuditFixture.Pem())],
        };
        Assert.False(options.IsValid());

        // Same key under another id.
        options.Signing = new AuditCheckpointSigningOptions
        {
            Keys = [new("r1", pem)],
        };
        Assert.False(options.IsValid());
    }

    private static IHost Build(
        AuditRetentionFixture f,
        Action<IServiceCollection> extra,
        bool recorder = true
    )
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        IServiceCollection services = builder.Services;
        services.AddLogging();
        services.AddSingleton<IDbContextFactory<RetentionContext>>(f);
        services.AddSingleton<IAuthenticationStateProtector>(
            new DataProtectionAuthenticationStateProtector(
                new EphemeralDataProtectionProvider()
            )
        );
        services.AddTasselliSingleTenantDatabase<RetentionContext>(
            retentionContextFactory: _ => f
        );
        if (recorder)
        {
            services.AddTasselliAccessChainRecorder<RetentionContext>();
        }
        services.AddTasselliAuditRetention(options =>
        {
            options.Signing = new AuditCheckpointSigningOptions
            {
                Keys = [new("r1", AuditFixture.Pem())],
            };
            options.Classes[""] = AuditRetentionFixture.Year;
            options.CheckpointKeys = f.Signer.PublicKeys;
        });
        extra(services);
        return builder.Build();
    }
}
