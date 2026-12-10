using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Auditing;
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
        using IHost host = Build(f, services =>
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
        using IHost host = Build(f, services =>
        {
            services.AddSingleton<IAuditCheckpointSigner>(f.Signer);
            services.AddTasselliAccessChain<RetentionContext>();
        });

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
    public async Task RetentionWithoutARetentionPrincipalFailsToStart()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        using IHost host = Build(f, _ => { }, principal: false);

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync()
            );
        Assert.StartsWith(
            "Retention is registered without a retention database principal",
            error.Message,
            StringComparison.Ordinal
        );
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
            Classes = new(StringComparer.Ordinal)
            {
                [""] = AuditRetentionFixture.Year,
            },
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

        // Same key under another id, its base64 wrapped as PEM bodies are.
        string text = checkpoint.PublicKeys[0].PublicKey;
        options.CheckpointKeys =
        [
            checkpoint.PublicKeys[0] with
            {
                KeyId = "k2",
                PublicKey = text[..64] + "\n" + text[64..],
            },
        ];
        Assert.False(options.IsValid());
    }

    [Theory]
    [InlineData("s12.c-acme")]
    [InlineData("s12.c-acme.r2")]
    [InlineData("s0.c-x_1.a-b_c")]
    [InlineData("s12.c-acme.r2.x")]
    [InlineData("s12.c-acme.2r")]
    [InlineData("s12.c-")]
    [InlineData("s12.t1")]
    [InlineData("s012.c-acme.r2")]
    [InlineData("s99999.c-acme")]
    [InlineData("default")]
    [InlineData("t1")]
    [InlineData("c-acme.r2")]
    public void TheRetentionClassAgreesWithAuditPartitions(string partition)
    {
        string? expected =
            !AuditPartitions.IsPrefixed(partition) ? ""
            : AuditPartitions.TryParse(
                partition,
                out AuditCompanyPartition company
            )
                ? company.RetentionClass ?? ""
            : null;

        Assert.Equal(
            expected,
            AuditRetirements.RetentionClass("Records:" + partition)
        );
    }

    [Theory]
    [InlineData(null)]
    [InlineData("r2")]
    public void ACompanyPartitionKeepsItsClass(string? retentionClass) =>
        Assert.Equal(
            retentionClass ?? "",
            AuditRetirements.RetentionClass(
                "Records:" + AuditPartitions.Company(7, "acme", retentionClass)
            )
        );

    [Fact]
    public async Task RetentionKeysWithoutTheRetirementsTableLogAWarning()
    {
        await using var unmapped = new AuditFixture();
        await unmapped.InitializeAsync();
        await using var mapped = new AuditRetentionFixture();
        await mapped.InitializeAsync();

        Assert.Equal(1, await WarningsAsync(unmapped.Source, mapped));
        Assert.Equal(0, await WarningsAsync(mapped.Source, mapped));
    }

    private static async Task<int> WarningsAsync(
        IAuditChainSource source,
        AuditRetentionFixture keys
    )
    {
        var services = new ServiceCollection();
        services.AddSingleton(source);
        services.AddSingleton(
            new AuditVerificationKeys([]) { RetentionKeys = keys.RetentionKeys }
        );
        await using ServiceProvider provider = services.BuildServiceProvider();
        var logger = new CountingLogger<AuditRetirementMappingCheck>();
        await new AuditRetirementMappingCheck(provider, logger).StartingAsync(
            default
        );
        return logger.Warnings;
    }

    private static IHost Build(
        AuditRetentionFixture f,
        Action<IServiceCollection> extra,
        bool recorder = true,
        bool principal = true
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
            retentionContextFactory: principal ? _ => f : null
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
