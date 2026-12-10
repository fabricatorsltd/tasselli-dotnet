using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security;
using Tasselli.Application.Security.Credentials;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Detection;
using Tasselli.Detection.Crypto;
using Tasselli.Detection.Decoys;
using Tasselli.Detection.EntityFrameworkCore;
using Tasselli.Detection.Registry;
using Tasselli.Infrastructure.Security;

namespace Tasselli.Integrations.Tests;

// Provisioning, retirement, rekey and export (design 5.1, 5.2, 5.5) over the
// real registry store, catalog and password service on SQLite.
[Collection(DecoyRegistryCollection.Name)]
public sealed class DecoyProvisioningTests
{
    private const string Placement = "tenant-a";

    [Fact]
    public async Task AccountsArePlannedOverTheSpreadAndCreatedAtTheirTime()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DateTimeOffset start = host.Clock.GetUtcNow();

        ImmutableArray<DecoyEntry> planned =
            await host.Provisioner.EnsureAccountsAsync(Placement, 3, default);

        Assert.Equal(3, planned.Length);
        Assert.All(planned, entry =>
        {
            Assert.Equal(DecoyGeneration.Planned, entry.Generation);
            Assert.InRange(
                entry.CreatedAt,
                start + host.Options.RefreshInterval,
                start
                    + host.Options.RefreshInterval
                    + host.Options.ProvisionSpread
            );
            Assert.NotNull(entry.UserId);
            Assert.EndsWith("@decoys.example.test", entry.Login);
        });
        Assert.Equal(
            3,
            planned.Select(entry => entry.CreatedAt).Distinct().Count()
        );
        await host.Provisioner.RunDueAsync(default);
        Assert.Empty(host.Writer.Created);
        Assert.Equal(0, await host.PasswordSetCountAsync());

        DecoyEntry first = planned.MinBy(entry => entry.CreatedAt)!;
        host.Clock.Advance(first.CreatedAt - start);
        await host.Provisioner.RunDueAsync(default);

        DecoyAccountSpec created = Assert.Single(host.Writer.Created);
        Assert.Equal(first.UserId, created.Subject.UserId);
        Assert.Equal("cloud", created.Subject.Authority);
        Assert.Equal(first.Login, created.Login);
        AuthenticationAuditRecord row = Assert.Single(
            await host.AuditAsync("Authentication.PasswordSet")
        );
        Assert.Equal(DecoyHost.ActorKey, row.ActorKey);
        Assert.Equal(host.Clock.GetUtcNow().UtcTicks, row.OccurredUtcTicks);
        Assert.Equal(
            AuthenticationRules.SubjectKey(created.Subject),
            row.AccountKey
        );
        DecoyEntry now = host.Catalog.Snapshot.Find(first.Id)!;
        Assert.Equal(DecoyGeneration.Created, now.Generation);
        Assert.Equal(host.Clock.GetUtcNow(), now.CreatedAt);
        Assert.True(host.Catalog.IsDecoySubject(created.Subject));

        await host.RunAllDueAsync();
        Assert.Equal(3, host.Writer.Created.Count);
        Assert.All(host.Writer.Created, spec =>
            Assert.Equal(
                host.Writer.Formatted[spec.Subject.UserId],
                host.Writer.RowTimes[spec.Subject.UserId]
            )
        );
        Assert.Equal(3, await host.PasswordSetCountAsync());
        Assert.All(host.Catalog.Snapshot.EntriesOf(Placement), entry =>
            Assert.Equal(DecoyGeneration.Created, entry.Generation)
        );
    }

    [Fact]
    public async Task EnsureAccountsIsIdempotentAndBoundedByThePlacement()
    {
        await using DecoyHost host = await DecoyHost.StartAsync(options =>
            options.MaxPerPlacement = 4
        );

        ImmutableArray<DecoyEntry> first =
            await host.Provisioner.EnsureAccountsAsync(Placement, 2, default);
        ImmutableArray<DecoyEntry> again =
            await host.Provisioner.EnsureAccountsAsync(Placement, 2, default);
        ImmutableArray<DecoyEntry> more =
            await host.Provisioner.EnsureAccountsAsync(Placement, 3, default);

        Assert.Equal(
            first.Select(entry => entry.Id).Order(),
            again.Select(entry => entry.Id).Order()
        );
        Assert.Equal(3, more.Length);
        InvalidOperationException full =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.EnsureAccountsAsync(Placement, 5, default)
            );
        Assert.Equal(DetectionErrors.PlacementFull, full.Message);
        InvalidOperationException invalid =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.EnsureAccountsAsync("Tenant A", 1, default)
            );
        Assert.Equal(DetectionErrors.InvalidPlacement, invalid.Message);
    }

    [Fact]
    public async Task TwoNodesNeverProvisionMoreThanAskedNorCreateADecoyTwice()
    {
        await using DecoyHost first = await DecoyHost.StartAsync();
        await using DecoyHost second = await DecoyHost.StartAsync(
            shared: first
        );

        await Task.WhenAll(
            first.Provisioner.EnsureAccountsAsync(Placement, 3, default),
            second.Provisioner.EnsureAccountsAsync(Placement, 3, default)
        );
        await second.Catalog.RefreshAsync(default);
        Assert.Equal(3, second.Catalog.Snapshot.EntriesOf(Placement).Length);

        await first.RunAllDueAsync(second);

        Assert.Equal(
            3,
            first.Writer.Created.Count + second.Writer.Created.Count
        );
        Assert.Equal(3, await first.PasswordSetCountAsync());
    }

    [Fact]
    public async Task ANodeThatLosesTheClaimCreatesNothing()
    {
        var racing = new RacingStore();
        await using DecoyHost first = await DecoyHost.StartAsync(
            more: racing.Register
        );
        await using DecoyHost second = await DecoyHost.StartAsync(
            shared: first
        );
        await first.Provisioner.EnsureAccountsAsync(Placement, 1, default);
        await second.Catalog.RefreshAsync(default);
        DateTimeOffset due = first.Provisioner.NextDue()!.Value;
        first.AdvanceTo(due);
        second.AdvanceTo(due);

        // The other node claims and creates the decoy between this node's
        // read and its CAS.
        racing.BeforeNextUpdate = () => second.Provisioner.RunDueAsync(default);
        await first.Provisioner.RunDueAsync(default);

        Assert.Empty(first.Writer.Created);
        Assert.Single(second.Writer.Created);
        Assert.Equal(1, await first.PasswordSetCountAsync());
    }

    [Fact]
    public async Task ALostRaceRecountsThePlacementBeforePlanning()
    {
        var racing = new RacingStore();
        await using DecoyHost first = await DecoyHost.StartAsync(
            more: racing.Register
        );
        await using DecoyHost second = await DecoyHost.StartAsync(
            shared: first
        );

        racing.BeforeNextUpdate = () =>
            second.Provisioner.EnsureAccountsAsync(Placement, 2, default);
        await first.Provisioner.EnsureAccountsAsync(Placement, 2, default);

        await first.Catalog.RefreshAsync(default);
        Assert.Equal(2, first.Catalog.Snapshot.EntriesOf(Placement).Length);
        Assert.True(racing.Lost > 0);
    }

    [Fact]
    public async Task RetiringAPlannedDecoyThatAnotherNodeClaimedDeletesItsRows()
    {
        var racing = new RacingStore();
        await using DecoyHost first = await DecoyHost.StartAsync(
            more: racing.Register
        );
        await using DecoyHost second = await DecoyHost.StartAsync(
            shared: first
        );
        DecoyEntry planned = Assert.Single(
            await first.Provisioner.EnsureAccountsAsync(Placement, 1, default)
        );
        await second.Catalog.RefreshAsync(default);
        second.AdvanceTo(planned.CreatedAt);

        racing.BeforeNextUpdate = () => second.Provisioner.RunDueAsync(default);
        await first.Provisioner.RetireAsync(planned.Id, default);

        Assert.Single(second.Writer.Created);
        Assert.Equal(
            second.Writer.Created.Single(),
            Assert.Single(first.Writer.Deleted)
        );
        await first.Catalog.RefreshAsync(default);
        Assert.Empty(first.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task PasswordsPassThePolicyAndTheCandidateChecks()
    {
        var check = new RefusingCandidateCheck(refusals: 2);
        await using DecoyHost host = await DecoyHost.StartAsync(
            options =>
            {
                options.Crackable = true;
                options.AllNodesConfirmed = true;
                options.ValidateCrackableAtStartup = false;
            },
            more: services =>
                services.AddSingleton<IPasswordCandidateCheck>(check)
        );

        await host.Provisioner.EnsureAccountsAsync(Placement, 1, default);
        await host.RunAllDueAsync();

        Assert.Equal(3, check.Candidates.Count);
        Assert.Equal(1, await host.PasswordSetCountAsync());
        string accepted = check.Candidates.Last();
        Assert.True(accepted.Length >= 12);
        Assert.Equal(
            PasswordPolicyResult.Accepted,
            PasswordPolicyChecker.Measure(accepted, new PasswordPolicy(12, 128))
        );
    }

    [Fact]
    public async Task TenantDomainPlacementsRefusePublicMailDomainsAndNeedEveryNode()
    {
        await using DecoyHost host = await DecoyHost.StartAsync(options =>
            options.AllNodesConfirmed = true
        );
        host.Persona.Mode = DecoyDomainMode.TenantDomain;

        host.Persona.DomainName = "GMail.com.";
        InvalidOperationException packaged =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.EnsureAccountsAsync(Placement, 1, default)
            );
        host.Persona.DomainName = "mail.customer.example.test";
        host.Persona.PublicDomains.Add("mail.customer.example.test");
        InvalidOperationException product =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.EnsureAccountsAsync(Placement, 1, default)
            );
        host.Persona.PublicDomains.Clear();
        ImmutableArray<DecoyEntry> allowed =
            await host.Provisioner.EnsureAccountsAsync(Placement, 1, default);

        Assert.Equal(DetectionErrors.DomainRefused, packaged.Message);
        Assert.Equal(DetectionErrors.DomainRefused, product.Message);
        Assert.EndsWith(
            "@mail.customer.example.test",
            Assert.Single(allowed).Login
        );

        await using DecoyHost unconfirmed = await DecoyHost.StartAsync();
        unconfirmed.Persona.Mode = DecoyDomainMode.TenantDomain;
        InvalidOperationException nodes =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                unconfirmed.Provisioner.EnsureAccountsAsync(
                    Placement,
                    1,
                    default
                )
            );
        Assert.Equal(DetectionErrors.NodesNotConfirmed, nodes.Message);
        Assert.Empty(unconfirmed.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task RetireRevokesIntentsThenDeletesTheRowsThenTheEntry()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DecoyEntry account = await host.CreateAccountAsync(Placement);
        PlantedCredential credential =
            await host.Provisioner.IssueCredentialAsync(
                Placement,
                CredentialKind.PersonalAccessToken,
                "build server",
                default
            );
        await host.RunAllDueAsync();
        host.Log.Clear();

        await host.Provisioner.RetireAsync(account.Id, default);
        await host.Provisioner.RetireAsync(credential.EntryId, default);
        await host.Provisioner.RetireAsync(account.Id, default);

        Assert.Equal(
            [
                "revoke " + account.UserId,
                "delete " + account.UserId,
                "delete credential " + host.Writer.Credentials.Single().Id,
            ],
            host.Log
        );
        DecoyAccountSpec deleted = Assert.Single(host.Writer.Deleted);
        Assert.Equal(host.Writer.Created.Single(), deleted);
        Assert.Empty(host.Catalog.Snapshot.Entries);
        await using DecoyHost fresh = await DecoyHost.StartAsync(shared: host);
        Assert.Empty(fresh.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task RetireCountsAStoreWithoutRevocationAndContinues()
    {
        await using DecoyHost host = await DecoyHost.StartAsync(
            revocation: false
        );
        DecoyEntry account = await host.CreateAccountAsync(Placement);
        using var recorder = new CounterRecorder(
            "tasselli.detection.retire_revocation_unsupported"
        );

        await host.Provisioner.RetireAsync(account.Id, default);

        Assert.Equal(1, recorder.Total);
        Assert.Single(host.Writer.Deleted);
        Assert.Empty(host.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task AFailedProductWriteRetiresTheDecoy()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        host.Writer.FailCreate = true;
        await host.Provisioner.EnsureAccountsAsync(Placement, 1, default);

        await host.RunAllDueAsync();

        Assert.Empty(host.Catalog.Snapshot.Entries);
        Assert.Single(host.Writer.Deleted);
        Assert.Equal(0, await host.PasswordSetCountAsync());
    }

    [Fact]
    public async Task AnAccountLeftWithoutAPasswordIsRetiredAndPlannedAgain()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        await host.Provisioner.EnsureAccountsAsync(Placement, 1, default);
        host.AdvanceTo(host.Provisioner.NextDue()!.Value);
        using (var stop = new CancellationTokenSource())
        {
            // The node stops after the product row, before the password.
            host.Writer.OnCreate = stop.Cancel;
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                host.Provisioner.RunDueAsync(stop.Token)
            );
            host.Writer.OnCreate = null;
        }
        DecoyEntry orphan = Assert.Single(host.Catalog.Snapshot.Entries);
        Assert.Equal(DecoyGeneration.Created, orphan.Generation);

        await host.Provisioner.EnsureAccountsAsync(Placement, 1, default);
        Assert.Equal(
            orphan.Id,
            Assert.Single(host.Catalog.Snapshot.Entries).Id
        );
        host.Clock.Advance(TimeSpan.FromHours(2));
        // The job's pass finds it first.
        await host.Provisioner.RunDueAsync(default);
        Assert.Single(host.Writer.Deleted);
        Assert.Empty(host.Catalog.Snapshot.Entries);
        ImmutableArray<DecoyEntry> replanned =
            await host.Provisioner.EnsureAccountsAsync(Placement, 1, default);

        DecoyEntry next = Assert.Single(replanned);
        Assert.NotEqual(orphan.Id, next.Id);
        Assert.Equal(DecoyGeneration.Planned, next.Generation);
    }

    [Fact]
    public async Task CredentialsArePlantedOnceWithAProductRowThatCannotAuthenticate()
    {
        await using DecoyHost host = await DecoyHost.StartAsync(options =>
            options.MaxPerPlacement = 2
        );
        DecoyEntry owner = await host.CreateAccountAsync(Placement);

        PlantedCredential token = await host.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.PersonalAccessToken,
            "deploy repository",
            default
        );
        PlantedCredential machine = await host.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.MachineClientSecret,
            "ci variables",
            default
        );
        DateTimeOffset issued = host.Clock.GetUtcNow();
        Assert.Equal(
            DecoyGeneration.Planned,
            host.Catalog.Snapshot.Find(token.EntryId)!.Generation
        );
        host.Clock.Advance(
            host.Options.RefreshInterval - TimeSpan.FromSeconds(2)
        );
        await host.Provisioner.RunDueAsync(default);
        Assert.Empty(host.Writer.Credentials);
        host.Clock.Advance(TimeSpan.FromSeconds(2));
        await host.Provisioner.RunDueAsync(default);

        DecoyEntry entry = host.Catalog.Snapshot.Find(token.EntryId)!;
        Assert.Equal(DecoyGeneration.Created, entry.Generation);
        Assert.Equal(entry.PlantedSecret, token.Secret);
        Assert.StartsWith(
            "fpat_" + entry.CredentialSelector + ".",
            token.Secret
        );
        Assert.Equal("deploy repository", entry.Label);
        Assert.Equal(
            entry,
            host.Catalog.FindCredential(entry.CredentialSelector!)
        );
        Assert.Equal("[planted credential]", token.ToString());
        Assert.Equal(2, host.Writer.Credentials.Count);
        CredentialRecord row = host.Writer.Credentials.Single(record =>
            record.Id == entry.CredentialSelector
        );
        Assert.Equal(issued + host.Options.RefreshInterval, row.CreatedAt);
        Assert.Equal(RecordingDecoyWriter.OwnerVersion, row.OwnerVersion);
        Assert.False(string.IsNullOrWhiteSpace(row.Name));
        Assert.Equal(entry.CredentialSelector, row.Id);
        Assert.Equal(CredentialKind.PersonalAccessToken, row.Kind);
        Assert.NotEqual(AuthenticationRules.Hash(token.Secret), row.SecretHash);
        Assert.Equal(64, row.SecretHash.Length);
        Assert.Equal(
            new CredentialOwner(
                CredentialOwnerKind.User,
                "cloud",
                owner.UserId!.Value.ToString("D")
            ),
            row.Owner
        );
        Assert.InRange(
            row.ExpiresAt,
            host.Clock.GetUtcNow().AddDays(30),
            host.Clock.GetUtcNow().AddDays(366)
        );
        CredentialRecord secret = host.Writer.Credentials.Single(record =>
            record.Id != entry.CredentialSelector
        );
        Assert.Equal(CredentialOwnerKind.Workload, secret.Owner.Kind);
        Assert.StartsWith("fmcs_", machine.Secret);
        Assert.Equal(
            token.Secret,
            (
                await host.Provisioner.RedisplayCredentialAsync(
                    token.EntryId,
                    default
                )
            ).Secret
        );
        InvalidOperationException full =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.IssueCredentialAsync(
                    Placement,
                    CredentialKind.PersonalAccessToken,
                    "third",
                    default
                )
            );
        Assert.Equal(DetectionErrors.PlacementFull, full.Message);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            host.Provisioner.RedisplayCredentialAsync(owner.Id, default)
        );
    }

    [Fact]
    public async Task WithoutTheProductRowOptionNoCredentialRowIsWritten()
    {
        await using DecoyHost host = await DecoyHost.StartAsync(options =>
            options.CreateCredentialRow = false
        );

        await host.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.PersonalAccessToken,
            "wiki page",
            default
        );

        await host.RunAllDueAsync();
        Assert.Empty(host.Writer.Credentials);
        Assert.Equal(
            DecoyGeneration.Detached,
            Assert.Single(host.Catalog.Snapshot.Entries).Generation
        );
        Assert.Equal(0, host.Catalog.Count(DecoyKind.Credential));
    }

    [Fact]
    public async Task TheCredentialRowPassesTheChecksOfARealIssuance()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        await host.CreateAccountAsync(Placement);
        await host.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.PersonalAccessToken,
            "deploy key",
            default
        );
        await host.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.MachineClientSecret,
            "ci secret",
            default
        );
        await host.RunAllDueAsync();

        Assert.Equal(2, host.Writer.Credentials.Count);
        foreach (CredentialRecord row in host.Writer.Credentials)
        {
            // The product's authority answers the owner's current version.
            var issuer = new IssuingCredentialStore(
                RecordingDecoyWriter.OwnerVersion,
                row.Scopes
            );
            IssuedCredential issued = await new CredentialService(
                issuer,
                issuer,
                host.Clock,
                Microsoft.Extensions.Options.Options.Create(
                    new CredentialOptions()
                )
            ).IssueAsync(
                new("product", "admin", Guid.NewGuid()),
                new(
                    row.Kind,
                    row.Owner,
                    row.Name,
                    row.Audience,
                    row.Scopes,
                    row.ExpiresAt,
                    row.Network
                )
            );
            CredentialRecord real = issuer.Created.Single();
            Assert.Equal(RecordingDecoyWriter.OwnerVersion, real.OwnerVersion);
            Assert.Equal(real.OwnerVersion, row.OwnerVersion);
            Assert.Equal(real.Network, row.Network);
            Assert.Equal(real.SecretHash.Length, row.SecretHash.Length);
            Assert.Equal(real.Id.Length, row.Id.Length);
            Assert.NotEqual(issued.Id, row.Id);
        }
    }

    [Fact]
    public async Task ADecoyAccountIsCreatedAtTheTimeInsideItsId()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DecoyEntry planned = Assert.Single(
            await host.Provisioner.EnsureAccountsAsync(Placement, 1, default)
        );
        DecoyProvisioningJob job =
            host.Services.GetRequiredService<DecoyProvisioningJob>();
        host.AdvanceTo(planned.CreatedAt - TimeSpan.FromSeconds(10));

        Assert.Equal(
            TimeSpan.FromSeconds(10) - DecoyProvisioner.ClaimLead,
            job.Wait()
        );
        host.AdvanceTo(planned.CreatedAt);
        await host.Provisioner.RunDueAsync(default);

        DecoyAccountSpec created = Assert.Single(host.Writer.Created);
        Assert.Equal(
            planned.CreatedAt,
            host.Writer.Formatted[created.Subject.UserId]
        );
        Assert.Equal(
            planned.CreatedAt,
            host.Writer.RowTimes[created.Subject.UserId]
        );
    }

    [Fact]
    public async Task APlanClaimableExactlyNowWaitsASecond()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DecoyEntry planned = Assert.Single(
            await host.Provisioner.EnsureAccountsAsync(Placement, 1, default)
        );
        DecoyProvisioningJob job =
            host.Services.GetRequiredService<DecoyProvisioningJob>();
        host.AdvanceTo(planned.CreatedAt - DecoyProvisioner.ClaimLead);

        Assert.Equal(TimeSpan.FromSeconds(1), job.Wait());
    }

    // The provisioner's own wait: an instant that is not ahead needs no
    // timer, so even a cancelled caller gets it done.
    [Fact]
    public async Task TheDefaultWaitOnlyWaitsForAnInstantAhead()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DateTimeOffset now = host.Clock.GetUtcNow();
        using var stop = new CancellationTokenSource();

        Assert.True(
            host.Provisioner.WaitUntil(
                now,
                new CancellationToken(true)
            ).IsCompletedSuccessfully
        );
        Assert.True(
            host.Provisioner.WaitUntil(
                now - TimeSpan.FromSeconds(1),
                default
            ).IsCompletedSuccessfully
        );
        Task ahead = host.Provisioner.WaitUntil(
            now + TimeSpan.FromHours(1),
            stop.Token
        );
        Assert.False(ahead.IsCompleted);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ahead);
    }

    [Fact]
    public async Task EnsureAccountsTakesTheMaximumAndRewritesNothingAfterwards()
    {
        await using DecoyHost host = await DecoyHost.StartAsync(options =>
            options.MaxPerPlacement = 2
        );
        int shardId = host.Cipher.ShardOf(Placement);

        Assert.Equal(
            2,
            (
                await host.Provisioner.EnsureAccountsAsync(
                    Placement,
                    2,
                    default
                )
            ).Length
        );
        long version = (await host.ShardAsync(shardId)).Version;
        Assert.Equal(
            2,
            (
                await host.Provisioner.EnsureAccountsAsync(
                    Placement,
                    2,
                    default
                )
            ).Length
        );

        Assert.Equal(version, (await host.ShardAsync(shardId)).Version);
    }

    [Fact]
    public async Task ALabelOf200AndAPlacementOf128CharactersAreAccepted()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        string label = new('l', 200);
        string placement = new('p', 128);

        PlantedCredential planted = await host.Provisioner.IssueCredentialAsync(
            placement,
            CredentialKind.MachineClientSecret,
            label,
            default
        );

        DecoyEntry entry = host.Catalog.Snapshot.Find(planted.EntryId)!;
        Assert.Equal(label, entry.Label);
        Assert.Equal(placement, entry.PlacementKey);
        ArgumentException longer = await Assert.ThrowsAsync<ArgumentException>(
            () =>
                host.Provisioner.IssueCredentialAsync(
                    placement,
                    CredentialKind.MachineClientSecret,
                    label + "l",
                    default
                )
        );
        Assert.Equal("label", longer.ParamName);
        InvalidOperationException wider =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.IssueCredentialAsync(
                    placement + "p",
                    CredentialKind.MachineClientSecret,
                    label,
                    default
                )
            );
        Assert.Equal(DetectionErrors.InvalidPlacement, wider.Message);
    }

    [Fact]
    public async Task APlanIsClaimedFromExactlyClaimLeadAhead()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DecoyEntry planned = Assert.Single(
            await host.Provisioner.EnsureAccountsAsync(Placement, 1, default)
        );
        host.AdvanceTo(planned.CreatedAt - DecoyProvisioner.ClaimLead);
        host.Provisioner.WaitUntil = (until, _) =>
        {
            host.AdvanceTo(until);
            return Task.CompletedTask;
        };

        await host.Provisioner.RunDueAsync(default);

        Assert.Equal(
            planned.UserId,
            Assert.Single(host.Writer.Created).Subject.UserId
        );
    }

    [Fact]
    public async Task AClaimExactlyClaimToleranceLateStillCreatesThePlan()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DecoyEntry planned = Assert.Single(
            await host.Provisioner.EnsureAccountsAsync(Placement, 1, default)
        );
        host.AdvanceTo(planned.CreatedAt + DecoyProvisioner.ClaimTolerance);

        await host.Provisioner.RunDueAsync(default);

        Assert.Equal(
            planned.UserId,
            Assert.Single(host.Writer.Created).Subject.UserId
        );
        Assert.Equal(
            DecoyGeneration.Created,
            host.Catalog.Snapshot.Find(planned.Id)!.Generation
        );
    }

    // An account without a password is an orphan once older than an hour,
    // and the job looks back one day, that day included.
    [Fact]
    public async Task AnAccountWithoutAPasswordIsAnOrphanPastAnHourAndUpToADay()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        await host.Provisioner.EnsureAccountsAsync(Placement, 1, default);
        host.AdvanceTo(host.Provisioner.NextDue()!.Value);
        using (var stop = new CancellationTokenSource())
        {
            // The node stops after the product row, before the password.
            host.Writer.OnCreate = stop.Cancel;
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                host.Provisioner.RunDueAsync(stop.Token)
            );
            host.Writer.OnCreate = null;
        }
        DecoyEntry orphan = Assert.Single(host.Catalog.Snapshot.Entries);

        host.AdvanceTo(orphan.CreatedAt + TimeSpan.FromHours(1));
        await host.Provisioner.EnsureAccountsAsync(Placement, 1, default);
        await host.Provisioner.RunDueAsync(default);
        Assert.Empty(host.Writer.Deleted);
        Assert.Equal(
            orphan.Id,
            Assert.Single(host.Catalog.Snapshot.Entries).Id
        );

        host.AdvanceTo(orphan.CreatedAt + TimeSpan.FromDays(1));
        await host.Provisioner.RunDueAsync(default);
        Assert.Single(host.Writer.Deleted);
        Assert.Empty(host.Catalog.Snapshot.Entries);
    }

    // The late plan is the second entry of its shard: a credential whose id
    // sorts first is stored ahead of it.
    [Fact]
    public async Task ALatePlanBehindAnotherEntryOfItsShardIsPlannedAgain()
    {
        await using DecoyHost host = await DecoyHost.StartAsync(options =>
            options.CreateCredentialRow = false
        );
        int shardId = host.Cipher.ShardOf(Placement);
        PlantedCredential credential =
            await host.Provisioner.IssueCredentialAsync(
                Placement,
                CredentialKind.MachineClientSecret,
                "first",
                default
            );
        var first = Guid.Parse("00000000-0000-0000-0000-000000000001");
        await RewriteShardAsync(host, shardId, entries =>
            [
                .. entries.Select(entry =>
                    entry.Id == credential.EntryId
                        ? entry with
                        {
                            Id = first,
                        }
                        : entry
                ),
            ]
        );
        await host.Catalog.RefreshAsync(default);
        DecoyEntry planned = Assert.Single(
            await host.Provisioner.EnsureAccountsAsync(Placement, 1, default)
        );
        Assert.Equal(
            [first, planned.Id],
            host.Catalog.Snapshot.Shards[shardId]
                .Entries.Select(entry => entry.Id)
        );
        host.AdvanceTo(
            planned.CreatedAt
                + DecoyProvisioner.ClaimTolerance
                + TimeSpan.FromSeconds(1)
        );

        await host.Provisioner.RunDueAsync(default);

        Assert.Null(host.Catalog.Snapshot.Find(planned.Id));
        Assert.NotNull(host.Catalog.Snapshot.Find(first));
        Assert.Equal(2, host.Catalog.Snapshot.Entries.Length);
    }

    [Fact]
    public async Task RetiringTheSecondEntryOfAShardRemovesIt()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        await host.Provisioner.EnsureAccountsAsync(Placement, 2, default);
        ImmutableArray<DecoyEntry> entries = host.Catalog
            .Snapshot
            .Shards[host.Cipher.ShardOf(Placement)]
            .Entries;

        await host.Provisioner.RetireAsync(entries[1].Id, default);

        Assert.Equal(
            entries[0].Id,
            Assert.Single(host.Catalog.Snapshot.Entries).Id
        );
    }

    // Five candidates at most: the fifth may pass, a fifth refusal retires
    // the account.
    [Theory]
    [InlineData(4, 1)]
    [InlineData(5, 0)]
    public async Task APasswordIsDrawnFiveTimesAtMost(int refusals, int set)
    {
        var check = new RefusingCandidateCheck(refusals);
        await using DecoyHost host = await DecoyHost.StartAsync(
            options =>
            {
                options.Crackable = true;
                options.AllNodesConfirmed = true;
                options.ValidateCrackableAtStartup = false;
            },
            more: services =>
                services.AddSingleton<IPasswordCandidateCheck>(check)
        );

        await host.Provisioner.EnsureAccountsAsync(Placement, 1, default);
        await host.RunAllDueAsync();

        Assert.Equal(5, check.Candidates.Count);
        Assert.Equal(set, await host.PasswordSetCountAsync());
        Assert.Equal(set, host.Catalog.Snapshot.Entries.Length);
    }

    [Fact]
    public async Task APlanGivesUpAfterEightCollidingDraws()
    {
        var users = new CollidingUserIds(9);
        await using DecoyHost host = await DecoyHost.StartAsync(
            more: services => services.AddSingleton<IUserIdGenerator>(users)
        );

        InvalidOperationException refused =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.EnsureAccountsAsync(Placement, 2, default)
            );

        Assert.StartsWith(
            "The decoy values kept colliding with existing decoys",
            refused.Message
        );
        // One draw for the first plan, eight for the second.
        Assert.Equal(9, users.Calls);
        Assert.Empty(host.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task ACredentialRowLivesOneOfTheDecoyLifetimes()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        await host.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.MachineClientSecret,
            "ci secret",
            default
        );

        await host.RunAllDueAsync();

        CredentialRecord row = Assert.Single(host.Writer.Credentials);
        double days = (row.ExpiresAt - row.CreatedAt).TotalDays;
        Assert.True(days is 30 or 90 or 180 or 365);
    }

    // Another writer changes the shard before the first swaps: the eighth
    // try still writes, eight lost tries give up.
    [Theory]
    [InlineData(7, true)]
    [InlineData(8, false)]
    public async Task AWriterTriesEightTimes(int changes, bool written)
    {
        var racing = new RacingStore();
        await using DecoyHost host = await DecoyHost.StartAsync(
            more: racing.Register
        );
        int shardId = host.Cipher.ShardOf(Placement);
        int left = changes;
        Func<Task>? change = null;
        change = () =>
        {
            if (--left > 0)
            {
                racing.BeforeNextUpdate = change;
            }
            return RewriteShardAsync(host, shardId, entries => entries);
        };
        racing.BeforeNextUpdate = change;

        Exception? refused = await Record.ExceptionAsync(() =>
            host.Provisioner.IssueCredentialAsync(
                Placement,
                CredentialKind.MachineClientSecret,
                "contended",
                default
            )
        );

        Assert.Equal(written, refused is null);
        Assert.Equal(changes, racing.Lost);
        await host.Catalog.RefreshAsync(default);
        Assert.Equal(written ? 1 : 0, host.Catalog.Snapshot.Entries.Length);
    }

    // The job runs the due pass on its own, and a stop during the pass ends
    // it without a failure warning.
    [Fact]
    public async Task TheJobCreatesADueAccountAndAStopEndsItQuietly()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DecoyEntry planned = Assert.Single(
            await host.Provisioner.EnsureAccountsAsync(Placement, 1, default)
        );
        DecoyProvisioningJob job =
            host.Services.GetRequiredService<DecoyProvisioningJob>();
        host.AdvanceTo(planned.CreatedAt);
        host.Writer.OnCreate = () => _ = job.StopAsync(default);

        await job.StartAsync(default);
        await job.ExecuteTask!.WaitAsync(TimeSpan.FromSeconds(15));

        Assert.Equal(
            planned.UserId,
            Assert.Single(host.Writer.Created).Subject.UserId
        );
        Assert.DoesNotContain(host.Logs.Entries, entry =>
            entry.Message.Contains(
                "provisioning pass failed",
                StringComparison.Ordinal
            )
        );
    }

    // The host registers a version 7 generator for its users, not the
    // version 4 default: every decoy id comes from it, so neither version,
    // variant nor text form tells a decoy from a real account.
    [Fact]
    public async Task DecoyUserIdsComeFromTheProductsOwnGenerator()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        IUserIdGenerator users =
            host.Services.GetRequiredService<IUserIdGenerator>();
        Guid regular = users.New(host.Clock.GetUtcNow());

        ImmutableArray<DecoyEntry> planned =
            await host.Provisioner.EnsureAccountsAsync(Placement, 3, default);
        await host.RunAllDueAsync();

        Assert.Equal(7, regular.Version);
        Assert.Equal(3, planned.Length);
        Assert.All(planned, entry =>
        {
            Guid id = entry.UserId!.Value;
            Assert.True(host.Writer.Formatted.ContainsKey(id));
            Assert.Equal(regular.Version, id.Version);
            Assert.Equal(regular.Variant >> 2, id.Variant >> 2);
        });
        Assert.All(host.Writer.Created, spec =>
            Assert.Equal(
                TasselliUserIds.Format(spec.Subject.UserId),
                AuthenticationRules.UserId(spec.Subject.UserId)
            )
        );
        Assert.Equal(
            planned.Select(entry => entry.UserId!.Value.ToString("D")).Order(),
            host.Catalog.Snapshot.GetExclusions(Placement).UserIds.Order()
        );
    }

    [Fact]
    public void WithoutAProductGeneratorDecoysUseTheRandomDefault()
    {
        var services = new ServiceCollection();
        Assert.Same(
            TasselliUserIds.Random,
            DecoyProvisioner.UserIds(services.BuildServiceProvider())
        );
        var custom = new RecordingDecoyWriter([], TimeProvider.System);
        services.AddSingleton<IUserIdGenerator>(custom);
        services.TryAddSingleton(TasselliUserIds.Random);
        Assert.Same(
            custom,
            DecoyProvisioner.UserIds(services.BuildServiceProvider())
        );
    }

    [Fact]
    public async Task AnEarlyClaimWaitsForThePlannedTimeBeforeWritingRows()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DecoyEntry planned = Assert.Single(
            await host.Provisioner.EnsureAccountsAsync(Placement, 1, default)
        );
        host.AdvanceTo(planned.CreatedAt - TimeSpan.FromMilliseconds(500));
        var waits = new List<(DateTimeOffset Now, DateTimeOffset Until)>();
        host.Provisioner.WaitUntil = (until, _) =>
        {
            waits.Add((host.Clock.GetUtcNow(), until));
            host.AdvanceTo(until);
            return Task.CompletedTask;
        };

        await host.Provisioner.RunDueAsync(default);

        (DateTimeOffset claimedAt, DateTimeOffset until) = Assert.Single(waits);
        Assert.True(claimedAt < planned.CreatedAt);
        Assert.Equal(planned.CreatedAt, until);
        DecoyAccountSpec created = Assert.Single(host.Writer.Created);
        Assert.Equal(
            host.Writer.Formatted[created.Subject.UserId],
            host.Writer.RowTimes[created.Subject.UserId]
        );
        Assert.Equal(
            planned.CreatedAt,
            host.Catalog.Snapshot.Find(planned.Id)!.CreatedAt
        );
        Assert.Equal(
            planned.CreatedAt.UtcTicks,
            Assert
                .Single(await host.AuditAsync("Authentication.PasswordSet"))
                .OccurredUtcTicks
        );
    }

    [Fact]
    public async Task ALateClaimPlansTheDecoyAgainWithANewIdAndTime()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DecoyEntry planned = Assert.Single(
            await host.Provisioner.EnsureAccountsAsync(Placement, 1, default)
        );
        host.AdvanceTo(
            planned.CreatedAt
                + DecoyProvisioner.ClaimTolerance
                + TimeSpan.FromSeconds(1)
        );
        DateTimeOffset late = host.Clock.GetUtcNow();

        await host.Provisioner.RunDueAsync(default);

        Assert.Empty(host.Writer.Created);
        Assert.Equal(0, await host.PasswordSetCountAsync());
        DecoyEntry next = Assert.Single(host.Catalog.Snapshot.Entries);
        Assert.NotEqual(planned.Id, next.Id);
        Assert.NotEqual(planned.UserId, next.UserId);
        Assert.Equal(DecoyGeneration.Planned, next.Generation);
        Assert.True(next.CreatedAt >= late + host.Options.RefreshInterval);
        Assert.Equal(next.CreatedAt, host.Writer.Formatted[next.UserId!.Value]);

        await host.RunAllDueAsync();
        DecoyAccountSpec created = Assert.Single(host.Writer.Created);
        Assert.Equal(next.UserId, created.Subject.UserId);
        Assert.Equal(next.CreatedAt, host.Writer.RowTimes[next.UserId!.Value]);
    }

    // A plan written before 0.29 whose user id was no Guid reads without
    // one; it is planned again with a fresh id, never claimed.
    [Fact]
    public async Task APlanWithoutAUserIdIsPlannedAgain()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DecoyEntry planned = Assert.Single(
            await host.Provisioner.EnsureAccountsAsync(Placement, 1, default)
        );
        int shardId = host.Cipher.ShardOf(Placement);
        DecoyRegistryShardRecord row = await host.ShardAsync(shardId);
        byte[] json = host.Cipher.Decrypt(
            shardId,
            row.KeyId,
            row.Version,
            row.Ciphertext
        );
        ImmutableArray<DecoyEntry> legacy =
        [
            .. RegistryPlaintext
                .Decode(json)
                .Select(entry =>
                    entry.Id == planned.Id
                        ? entry with
                        {
                            UserId = null,
                        }
                        : entry
                ),
        ];
        long version = row.Version + 1;
        await host.RestoreAsync(
            new DecoyRegistryShardRecord
            {
                ShardId = shardId,
                KeyId = row.KeyId,
                Ciphertext = host.Cipher.Encrypt(
                    shardId,
                    row.KeyId,
                    version,
                    RegistryPlaintext.Encode(legacy)
                ),
                Version = version,
            }
        );
        await host.Catalog.RefreshAsync(default);
        Assert.Null(host.Catalog.Snapshot.Find(planned.Id)!.UserId);
        host.AdvanceTo(planned.CreatedAt);

        await host.Provisioner.RunDueAsync(default);

        Assert.Empty(host.Writer.Created);
        Assert.Null(host.Catalog.Snapshot.Find(planned.Id));
        DecoyEntry next = Assert.Single(host.Catalog.Snapshot.Entries);
        Assert.Equal(DecoyGeneration.Planned, next.Generation);
        Assert.True(host.Writer.Formatted.ContainsKey(next.UserId!.Value));
    }

    [Fact]
    public async Task ARetirementBetweenTheClaimAndTheRowsLeavesNoRows()
    {
        var racing = new RacingStore();
        await using DecoyHost first = await DecoyHost.StartAsync(
            more: racing.Register
        );
        await using DecoyHost second = await DecoyHost.StartAsync(
            shared: first
        );
        DecoyEntry planned = Assert.Single(
            await first.Provisioner.EnsureAccountsAsync(Placement, 1, default)
        );
        first.AdvanceTo(planned.CreatedAt);
        second.AdvanceTo(planned.CreatedAt);

        // The other node retires the decoy right after this node's claim,
        // before this node writes any row.
        racing.AfterNextUpdate = () =>
            second.Provisioner.RetireAsync(planned.Id, default);
        await first.Provisioner.RunDueAsync(default);

        DecoyAccountSpec created = Assert.Single(first.Writer.Created);
        Assert.Equal(created, Assert.Single(first.Writer.Deleted));
        Assert.Single(second.Writer.Deleted);
        await first.Catalog.RefreshAsync(default);
        Assert.Empty(first.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task CountsOnlyDecoysWhoseProductRowsExist()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        await host.Provisioner.EnsureAccountsAsync(Placement, 2, default);
        await host.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.PersonalAccessToken,
            "wiki",
            default
        );

        Assert.Equal(0, host.Catalog.Count(DecoyKind.Account));
        Assert.Equal(0, host.Catalog.Count(DecoyKind.Credential));
        await host.RunAllDueAsync();
        Assert.Equal(2, host.Catalog.Count(DecoyKind.Account));
        Assert.Equal(1, host.Catalog.Count(DecoyKind.Credential));
    }

    [Fact]
    public async Task RekeyKeepsPlantedSecretsAndMovesEveryShardToTheCurrentKey()
    {
        await using DecoyHost old = await DecoyHost.StartAsync();
        PlantedCredential planted = await old.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.PersonalAccessToken,
            "backup archive",
            default
        );
        DecoyEntry account = await old.CreateAccountAsync("tenant-b");
        await using DecoyHost rotated = await DecoyHost.StartAsync(
            options =>
            {
                options.Key = DetectionTestTime.Key(90);
                options.RetiredKeys = [DecoyHost.Key];
            },
            shared: old
        );

        InvalidOperationException early =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                rotated.Provisioner.RekeyAsync(default)
            );
        Assert.StartsWith(DetectionErrors.RegistryConflict, early.Message);
        rotated.Clock.Advance(rotated.Options.RefreshInterval);
        await rotated.Provisioner.RekeyAsync(default);

        Assert.True(
            rotated.Catalog.Snapshot.AllShardsUnder(rotated.Cipher.CurrentKeyId)
        );
        Assert.Equal(
            planted.Secret,
            (
                await rotated.Provisioner.RedisplayCredentialAsync(
                    planted.EntryId,
                    default
                )
            ).Secret
        );
        await using DecoyHost current = await DecoyHost.StartAsync(
            options => options.Key = DetectionTestTime.Key(90),
            shared: old
        );
        Assert.Equal(2, current.Catalog.Snapshot.Entries.Length);
        Assert.Equal(account, current.Catalog.Snapshot.Find(account.Id));
        Assert.Equal(
            planted.Secret,
            current
                .Catalog.FindCredential(
                    current
                        .Catalog.Snapshot.Find(planted.EntryId)!
                        .CredentialSelector!
                )!
                .PlantedSecret
        );
        Assert.All(current.Catalog.Snapshot.Shards, shard =>
            Assert.All(shard.Entries, entry =>
                Assert.Equal(
                    current.Cipher.ShardOf(entry.PlacementKey),
                    shard.ShardId
                )
            )
        );

        // A node still on the old key alone refuses to write over the
        // rekeyed shards.
        InvalidOperationException stale =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                old.Provisioner.IssueCredentialAsync(
                    Placement,
                    CredentialKind.PersonalAccessToken,
                    "stale node",
                    default
                )
            );
        Assert.StartsWith(DetectionErrors.RegistryConflict, stale.Message);
    }

    [Fact]
    public async Task AWriterRefusesAShardRolledBackBelowItsSnapshot()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        int shardId = host.Cipher.ShardOf(Placement);
        DecoyRegistryShardRecord before = await host.ShardAsync(shardId);
        await host.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.PersonalAccessToken,
            "first",
            default
        );
        await host.RestoreAsync(before);

        InvalidOperationException refused =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.IssueCredentialAsync(
                    Placement,
                    CredentialKind.PersonalAccessToken,
                    "second",
                    default
                )
            );

        Assert.StartsWith(DetectionErrors.RegistryConflict, refused.Message);
        Assert.Equal(before.Version, (await host.ShardAsync(shardId)).Version);
    }

    [Fact]
    public async Task TheExportOpensWithAnEscrowKeyAndHoldsEveryEntry()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        PlantedCredential planted = await host.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.MachineClientSecret,
            "object storage",
            default
        );
        await host.Provisioner.EnsureAccountsAsync("tenant-b", 2, default);
        using var output = new MemoryStream();

        await host.Provisioner.ExportRegistryAsync(output, default);

        ImmutableArray<DecoyEntry> entries = DecoyRegistryEscrow.Decrypt(
            output.ToArray(),
            host.Escrow
        );
        Assert.Equal(
            host.Catalog.Snapshot.Entries.OrderBy(entry => entry.Id),
            entries.OrderBy(entry => entry.Id)
        );
        Assert.Contains(entries, entry =>
            entry.PlantedSecret == planted.Secret
        );
        using var other = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        Assert.ThrowsAny<CryptographicException>(() =>
            DecoyRegistryEscrow.Decrypt(output.ToArray(), other)
        );
    }

    [Fact]
    public async Task AnUnknownCredentialKindIsRefusedBeforeTheLabel()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();

        ArgumentOutOfRangeException kind =
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
                host.Provisioner.IssueCredentialAsync(
                    Placement,
                    (CredentialKind)99,
                    "",
                    default
                )
            );
        ArgumentException label = await Assert.ThrowsAsync<ArgumentException>(
            () =>
                host.Provisioner.IssueCredentialAsync(
                    Placement,
                    CredentialKind.PersonalAccessToken,
                    "",
                    default
                )
        );

        Assert.Equal("kind", kind.ParamName);
        Assert.Equal("label", label.ParamName);
        Assert.Empty(host.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task AnUnknownDomainModeIsRefused()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        host.Persona.Mode = (DecoyDomainMode)99;

        InvalidOperationException refused =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.EnsureAccountsAsync(Placement, 1, default)
            );

        Assert.Equal(
            "IDecoyPersonaSource.ModeFor returned an unknown domain mode.",
            refused.Message
        );
        Assert.Empty(host.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task ValuesThatKeepCollidingAreRefused()
    {
        await using DecoyHost host = await DecoyHost.StartAsync(
            more: services =>
                services.AddSingleton<IUserIdGenerator>(new FixedUserIds())
        );

        InvalidOperationException refused =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.EnsureAccountsAsync(Placement, 2, default)
            );

        Assert.StartsWith(
            "The decoy values kept colliding with existing decoys",
            refused.Message
        );
        Assert.Empty(host.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task ARepeatedRekeyCopiesNoEntryTwice()
    {
        await using DecoyHost old = await DecoyHost.StartAsync();
        await old.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.PersonalAccessToken,
            "backup archive",
            default
        );
        await using DecoyHost rotated = await DecoyHost.StartAsync(
            options =>
            {
                options.Key = DetectionTestTime.Key(90);
                options.RetiredKeys = [DecoyHost.Key];
            },
            shared: old
        );
        rotated.Clock.Advance(rotated.Options.RefreshInterval);

        await rotated.Provisioner.RekeyAsync(default);
        await rotated.Provisioner.RekeyAsync(default);

        Assert.Equal(
            1,
            rotated.Catalog.Snapshot.Shards.Sum(shard => shard.Entries.Length)
        );
    }

    [Fact]
    public async Task ARekeyRacedByANodeOnTheOldKeyRefusesToFinish()
    {
        var racing = new RacingStore();
        await using DecoyHost old = await DecoyHost.StartAsync();
        await using DecoyHost rotated = await DecoyHost.StartAsync(
            options =>
            {
                options.Key = DetectionTestTime.Key(90);
                options.RetiredKeys = [DecoyHost.Key];
            },
            more: racing.Register,
            shared: old
        );
        await using DecoyHost lagging = await DecoyHost.StartAsync(
            options => options.RetiredKeys = [DetectionTestTime.Key(90)],
            shared: old
        );
        rotated.Clock.Advance(rotated.Options.RefreshInterval);
        // A node still writing under the old key after each rekey write.
        int written = 0;
        Func<Task>? lag = null;
        lag = async () =>
        {
            racing.AfterNextUpdate = lag;
            await lagging.Provisioner.IssueCredentialAsync(
                "lag-" + written++,
                CredentialKind.PersonalAccessToken,
                "lagging node",
                default
            );
        };
        racing.AfterNextUpdate = lag;

        InvalidOperationException refused =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                rotated.Provisioner.RekeyAsync(default)
            );

        Assert.StartsWith(DetectionErrors.RegistryConflict, refused.Message);
        Assert.Contains("still under another key", refused.Message);
    }

    [Fact]
    public async Task AStoppedRetirementIsResumedOnceAnHourOld()
    {
        var racing = new RacingStore();
        await using DecoyHost host = await DecoyHost.StartAsync(
            more: racing.Register
        );
        DecoyEntry account = await host.CreateAccountAsync(Placement);
        DateTimeOffset stopped = host.Clock.GetUtcNow();
        await RewriteShardAsync(host, host.Cipher.ShardOf(Placement), entries =>
            [
                .. entries.Select(entry =>
                    entry with
                    {
                        Generation = DecoyGeneration.Retiring,
                        CreatedAt = stopped,
                    }
                ),
            ]
        );
        await host.Catalog.RefreshAsync(default);

        host.Clock.Advance(TimeSpan.FromHours(1));
        await host.Provisioner.RunDueAsync(default);
        Assert.NotNull(host.Catalog.Snapshot.Find(account.Id));

        host.Clock.Advance(TimeSpan.FromMinutes(10));
        racing.BeforeNextUpdate = () =>
            throw new InvalidOperationException("Store down.");
        await host.Provisioner.RunDueAsync(default);
        Assert.NotNull(host.Catalog.Snapshot.Find(account.Id));
        Assert.Single(host.Logs.Entries, entry =>
            entry.Message
            == "A decoy retirement could not be resumed (InvalidOperationException)."
        );

        host.Clock.Advance(TimeSpan.FromMinutes(10));
        await host.Provisioner.RunDueAsync(default);
        Assert.Equal(
            account.UserId,
            Assert.Single(host.Writer.Deleted).Subject.UserId
        );
        Assert.Empty(host.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task AnAccountFoundWithAPasswordIsNotCheckedAgain()
    {
        await using DecoyHost first = await DecoyHost.StartAsync();
        DecoyEntry account = await first.CreateAccountAsync(Placement);
        await using DecoyHost second = await DecoyHost.StartAsync(
            shared: first
        );
        second.Clock.Advance(TimeSpan.FromHours(2));
        await second.Provisioner.RunDueAsync(default);
        await using (DecoyHostContext context = first.Factory.CreateDbContext())
        {
            await context
                .Set<AuthenticationPasswordRecord>()
                .ExecuteDeleteAsync();
        }

        second.Clock.Advance(TimeSpan.FromMinutes(10));
        await second.Provisioner.RunDueAsync(default);

        Assert.Empty(second.Writer.Deleted);
        Assert.NotNull(second.Catalog.Snapshot.Find(account.Id));
    }

    [Fact]
    public async Task APlanThatCanNoLongerBeMadeIsDropped()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DecoyEntry planned = Assert.Single(
            await host.Provisioner.EnsureAccountsAsync(Placement, 1, default)
        );
        host.Persona.Mode = DecoyDomainMode.TenantDomain;
        host.AdvanceTo(
            planned.CreatedAt
                + DecoyProvisioner.ClaimTolerance
                + TimeSpan.FromSeconds(1)
        );

        await host.Provisioner.RunDueAsync(default);

        Assert.Empty(host.Catalog.Snapshot.Entries);
        Assert.Single(host.Logs.Entries, entry =>
            entry.Message
            == "A decoy could not be provisioned (InvalidOperationException)."
        );
    }

    [Fact]
    public async Task ALateCopyARekeyLeftInAnotherShardIsDroppedWithTheFirst()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DecoyEntry planned = Assert.Single(
            await host.Provisioner.EnsureAccountsAsync(Placement, 1, default)
        );
        await CopyToAnotherShardAsync(host, planned);
        host.AdvanceTo(
            planned.CreatedAt
                + DecoyProvisioner.ClaimTolerance
                + TimeSpan.FromSeconds(1)
        );

        await host.Provisioner.RunDueAsync(default);

        Assert.DoesNotContain(
            host.Catalog.Snapshot.Shards.SelectMany(shard => shard.Entries),
            entry => entry.Id == planned.Id
        );
        Assert.Single(host.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task ACopyARekeyLeftInAnotherShardTakesTheSameClaim()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DecoyEntry planned = Assert.Single(
            await host.Provisioner.EnsureAccountsAsync(Placement, 1, default)
        );
        await CopyToAnotherShardAsync(host, planned);
        host.AdvanceTo(planned.CreatedAt);

        await host.Provisioner.RunDueAsync(default);

        DecoyEntry[] copies =
        [
            .. host
                .Catalog.Snapshot.Shards.SelectMany(shard => shard.Entries)
                .Where(entry => entry.Id == planned.Id),
        ];
        Assert.Equal(2, copies.Length);
        Assert.All(copies, entry =>
            Assert.Equal(DecoyGeneration.Created, entry.Generation)
        );
    }

    [Fact]
    public async Task ARetirementOfCopiesInTwoStatesDeletesTheRowsWhenOneWasRetiring()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DecoyEntry planned = Assert.Single(
            await host.Provisioner.EnsureAccountsAsync(Placement, 1, default)
        );
        int copy = await CopyToAnotherShardAsync(host, planned);
        await RewriteShardAsync(
            host,
            Math.Min(copy, host.Cipher.ShardOf(Placement)),
            entries =>
                [
                    .. entries.Select(entry =>
                        entry with
                        {
                            Generation = DecoyGeneration.Retiring,
                        }
                    ),
                ]
        );
        await host.Catalog.RefreshAsync(default);

        await host.Provisioner.RetireAsync(planned.Id, default);

        Assert.Equal(
            planned.UserId,
            Assert.Single(host.Writer.Deleted).Subject.UserId
        );
        Assert.Empty(host.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task ARetirementAnotherNodeFinishedFirstIsIgnored()
    {
        var racing = new RacingStore();
        await using DecoyHost first = await DecoyHost.StartAsync(
            more: racing.Register
        );
        await using DecoyHost second = await DecoyHost.StartAsync(
            shared: first
        );
        DecoyEntry planned = Assert.Single(
            await first.Provisioner.EnsureAccountsAsync(Placement, 1, default)
        );

        racing.BeforeNextUpdate = () =>
            second.Provisioner.RetireAsync(planned.Id, default);
        await first.Provisioner.RetireAsync(planned.Id, default);

        await first.Catalog.RefreshAsync(default);
        Assert.Empty(first.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task ALatePlanAnotherNodeRetiredMeanwhileIsSkipped()
    {
        var racing = new RacingStore();
        await using DecoyHost first = await DecoyHost.StartAsync(
            more: racing.Register
        );
        await using DecoyHost second = await DecoyHost.StartAsync(
            shared: first
        );
        ImmutableArray<DecoyEntry> planned =
            await first.Provisioner.EnsureAccountsAsync(Placement, 2, default);
        first.AdvanceTo(
            planned.Max(entry => entry.CreatedAt)
                + DecoyProvisioner.ClaimTolerance
                + TimeSpan.FromSeconds(1)
        );
        DecoyEntry later = planned.MaxBy(entry => entry.Id)!;

        // The other node retires the later plan right after this node
        // replans the earlier one.
        racing.AfterNextUpdate = () =>
            second.Provisioner.RetireAsync(later.Id, default);
        await first.Provisioner.RunDueAsync(default);

        Assert.DoesNotContain(first.Logs.Entries, entry =>
            entry.Message.StartsWith(
                "A decoy could not be provisioned",
                StringComparison.Ordinal
            )
        );
        DecoyEntry next = Assert.Single(first.Catalog.Snapshot.Entries);
        Assert.DoesNotContain(planned, entry => entry.Id == next.Id);
    }

    [Fact]
    public async Task ADueCredentialAnotherNodeRetiredMeanwhileIsSkipped()
    {
        var racing = new RacingStore();
        await using DecoyHost first = await DecoyHost.StartAsync(
            more: racing.Register
        );
        await using DecoyHost second = await DecoyHost.StartAsync(
            shared: first
        );
        PlantedCredential one = await first.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.PersonalAccessToken,
            "one",
            default
        );
        PlantedCredential two = await first.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.PersonalAccessToken,
            "two",
            default
        );
        first.Clock.Advance(first.Options.RefreshInterval);
        Guid earlier = one.EntryId < two.EntryId ? one.EntryId : two.EntryId;
        Guid later = one.EntryId < two.EntryId ? two.EntryId : one.EntryId;

        // The other node retires the later credential right after this node
        // claims the earlier one.
        racing.AfterNextUpdate = () =>
            second.Provisioner.RetireAsync(later, default);
        await first.Provisioner.RunDueAsync(default);

        Assert.DoesNotContain(first.Logs.Entries, entry =>
            entry.Message.StartsWith(
                "A decoy could not be provisioned",
                StringComparison.Ordinal
            )
        );
        Assert.Single(first.Writer.Credentials);
        Assert.Equal(earlier, Assert.Single(first.Catalog.Snapshot.Entries).Id);
    }

    [Fact]
    public async Task AFailedCredentialRowDetachesTheCredential()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        host.Writer.FailCreate = true;
        PlantedCredential planted = await host.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.PersonalAccessToken,
            "deploy key",
            default
        );

        await host.RunAllDueAsync();

        DecoyEntry entry = host.Catalog.Snapshot.Find(planted.EntryId)!;
        Assert.Equal(DecoyGeneration.Detached, entry.Generation);
        Assert.Equal(
            ["delete credential " + entry.CredentialSelector],
            host.Log
        );
        Assert.Single(host.Logs.Entries, logged =>
            logged.Message
            == "A decoy could not be provisioned (InvalidOperationException)."
        );
        await host.Provisioner.RetireAsync(planted.EntryId, default);
        Assert.Empty(host.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task AWriterGivesUpOnAShardThatKeepsChanging()
    {
        var racing = new RacingStore();
        await using DecoyHost host = await DecoyHost.StartAsync(
            more: racing.Register
        );
        int shardId = host.Cipher.ShardOf(Placement);
        // Another writer changes the shard before every swap.
        Func<Task>? change = null;
        change = () =>
        {
            racing.BeforeNextUpdate = change;
            return RewriteShardAsync(host, shardId, entries => entries);
        };
        racing.BeforeNextUpdate = change;

        InvalidOperationException refused =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.IssueCredentialAsync(
                    Placement,
                    CredentialKind.PersonalAccessToken,
                    "contended",
                    default
                )
            );

        Assert.StartsWith(DetectionErrors.RegistryConflict, refused.Message);
        Assert.Contains("kept changing", refused.Message);
    }

    [Fact]
    public async Task AnExportRefusesAShardRolledBackBelowItsSnapshot()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DecoyRegistryShardRecord before = await host.ShardAsync(
            host.Cipher.ShardOf(Placement)
        );
        await host.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.PersonalAccessToken,
            "first",
            default
        );
        await host.RestoreAsync(before);
        using var output = new MemoryStream();

        InvalidOperationException refused =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.ExportRegistryAsync(output, default)
            );

        Assert.StartsWith(DetectionErrors.RegistryConflict, refused.Message);
        Assert.Equal(0, output.Length);
    }

    [Fact]
    public async Task ACancelledCallerSeesItsCancellationAfterTheWrite()
    {
        var racing = new RacingStore();
        await using DecoyHost host = await DecoyHost.StartAsync(
            more: racing.Register
        );
        using var stop = new CancellationTokenSource();
        racing.AfterNextUpdate = stop.CancelAsync;

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            host.Provisioner.IssueCredentialAsync(
                Placement,
                CredentialKind.PersonalAccessToken,
                "cancelled",
                stop.Token
            )
        );

        await host.Catalog.RefreshAsync(default);
        Assert.Single(host.Catalog.Snapshot.Entries);
    }

    // The drill's decoys (design 9): a refused password is redrawn and the
    // new one written over the entry's, one write at a time.
    [Fact]
    public async Task ARefusedDrillPasswordIsRedrawnAndKeptInTheEntry()
    {
        var check = new RefusingCandidateCheck(refusals: 2);
        await using DecoyHost host = await DecoyHost.StartAsync(
            more: services =>
                services.AddSingleton<IPasswordCandidateCheck>(check)
        );

        // A write lock left held stops the credential writes after it.
        DrillDecoySet set = await host
            .Provisioner.EnsureDrillDecoysAsync(default)
            .WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal(3, check.Candidates.Distinct().Count());
        Assert.Equal(check.Candidates.Last(), set.Password);
        Assert.Equal(1, await host.PasswordSetCountAsync());
        await using DecoyHost fresh = await DecoyHost.StartAsync(shared: host);
        Assert.Equal(
            check.Candidates.Last(),
            fresh.Catalog.Snapshot.Find(set.Account.Id)!.PlantedSecret
        );
    }

    [Fact]
    public async Task ADrillPasswordRefusedEveryTimeRetiresTheAccount()
    {
        var check = new RefusingCandidateCheck(refusals: 5);
        await using DecoyHost host = await DecoyHost.StartAsync(
            more: services =>
                services.AddSingleton<IPasswordCandidateCheck>(check)
        );

        await Assert.ThrowsAsync<PasswordPolicyException>(() =>
            host.Provisioner.EnsureDrillDecoysAsync(default)
        );

        Assert.Equal(5, check.Candidates.Count);
        Assert.Single(host.Writer.Deleted);
        Assert.DoesNotContain(
            host.Catalog.Snapshot.EntriesOf(DecoyProvisioner.DrillPlacement),
            entry => entry.Kind == DecoyKind.Account
        );
    }

    [Fact]
    public async Task AFailedDrillAccountRowRetiresTheAccountAndThrows()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        host.Writer.FailCreate = true;

        InvalidOperationException failed =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.EnsureDrillDecoysAsync(default)
            );

        Assert.Equal("Product write failed.", failed.Message);
        Assert.Single(host.Writer.Deleted);
        Assert.Empty(
            host.Catalog.Snapshot.EntriesOf(DecoyProvisioner.DrillPlacement)
        );
        host.Writer.FailCreate = false;
        DrillDecoySet set = await host
            .Provisioner.EnsureDrillDecoysAsync(default)
            .WaitAsync(TimeSpan.FromSeconds(30));
        Assert.Equal(DecoyGeneration.Created, set.Account.Generation);
    }

    [Fact]
    public async Task ABrokenDrillAccountIsRetiredAndMadeAgain()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DrillDecoySet first = await host.Provisioner.EnsureDrillDecoysAsync(
            default
        );
        await RewriteShardAsync(
            host,
            host.Cipher.ShardOf(DecoyProvisioner.DrillPlacement),
            entries =>
                [
                    .. entries.Select(entry =>
                        entry.Id == first.Account.Id
                            ? entry with
                            {
                                PlantedSecret = null,
                            }
                            : entry
                    ),
                ]
        );

        DrillDecoySet second = await host.Provisioner.EnsureDrillDecoysAsync(
            default
        );

        Assert.NotEqual(first.Account.Id, second.Account.Id);
        Assert.Null(host.Catalog.Snapshot.Find(first.Account.Id));
        Assert.Equal(
            first.Account.UserId,
            Assert.Single(host.Writer.Deleted).Subject.UserId
        );
        Assert.Equal(2, host.Writer.Created.Count);
    }

    [Fact]
    public async Task ADrillAccountThatCollidesIsRefused()
    {
        await using DecoyHost host = await DecoyHost.StartAsync(
            more: services =>
                services.AddSingleton<IUserIdGenerator>(new FixedUserIds())
        );
        await host.CreateAccountAsync(Placement);

        InvalidOperationException refused =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.EnsureDrillDecoysAsync(default)
            );

        Assert.StartsWith("The drill decoy collided", refused.Message);
        Assert.Empty(
            host.Catalog.Snapshot.EntriesOf(DecoyProvisioner.DrillPlacement)
        );
        Assert.Single(host.Writer.Created);
    }

    // Puts a copy of the entry into the next shard, as a rekey stopped
    // between its copy and its removal leaves it; returns that shard.
    private static async Task<int> CopyToAnotherShardAsync(
        DecoyHost host,
        DecoyEntry entry
    )
    {
        int shardId =
            (host.Cipher.ShardOf(entry.PlacementKey) + 1)
            % DecoyRegistryCipher.ShardCount;
        await RewriteShardAsync(host, shardId, entries => entries.Add(entry));
        await host.Catalog.RefreshAsync(default);
        return shardId;
    }

    // Writes a shard row directly at the next version, as another node
    // would.
    private static async Task RewriteShardAsync(
        DecoyHost host,
        int shardId,
        Func<ImmutableArray<DecoyEntry>, ImmutableArray<DecoyEntry>> change
    )
    {
        DecoyRegistryShardRecord row = await host.ShardAsync(shardId);
        ImmutableArray<DecoyEntry> entries = RegistryPlaintext.Decode(
            host.Cipher.Decrypt(shardId, row.KeyId, row.Version, row.Ciphertext)
        );
        long version = row.Version + 1;
        await host.RestoreAsync(
            new DecoyRegistryShardRecord
            {
                ShardId = shardId,
                KeyId = row.KeyId,
                Ciphertext = host.Cipher.Encrypt(
                    shardId,
                    row.KeyId,
                    version,
                    RegistryPlaintext.Encode(change(entries))
                ),
                Version = version,
            }
        );
    }

    private sealed class FixedUserIds : IUserIdGenerator
    {
        public Guid New(DateTimeOffset createdAt) => TestUserIds.Of("decoy");
    }

    // The same id for the first draws, then a fresh one.
    private sealed class CollidingUserIds(int repeats) : IUserIdGenerator
    {
        public int Calls { get; private set; }

        public Guid New(DateTimeOffset createdAt) =>
            ++Calls <= repeats
                ? TestUserIds.Of("decoy")
                : TestUserIds.Of("fresh");
    }

    // The real store, with a hook that runs once before the next CAS, so a
    // test can let another node write in between.
    private sealed class RacingStore : IDecoyRegistryStore
    {
        private EfDecoyRegistryStore<DecoyHostContext>? _inner;
        private int _lost;

        public Func<Task>? BeforeNextUpdate { get; set; }

        public Func<Task>? AfterNextUpdate { get; set; }

        public int Lost => Volatile.Read(ref _lost);

        public void Register(IServiceCollection services) =>
            services.AddSingleton<IDecoyRegistryStore>(provider =>
            {
                _inner = new EfDecoyRegistryStore<DecoyHostContext>(
                    provider.GetRequiredService<
                        IDbContextFactory<DecoyHostContext>
                    >(),
                    provider.GetRequiredService<IDecoyRegistryCipher>(),
                    provider.GetRequiredService<TimeProvider>()
                );
                return this;
            });

        public Task EnsureShardsAsync(CancellationToken cancellationToken) =>
            _inner!.EnsureShardsAsync(cancellationToken);

        public Task<ImmutableArray<long>> ReadVersionsAsync(
            CancellationToken cancellationToken
        ) => _inner!.ReadVersionsAsync(cancellationToken);

        public Task<ImmutableArray<RegistryShard>> ReadShardsAsync(
            IReadOnlyCollection<int> shardIds,
            CancellationToken cancellationToken
        ) => _inner!.ReadShardsAsync(shardIds, cancellationToken);

        public async Task<bool> TryUpdateAsync(
            RegistryShard shard,
            long expectedVersion,
            CancellationToken cancellationToken
        )
        {
            Func<Task>? hook = BeforeNextUpdate;
            BeforeNextUpdate = null;
            if (hook is not null)
            {
                await hook();
            }
            bool written = await _inner!.TryUpdateAsync(
                shard,
                expectedVersion,
                cancellationToken
            );
            if (!written)
            {
                Interlocked.Increment(ref _lost);
            }
            Func<Task>? after = AfterNextUpdate;
            AfterNextUpdate = null;
            if (after is not null)
            {
                await after();
            }
            return written;
        }
    }

    // Admits one issuance at the given owner version and records the row
    // CredentialService.IssueAsync stores.
    private sealed class IssuingCredentialStore(
        long ownerVersion,
        ImmutableArray<string> scopes
    ) : ICredentialAuthority, ICredentialStore
    {
        public ConcurrentQueue<CredentialRecord> Created { get; } = new();

        public Task<CredentialAdmission?> AuthorizeCreationAsync(
            CredentialActor actor,
            CredentialIssueRequest request,
            CancellationToken cancellationToken
        ) => Task.FromResult<CredentialAdmission?>(new(ownerVersion, scopes));

        public Task<CredentialAdmission?> ResolveAsync(
            CredentialOwner owner,
            string audience,
            CancellationToken cancellationToken
        ) => Task.FromResult<CredentialAdmission?>(null);

        public Task<bool> TryCreateAsync(
            CredentialActor actor,
            CredentialRecord record,
            int maximumActive,
            CancellationToken cancellationToken
        )
        {
            Created.Enqueue(record);
            return Task.FromResult(true);
        }

        public Task<CredentialRecord?> FindAsync(
            string id,
            CancellationToken cancellationToken
        ) => Task.FromResult<CredentialRecord?>(null);

        public Task<bool> TryAddAccessAsync(
            MachineAccessRecord access,
            long ownerVersion,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);

        public Task<MachineAccessRecord?> FindAccessAsync(
            string hash,
            CancellationToken cancellationToken
        ) => Task.FromResult<MachineAccessRecord?>(null);

        public Task<bool> RevokeAsync(
            CredentialActor actor,
            string id,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);
    }

    private sealed class RefusingCandidateCheck(int refusals)
        : IPasswordCandidateCheck
    {
        public ConcurrentQueue<string> Candidates { get; } = new();

        public ValueTask<bool> IsAcceptableAsync(
            string candidate,
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        )
        {
            Candidates.Enqueue(candidate);
            return ValueTask.FromResult(Candidates.Count > refusals);
        }
    }

    private sealed class CounterRecorder : IDisposable
    {
        private readonly MeterListener _listener = new();
        private long _total;

        public long Total => Interlocked.Read(ref _total);

        public CounterRecorder(string name)
        {
            _listener.InstrumentPublished = (instrument, listener) =>
            {
                if (
                    instrument.Meter.Name == "Tasselli.Detection"
                    && instrument.Name == name
                )
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            };
            _listener.SetMeasurementEventCallback<long>(
                (_, value, _, _) => Interlocked.Add(ref _total, value)
            );
            _listener.Start();
        }

        public void Dispose() => _listener.Dispose();
    }
}

// One SQLite database with the password and registry tables, the real
// password services, product port doubles and AddTasselliDecoys with the
// signal writer marker set by hand (AddTasselliSecurityAlerts is another
// package's). Hosts created with shared use the same database, as nodes do.
internal sealed class DecoyHost : IAsyncDisposable
{
    public const string ActorKey = "svc:provisioning";

    public static readonly ImmutableArray<byte> Key = DetectionTestTime.Key(60);

    private static readonly ECDiffieHellman EscrowKey = ECDiffieHellman.Create(
        ECCurve.NamedCurves.nistP256
    );

    private readonly ServiceProvider _provider;
    private readonly bool _owner;
    private readonly DbContextOptions<DecoyHostContext> _options;

    // The SQLite file, or the PostgreSQL database name.
    public string Path { get; }
    public DetectionProvider Provider { get; }
    public TestClock Clock { get; }
    public IAuthenticationStateProtector Protector { get; }
    public DecoyHostContextFactory Factory { get; }
    public List<string> Log { get; } = [];
    public RecordingIntentStore Intents { get; }
    public RecordingDecoyWriter Writer { get; }
    public TestPersonaSource Persona { get; } = new();
    public TestResolver Resolver { get; } = new();
    public RecordingSignalWriter Signals { get; } = new();
    public RecordingLoggerProvider Logs { get; } = new();
    public IServiceProvider Services => _provider;
    public ECDiffieHellman Escrow => EscrowKey;
    public DecoyOptions Options =>
        _provider.GetRequiredService<IOptions<DecoyOptions>>().Value;
    public DecoyCatalog Catalog => _provider.GetRequiredService<DecoyCatalog>();
    public DecoyProvisioner Provisioner =>
        _provider.GetRequiredService<DecoyProvisioner>();
    public IDecoyRegistryCipher Cipher =>
        _provider.GetRequiredService<IDecoyRegistryCipher>();

    private DecoyHost(
        DetectionProvider provider,
        string path,
        DbContextOptions<DecoyHostContext> options,
        bool owner,
        Action<DecoyOptions>? configure,
        Action<IServiceCollection>? more,
        bool revocation,
        TestClock? clock,
        string? identityPath,
        IAuthenticationStateProtector? protector
    )
    {
        Provider = provider;
        Path = path;
        _options = options;
        _owner = owner;
        Clock = clock ?? DetectionTestTime.Clock();
        Factory = new DecoyHostContextFactory(options);
        Intents = new RecordingIntentStore(Log, revocation);
        Writer = new RecordingDecoyWriter(Log, Clock);

        var services = new ServiceCollection();
        services.AddLogging(logging => logging.AddProvider(Logs));
        services.AddSingleton<TimeProvider>(Clock);
        services.AddSingleton<IDbContextFactory<DecoyHostContext>>(Factory);
        // Nodes of one database share the protection key, as in production.
        Protector = protector
            ?? new DataProtectionAuthenticationStateProtector(
                new EphemeralDataProtectionProvider()
            );
        services.AddSingleton(Protector);
        services.AddSingleton<IPasswordHasher>(new Argon2idPasswordHasher());
        services.AddSingleton<IStrongAuthenticationAuthority>(
            new PasswordAuthority(
                new(
                    new("cloud", TestUserIds.Of("staff-1")),
                    "session-binding",
                    Clock.GetUtcNow(),
                    AuthenticationAssurance.Primary,
                    0
                )
            )
        );
        services.AddSingleton<IAuthenticationAccountResolver>(Resolver);
        services.AddStrongAuthentication(value =>
        {
            value.Authority = "cloud";
            value.Issuer = "Test product";
            value.Methods = StrongAuthenticationMethods.Primary;
        });
        services.AddStrongAuthenticationStore<DecoyHostContext>();
        services.AddTasselliActionLimiter<DecoyHostContext>(value =>
            value.PartitionKey = [
                .. Enumerable.Range(1, 32).Select(i => (byte)i),
            ]
        );
        services.AddTasselliPasswordStore<DecoyHostContext>();
        services.AddTasselliPasswords(null);
        services.AddTasselliOneTimeIntents();
        services.AddSingleton<IOneTimeIntentStore>(Intents);
        services.AddSingleton<IDecoyAccountWriter>(Writer);
        services.AddSingleton<IUserIdGenerator>(Writer);
        services.AddSingleton<IDecoyPersonaSource>(Persona);
        services.AddSingleton<ISecuritySignalWriter>(Signals);
        more?.Invoke(services);
        services.AddTasselliSecurityAlerts<DecoyHostContext>(value =>
            value.Key = DetectionTestTime.Key(20)
        );
        void decoys(DecoyOptions value)
        {
            value.Key = Key;
            value.EscrowRecipients =
            [
                EscrowKey.ExportSubjectPublicKeyInfoPem(),
            ];
            value.ProvisioningActorKey = ActorKey;
            configure?.Invoke(value);
        }
        if (identityPath is null)
        {
            services.AddTasselliDecoys<DecoyHostContext>(decoys);
        }
        else
        {
            // A separate identity context, over its own file or this one.
            services.AddSingleton<IDbContextFactory<PasswordContext>>(
                new PasswordContextFactory(
                    new DbContextOptionsBuilder<PasswordContext>()
                        .UseSqlite(
                            "Data Source=" + identityPath + ";Pooling=False"
                        )
                        .Options
                )
            );
            services.AddTasselliDecoys<PasswordContext>(decoys);
        }
        _provider = services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateScopes = true,
                ValidateOnBuild = true,
            }
        );
    }

    // Creates the database (first host only), then runs the decoy start
    // gates and the registry's first load, as host start does. A host given
    // shared opens the same database on the same provider.
    public static async Task<DecoyHost> StartAsync(
        Action<DecoyOptions>? configure = null,
        Action<IServiceCollection>? more = null,
        bool revocation = true,
        DecoyHost? shared = null,
        string? identityPath = null,
        DetectionProvider provider = DetectionProvider.Sqlite
    )
    {
        provider = shared?.Provider ?? provider;
        string path = shared?.Path ?? NewDatabase(provider);
        var host = new DecoyHost(
            provider,
            path,
            shared?._options ?? ContextOptions(provider, path),
            shared is null,
            configure,
            more,
            revocation,
            shared is null ? null : new TestClock(shared.Clock.GetUtcNow()),
            identityPath,
            shared?.Protector
        );
        try
        {
            if (shared is null)
            {
                await using DecoyHostContext context =
                    host.Factory.CreateDbContext();
                await context.Database.EnsureCreatedAsync();
            }
            await host.StartDecoysAsync();
            return host;
        }
        catch
        {
            await host.DisposeAsync();
            throw;
        }
    }

    // The decoy start gates and the registry load, without the job's timer
    // or the alert and sweep services.
    public async Task StartDecoysAsync()
    {
        foreach (
            IHostedService service in _provider.GetServices<IHostedService>()
        )
        {
            if (
                service is DecoyRegistryRefresher
                || service.GetType().Name == "DecoyStartup`2"
            )
            {
                await service.StartAsync(default);
            }
        }
    }

    // A planned account made due and created.
    public async Task<DecoyEntry> CreateAccountAsync(string placementKey)
    {
        int before = Catalog.Snapshot.EntriesOf(placementKey).Length;
        ImmutableArray<DecoyEntry> planned =
            await Provisioner.EnsureAccountsAsync(
                placementKey,
                before + 1,
                default
            );
        DecoyEntry entry = planned.Single(entry =>
            entry.Generation == DecoyGeneration.Planned
        );
        AdvanceTo(entry.CreatedAt);
        await Provisioner.RunDueAsync(default);
        return Catalog.Snapshot.Find(entry.Id)!;
    }

    // Moves the clock to each planned time in turn and runs the job's pass
    // there, on this host and on the others, as the job's exact wake does.
    public async Task RunAllDueAsync(params DecoyHost[] others)
    {
        for (int pass = 0; pass < 64; pass++)
        {
            await Catalog.RefreshAsync(default);
            foreach (DecoyHost other in others)
            {
                await other.Catalog.RefreshAsync(default);
            }
            if (Provisioner.NextDue() is not { } due)
            {
                return;
            }
            AdvanceTo(due);
            foreach (DecoyHost other in others)
            {
                other.AdvanceTo(due);
            }
            await Task.WhenAll([
                Provisioner.RunDueAsync(default),
                .. others.Select(other =>
                    other.Provisioner.RunDueAsync(default)
                ),
            ]);
        }
        throw new InvalidOperationException("Provisioning did not settle.");
    }

    public void AdvanceTo(DateTimeOffset instant)
    {
        if (instant > Clock.GetUtcNow())
        {
            Clock.Advance(instant - Clock.GetUtcNow());
        }
    }

    public async Task<List<AuthenticationAuditRecord>> AuditAsync(string code)
    {
        await using DecoyHostContext context = Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .AsNoTracking()
            .Where(row => row.EventCode == code)
            .ToListAsync();
    }

    public async Task<int> PasswordSetCountAsync() =>
        (await AuditAsync("Authentication.PasswordSet")).Count;

    public async Task<DecoyRegistryShardRecord> ShardAsync(int shardId)
    {
        await using DecoyHostContext context = Factory.CreateDbContext();
        return await context
            .Set<DecoyRegistryShardRecord>()
            .AsNoTracking()
            .SingleAsync(row => row.ShardId == shardId);
    }

    // Puts an earlier copy of a shard row back, as a database restore would.
    public async Task RestoreAsync(DecoyRegistryShardRecord row)
    {
        await using DecoyHostContext context = Factory.CreateDbContext();
        await context
            .Set<DecoyRegistryShardRecord>()
            .Where(stored => stored.ShardId == row.ShardId)
            .ExecuteUpdateAsync(update =>
                update
                    .SetProperty(stored => stored.KeyId, row.KeyId)
                    .SetProperty(stored => stored.Ciphertext, row.Ciphertext)
                    .SetProperty(stored => stored.Version, row.Version)
            );
    }

    public async ValueTask DisposeAsync()
    {
        await _provider.DisposeAsync();
        if (!_owner)
        {
            return;
        }
        if (Provider == DetectionProvider.Postgres)
        {
            await using DecoyHostContext context = Factory.CreateDbContext();
            await context.Database.EnsureDeletedAsync();
        }
        else
        {
            File.Delete(Path);
        }
    }

    private static string NewDatabase(DetectionProvider provider) =>
        provider == DetectionProvider.Postgres
            ? "tasselli_decoys_" + Guid.NewGuid().ToString("N")
            : System.IO.Path.Combine(
                System.IO.Path.GetTempPath(),
                "tasselli-decoys-" + Guid.NewGuid().ToString("N") + ".db"
            );

    // A SQLite file, or a new database on the server TASSELLI_TEST_POSTGRES
    // names (the same variable PostgresFactAttribute checks).
    private static DbContextOptions<DecoyHostContext> ContextOptions(
        DetectionProvider provider,
        string path
    )
    {
        var builder = new DbContextOptionsBuilder<DecoyHostContext>();
        if (provider == DetectionProvider.Postgres)
        {
            TestServer.UseConnection(
                builder,
                TestServer.ConnectionString(path, pooling: false)
            );
        }
        else
        {
            builder.UseSqlite(
                "Data Source=" + path + ";Pooling=False;Default Timeout=30"
            );
        }
        return builder.Options;
    }
}

internal sealed class DecoyHostContext(
    DbContextOptions<DecoyHostContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfiguration(
            new AuthenticationAccountConfiguration()
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationCredentialConfiguration()
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationChallengeConfiguration()
        );
        modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration());
        modelBuilder.ApplyConfiguration(new InteractiveSessionConfiguration());
        modelBuilder.ApplyConfiguration(
            new InteractiveSessionTokenConfiguration()
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationPasswordConfiguration()
        );
        modelBuilder.ApplyConfiguration(new ActionLimitConfiguration());
        modelBuilder.AddTasselliDecoyRegistryTable();
        modelBuilder.AddTasselliSecurityAlertTables();
    }
}

internal sealed class DecoyHostContextFactory(
    DbContextOptions<DecoyHostContext> options
) : IDbContextFactory<DecoyHostContext>
{
    public DecoyHostContext CreateDbContext() => new(options);
}

// Records what the product port is asked to do, in order.
internal sealed class RecordingDecoyWriter(List<string> log, TimeProvider clock)
    : IDecoyAccountWriter,
        IUserIdGenerator
{
    public ConcurrentQueue<DecoyAccountSpec> Created { get; } = new();
    public ConcurrentQueue<DecoyAccountSpec> Deleted { get; } = new();
    public ConcurrentQueue<CredentialRecord> Credentials { get; } = new();

    // The owner version the product's authority reports.
    public const long OwnerVersion = 7;

    public bool FailCreate { get; set; }
    public Action? OnCreate { get; set; }

    // The time each user id was generated for, and when its row was
    // created.
    public ConcurrentDictionary<Guid, DateTimeOffset> Formatted { get; } =
        new();
    public ConcurrentDictionary<Guid, DateTimeOffset> RowTimes { get; } = new();

    // Also the product's user id generator, as a host registers one.
    public Guid New(DateTimeOffset createdAt)
    {
        var id = Guid.CreateVersion7(createdAt);
        Formatted[id] = createdAt;
        return id;
    }

    public Task CreateAsync(
        DecoyAccountSpec spec,
        CancellationToken cancellationToken
    )
    {
        if (FailCreate)
        {
            throw new InvalidOperationException("Product write failed.");
        }
        RowTimes[spec.Subject.UserId] = clock.GetUtcNow();
        Created.Enqueue(spec);
        OnCreate?.Invoke();
        return Task.CompletedTask;
    }

    public Task DeleteAsync(
        DecoyAccountSpec spec,
        CancellationToken cancellationToken
    )
    {
        lock (log)
        {
            log.Add("delete " + spec.Subject.UserId);
        }
        Deleted.Enqueue(spec);
        return Task.CompletedTask;
    }

    public Task CreateCredentialAsync(
        CredentialRecord record,
        CancellationToken cancellationToken
    )
    {
        if (FailCreate)
        {
            throw new InvalidOperationException("Product write failed.");
        }
        // As a product writer does: its own audience, scopes and the
        // owner's current version.
        Credentials.Enqueue(
            record with
            {
                OwnerVersion = OwnerVersion,
                Audience = "https://api.example.test",
                Scopes = ["reports.read"],
            }
        );
        return Task.CompletedTask;
    }

    public Task DeleteCredentialAsync(
        string selector,
        CancellationToken cancellationToken
    )
    {
        lock (log)
        {
            log.Add("delete credential " + selector);
        }
        return Task.CompletedTask;
    }
}

// A persona from the seed: names from its first bytes and a two digit
// suffix in the local part.
internal sealed class TestPersonaSource : IDecoyPersonaSource
{
    private static readonly string[] Given =
    [
        "anna",
        "marco",
        "giulia",
        "luca",
    ];
    private static readonly string[] Family =
    [
        "rossi",
        "bianchi",
        "ferrari",
        "russo",
    ];

    public string DomainName { get; set; } = "decoys.example.test";
    public DecoyDomainMode? Mode { get; set; }
    public HashSet<string> PublicDomains { get; } =
        new(StringComparer.OrdinalIgnoreCase);

    public DecoyPersona Create(ReadOnlySpan<byte> seed, string placementKey)
    {
        string given = Given[seed[0] % Given.Length];
        string family = Family[seed[1] % Family.Length];
        return new(given, family, given + "." + family + (10 + seed[2] % 90));
    }

    public string Domain(
        ReadOnlySpan<byte> seed,
        string placementKey,
        DecoyDomainMode mode
    ) => DomainName;

    public bool IsPublicMailDomain(string domain) =>
        PublicDomains.Contains(domain);

    public DecoyDomainMode? ModeFor(string placementKey) => Mode;
}

internal sealed class RecordingIntentStore(List<string> log, bool revocation)
    : IOneTimeIntentStore
{
    public Task AddAsync(
        OneTimeIntent intent,
        CancellationToken cancellationToken
    ) => Task.CompletedTask;

    public Task<OneTimeIntent?> FindAsync(
        Guid id,
        CancellationToken cancellationToken
    ) => Task.FromResult<OneTimeIntent?>(null);

    public Task<bool> TryConsumeAsync(
        Guid id,
        string tokenHash,
        string purpose,
        long credentialVersion,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => Task.FromResult(false);

    public Task<bool> TryFinishAsync(
        Guid id,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => Task.FromResult(false);

    public Task<int> PurgeAsync(
        DateTimeOffset expiredBefore,
        CancellationToken cancellationToken
    ) => Task.FromResult(0);

    public Task<int> RevokeForSubjectAsync(
        AuthenticationSubject subject,
        string? purpose,
        CancellationToken cancellationToken
    )
    {
        if (!revocation)
        {
            throw new NotSupportedException("No revocation.");
        }
        lock (log)
        {
            log.Add(
                "revoke "
                    + subject.UserId
                    + (purpose is null ? "" : " " + purpose)
            );
        }
        return Task.FromResult(0);
    }
}

internal sealed class RecordingLoggerProvider : ILoggerProvider
{
    public ConcurrentQueue<(
        LogLevel Level,
        string Category,
        string Message
    )> Entries { get; } = new();

    public ILogger CreateLogger(string categoryName) =>
        new Logger(this, categoryName);

    public void Dispose() { }

    private sealed class Logger(RecordingLoggerProvider owner, string category)
        : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) =>
            owner.Entries.Enqueue(
                (logLevel, category, formatter(state, exception))
            );
    }
}
