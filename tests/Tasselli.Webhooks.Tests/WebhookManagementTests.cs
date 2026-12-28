using System.Data.Common;
using System.Net;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Kernel.Webhooks;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookManagementTests
{
    private const string Url = "http://hooks.example.com:8080/in?token=abc";

    [Fact]
    public Task TheLogGivesTheEndOfThePauseAsTheNextDueTime() =>
        NextDueAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTheLogGivesTheEndOfThePauseAsTheNextDueTime() =>
        NextDueAsync(true);

    [Fact]
    public Task ACreatedSubscriptionShowsItsSecretOnceAndStoresItSealed() =>
        CreateAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerACreatedSubscriptionShowsItsSecretOnceAndStoresItSealed() =>
        CreateAsync(true);

    [Fact]
    public Task EveryUrlRefusalIsOneErrorWithNoDetail() => UrlsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerEveryUrlRefusalIsOneErrorWithNoDetail() =>
        UrlsAsync(true);

    [Fact]
    public Task AUrlChangeEndsWhatWasAddressedToTheOldUrl() =>
        UrlChangeAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAUrlChangeEndsWhatWasAddressedToTheOldUrl() =>
        UrlChangeAsync(true);

    [Fact]
    public Task AStaleVersionIsAConflictAndOneOfTwoRacingWritersWins() =>
        VersionsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAStaleVersionIsAConflictAndOneOfTwoRacingWritersWins() =>
        VersionsAsync(true);

    [Fact]
    public Task NothingOfAnotherScopeIsReachable() => ScopesAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerNothingOfAnotherScopeIsReachable() => ScopesAsync(true);

    [Fact]
    public Task RotationOverlapAndExpiryFollowTheRules() => SecretsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerRotationOverlapAndExpiryFollowTheRules() =>
        SecretsAsync(true);

    [Fact]
    public Task APingIsQueuedAttemptedOnceAndLeavesTheFailureStateAlone() =>
        PingAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAPingIsQueuedAttemptedOnceAndLeavesTheFailureStateAlone() =>
        PingAsync(true);

    [Fact]
    public Task TheLogPagesAndFiltersAndShowsTheAttempts() => LogAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTheLogPagesAndFiltersAndShowsTheAttempts() =>
        LogAsync(true);

    [Fact]
    public Task RedeliveryHasItsRefusals() => RedeliverAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerRedeliveryHasItsRefusals() => RedeliverAsync(true);

    [Fact]
    public Task RecoverySendsAgainWhatFailedOrWasMissed() =>
        RecoverAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerRecoverySendsAgainWhatFailedOrWasMissed() =>
        RecoverAsync(true);

    [Fact]
    public Task RecoveryAcrossAUrlChangeReachesTheOldMessagesOnce() =>
        AcrossAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerRecoveryAcrossAUrlChangeReachesTheOldMessagesOnce() =>
        AcrossAsync(true);

    [Fact]
    public Task RedeliveryRefusesATypeNoLongerSelectedOrVisible() =>
        RedeliverTypeAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerRedeliveryRefusesATypeNoLongerSelectedOrVisible() =>
        RedeliverTypeAsync(true);

    [Fact]
    public Task ConcurrentCreatesNeverPassTheLimit() => CreateRaceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerConcurrentCreatesNeverPassTheLimit() =>
        CreateRaceAsync(true);

    // The connection goes back to the pool of the host as it came, also after
    // a refused create.
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerACreateLeavesNoStricterIsolationInThePool()
    {
        if (!TestServer.UsesSqlServer)
        {
            return;
        }
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                server: true,
                configure: options => options.MaximumSubscriptionsPerScope = 1
            );
        IWebhookSubscriptions service = Service(fixture);
        await service.CreateAsync("tenant", Request(), default);
        Assert.All(
            await PooledIsolation.LevelsAsync(() => fixture.Open()),
            level => Assert.Equal(PooledIsolation.ReadCommitted, level)
        );

        await Assert.ThrowsAsync<WebhookException>(() =>
            service.CreateAsync("tenant", Request(), default)
        );
        Assert.All(
            await PooledIsolation.LevelsAsync(() => fixture.Open()),
            level => Assert.Equal(PooledIsolation.ReadCommitted, level)
        );
    }

    [Fact]
    public Task ConcurrentCreatesWithOneRequestKeyMakeOneSubscription() =>
        RequestKeyRaceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerConcurrentCreatesWithOneRequestKeyMakeOneSubscription() =>
        RequestKeyRaceAsync(true);

    [Fact]
    public Task ARequestKeyGivesTheSameSubscriptionWithoutASecret() =>
        RequestKeyAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerARequestKeyGivesTheSameSubscriptionWithoutASecret() =>
        RequestKeyAsync(true);

    [Fact]
    public Task ConcurrentTestsQueueOnePing() => TestRaceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerConcurrentTestsQueueOnePing() => TestRaceAsync(true);

    [Fact]
    public Task EveryTransactionRunsUnderARetryingExecutionStrategy() =>
        RetryingAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerEveryTransactionRunsUnderARetryingExecutionStrategy() =>
        RetryingAsync(true);

    [Fact]
    public Task EveryTransactionRetriesAProviderFailureUnderARetryingStrategy() =>
        RetryingAsync(false, provider: true);

    // A commit that lands and whose acknowledgement is lost runs again, as a
    // session commit does. A rotation then leaves one more secret, which
    // expires with the overlap like the one it replaced; a delete that ran
    // again finds the row gone and answers NotFound, with one audit entry.
    [Fact]
    public async Task ALostCommitAcknowledgementRunsTheChangeAgain()
    {
        var commit = new FailingCommit();
        var trail = new CommittedTrail();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                extra: services => services.AddSingleton<IAuditTrail>(trail),
                interceptors: [trail, commit],
                retry: true
            );
        IWebhookSubscriptions service = Service(fixture);
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            Request(),
            default
        );

        commit.Arm(afterCommit: true);
        WebhookSecretIssued rotated = await service.RotateSecretAsync(
            "tenant",
            subscription.Id,
            null,
            default
        );

        Assert.False(commit.Armed);
        WebhookSubscription current = (
            await service.GetAsync("tenant", subscription.Id, default)
        )!;
        Assert.Equal(3, current.Secrets.Length);
        Assert.Equal(
            rotated.SecretId,
            Assert.Single(current.Secrets, item => item.ExpiresAt is null).Id
        );
        Assert.All(
            current.Secrets.Where(item => item.Id != rotated.SecretId),
            item =>
                Assert.Equal(
                    fixture.Clock.GetUtcNow().AddHours(24),
                    item.ExpiresAt
                )
        );

        commit.Arm(afterCommit: true);
        Assert.Equal(
            WebhookErrors.NotFound,
            await CodeAsync(
                service.DeleteAsync("tenant", subscription.Id, default)
            )
        );

        Assert.False(commit.Armed);
        Assert.Null(await service.GetAsync("tenant", subscription.Id, default));
        Assert.Equal(
            1,
            trail.Committed.Count(code =>
                code == "webhooks.subscription-deleted"
            )
        );
    }

    // Whoever gets an error can repeat the call with the version it holds.
    [Fact]
    public async Task AFailedReadOfTheResultChangesNothing()
    {
        var read = new FailingSecretRead();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(interceptors: [read]);
        IWebhookSubscriptions service = Service(fixture);
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            Request(),
            default
        );
        WebhookSubscriptionRequest request = Request() with
        {
            Description = "changed",
        };

        read.Armed = true;
        await Assert.ThrowsAsync<FailingSecretRead.Error>(() =>
            service.UpdateAsync(
                "tenant",
                subscription.Id,
                request,
                subscription.Version,
                default
            )
        );
        Assert.False(read.Armed);
        WebhookSubscription updated = await service.UpdateAsync(
            "tenant",
            subscription.Id,
            request,
            subscription.Version,
            default
        );
        Assert.Equal("changed", updated.Description);

        read.Armed = true;
        await Assert.ThrowsAsync<FailingSecretRead.Error>(() =>
            service.SetEnabledAsync(
                "tenant",
                subscription.Id,
                false,
                updated.Version,
                default
            )
        );
        Assert.False(read.Armed);
        WebhookSubscription disabled = await service.SetEnabledAsync(
            "tenant",
            subscription.Id,
            false,
            updated.Version,
            default
        );
        Assert.Equal(WebhookSubscriptionState.Disabled, disabled.State);
    }

    // The first commit landed: the second run of the same call finds its own
    // row and still gives the secret.
    [Fact]
    public async Task ALostCommitAcknowledgementOfAKeyedCreateKeepsTheSecret()
    {
        var commit = new FailingCommit();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                interceptors: [commit],
                retry: true
            );
        IWebhookSubscriptions service = Service(fixture);

        commit.Arm(afterCommit: true);
        WebhookSubscriptionCreated created = await service.CreateAsync(
            "tenant",
            Request(),
            "request-1",
            default
        );

        Assert.False(commit.Armed);
        Assert.Equal(
            Assert.Single(created.Subscription.Secrets).Id,
            created.Secret?.SecretId
        );
    }

    [Fact]
    public async Task ATestIsRefusedForAMinuteAfterTheLastOne()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        IWebhookSubscriptions service = Service(fixture);
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            Request(),
            default
        );
        await service.SendTestAsync("tenant", subscription.Id, default);
        await fixture.PassAsync();
        Assert.Equal(
            WebhookDeliveryState.Delivered,
            Assert.Single(await fixture.DeliveriesAsync()).State
        );
        // Done, but too recent: a tenant cannot loop tests on its endpoint.
        fixture.Clock.Advance(TimeSpan.FromSeconds(59));
        Assert.Equal(
            WebhookErrors.TestPending,
            await CodeAsync(
                service.SendTestAsync("tenant", subscription.Id, default)
            )
        );
        fixture.Clock.Advance(TimeSpan.FromSeconds(2));
        await service.SendTestAsync("tenant", subscription.Id, default);
        Assert.Equal(2, (await fixture.DeliveriesAsync()).Length);
    }

    [Fact]
    public async Task ADescriptionWithAFormatCharacterIsInvalid()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        IWebhookSubscriptions service = Service(fixture);
        // An early isolate close and a right-to-left override, a zero-width
        // space and a tag character above U+FFFF: each could reorder or hide
        // what a co-manager reads around the description.
        foreach (
            string text in new[]
            {
                "a\u2069\u202Eb",
                "a\u200Bb",
                "a\uDB40\uDC41b",
            }
        )
        {
            Assert.Equal(
                WebhookErrors.Invalid,
                await CodeAsync(
                    service.CreateAsync(
                        "tenant",
                        Request() with
                        {
                            Description = text,
                        },
                        default
                    )
                )
            );
        }
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            Request() with
            {
                Description = "Billing",
            },
            default
        );
        Assert.Equal(
            WebhookErrors.Invalid,
            await CodeAsync(
                service.UpdateAsync(
                    "tenant",
                    subscription.Id,
                    Request() with
                    {
                        Description = "x\u202Ey",
                    },
                    subscription.Version,
                    default
                )
            )
        );
    }

    [Fact]
    public async Task RecoveryStopsAtTheCapAndFinishesOnTheNextCall()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        IWebhookSubscriptions service = Service(fixture);
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            Request(),
            default
        );
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            for (
                int index = 0;
                index < EfWebhookSubscriptions.RecoveryCap + 50;
                index++
            )
            {
                context
                    .Set<WebhookMessageRecord>()
                    .Add(
                        new()
                        {
                            Id =
                                "msg_"
                                + index.ToString(
                                    "D8",
                                    System
                                        .Globalization
                                        .CultureInfo
                                        .InvariantCulture
                                ),
                            Scope = "tenant",
                            Type = WebhookStoreFixture.Type,
                            SourceKey =
                                "k"
                                + index.ToString(
                                    System
                                        .Globalization
                                        .CultureInfo
                                        .InvariantCulture
                                ),
                            CreatedUtcTicks = now + index,
                            State = WebhookMessageState.FannedOut,
                            Sealed = [1],
                        }
                    );
            }
            await context.SaveChangesAsync();
        }
        DateTimeOffset since = fixture.Clock.GetUtcNow();
        WebhookRecovery first = await service.RecoverAsync(
            "tenant",
            subscription.Id,
            since,
            false,
            default
        );
        Assert.Equal(EfWebhookSubscriptions.RecoveryCap, first.Inserted);
        Assert.True(first.HasMore);
        WebhookRecovery second = await service.RecoverAsync(
            "tenant",
            subscription.Id,
            since,
            false,
            default
        );
        Assert.Equal(50, second.Inserted);
        Assert.Equal(EfWebhookSubscriptions.RecoveryCap, second.Skipped);
        Assert.False(second.HasMore || second.Reset > 0);
    }

    [Fact]
    public async Task RecoveryAndLimitsAreRefusedWhereTheRulesSay()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(configure: options =>
                options.MaximumSubscriptionsPerScope = 2
            );
        IWebhookSubscriptions service = Service(fixture);
        (WebhookSubscription first, _) = await service.CreateAsync(
            "tenant",
            Request(),
            default
        );
        await service.CreateAsync("tenant", Request(), default);
        Assert.Equal(
            WebhookErrors.LimitReached,
            (
                await Assert.ThrowsAsync<WebhookException>(() =>
                    service.CreateAsync("tenant", Request(), default)
                )
            ).Code
        );
        // Another scope has its own limit.
        await service.CreateAsync("other", Request(), default);
        WebhookSubscription disabled = await service.SetEnabledAsync(
            "tenant",
            first.Id,
            false,
            first.Version,
            default
        );
        Assert.Equal(WebhookDisableReason.Person, disabled.DisabledReason);
        Assert.Equal(
            WebhookErrors.Conflict,
            (
                await Assert.ThrowsAsync<WebhookException>(() =>
                    service.RecoverAsync(
                        "tenant",
                        first.Id,
                        fixture.Clock.GetUtcNow(),
                        false,
                        default
                    )
                )
            ).Code
        );
        Assert.Equal(
            WebhookErrors.LimitReached,
            (
                await Assert.ThrowsAsync<WebhookException>(() =>
                    service.CreateAsync(
                        "other",
                        new WebhookSubscriptionRequest(
                            new Uri(Url),
                            [
                                .. Enumerable
                                    .Range(0, 101)
                                    .Select(index => "a.t" + index),
                            ]
                        ),
                        default
                    )
                )
            ).Code
        );
    }

    [Fact]
    public async Task TheCatalogShowsTheVisibleTypesOfAScope()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(extra: services =>
                services.AddSingleton<IWebhookTypeAccess>(new Hide())
            );
        IReadOnlyList<WebhookTypeInfo> types = await Service(fixture)
            .TypesAsync("tenant", default);
        Assert.Equal(
            [WebhookStoreFixture.Type],
            types.Select(type => type.Key)
        );
        Assert.Equal(
            WebhookErrors.UnknownType,
            (
                await Assert.ThrowsAsync<WebhookException>(() =>
                    Service(fixture)
                        .CreateAsync(
                            "tenant",
                            new WebhookSubscriptionRequest(
                                new Uri(Url),
                                [WebhookStoreFixture.OtherType]
                            ),
                            default
                        )
                )
            ).Code
        );
    }

    [Fact]
    public async Task PurgingAScopeDeletesItsRowsOnly()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        IWebhookSubscriptions service = Service(fixture);
        foreach (string scope in new[] { "gone", "kept" })
        {
            await service.CreateAsync(scope, Request(), default);
            await fixture.PublishAsync(scope, subjects: ["acct"]);
        }
        await fixture.Worker().FanOutAsync(default);
        await fixture.Worker().DispatchOnceAsync(default);
        await service.PurgeScopeAsync("gone", default);
        Assert.Empty(await service.ListAsync("gone", default));
        Assert.Single(await service.ListAsync("kept", default));
        Assert.Equal(
            1,
            await fixture.ReadAsync(context =>
                context.Set<WebhookMessageRecord>().CountAsync()
            )
        );
        Assert.Equal(
            1,
            await fixture.ReadAsync(context =>
                context.Set<WebhookMessageSubjectRecord>().CountAsync()
            )
        );
        Assert.Equal(
            1,
            await fixture.ReadAsync(context =>
                context.Set<WebhookDeliveryRecord>().CountAsync()
            )
        );
        Assert.Equal(
            1,
            await fixture.ReadAsync(context =>
                context.Set<WebhookAttemptRecord>().CountAsync()
            )
        );
        Assert.Equal(
            1,
            await fixture.ReadAsync(context =>
                context.Set<WebhookSecretRecord>().CountAsync()
            )
        );
    }

    [Fact]
    public async Task DeletingASubscriptionDeletesItsSecretsDeliveriesAndAttempts()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        IWebhookSubscriptions service = Service(fixture);
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            Request(),
            default
        );
        await fixture.PublishAsync();
        await fixture.PassAsync();
        await service.DeleteAsync("tenant", subscription.Id, default);
        Assert.Null(await service.GetAsync("tenant", subscription.Id, default));
        Assert.Equal(
            0,
            await fixture.ReadAsync(context =>
                context.Set<WebhookSecretRecord>().CountAsync()
            )
        );
        Assert.Equal(
            0,
            await fixture.ReadAsync(context =>
                context.Set<WebhookDeliveryRecord>().CountAsync()
            )
        );
        Assert.Equal(
            0,
            await fixture.ReadAsync(context =>
                context.Set<WebhookAttemptRecord>().CountAsync()
            )
        );
        Assert.Equal(
            1,
            await fixture.ReadAsync(context =>
                context.Set<WebhookMessageRecord>().CountAsync()
            )
        );
    }

    [Fact]
    public Task TwoExpiriesOfTheTwoLiveSecretsLeaveOneLive() =>
        ParallelExpiryAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTwoExpiriesOfTheTwoLiveSecretsLeaveOneLive() =>
        ParallelExpiryAsync(true);

    [Fact]
    public Task TwoRotationsAtTwoLiveSecretsStopAtTheLimit() =>
        ParallelRotationAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTwoRotationsAtTwoLiveSecretsStopAtTheLimit() =>
        ParallelRotationAsync(true);

    [Fact]
    public Task RecoveryCommitsEachBatchSoAnotherScopeIsSentMeanwhile() =>
        RecoveryBatchesAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerRecoveryCommitsEachBatchSoAnotherScopeIsSentMeanwhile() =>
        RecoveryBatchesAsync(true);

    [Fact]
    public Task RecoveryLeavesADeliveryThatWasDeliveredAfterTheRead() =>
        RecoveryRaceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerRecoveryLeavesADeliveryThatWasDeliveredAfterTheRead() =>
        RecoveryRaceAsync(true);

    [Fact]
    public Task ARowInsertedByAnotherRecoveryIsLeftAndTheBatchRunsAgain() =>
        RecoveryCollisionAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerARowInsertedByAnotherRecoveryIsLeftAndTheBatchRunsAgain() =>
        RecoveryCollisionAsync(true);

    [Fact]
    public Task ABatchThatLosesADeadlockRunsAgainAndCommitsOnce() =>
        RecoveryDeadlockAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerABatchThatLosesADeadlockRunsAgainAndCommitsOnce() =>
        RecoveryDeadlockAsync(true);

    [Fact]
    public Task ABatchThatLosesEveryAttemptStopsTheRecoveryAndTheNextCallFinishes() =>
        RecoveryExhaustedAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerABatchThatLosesEveryAttemptStopsTheRecoveryAndTheNextCallFinishes() =>
        RecoveryExhaustedAsync(true);

    [Fact]
    public Task ABatchFailureOutsideTheStoreIsNotRunAgain() =>
        RecoveryNotRetriedAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerABatchFailureOutsideTheStoreIsNotRunAgain() =>
        RecoveryNotRetriedAsync(true);

    [Fact]
    public Task AUrlChangeClearsTheFailureStateAndATypesOnlyChangeKeepsIt() =>
        FreshChanceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAUrlChangeClearsTheFailureStateAndATypesOnlyChangeKeepsIt() =>
        FreshChanceAsync(true);

    private static async Task ParallelExpiryAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        IWebhookSubscriptions service = Service(fixture);
        for (int round = 0; round < 5; round++)
        {
            (WebhookSubscription subscription, WebhookSecretIssued first) =
                await service.CreateAsync("tenant", Request(), default);
            WebhookSecretIssued second = await service.RotateSecretAsync(
                "tenant",
                subscription.Id,
                null,
                default
            );
            Task[] racing =
            [
                service.ExpireSecretAsync(
                    "tenant",
                    subscription.Id,
                    first.SecretId,
                    default
                ),
                service.ExpireSecretAsync(
                    "tenant",
                    subscription.Id,
                    second.SecretId,
                    default
                ),
            ];
            await Task.WhenAll(
                racing.Select(task =>
                    task.ContinueWith(_ => { }, TaskScheduler.Default)
                )
            );
            Assert.Equal(1, racing.Count(task => task.IsCompletedSuccessfully));
            Assert.Equal(
                WebhookErrors.LastSecret,
                Assert
                    .IsType<WebhookException>(
                        racing
                            .Single(task => task.IsFaulted)
                            .Exception!.InnerException
                    )
                    .Code
            );
            Assert.Single(
                (
                    await service.GetAsync("tenant", subscription.Id, default)
                )!.Secrets
            );
        }
    }

    private static async Task ParallelRotationAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        IWebhookSubscriptions service = Service(fixture);
        for (int round = 0; round < 5; round++)
        {
            (WebhookSubscription subscription, _) = await service.CreateAsync(
                "tenant",
                Request(),
                default
            );
            await service.RotateSecretAsync(
                "tenant",
                subscription.Id,
                null,
                default
            );
            Task<WebhookSecretIssued>[] racing =
            [
                .. Enumerable
                    .Range(0, 2)
                    .Select(_ =>
                        service.RotateSecretAsync(
                            "tenant",
                            subscription.Id,
                            null,
                            default
                        )
                    ),
            ];
            await Task.WhenAll(
                racing.Select(task =>
                    task.ContinueWith(_ => { }, TaskScheduler.Default)
                )
            );
            Assert.Equal(1, racing.Count(task => task.IsCompletedSuccessfully));
            Assert.Equal(
                WebhookErrors.LimitReached,
                Assert
                    .IsType<WebhookException>(
                        racing
                            .Single(task => task.IsFaulted)
                            .Exception!.InnerException
                    )
                    .Code
            );
            Assert.Equal(
                WebhookKeys.MaximumSecrets,
                (await service.GetAsync("tenant", subscription.Id, default))!
                    .Secrets
                    .Length
            );
        }
    }

    // Recovery commits per batch: between two batches the dispatcher claims
    // and sends another scope's due delivery. A recovery that held one
    // transaction would block that claim on SQLite and on a SQL Server
    // database without row versioning, which the test database is turned to.
    private static async Task RecoveryBatchesAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        if (server && TestServer.UsesSqlServer)
        {
            await using (
                WebhookStoreFixture.WebhookContext context = fixture.Open()
            )
            {
                await context.Database.ExecuteSqlRawAsync(
                    "ALTER DATABASE CURRENT SET READ_COMMITTED_SNAPSHOT OFF WITH ROLLBACK IMMEDIATE"
                );
            }
            Microsoft.Data.SqlClient.SqlConnection.ClearAllPools();
        }
        var service = (EfWebhookSubscriptions)Service(fixture);
        (WebhookSubscription recovering, _) = await service.CreateAsync(
            "tenant",
            Request(),
            default
        );
        await service.CreateAsync(
            "other",
            Request("http://hooks.example.com:8080/other"),
            default
        );
        await AddMessagesAsync(fixture, 300);
        WebhookPublishResult due = await fixture.PublishAsync("other");
        await fixture.Worker().FanOutAsync(default);
        service.RecoveryBatch = 50;
        int commits = 0;
        service.RecoveryBatchCommitted = async () =>
        {
            if (Interlocked.Increment(ref commits) != 1)
            {
                return;
            }
            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(15)
            );
            await fixture.Worker().DispatchOnceAsync(timeout.Token);
        };
        WebhookRecovery recovery = await service.RecoverAsync(
            "tenant",
            recovering.Id,
            fixture.Clock.GetUtcNow(),
            false,
            default
        );
        Assert.Equal(300, recovery.Inserted);
        Assert.Equal(6, commits);
        Assert.Contains(fixture.Receiver.Requests, request =>
            request.Path == "/other"
            && request.Headers["webhook-id"] == due.MessageId
        );
        Assert.Equal(
            300,
            (await fixture.DeliveriesAsync()).Count(row =>
                row.SubscriptionId == recovering.Id
            )
        );
    }

    // A delivery the batch read as Failed and a send completed before the
    // reset is left Delivered, not sent again.
    private static async Task RecoveryRaceAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        var service = (EfWebhookSubscriptions)Service(fixture);
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            Request(),
            default
        );
        string[] messages = await AddMessagesAsync(fixture, 1);
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        var delivery = Guid.NewGuid();
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            context
                .Set<WebhookDeliveryRecord>()
                .Add(
                    new()
                    {
                        Id = delivery,
                        MessageId = messages[0],
                        SubscriptionId = subscription.Id,
                        Scope = "tenant",
                        State = WebhookDeliveryState.Failed,
                        EndReason = WebhookDeliveryEndReason.Expired,
                        CreatedUtcTicks = now,
                        DueUtcTicks = now,
                        AgeFromUtcTicks = now,
                        CompletedUtcTicks = now,
                    }
                );
            await context.SaveChangesAsync();
        }
        service.RecoveryBatchRead = async () =>
        {
            await using WebhookStoreFixture.WebhookContext context =
                fixture.Open();
            await context
                .Set<WebhookDeliveryRecord>()
                .Where(row => row.Id == delivery)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            row => row.State,
                            WebhookDeliveryState.Delivered
                        )
                        .SetProperty(
                            row => row.EndReason,
                            (WebhookDeliveryEndReason?)null
                        )
                );
        };
        WebhookRecovery recovery = await service.RecoverAsync(
            "tenant",
            subscription.Id,
            fixture.Clock.GetUtcNow(),
            false,
            default
        );
        Assert.Equal(0, recovery.Reset);
        Assert.Equal(1, recovery.Skipped);
        WebhookDeliveryRecord row = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Delivered, row.State);
        Assert.Null(row.EndReason);
    }

    // A delivery another recovery inserted after this one read the batch
    // fails the save on the unique (message, subscription); the batch runs
    // again and leaves that row.
    private static async Task RecoveryCollisionAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        var service = (EfWebhookSubscriptions)Service(fixture);
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            Request(),
            default
        );
        string[] messages = await AddMessagesAsync(fixture, 20);
        service.RecoveryBatch = 10;
        int reads = 0;
        service.RecoveryBatchRead = async () =>
        {
            if (Interlocked.Increment(ref reads) != 1)
            {
                return;
            }
            long now = fixture.Clock.GetUtcNow().UtcTicks;
            await using WebhookStoreFixture.WebhookContext context =
                fixture.Open();
            context
                .Set<WebhookDeliveryRecord>()
                .Add(
                    new()
                    {
                        Id = Guid.NewGuid(),
                        MessageId = messages[3],
                        SubscriptionId = subscription.Id,
                        Scope = "tenant",
                        State = WebhookDeliveryState.Pending,
                        CreatedUtcTicks = now,
                        DueUtcTicks = now,
                        AgeFromUtcTicks = now,
                    }
                );
            await context.SaveChangesAsync();
        };
        WebhookRecovery recovery = await service.RecoverAsync(
            "tenant",
            subscription.Id,
            fixture.Clock.GetUtcNow(),
            false,
            default
        );
        Assert.Equal(19, recovery.Inserted);
        Assert.Equal(1, recovery.Skipped);
        Assert.Equal(3, reads);
        WebhookDeliveryRecord[] rows = await fixture.DeliveriesAsync();
        Assert.Equal(20, rows.Length);
        Assert.Equal(
            messages.Order(StringComparer.Ordinal),
            rows.Select(row => row.MessageId).Order(StringComparer.Ordinal)
        );
    }

    // The second batch loses the subscription lock to a deadlock, then its
    // delivery insert to another; the third attempt commits it once, with
    // one audit entry, and the rows its failed attempts reset count once.
    private static async Task RecoveryDeadlockAsync(bool server)
    {
        var faults = new RecoveryFaults();
        (
            WebhookStoreFixture fixture,
            EfWebhookSubscriptions service,
            Guid id,
            string[] messages
        ) = await FaultedRecoveryAsync(server, faults);
        await using (fixture)
        {
            int reads = 0;
            int commits = 0;
            service.RecoveryBatchRead = () =>
            {
                reads++;
                return Task.CompletedTask;
            };
            service.RecoveryBatchCommitted = () =>
            {
                if (++commits == 1)
                {
                    faults.LockFailures = 1;
                    faults.SaveFailures = 1;
                }
                return Task.CompletedTask;
            };
            WebhookRecovery recovery = await service.RecoverAsync(
                "tenant",
                id,
                fixture.Clock.GetUtcNow(),
                false,
                default
            );
            Assert.Equal(22, recovery.Inserted);
            Assert.Equal(3, recovery.Reset);
            Assert.Equal(0, recovery.Skipped);
            Assert.Equal(2, faults.Failed);
            Assert.Equal(5, reads);
            Assert.Equal(3, commits);
            WebhookDeliveryRecord[] rows = await fixture.DeliveriesAsync();
            Assert.Equal(
                messages.Order(StringComparer.Ordinal),
                rows.Select(row => row.MessageId).Order(StringComparer.Ordinal)
            );
            Assert.All(rows, row =>
                Assert.Equal(WebhookDeliveryState.Pending, row.State)
            );
            Assert.Equal(
                [(9, 1), (8, 2), (5, 0)],
                faults.Committed.Select(Counts)
            );
        }
    }

    // A batch that loses all its attempts surfaces the error with nothing of
    // its own committed; the batch before it stays, and the next call
    // recovers the rest.
    private static async Task RecoveryExhaustedAsync(bool server)
    {
        var faults = new RecoveryFaults();
        (
            WebhookStoreFixture fixture,
            EfWebhookSubscriptions service,
            Guid id,
            string[] messages
        ) = await FaultedRecoveryAsync(server, faults);
        await using (fixture)
        {
            int reads = 0;
            int commits = 0;
            service.RecoveryBatchRead = () =>
            {
                reads++;
                return Task.CompletedTask;
            };
            service.RecoveryBatchCommitted = () =>
            {
                if (++commits == 1)
                {
                    faults.LockFailures = 3;
                }
                return Task.CompletedTask;
            };
            await Assert.ThrowsAsync<RecoveryFaults.Deadlock>(() =>
                service.RecoverAsync(
                    "tenant",
                    id,
                    fixture.Clock.GetUtcNow(),
                    false,
                    default
                )
            );
            Assert.Equal(3, faults.Failed);
            Assert.Equal(4, reads);
            Assert.Equal(1, commits);
            await FirstBatchOnlyAsync(fixture, messages);
            Assert.Equal([(9, 1)], faults.Committed.Select(Counts));
            WebhookRecovery rest = await service.RecoverAsync(
                "tenant",
                id,
                fixture.Clock.GetUtcNow(),
                false,
                default
            );
            Assert.Equal(13, rest.Inserted);
            Assert.Equal(2, rest.Reset);
            Assert.Equal(10, rest.Skipped);
            Assert.Equal(
                messages.Order(StringComparer.Ordinal),
                (await fixture.DeliveriesAsync())
                    .Select(row => row.MessageId)
                    .Order(StringComparer.Ordinal)
            );
            Assert.Equal(
                [(9, 1), (8, 2), (5, 0)],
                faults.Committed.Select(Counts)
            );
        }
    }

    // An error that is not the store's, here a refused audit entry, rolls
    // the batch back and stops the recovery at the first attempt.
    private static async Task RecoveryNotRetriedAsync(bool server)
    {
        var faults = new RecoveryFaults();
        (
            WebhookStoreFixture fixture,
            EfWebhookSubscriptions service,
            Guid id,
            string[] messages
        ) = await FaultedRecoveryAsync(server, faults);
        await using (fixture)
        {
            int reads = 0;
            int commits = 0;
            service.RecoveryBatchRead = () =>
            {
                reads++;
                return Task.CompletedTask;
            };
            service.RecoveryBatchCommitted = () =>
            {
                if (++commits == 1)
                {
                    faults.RefuseAudit = true;
                }
                return Task.CompletedTask;
            };
            await Assert.ThrowsAsync<AuditException>(() =>
                service.RecoverAsync(
                    "tenant",
                    id,
                    fixture.Clock.GetUtcNow(),
                    false,
                    default
                )
            );
            Assert.Equal(2, reads);
            Assert.Equal(1, commits);
            await FirstBatchOnlyAsync(fixture, messages);
            Assert.Equal([(9, 1)], faults.Committed.Select(Counts));
        }
    }

    // Twenty-five messages recovered in batches of ten; the deliveries of
    // messages 3, 12 and 15 failed.
    private static async Task<(
        WebhookStoreFixture,
        EfWebhookSubscriptions,
        Guid,
        string[]
    )> FaultedRecoveryAsync(bool server, RecoveryFaults faults)
    {
        WebhookStoreFixture fixture = await WebhookStoreFixture.CreateAsync(
            server,
            extra: services => services.AddSingleton<IAuditTrail>(faults),
            interceptors: [faults]
        );
        var service = (EfWebhookSubscriptions)Service(fixture);
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            Request(),
            default
        );
        string[] messages = await AddMessagesAsync(fixture, 25);
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            foreach (int index in new[] { 3, 12, 15 })
            {
                context
                    .Set<WebhookDeliveryRecord>()
                    .Add(
                        new()
                        {
                            Id = Guid.NewGuid(),
                            MessageId = messages[index],
                            SubscriptionId = subscription.Id,
                            Scope = "tenant",
                            State = WebhookDeliveryState.Failed,
                            EndReason = WebhookDeliveryEndReason.Expired,
                            CreatedUtcTicks = now,
                            DueUtcTicks = now,
                            AgeFromUtcTicks = now,
                            CompletedUtcTicks = now,
                        }
                    );
            }
            await context.SaveChangesAsync();
        }
        service.RecoveryBatch = 10;
        return (fixture, service, subscription.Id, messages);
    }

    // The first batch committed and nothing of the second: its two failed
    // deliveries are still failed and no other message has one.
    private static async Task FirstBatchOnlyAsync(
        WebhookStoreFixture fixture,
        string[] messages
    )
    {
        WebhookDeliveryRecord[] rows = await fixture.DeliveriesAsync();
        Assert.Equal(
            messages[..10]
                .Append(messages[12])
                .Append(messages[15])
                .Order(StringComparer.Ordinal),
            rows.Select(row => row.MessageId).Order(StringComparer.Ordinal)
        );
        Assert.Equal(
            [messages[12], messages[15]],
            rows.Where(row => row.State == WebhookDeliveryState.Failed)
                .Select(row => row.MessageId)
                .Order(StringComparer.Ordinal)
        );
    }

    private static (int Inserted, int Reset) Counts(AuditEntryDraft draft) =>
        (
            draft
                .Changes.Single(change => change.Name == "inserted")
                .NewValue!.Value.GetInt32(),
            draft
                .Changes.Single(change => change.Name == "reset")
                .NewValue!.Value.GetInt32()
        );

    // A URL change starts the new endpoint without the old one's failure
    // state and pause; a types-only change keeps them, including a pause the
    // worker stored after the change read the row.
    private static async Task FreshChanceAsync(bool server)
    {
        var access = new Interleaved();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server, extra: services =>
                services.AddSingleton<IWebhookTypeAccess>(access)
            );
        IWebhookSubscriptions service = Service(fixture);
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            Request(),
            default
        );
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        long hour = TimeSpan.FromHours(1).Ticks;
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookSubscriptionRecord>()
                .Where(row => row.Id == subscription.Id)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            row => row.FailingSinceUtcTicks,
                            (long?)(now - hour)
                        )
                        .SetProperty(row => row.FailureCount, 7)
                        .SetProperty(row => row.GoneStreak, 2)
                        .SetProperty(
                            row => row.GoneSinceUtcTicks,
                            (long?)(now - hour)
                        )
                        .SetProperty(row => row.GoneLastUtcTicks, (long?)now)
                        .SetProperty(row => row.Warned, true)
                        .SetProperty(
                            row => row.PausedUntilUtcTicks,
                            (long?)(now + 1)
                        )
                );
        }
        // The worker pauses the subscription further while the change runs.
        long later = now + hour;
        access.During = async () =>
        {
            await using WebhookStoreFixture.WebhookContext context =
                fixture.Open();
            await context
                .Set<WebhookSubscriptionRecord>()
                .Where(row => row.Id == subscription.Id)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.PausedUntilUtcTicks,
                        (long?)later
                    )
                );
        };
        WebhookSubscription typesOnly = await service.UpdateAsync(
            "tenant",
            subscription.Id,
            Request(Url, false, WebhookStoreFixture.Type),
            subscription.Version,
            default
        );
        access.During = null;
        WebhookSubscriptionRecord kept = await fixture.SubscriptionAsync(
            subscription.Id
        );
        Assert.Equal(later, kept.PausedUntilUtcTicks);
        Assert.Equal(now - hour, kept.FailingSinceUtcTicks);
        Assert.Equal(7, kept.FailureCount);
        Assert.Equal(2, kept.GoneStreak);
        Assert.True(kept.Warned);
        await service.UpdateAsync(
            "tenant",
            subscription.Id,
            Request("http://hooks.example.com:8080/moved"),
            typesOnly.Version,
            default
        );
        WebhookSubscriptionRecord fresh = await fixture.SubscriptionAsync(
            subscription.Id
        );
        Assert.Null(fresh.PausedUntilUtcTicks);
        Assert.Null(fresh.FailingSinceUtcTicks);
        Assert.Equal(0, fresh.FailureCount);
        Assert.Equal(0, fresh.GoneStreak);
        Assert.Null(fresh.GoneSinceUtcTicks);
        Assert.Null(fresh.GoneLastUtcTicks);
        Assert.False(fresh.Warned);
    }

    // Fanned out messages of the scope "tenant" with no delivery, one tick
    // apart from now; their payloads do not open.
    private static async Task<string[]> AddMessagesAsync(
        WebhookStoreFixture fixture,
        int count
    )
    {
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        string prefix = "msg_" + Guid.NewGuid().ToString("N")[..8] + "_";
        string[] ids =
        [
            .. Enumerable
                .Range(0, count)
                .Select(index =>
                    prefix
                    + index.ToString(
                        "D5",
                        System.Globalization.CultureInfo.InvariantCulture
                    )
                ),
        ];
        await using WebhookStoreFixture.WebhookContext context = fixture.Open();
        for (int index = 0; index < count; index++)
        {
            context
                .Set<WebhookMessageRecord>()
                .Add(
                    new()
                    {
                        Id = ids[index],
                        Scope = "tenant",
                        Type = WebhookStoreFixture.Type,
                        SourceKey = ids[index],
                        CreatedUtcTicks = now + index,
                        State = WebhookMessageState.FannedOut,
                        Sealed = [1],
                    }
                );
        }
        await context.SaveChangesAsync();
        return ids;
    }

    // Each transaction of the store and the worker under a strategy that
    // refuses a transaction it does not run. On SQLite one commit of each
    // step also fails and the strategy runs the step again, which must leave
    // exactly what one run leaves.
    private static async Task RetryingAsync(bool server, bool provider = false)
    {
        var commit = new FailingCommit();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                server,
                interceptors: server ? null : [commit],
                retry: true
            );
        IWebhookSubscriptions service = Service(fixture);
        async Task<T> Step<T>(Func<Task<T>> call)
        {
            if (!server)
            {
                commit.Arm(provider ? () => new TransientDbException() : null);
            }
            T result = await call();
            Assert.False(commit.Armed);
            return result;
        }
        DateTimeOffset begin = fixture.Clock.GetUtcNow();
        (WebhookSubscription subscription, _) = await Step(() =>
            service.CreateAsync("tenant", Request(), default)
        );
        WebhookSecretIssued rotated = await Step(() =>
            service.RotateSecretAsync("tenant", subscription.Id, null, default)
        );
        await Step(async () =>
        {
            await service.ExpireSecretAsync(
                "tenant",
                subscription.Id,
                rotated.SecretId,
                default
            );
            return true;
        });
        WebhookSubscription updated = await Step(() =>
            service.UpdateAsync(
                "tenant",
                subscription.Id,
                Request("http://hooks.example.com:8080/new"),
                subscription.Version,
                default
            )
        );
        WebhookSubscription disabled = await Step(() =>
            service.SetEnabledAsync(
                "tenant",
                subscription.Id,
                false,
                updated.Version,
                default
            )
        );
        await Step(() =>
            service.SetEnabledAsync(
                "tenant",
                subscription.Id,
                true,
                disabled.Version,
                default
            )
        );
        Guid ping = await Step(() =>
            service.SendTestAsync("tenant", subscription.Id, default)
        );
        await fixture.PublishAsync();
        if (provider)
        {
            // The fan-out's own filter takes a provider failure: the message
            // keeps its lease and the first pass after it fans it out.
            Assert.Equal(
                0,
                await Step(() => fixture.Worker().FanOutAsync(default))
            );
            fixture.Clock.Advance(WebhookWorker.FanOutLease);
            Assert.Equal(1, await fixture.Worker().FanOutAsync(default));
        }
        else
        {
            Assert.Equal(
                1,
                await Step(() => fixture.Worker().FanOutAsync(default))
            );
        }
        Assert.Equal(
            2,
            await Step(() => fixture.Worker().DispatchOnceAsync(default))
        );
        WebhookDeliveryRecord[] rows = await fixture.DeliveriesAsync();
        Assert.Equal(2, rows.Length);
        Assert.All(rows, row =>
            Assert.Equal(WebhookDeliveryState.Delivered, row.State)
        );
        Assert.Equal(
            2,
            await fixture.ReadAsync(context =>
                context.Set<WebhookAttemptRecord>().CountAsync()
            )
        );
        WebhookDeliveryRecord delivered = rows.Single(row => row.Id != ping);
        fixture.Clock.Advance(TimeSpan.FromMinutes(10));
        await Step(async () =>
        {
            await service.RedeliverAsync("tenant", delivered.Id, default);
            return true;
        });
        Assert.Equal(
            WebhookDeliveryState.Pending,
            (await fixture.DeliveriesAsync())
                .Single(row => row.Id == delivered.Id)
                .State
        );
        await fixture.ReadAsync(context =>
            context
                .Set<WebhookDeliveryRecord>()
                .Where(row => row.Id == delivered.Id)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.State,
                        WebhookDeliveryState.Failed
                    )
                )
        );
        WebhookRecovery recovery = await Step(() =>
            service.RecoverAsync(
                "tenant",
                subscription.Id,
                begin,
                false,
                default
            )
        );
        Assert.Equal(0, recovery.Inserted);
        Assert.Equal(1, recovery.Reset);
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        await fixture.ReadAsync(context =>
            context
                .Set<WebhookSubscriptionRecord>()
                .Where(row => row.Id == subscription.Id)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            row => row.FailingSinceUtcTicks,
                            (long?)(now - TimeSpan.FromDays(6).Ticks)
                        )
                        .SetProperty(row => row.FailureCount, 10)
                )
        );
        await Step(async () =>
        {
            await fixture
                .Worker()
                .DisableOneAsync(
                    subscription.Id,
                    WebhookDisableReason.Failing,
                    now,
                    default
                );
            return true;
        });
        Assert.Equal(
            WebhookSubscriptionState.Disabled,
            (await fixture.SubscriptionAsync(subscription.Id)).State
        );
        await Step(async () =>
        {
            await service.DeleteAsync("tenant", subscription.Id, default);
            return true;
        });
        Assert.Empty(await fixture.DeliveriesAsync());
        (WebhookSubscription gone, _) = await service.CreateAsync(
            "gone",
            Request(),
            default
        );
        await Step(async () =>
        {
            await service.PurgeScopeAsync("gone", default);
            return true;
        });
        Assert.Null(await service.GetAsync("gone", gone.Id, default));
    }

    private static IWebhookSubscriptions Service(WebhookStoreFixture fixture) =>
        fixture.Services.GetRequiredService<IWebhookSubscriptions>();

    private static WebhookSubscriptionRequest Request(
        string url = Url,
        bool all = true,
        params string[] types
    ) => new(new Uri(url), [.. types]) { AllTypes = all };

    private static async Task<string> CodeAsync(Task task) =>
        (await Assert.ThrowsAsync<WebhookException>(() => task)).Code;

    private static async Task CreateAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        IWebhookSubscriptions service = Service(fixture);
        (WebhookSubscription subscription, WebhookSecretIssued secret) =
            await service.CreateAsync(
                "tenant",
                new WebhookSubscriptionRequest(
                    new Uri(Url),
                    [
                        WebhookStoreFixture.OtherType,
                        WebhookStoreFixture.Type,
                        WebhookStoreFixture.Type,
                    ]
                )
                {
                    Description = "Billing",
                },
                default
            );
        Assert.Equal(WebhookSubscriptionState.Enabled, subscription.State);
        Assert.Equal(1, subscription.Version);
        Assert.False(subscription.AllTypes);
        Assert.Equal<string>(
            [WebhookStoreFixture.Type, WebhookStoreFixture.OtherType],
            subscription.Types
        );
        Assert.Equal(new Uri(Url), subscription.Url);
        WebhookSecretInfo info = Assert.Single(subscription.Secrets);
        Assert.Equal(secret.SecretId, info.Id);
        Assert.True(StandardWebhookSigner.TryParseSecret(secret.Secret, out _));
        // The value is stored sealed, under the subscription and secret ids.
        WebhookSecretRecord row = await fixture.ReadAsync(context =>
            context.Set<WebhookSecretRecord>().AsNoTracking().SingleAsync()
        );
        Assert.DoesNotContain(
            secret.Secret,
            row.Protected,
            StringComparison.Ordinal
        );
        Assert.Equal(
            secret.Secret,
            fixture.Runtime.Secrets.Protect(
                WebhookProtection.Secret(
                    "webhooks",
                    0,
                    subscription.Id,
                    secret.SecretId
                ),
                "x"
            )
                is { }
                ? fixture.Runtime.Secrets.Unprotect(
                    WebhookProtection.Secret(
                        "webhooks",
                        0,
                        subscription.Id,
                        secret.SecretId
                    ),
                    row.Protected
                )
                : ""
        );
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(
            () =>
                fixture.Runtime.Secrets.Unprotect(
                    WebhookProtection.Secret(
                        "webhooks",
                        0,
                        Guid.NewGuid(),
                        secret.SecretId
                    ),
                    row.Protected
                )
        );
        WebhookSubscription listed = Assert.Single(
            await service.ListAsync("tenant", default)
        );
        Assert.Equal(subscription.Id, listed.Id);
        Assert.DoesNotContain(
            secret.Secret,
            listed.ToString(),
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[webhook secret]",
            secret.ToString(),
            StringComparison.Ordinal
        );
    }

    private static async Task UrlsAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server, configure: options =>
            {
                options.RequireHttps = true;
                options.AllowedPorts = [443, 8443];
                options.DeniedNetworks = [IPNetwork.Parse("1.2.3.0/24")];
            });
        fixture.Network.Names["private.example.com"] =
        [
            IPAddress.Parse("10.1.1.1"),
        ];
        fixture.Network.Names["egress.example.com"] =
        [
            WebhookTestNetwork.PublicAddress,
            IPAddress.Parse("1.2.3.4"),
        ];
        fixture.Network.Names["public.example.com"] =
        [
            WebhookTestNetwork.PublicAddress,
        ];
        IWebhookSubscriptions service = Service(fixture);
        string[] bad =
        [
            "https://10.0.0.1/a",
            "https://127.0.0.1/a",
            "https://[::1]/a",
            "https://intranet/a",
            "https://billing.internal/a",
            "https://nope.example.com/a",
            "https://private.example.com/a",
            "https://1.2.3.4/a",
            "https://egress.example.com/a",
            "https://public.example.com:9000/a",
            "http://public.example.com/a",
            "https://user@public.example.com/a",
        ];
        var messages = new HashSet<string>();
        foreach (string url in bad)
        {
            WebhookException error = await Assert.ThrowsAsync<WebhookException>(
                () =>
                    service.CreateAsync("tenant", Request(url), default)
            );
            Assert.Equal(WebhookErrors.InvalidUrl, error.Code);
            messages.Add(error.Message);
        }
        Assert.Single(messages);
        (WebhookSubscription ok, _) = await service.CreateAsync(
            "tenant",
            Request("https://public.example.com/a"),
            default
        );
        Assert.Equal(
            WebhookErrors.InvalidUrl,
            await CodeAsync(
                service.UpdateAsync(
                    "tenant",
                    ok.Id,
                    Request("https://private.example.com/a"),
                    ok.Version,
                    default
                )
            )
        );
    }

    private static async Task UrlChangeAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        IWebhookSubscriptions service = Service(fixture);
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            Request(),
            default
        );
        await fixture.PublishAsync();
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        // One delivery waits, one is leased on the old URL.
        WebhookDeliveryRecord[] deliveries = await fixture.DeliveriesAsync();
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            Guid leased = deliveries[0].Id;
            await context
                .Set<WebhookDeliveryRecord>()
                .Where(row => row.Id == leased)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            row => row.State,
                            WebhookDeliveryState.Leased
                        )
                        .SetProperty(
                            row => row.LeaseToken,
                            (Guid?)Guid.NewGuid()
                        )
                        .SetProperty(
                            row => row.LeaseExpiresUtcTicks,
                            (long?)(
                                fixture.Clock.GetUtcNow().UtcTicks
                                + TimeSpan.FromMinutes(1).Ticks
                            )
                        )
                );
            await context
                .Set<WebhookSubscriptionRecord>()
                .Where(row => row.Id == subscription.Id)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.PausedUntilUtcTicks,
                        (long?)fixture.Clock.GetUtcNow().UtcTicks + 1
                    )
                );
        }
        fixture.Clock.Advance(TimeSpan.FromMinutes(5));
        // Types only: nothing ends and UrlChangedAt stays.
        WebhookSubscription typesOnly = await service.UpdateAsync(
            "tenant",
            subscription.Id,
            Request(Url, false, WebhookStoreFixture.Type),
            subscription.Version,
            default
        );
        Assert.Equal(subscription.UrlChangedAt, typesOnly.UrlChangedAt);
        Assert.Equal(2, typesOnly.Version);
        Assert.All(await fixture.DeliveriesAsync(), row =>
            Assert.NotEqual(WebhookDeliveryState.Failed, row.State)
        );
        WebhookSubscription changed = await service.UpdateAsync(
            "tenant",
            subscription.Id,
            Request("http://hooks.example.com:8080/moved"),
            typesOnly.Version,
            default
        );
        Assert.Equal(fixture.Clock.GetUtcNow(), changed.UrlChangedAt);
        Assert.Null(changed.PausedUntil);
        Assert.Equal(3, changed.Version);
        Assert.All(await fixture.DeliveriesAsync(), row =>
        {
            Assert.Equal(WebhookDeliveryState.Failed, row.State);
            Assert.Equal(WebhookDeliveryEndReason.UrlChanged, row.EndReason);
            Assert.Null(row.LeaseToken);
        });
        // The old messages are never sent to the new URL.
        await fixture.Worker().DispatchOnceAsync(default);
        Assert.Empty(fixture.Receiver.Requests);
    }

    private static async Task VersionsAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        IWebhookSubscriptions service = Service(fixture);
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            Request(),
            default
        );
        WebhookSubscription second = await service.SetEnabledAsync(
            "tenant",
            subscription.Id,
            false,
            1,
            default
        );
        Assert.Equal(2, second.Version);
        Assert.Equal(
            WebhookErrors.Conflict,
            await CodeAsync(
                service.SetEnabledAsync(
                    "tenant",
                    subscription.Id,
                    true,
                    1,
                    default
                )
            )
        );
        Assert.Equal(
            WebhookErrors.Conflict,
            await CodeAsync(
                service.UpdateAsync(
                    "tenant",
                    subscription.Id,
                    Request(),
                    1,
                    default
                )
            )
        );
        WebhookSubscription enabled = await service.SetEnabledAsync(
            "tenant",
            subscription.Id,
            true,
            2,
            default
        );
        Assert.Equal(WebhookSubscriptionState.Enabled, enabled.State);
        Assert.Null(enabled.DisabledReason);
        // Two writers with one version: one wins, one conflicts.
        Task<WebhookSubscription>[] racing =
        [
            .. Enumerable
                .Range(0, 2)
                .Select(_ =>
                    service.SetEnabledAsync(
                        "tenant",
                        subscription.Id,
                        false,
                        enabled.Version,
                        default
                    )
                ),
        ];
        await Task.WhenAll(
            racing.Select(task =>
                task.ContinueWith(_ => { }, TaskScheduler.Default)
            )
        );
        Assert.Equal(1, racing.Count(task => task.IsCompletedSuccessfully));
        Assert.Equal(
            WebhookErrors.Conflict,
            Assert
                .IsType<WebhookException>(
                    racing
                        .Single(task => task.IsFaulted)
                        .Exception!.InnerException
                )
                .Code
        );
        // Enabling clears the failure state.
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookSubscriptionRecord>()
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.FailingSinceUtcTicks, (long?)5)
                        .SetProperty(row => row.PausedUntilUtcTicks, (long?)5)
                        .SetProperty(row => row.GoneStreak, 2)
                        .SetProperty(row => row.FailureCount, 7)
                );
        }
        WebhookSubscription current = (
            await service.GetAsync("tenant", subscription.Id, default)
        )!;
        await service.SetEnabledAsync(
            "tenant",
            subscription.Id,
            true,
            current.Version,
            default
        );
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription.Id
        );
        Assert.Null(record.FailingSinceUtcTicks);
        Assert.Null(record.PausedUntilUtcTicks);
        Assert.Equal(0, record.GoneStreak);
        Assert.Equal(0, record.FailureCount);
    }

    private static async Task ScopesAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server, databases: 2);
        IWebhookSubscriptions service = Service(fixture);
        (WebhookSubscription mine, _) = await service.CreateAsync(
            "tenant-a",
            Request(),
            default
        );
        await fixture.PublishAsync("tenant-a");
        await fixture.PassAsync();
        Guid delivery = (await fixture.DeliveriesAsync()).Single().Id;
        Assert.Null(await service.GetAsync("tenant-b", mine.Id, default));
        Assert.Empty(await service.ListAsync("tenant-b", default));
        Assert.Null(
            await service.GetDeliveryAsync("tenant-b", delivery, default)
        );
        string[] codes =
        [
            await CodeAsync(
                service.UpdateAsync("tenant-b", mine.Id, Request(), 1, default)
            ),
            await CodeAsync(
                service.SetEnabledAsync("tenant-b", mine.Id, false, 1, default)
            ),
            await CodeAsync(service.DeleteAsync("tenant-b", mine.Id, default)),
            await CodeAsync(
                service.RotateSecretAsync("tenant-b", mine.Id, null, default)
            ),
            await CodeAsync(
                service.ExpireSecretAsync(
                    "tenant-b",
                    mine.Id,
                    mine.Secrets[0].Id,
                    default
                )
            ),
            await CodeAsync(
                service.SendTestAsync("tenant-b", mine.Id, default)
            ),
            await CodeAsync(
                service.ListDeliveriesAsync(
                    "tenant-b",
                    mine.Id,
                    new WebhookDeliveryFilter(),
                    null,
                    default
                )
            ),
            await CodeAsync(
                service.RedeliverAsync("tenant-b", delivery, default)
            ),
            await CodeAsync(
                service.RecoverAsync(
                    "tenant-b",
                    mine.Id,
                    fixture.Clock.GetUtcNow(),
                    false,
                    default
                )
            ),
            // Not a tenant scope, and a scope no database holds.
            await CodeAsync(
                service.DeleteAsync("tasselli:account", mine.Id, default)
            ),
            await CodeAsync(service.DeleteAsync("missing/x", mine.Id, default)),
        ];
        Assert.All(codes, code => Assert.Equal(WebhookErrors.NotFound, code));
        // Another database holds b/ scopes: the id is not there either.
        Assert.Null(await service.GetAsync("b/tenant", mine.Id, default));
        Assert.NotNull(await service.GetAsync("tenant-a", mine.Id, default));
    }

    private static async Task SecretsAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        IWebhookSubscriptions service = Service(fixture);
        (WebhookSubscription subscription, WebhookSecretIssued first) =
            await service.CreateAsync("tenant", Request(), default);
        WebhookSecretIssued second = await service.RotateSecretAsync(
            "tenant",
            subscription.Id,
            null,
            default
        );
        WebhookSubscription rotated = (
            await service.GetAsync("tenant", subscription.Id, default)
        )!;
        Assert.Equal(2, rotated.Secrets.Length);
        Assert.Equal(
            fixture.Clock.GetUtcNow().AddHours(24),
            rotated.Secrets.Single(item => item.Id == first.SecretId).ExpiresAt
        );
        Assert.Null(
            rotated.Secrets.Single(item => item.Id == second.SecretId).ExpiresAt
        );
        // Both sign during the overlap, one after it.
        await fixture.PublishAsync();
        await fixture.PassAsync();
        Assert.True(
            fixture.Receiver.Requests.TryDequeue(out ReceivedWebhook? during)
        );
        Assert.Equal(2, during.Headers["webhook-signature"].Split(' ').Length);
        fixture.Clock.Advance(TimeSpan.FromHours(25));
        await fixture.PublishAsync();
        await fixture.PassAsync();
        Assert.True(
            fixture.Receiver.Requests.TryDequeue(out ReceivedWebhook? after)
        );
        Assert.Single(after.Headers["webhook-signature"].Split(' '));
        // A zero overlap ends the older secrets at once; three live is the limit.
        WebhookSecretIssued third = await service.RotateSecretAsync(
            "tenant",
            subscription.Id,
            TimeSpan.Zero,
            default
        );
        Assert.Single(
            (
                await service.GetAsync("tenant", subscription.Id, default)
            )!.Secrets
        );
        await service.RotateSecretAsync(
            "tenant",
            subscription.Id,
            TimeSpan.FromDays(1),
            default
        );
        await service.RotateSecretAsync(
            "tenant",
            subscription.Id,
            TimeSpan.FromDays(1),
            default
        );
        Assert.Equal(
            WebhookErrors.LimitReached,
            await CodeAsync(
                service.RotateSecretAsync(
                    "tenant",
                    subscription.Id,
                    null,
                    default
                )
            )
        );
        Assert.Equal(
            WebhookErrors.Invalid,
            await CodeAsync(
                service.RotateSecretAsync(
                    "tenant",
                    subscription.Id,
                    TimeSpan.FromDays(8),
                    default
                )
            )
        );
        // A leaked secret ends at once; the last live one cannot.
        await service.ExpireSecretAsync(
            "tenant",
            subscription.Id,
            third.SecretId,
            default
        );
        WebhookSubscription two = (
            await service.GetAsync("tenant", subscription.Id, default)
        )!;
        Assert.Equal(2, two.Secrets.Length);
        await service.ExpireSecretAsync(
            "tenant",
            subscription.Id,
            two.Secrets[0].Id,
            default
        );
        Assert.Equal(
            WebhookErrors.LastSecret,
            await CodeAsync(
                service.ExpireSecretAsync(
                    "tenant",
                    subscription.Id,
                    two.Secrets[1].Id,
                    default
                )
            )
        );
        Assert.Equal(
            WebhookErrors.NotFound,
            await CodeAsync(
                service.ExpireSecretAsync(
                    "tenant",
                    subscription.Id,
                    Guid.NewGuid(),
                    default
                )
            )
        );
        // Importing validates the secret and never stores it plain.
        Assert.Equal(
            WebhookErrors.Invalid,
            await CodeAsync(
                service.ImportSecretAsync(
                    "tenant",
                    subscription.Id,
                    "whsec_short",
                    null,
                    default
                )
            )
        );
        string imported = StandardWebhookSigner.GenerateSecret();
        await service.ImportSecretAsync(
            "tenant",
            subscription.Id,
            imported,
            TimeSpan.FromDays(1),
            default
        );
        string[] stored = await fixture.ReadAsync(context =>
            context
                .Set<WebhookSecretRecord>()
                .Select(row => row.Protected)
                .ToArrayAsync()
        );
        Assert.DoesNotContain(stored, value =>
            value.Contains(imported, StringComparison.Ordinal)
        );
    }

    private static async Task PingAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        fixture.Receiver.Answer = _ => new ReceiverAnswer(500);
        IWebhookSubscriptions service = Service(fixture);
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            Request(),
            default
        );
        WebhookSubscription disabled = await service.SetEnabledAsync(
            "tenant",
            subscription.Id,
            false,
            1,
            default
        );
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookSubscriptionRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.PausedUntilUtcTicks,
                        (long?)fixture.Clock.GetUtcNow().AddHours(1).UtcTicks
                    )
                );
        }
        Guid delivery = await service.SendTestAsync(
            "tenant",
            subscription.Id,
            default
        );
        Assert.Equal(
            WebhookErrors.TestPending,
            await CodeAsync(
                service.SendTestAsync("tenant", subscription.Id, default)
            )
        );
        WebhookMessageRecord message = await fixture.ReadAsync(context =>
            context.Set<WebhookMessageRecord>().AsNoTracking().SingleAsync()
        );
        Assert.Equal(WebhookKeys.PingType, message.Type);
        Assert.Equal(WebhookMessageState.FannedOut, message.State);
        Assert.StartsWith(
            "tasselli:ping:",
            message.SourceKey,
            StringComparison.Ordinal
        );
        Assert.Contains(
            subscription.Id.ToString("D"),
            Encoding.UTF8.GetString(
                fixture.Runtime.Payloads.Unprotect(
                    WebhookProtection.Message(
                        "webhooks",
                        0,
                        message.Id,
                        "tenant"
                    ),
                    message.Sealed,
                    10_000
                )
            ),
            StringComparison.Ordinal
        );
        // The ping waits out the pause, then is attempted once whatever the
        // state, and leaves the failure state alone.
        await fixture.Worker().FanOutAsync(default);
        Assert.Equal(0, await fixture.Worker().DispatchOnceAsync(default));
        Assert.Empty(fixture.Receiver.Requests);
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        await fixture.Worker().DispatchOnceAsync(default);
        WebhookDeliveryRecord row = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(delivery, row.Id);
        Assert.True(row.Ping);
        Assert.Equal(WebhookDeliveryState.Failed, row.State);
        Assert.Equal(WebhookDeliveryEndReason.Attempted, row.EndReason);
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription.Id
        );
        Assert.Null(record.FailingSinceUtcTicks);
        Assert.Equal(0, record.FailureCount);
        Assert.Equal(
            fixture.Clock.GetUtcNow().UtcTicks,
            record.PausedUntilUtcTicks
        );
        // A ping is never redelivered; another one can be asked for now.
        Assert.Equal(
            WebhookErrors.NotRedeliverable,
            await CodeAsync(service.RedeliverAsync("tenant", delivery, default))
        );
        await service.SendTestAsync("tenant", subscription.Id, default);
        _ = disabled;
        // A test message is not a message recovery sends.
        await service.SetEnabledAsync(
            "tenant",
            subscription.Id,
            true,
            2,
            default
        );
        WebhookRecovery recovery = await service.RecoverAsync(
            "tenant",
            subscription.Id,
            fixture.Clock.GetUtcNow().AddDays(-1),
            false,
            default
        );
        Assert.Equal(0, recovery.Inserted + recovery.Reset + recovery.Skipped);
    }

    private static async Task LogAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server, configure: options =>
                options.StoreResponseExcerpt = true
            );
        fixture.Receiver.Answer = _ => new ReceiverAnswer(500, "boom");
        IWebhookSubscriptions service = Service(fixture);
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            Request(),
            default
        );
        for (int index = 0; index < 5; index++)
        {
            await fixture.PublishAsync(
                type: index % 2 == 0
                    ? WebhookStoreFixture.Type
                    : WebhookStoreFixture.OtherType
            );
            fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        }
        await fixture.Worker().FanOutAsync(default);
        await fixture.Worker().DispatchOnceAsync(default);
        WebhookDeliveryPage first = await service.ListDeliveriesAsync(
            "tenant",
            subscription.Id,
            new WebhookDeliveryFilter { Limit = 2 },
            null,
            default
        );
        Assert.Equal(2, first.Items.Count);
        Assert.NotNull(first.NextAfter);
        Assert.True(first.Items[0].CreatedAt >= first.Items[1].CreatedAt);
        WebhookDeliveryPage second = await service.ListDeliveriesAsync(
            "tenant",
            subscription.Id,
            new WebhookDeliveryFilter { Limit = 2 },
            first.NextAfter,
            default
        );
        WebhookDeliveryPage third = await service.ListDeliveriesAsync(
            "tenant",
            subscription.Id,
            new WebhookDeliveryFilter { Limit = 2 },
            second.NextAfter,
            default
        );
        Guid[] seen =
        [
            .. first
                .Items.Concat(second.Items)
                .Concat(third.Items)
                .Select(item => item.Id),
        ];
        Assert.Equal(5, seen.Distinct().Count());
        Assert.Null(third.NextAfter);
        Assert.Equal(
            3,
            (
                await service.ListDeliveriesAsync(
                    "tenant",
                    subscription.Id,
                    new WebhookDeliveryFilter(Type: WebhookStoreFixture.Type),
                    null,
                    default
                )
            )
                .Items
                .Count
        );
        Assert.Empty(
            (
                await service.ListDeliveriesAsync(
                    "tenant",
                    subscription.Id,
                    new WebhookDeliveryFilter(
                        State: WebhookDeliveryState.Delivered
                    ),
                    null,
                    default
                )
            ).Items
        );
        Assert.Equal(
            WebhookErrors.Invalid,
            await CodeAsync(
                service.ListDeliveriesAsync(
                    "tenant",
                    subscription.Id,
                    new WebhookDeliveryFilter(),
                    "garbage",
                    default
                )
            )
        );
        // PerSubscriptionInFlight is 2: two of the five were attempted.
        Guid attempted = (await fixture.DeliveriesAsync())
            .First(row => row.Attempts > 0)
            .Id;
        WebhookDeliveryDetail detail = (
            await service.GetDeliveryAsync("tenant", attempted, default)
        )!;
        WebhookAttemptInfo attempt = Assert.Single(detail.Attempts);
        Assert.Equal(WebhookAttemptClass.Status, attempt.Class);
        Assert.Equal(500, attempt.StatusCode);
        Assert.Equal("boom", attempt.Excerpt);
        Assert.NotNull(detail.Delivery.NextDue);
    }

    private static async Task NextDueAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        fixture.Receiver.Answer = _ => new ReceiverAnswer(500);
        Guid id = await fixture.SubscribeAsync();
        for (int index = 0; index < 4; index++)
        {
            await fixture.PublishAsync();
        }
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        await fixture.PassAsync();
        IWebhookSubscriptions service = Service(fixture);
        long until = (await fixture.SubscriptionAsync(id))
            .PausedUntilUtcTicks!
            .Value;

        WebhookDeliveryPage page = await service.ListDeliveriesAsync(
            "tenant",
            id,
            new WebhookDeliveryFilter(),
            null,
            default
        );

        Assert.Equal(4, page.Items.Count);
        Assert.All(page.Items, item =>
            Assert.Equal(until, item.NextDue?.UtcTicks)
        );
        Guid waiting = page.Items.First(item => item.Attempts == 0).Id;
        Assert.Equal(
            until,
            (await service.GetDeliveryAsync("tenant", waiting, default))!
                .Delivery
                .NextDue
                ?.UtcTicks
        );
    }

    private static async Task RedeliverAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        IWebhookSubscriptions service = Service(fixture);
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            Request(),
            default
        );
        WebhookPublishResult published = await fixture.PublishAsync();
        await fixture.PassAsync();
        WebhookDeliveryRecord delivered = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Delivered, delivered.State);
        fixture.Clock.Advance(TimeSpan.FromMinutes(10));
        await service.RedeliverAsync("tenant", delivered.Id, default);
        WebhookDeliveryRecord again = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Pending, again.State);
        Assert.Equal(fixture.Clock.GetUtcNow().UtcTicks, again.AgeFromUtcTicks);
        Assert.Equal(published.MessageId, again.MessageId);
        // Pending is refused.
        Assert.Equal(
            WebhookErrors.NotRedeliverable,
            await CodeAsync(
                service.RedeliverAsync("tenant", delivered.Id, default)
            )
        );
        await fixture.PassAsync();
        Assert.Equal(2, fixture.Receiver.Requests.Count);
        Assert.Single(
            fixture
                .Receiver.Requests.Select(request =>
                    request.Headers["webhook-id"]
                )
                .Distinct()
        );
        // A message past retention, and a message older than the URL change.
        fixture.Clock.Advance(TimeSpan.FromDays(15));
        Assert.Equal(
            WebhookErrors.NotRedeliverable,
            await CodeAsync(
                service.RedeliverAsync("tenant", delivered.Id, default)
            )
        );
        await fixture.PublishAsync();
        await fixture.PassAsync();
        WebhookDeliveryRecord latest = (await fixture.DeliveriesAsync()).Last();
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        WebhookSubscription current = (
            await service.GetAsync("tenant", subscription.Id, default)
        )!;
        WebhookSubscription moved = await service.UpdateAsync(
            "tenant",
            subscription.Id,
            Request("http://hooks.example.com:8080/new"),
            current.Version,
            default
        );
        Assert.Equal(
            WebhookErrors.NotRedeliverable,
            await CodeAsync(
                service.RedeliverAsync("tenant", latest.Id, default)
            )
        );
        // A disabled subscription gets no redelivery either.
        await service.SetEnabledAsync(
            "tenant",
            subscription.Id,
            false,
            moved.Version,
            default
        );
        await fixture.PublishAsync();
        Assert.Equal(
            WebhookErrors.NotFound,
            await CodeAsync(
                service.RedeliverAsync("tenant", Guid.NewGuid(), default)
            )
        );
    }

    private static async Task RecoverAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        IWebhookSubscriptions service = Service(fixture);
        DateTimeOffset begin = fixture.Clock.GetUtcNow();
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            Request(Url, false, WebhookStoreFixture.Type),
            default
        );
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        // A: delivered. B: failed Expired. C: no delivery (the subscription
        // did not select the type then). D: another type. E: pending.
        string[] ids =
        [
            (await fixture.PublishAsync(sourceKey: "a")).MessageId,
            (await fixture.PublishAsync(sourceKey: "b")).MessageId,
            (
                await fixture.PublishAsync(
                    sourceKey: "d",
                    type: WebhookStoreFixture.OtherType
                )
            ).MessageId,
            (await fixture.PublishAsync(sourceKey: "e")).MessageId,
        ];
        await fixture.Worker().FanOutAsync(default);
        WebhookDeliveryRecord[] rows = await fixture.DeliveriesAsync();
        Assert.Equal(3, rows.Length);
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        WebhookDeliveryRecord a = rows.Single(row => row.MessageId == ids[0]);
        WebhookDeliveryRecord b = rows.Single(row => row.MessageId == ids[1]);
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookDeliveryRecord>()
                .Where(row => row.Id == a.Id)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.State,
                        WebhookDeliveryState.Delivered
                    )
                );
            await context
                .Set<WebhookDeliveryRecord>()
                .Where(row => row.Id == b.Id)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            row => row.State,
                            WebhookDeliveryState.Failed
                        )
                        .SetProperty(
                            row => row.EndReason,
                            (WebhookDeliveryEndReason?)
                                WebhookDeliveryEndReason.Expired
                        )
                        .SetProperty(
                            row => row.AgeFromUtcTicks,
                            now - TimeSpan.FromDays(3).Ticks
                        )
                );
            // The missing one: its delivery was lost.
            await context
                .Set<WebhookDeliveryRecord>()
                .Where(row => row.MessageId == ids[3])
                .ExecuteDeleteAsync();
        }
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        WebhookRecovery result = await service.RecoverAsync(
            "tenant",
            subscription.Id,
            begin,
            false,
            default
        );
        Assert.Equal(1, result.Inserted);
        Assert.Equal(1, result.Reset);
        Assert.Equal(1, result.Skipped);
        Assert.False(result.HasMore);
        WebhookDeliveryRecord reset = (await fixture.DeliveriesAsync()).Single(
            row => row.Id == b.Id
        );
        Assert.Equal(WebhookDeliveryState.Pending, reset.State);
        Assert.Null(reset.EndReason);
        Assert.Equal(fixture.Clock.GetUtcNow().UtcTicks, reset.AgeFromUtcTicks);
        // Nothing before `since`: a later date finds nothing to reset.
        WebhookRecovery later = await service.RecoverAsync(
            "tenant",
            subscription.Id,
            fixture.Clock.GetUtcNow().AddMinutes(1),
            false,
            default
        );
        Assert.Equal(0, later.Inserted + later.Reset + later.Skipped);
    }

    private static async Task AcrossAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        fixture.Receiver.Answer = _ => new ReceiverAnswer(500);
        IWebhookSubscriptions service = Service(fixture);
        DateTimeOffset begin = fixture.Clock.GetUtcNow();
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            Request(),
            default
        );
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        WebhookPublishResult old = await fixture.PublishAsync();
        await fixture.PassAsync();
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        WebhookSubscription moved = await service.UpdateAsync(
            "tenant",
            subscription.Id,
            Request("http://hooks.example.com:8080/new"),
            subscription.Version,
            default
        );
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        WebhookPublishResult fresh = await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        // Plain recovery reaches the new message only.
        WebhookRecovery plain = await service.RecoverAsync(
            "tenant",
            subscription.Id,
            begin,
            false,
            default
        );
        Assert.Equal(0, plain.Reset);
        Assert.Equal(1, plain.Skipped);
        WebhookDeliveryRecord ended = (await fixture.DeliveriesAsync()).Single(
            row => row.MessageId == old.MessageId
        );
        Assert.Equal(WebhookDeliveryEndReason.UrlChanged, ended.EndReason);
        // Across the change: the old delivery is reset and accepted.
        WebhookRecovery across = await service.RecoverAsync(
            "tenant",
            subscription.Id,
            begin,
            true,
            default
        );
        Assert.Equal(1, across.Reset);
        WebhookDeliveryRecord reset = (await fixture.DeliveriesAsync()).Single(
            row => row.MessageId == old.MessageId
        );
        Assert.Equal(WebhookDeliveryState.Pending, reset.State);
        Assert.Equal(moved.UrlChangedAt.UtcTicks, reset.UrlAcceptedUtcTicks);
        fixture.Receiver.Answer = _ => new ReceiverAnswer(200);
        await fixture.PassAsync();
        Assert.Contains(fixture.Receiver.Requests, request =>
            request.Headers["webhook-id"] == old.MessageId
            && request.Path == "/new"
        );
        // A second URL change ends them again.
        fixture.Receiver.Answer = _ => new ReceiverAnswer(500);
        await service.RecoverAsync(
            "tenant",
            subscription.Id,
            begin,
            true,
            default
        );
        WebhookSubscription current = (
            await service.GetAsync("tenant", subscription.Id, default)
        )!;
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        await service.UpdateAsync(
            "tenant",
            subscription.Id,
            Request("http://hooks.example.com:8080/newer"),
            current.Version,
            default
        );
        Assert.All(
            (await fixture.DeliveriesAsync()).Where(row =>
                row.State == WebhookDeliveryState.Failed
            ),
            row =>
                Assert.Equal(WebhookDeliveryEndReason.UrlChanged, row.EndReason)
        );
        _ = fresh;
    }

    private static async Task RedeliverTypeAsync(bool server)
    {
        var access = new Switchable();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server, extra: services =>
                services.AddSingleton<IWebhookTypeAccess>(access)
            );
        IWebhookSubscriptions service = Service(fixture);
        (WebhookSubscription selected, _) = await service.CreateAsync(
            "tenant",
            Request(
                "http://hooks.example.com:8080/selected",
                false,
                WebhookStoreFixture.Type,
                WebhookStoreFixture.OtherType
            ),
            default
        );
        (WebhookSubscription all, _) = await service.CreateAsync(
            "tenant",
            Request("http://hooks.example.com:8080/all"),
            default
        );
        await fixture.PublishAsync(type: WebhookStoreFixture.OtherType);
        await fixture.PassAsync();
        WebhookDeliveryRecord[] delivered = await fixture.DeliveriesAsync();
        Assert.Equal(2, delivered.Length);
        Assert.All(delivered, row =>
            Assert.Equal(WebhookDeliveryState.Delivered, row.State)
        );
        Guid ofSelected = delivered
            .Single(row => row.SubscriptionId == selected.Id)
            .Id;
        Guid ofAll = delivered.Single(row => row.SubscriptionId == all.Id).Id;
        fixture.Clock.Advance(TimeSpan.FromMinutes(10));
        // The subscription no longer selects the type: a types-only change
        // keeps the URL, so only the type check refuses.
        await service.UpdateAsync(
            "tenant",
            selected.Id,
            Request(
                "http://hooks.example.com:8080/selected",
                false,
                WebhookStoreFixture.Type
            ),
            selected.Version,
            default
        );
        Assert.Equal(
            WebhookErrors.NotRedeliverable,
            await CodeAsync(
                service.RedeliverAsync("tenant", ofSelected, default)
            )
        );
        // The scope can no longer see the type, after a plan change.
        access.Hidden = WebhookStoreFixture.OtherType;
        Assert.Equal(
            WebhookErrors.NotRedeliverable,
            await CodeAsync(service.RedeliverAsync("tenant", ofAll, default))
        );
        access.Hidden = null;
        await service.RedeliverAsync("tenant", ofAll, default);
        Assert.Equal(
            WebhookDeliveryState.Pending,
            (await fixture.DeliveriesAsync())
                .Single(row => row.Id == ofAll)
                .State
        );
        Assert.Equal(
            WebhookDeliveryState.Delivered,
            (await fixture.DeliveriesAsync())
                .Single(row => row.Id == ofSelected)
                .State
        );
    }

    private static async Task RequestKeyAsync(bool server)
    {
        var trail = new CommittedTrail();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                server,
                configure: options => options.MaximumSubscriptionsPerScope = 2,
                extra: services => services.AddSingleton<IAuditTrail>(trail),
                interceptors: [trail]
            );
        IWebhookSubscriptions service = Service(fixture);
        WebhookSubscriptionRequest request = Request(
            Url,
            false,
            WebhookStoreFixture.Type
        ) with
        {
            Description = "billing",
        };
        Task<WebhookSubscriptionCreated> Create(
            string scope,
            WebhookSubscriptionRequest content,
            string key = "request-1"
        ) => service.CreateAsync(scope, content, key, default);

        WebhookSubscriptionCreated first = await Create("tenant", request);
        (WebhookSubscription other, _) = await service.CreateAsync(
            "tenant",
            request,
            default
        );
        // The scope is full and the name no longer resolves.
        fixture.Network.Names.Clear();
        WebhookSubscriptionCreated again = await Create("tenant", request);

        Assert.NotNull(first.Secret);
        Assert.NotEqual(other.Id, first.Subscription.Id);
        Assert.Equal(first.Subscription.Id, again.Subscription.Id);
        Assert.Null(again.Secret);
        Assert.Single(again.Subscription.Secrets);
        Assert.Equal(
            2,
            trail.Committed.Count(code =>
                code == "webhooks.subscription-created"
            )
        );
        WebhookSubscriptionRequest[] others =
        [
            request with
            {
                Url = new Uri("http://hooks.example.com:8080/other"),
            },
            request with
            {
                Types = [WebhookStoreFixture.OtherType],
            },
            request with
            {
                Types = [],
                AllTypes = true,
            },
            request with
            {
                Description = null,
            },
        ];
        foreach (WebhookSubscriptionRequest content in others)
        {
            Assert.Equal(
                WebhookErrors.Conflict,
                await CodeAsync(Create("tenant", content))
            );
        }
        foreach (string key in new[] { "", "tasselli:x", "a\nb" })
        {
            Assert.Equal(
                WebhookErrors.Invalid,
                await CodeAsync(Create("tenant", request, key))
            );
        }

        // A key belongs to its scope, and is free again after a delete.
        fixture.Network.Names["hooks.example.com"] =
        [
            WebhookTestNetwork.PublicAddress,
        ];
        WebhookSubscriptionCreated elsewhere = await Create("other", request);
        Assert.NotNull(elsewhere.Secret);
        Assert.NotEqual(first.Subscription.Id, elsewhere.Subscription.Id);
        await service.DeleteAsync("tenant", first.Subscription.Id, default);
        WebhookSubscriptionCreated later = await Create("tenant", request);
        Assert.NotNull(later.Secret);
        Assert.NotEqual(first.Secret.Secret, later.Secret.Secret);
    }

    private static async Task RequestKeyRaceAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        IWebhookSubscriptions service = Service(fixture);
        for (int round = 1; round <= 5; round++)
        {
            string key = "request-" + round;
            using var start = new ManualResetEventSlim();
            Task<WebhookSubscriptionCreated>[] creates =
            [
                .. Enumerable
                    .Range(0, 12)
                    .Select(_ =>
                        Task.Run(() =>
                        {
                            start.Wait();
                            return service.CreateAsync(
                                "tenant",
                                Request(),
                                key,
                                default
                            );
                        })
                    ),
            ];
            start.Set();

            WebhookSubscriptionCreated[] created = await Task.WhenAll(creates);

            Assert.Single(created.DistinctBy(item => item.Subscription.Id));
            Assert.Single(created, item => item.Secret is not null);
            Assert.Equal(
                round,
                (await service.ListAsync("tenant", default)).Count
            );
        }
    }

    private static async Task CreateRaceAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server, configure: options =>
                options.MaximumSubscriptionsPerScope = 3
            );
        IWebhookSubscriptions service = Service(fixture);
        using var start = new ManualResetEventSlim();
        Task<string>[] creates =
        [
            .. Enumerable
                .Range(0, 12)
                .Select(index =>
                    Task.Run(async () =>
                    {
                        start.Wait();
                        try
                        {
                            await service.CreateAsync(
                                "tenant",
                                Request(
                                    "http://hooks.example.com:8080/" + index
                                ),
                                default
                            );
                            return "created";
                        }
                        catch (WebhookException error)
                        {
                            return error.Code;
                        }
                    })
                ),
        ];
        start.Set();
        string[] outcomes = await Task.WhenAll(creates);
        Assert.All(outcomes, outcome =>
            Assert.Contains(
                outcome,
                new[]
                {
                    "created",
                    WebhookErrors.LimitReached,
                    WebhookErrors.Conflict,
                }
            )
        );
        int stored = await fixture.ReadAsync(context =>
            context
                .Set<WebhookSubscriptionRecord>()
                .CountAsync(row => row.Scope == "tenant")
        );
        Assert.InRange(stored, 1, 3);
        Assert.Equal(stored, outcomes.Count(outcome => outcome == "created"));
    }

    private static async Task TestRaceAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        IWebhookSubscriptions service = Service(fixture);
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            Request(),
            default
        );
        using var start = new ManualResetEventSlim();
        Task<string>[] tests =
        [
            .. Enumerable
                .Range(0, 8)
                .Select(_ =>
                    Task.Run(async () =>
                    {
                        start.Wait();
                        try
                        {
                            await service.SendTestAsync(
                                "tenant",
                                subscription.Id,
                                default
                            );
                            return "queued";
                        }
                        catch (WebhookException error)
                        {
                            return error.Code;
                        }
                    })
                ),
        ];
        start.Set();
        string[] outcomes = await Task.WhenAll(tests);
        Assert.Single(outcomes, outcome => outcome == "queued");
        Assert.All(outcomes.Where(outcome => outcome != "queued"), outcome =>
            Assert.Equal(WebhookErrors.TestPending, outcome)
        );
        Assert.Single(await fixture.DeliveriesAsync());
    }

    // Keeps the audit codes of the transactions that committed.
    private sealed class CommittedTrail : DbTransactionInterceptor, IAuditTrail
    {
        private readonly List<string> _pending = [];

        public List<string> Committed { get; } = [];

        public override ValueTask<DbTransaction> TransactionStartedAsync(
            DbConnection connection,
            TransactionEndEventData eventData,
            DbTransaction result,
            CancellationToken cancellationToken = default
        )
        {
            _pending.Clear();
            return ValueTask.FromResult(result);
        }

        public override Task TransactionCommittedAsync(
            DbTransaction transaction,
            TransactionEndEventData eventData,
            CancellationToken cancellationToken = default
        )
        {
            Committed.AddRange(_pending);
            _pending.Clear();
            return Task.CompletedTask;
        }

        public ValueTask AppendAsync(
            DbContext context,
            AuditEntryDraft draft,
            CancellationToken cancellationToken
        )
        {
            _pending.Add(draft.Reason?.Code ?? "");
            return ValueTask.CompletedTask;
        }
    }

    // Plays a deadlock victim on the subscription lock or the delivery insert
    // of the next armed commands, and keeps the recovery audit entries of the
    // transactions that committed.
    private sealed class RecoveryFaults
        : DbCommandInterceptor,
            IDbTransactionInterceptor,
            IAuditTrail
    {
        private readonly List<AuditEntryDraft> _pending = [];

        public int LockFailures { get; set; }

        public int SaveFailures { get; set; }

        public bool RefuseAudit { get; set; }

        public int Failed { get; private set; }

        public List<AuditEntryDraft> Committed { get; } = [];

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            Fail(command, eventData);
            return ValueTask.FromResult(result);
        }

        public override ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            Fail(command, eventData);
            return ValueTask.FromResult(result);
        }

        public ValueTask<DbTransaction> TransactionStartedAsync(
            DbConnection connection,
            TransactionEndEventData eventData,
            DbTransaction result,
            CancellationToken cancellationToken = default
        )
        {
            _pending.Clear();
            return ValueTask.FromResult(result);
        }

        public Task TransactionCommittedAsync(
            DbTransaction transaction,
            TransactionEndEventData eventData,
            CancellationToken cancellationToken = default
        )
        {
            Committed.AddRange(_pending);
            _pending.Clear();
            return Task.CompletedTask;
        }

        public ValueTask AppendAsync(
            DbContext context,
            AuditEntryDraft draft,
            CancellationToken cancellationToken
        )
        {
            if (draft.Reason?.Code != "webhooks.recovered")
            {
                return ValueTask.CompletedTask;
            }
            if (RefuseAudit)
            {
                throw new AuditException(AuditErrorCodes.ActorMissing);
            }
            _pending.Add(draft);
            return ValueTask.CompletedTask;
        }

        private void Fail(DbCommand command, CommandEventData eventData)
        {
            string text = command.CommandText;
            if (
                LockFailures > 0
                && text.Contains("UPDATE", StringComparison.OrdinalIgnoreCase)
                && text.Contains(
                    "webhook_subscriptions",
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                LockFailures--;
            }
            else if (
                SaveFailures > 0
                && eventData.CommandSource == CommandSource.SaveChanges
                && text.Contains(
                    "webhook_deliveries",
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                SaveFailures--;
            }
            else
            {
                return;
            }
            Failed++;
            throw new Deadlock();
        }

        internal sealed class Deadlock() : DbException("deadlock victim");
    }

    // Once armed, fails the next read of the secrets: the last of a change.
    private sealed class FailingSecretRead : DbCommandInterceptor
    {
        public bool Armed { get; set; }

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                Armed
                && command.CommandText.Contains(
                    "webhook_secret",
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                Armed = false;
                throw new Error();
            }
            return ValueTask.FromResult(result);
        }

        public sealed class Error() : DbException("lost read");
    }

    // Every type is visible; During runs inside the change, between its
    // read of the row and its update.
    private sealed class Interleaved : IWebhookTypeAccess
    {
        public Func<Task>? During { get; set; }

        public async ValueTask<bool> VisibleAsync(
            string scope,
            string type,
            CancellationToken cancellationToken
        )
        {
            if (During is { } during)
            {
                await during();
            }
            return true;
        }
    }

    private sealed class Switchable : IWebhookTypeAccess
    {
        public string? Hidden { get; set; }

        public ValueTask<bool> VisibleAsync(
            string scope,
            string type,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(type != Hidden);
    }

    private sealed class Hide : IWebhookTypeAccess
    {
        public ValueTask<bool> VisibleAsync(
            string scope,
            string type,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(type != WebhookStoreFixture.OtherType);
    }
}
