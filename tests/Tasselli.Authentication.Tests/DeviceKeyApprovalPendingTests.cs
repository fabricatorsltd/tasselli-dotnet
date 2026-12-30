using System.Text.Json;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// The approvals the app finds without a scan: the row that lists them, what a
// begin writes to it and what a session of the app reads from it.
public sealed class DeviceKeyApprovalPendingTests
{
    private const string InvalidProof = "Authentication.InvalidProof";
    private const string Unavailable = "Authentication.MethodUnavailable";

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task TheAppFindsWhatItCouldOpenNewestFirstAndChangesNothing(
        ApprovalBackend backend
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        Assert.Empty(await PendingAsync(h));
        DateTimeOffset begun = h.Clock.GetUtcNow();
        DeviceKeyApprovalStarted first = await h.BeginAsync("browser-1");
        h.Clock.Advance(TimeSpan.FromSeconds(10));
        DeviceKeyApprovalStarted second = await h.BeginAsync(
            "browser-2",
            accountChange: true
        );
        AuthenticationChallenge row = (await h.RowAsync(first.ApprovalId))!;

        Assert.Equal(
            [
                new(
                    second.ApprovalId,
                    DeviceKeyApprovalPurpose.AccountChange,
                    begun.AddSeconds(10),
                    second.ExpiresAt
                ),
                new(
                    first.ApprovalId,
                    DeviceKeyApprovalPurpose.StepUp,
                    begun,
                    first.ExpiresAt
                ),
            ],
            await PendingAsync(h)
        );
        Assert.Equal(row, await h.RowAsync(first.ApprovalId));
        Assert.Empty(await h.AuditAsync());

        // An opened one stays with the phone that opened it.
        await h.AdvanceAsync(first, ApprovalStep.Opened);
        Assert.Equal(
            [second.ApprovalId, first.ApprovalId],
            await ListedAsync(h)
        );
        Assert.Equal([second.ApprovalId], await ListedAsync(h, "other-phone"));

        await h.AdvanceAsync(first, ApprovalStep.Approved);
        await h.Phone.RefuseDeviceKeyApprovalAsync(
            second.ApprovalId,
            false,
            default
        );
        Assert.Empty(await PendingAsync(h));
    }

    [Fact]
    public async Task OnlyTheNewestThreeAreListedAndTheOthersStillOpen()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        List<string> begun = [];
        for (int browser = 0; browser < 4; browser++)
        {
            begun.Insert(0, (await h.BeginAsync("b" + browser)).ApprovalId);
        }

        Assert.Equal(begun[..3], await ListedAsync(h));
        await h.OpenAsync(begun[3]);
    }

    [Fact]
    public async Task ANewCodeTakesThePlaceOfTheOneItReplaces()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted other = await h.BeginAsync("other-browser");
        string last = "";
        for (int code = 0; code < 4; code++)
        {
            last = (await h.BeginAsync()).ApprovalId;
        }

        Assert.Equal([last, other.ApprovalId], await ListedAsync(h));
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task ParallelBeginsAreAllListed(ApprovalBackend backend)
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);

        DeviceKeyApprovalStarted[] begun = await Task.WhenAll(
            Enumerable
                .Range(0, 3)
                .Select(browser =>
                    Task.Run(() => h.BeginAsync("browser-" + browser))
                )
        );

        Assert.Equal(
            begun
                .Select(started => started.ApprovalId)
                .Order(StringComparer.Ordinal),
            (await ListedAsync(h)).Order(StringComparer.Ordinal)
        );
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory, false)]
    [InlineData(ApprovalBackend.Sqlite, false)]
    [InlineData(ApprovalBackend.Memory, true)]
    [InlineData(ApprovalBackend.Sqlite, true)]
    public async Task AnExpiredListIsEmptyAndTheNextBeginStartsAnother(
        ApprovalBackend backend,
        bool pruned
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        await h.BeginAsync("browser-1");
        h.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.Empty(await PendingAsync(h));
        if (pruned)
        {
            await h.PruneAsync(ListId(h));
        }

        string id = (await h.BeginAsync("browser-2")).ApprovalId;

        Assert.Equal([id], await ListedAsync(h));
        Assert.Equal(
            $"[\"{id}\"]",
            (await h.RowAsync(ListId(h)))!.VerifierState
        );
    }

    [Fact]
    public async Task TheListLastsAsLongAsTheLastOfItsApprovals()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        h.Options.Lifetime = TimeSpan.FromMinutes(5);
        string longer = (await h.BeginAsync("browser-1")).ApprovalId;
        h.Options.Lifetime = TimeSpan.FromMinutes(1);
        string shorter = (await h.BeginAsync("browser-2")).ApprovalId;
        Assert.Equal([shorter, longer], await ListedAsync(h));

        h.Clock.Advance(TimeSpan.FromMinutes(2));

        Assert.Equal([longer], await ListedAsync(h));
    }

    [Fact]
    public async Task AWriteWhoseAnswerIsLostListsTheApprovalOnce()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        AtTheList(h, () =>
        {
            h.Store.LoseNextUpdateAnswer = true;
            return Task.CompletedTask;
        });

        DeviceKeyApprovalStarted started = await h.BeginAsync();

        Assert.False(h.Store.LoseNextUpdateAnswer);
        Assert.Equal(
            $"[\"{started.ApprovalId}\"]",
            (await h.RowAsync(ListId(h)))!.VerifierState
        );
    }

    [Fact]
    public async Task ABeginGoesOnWithoutTheListButNotWithoutItsCaller()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        AtTheList(h, () => throw new InvalidOperationException("list"));

        DeviceKeyApprovalStarted started = await h.BeginAsync();

        Assert.Empty(await PendingAsync(h));
        await h.AdvanceAsync(started, ApprovalStep.Approved);
        Assert.NotNull((await h.PollAsync(started.ApprovalId)).Ticket);

        using var gone = new CancellationTokenSource();
        AtTheList(h, async () =>
        {
            await gone.CancelAsync();
            throw new OperationCanceledException(gone.Token);
        });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            h.Browser.BeginDeviceKeyApprovalStepUpAsync(
                null,
                false,
                null,
                true,
                gone.Token
            )
        );
    }

    [Fact]
    public async Task ASessionOfAnotherAccountOrHostFindsNothing()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        await h.SeedAsync(h.Stranger, h.Credential(h.Key, "ios"));
        await h.BeginAsync();
        AuthenticationActor actor = h.Actor("phone-binding", "ios");
        var elsewhere = new AuthenticationSubject("other", h.Subject.UserId);
        await h.SeedAsync(elsewhere, h.Credential(h.Key, "ios"));
        AuthenticationPolicy policy = DeviceKeyApprovalHarness.Policy(
            StrongAuthenticationMethods.Totp
        );

        foreach (
            StrongAuthenticationService phone in new[]
            {
                h.PhoneOf(actor: actor with { Subject = h.Stranger }),
                h.PhoneOf(
                    policy: policy with
                    {
                        ApplicationId = "other-product",
                    }
                ),
                h.Service(actor with { Subject = elsewhere }, policy, "other"),
            }
        )
        {
            Assert.Empty(await phone.PendingDeviceKeyApprovalsAsync(default));
        }
        // Looking is no attempt on another subject.
        Assert.Empty(h.Signals.Written);
        Assert.Single(await PendingAsync(h));
    }

    // The row is of this subject, and still what it names is judged.
    [Fact]
    public async Task AnApprovalOfAnotherSubjectInTheListIsNotShown()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        AuthenticationChallenge row = (await h.RowAsync(started.ApprovalId))!;
        Assert.True(
            await h.Store.UpdateChallengeAsync(
                row with
                {
                    Subject = h.Stranger,
                },
                row.Version,
                h.Clock.GetUtcNow(),
                null,
                default
            )
        );

        Assert.Empty(await PendingAsync(h));
        Assert.Empty(h.Signals.Written);
    }

    [Fact]
    public async Task AnImpersonationSessionFindsNothing()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        StrongAuthenticationService phone = h.PhoneOf(
            actor: h.Actor("phone-binding", "ios") with
            {
                Impersonator = new(h.Stranger, Guid.NewGuid()),
            }
        );

        Assert.Equal(
            "Impersonation.ActorRefused",
            await CodeAsync(() => phone.PendingDeviceKeyApprovalsAsync(default))
        );
    }

    [Fact]
    public async Task TheAppNeedsAListedClientWithAKeyOfItsOwn()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        await h.BeginAsync();
        h.DeviceKeys.Clients = ["ios", "tablet"];

        foreach (string? client in new[] { "android", "tablet", null })
        {
            StrongAuthenticationService caller = h.PhoneOf(
                actor: h.Actor("phone-binding", client)
            );
            Assert.Equal(
                Unavailable,
                await CodeAsync(() =>
                    caller.PendingDeviceKeyApprovalsAsync(default)
                )
            );
        }
        h.Registered = false;
        Assert.Equal(Unavailable, await CodeAsync(() => PendingAsync(h)));
    }

    [Theory]
    [InlineData("security")]
    [InlineData("session")]
    [InlineData("credential")]
    [InlineData("pointer")]
    public async Task AnApprovalThatIsNoLongerCurrentIsNotListed(string moved)
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        await h.BeginAsync();

        if (moved == "pointer")
        {
            await h.PruneAsync(DeviceKeyApprovalHarness.PointerId());
        }
        else
        {
            await h.ChangeAsync(h.Subject, account => moved switch
                {
                    "security" => account with
                    {
                        SecurityVersion = account.SecurityVersion + 1,
                    },
                    "session" => account with
                    {
                        SessionVersion = account.SessionVersion + 1,
                    },
                    _ => account with
                    {
                        CredentialVersion = account.CredentialVersion + 1,
                    },
                });
        }

        Assert.Empty(await PendingAsync(h));
    }

    [Fact]
    public async Task TheListIsNoApprovalAndNoOtherChallenge()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        AuthenticationChallenge row = (await h.RowAsync(ListId(h)))!;

        foreach (
            Func<Task> operation in h.AppOperations(row.Id, started.Number)
                .Append(() => h.PollAsync(row.Id))
                .Append(() =>
                    h.Browser.CompleteVerificationAsync(row.Id, "123456")
                )
                .Append(() =>
                    h.Browser.CompletePasskeyStepUpAsync(row.Id, "{}")
                )
        )
        {
            Assert.Equal(InvalidProof, await CodeAsync(operation));
        }

        Assert.Equal(row, await h.RowAsync(row.Id));
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheAppFindsWhatItCouldOpenNewestFirstAndChangesNothing() =>
        TheAppFindsWhatItCouldOpenNewestFirstAndChangesNothing(
            ApprovalBackend.Server
        );

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresParallelBeginsAreAllListed() =>
        ParallelBeginsAreAllListed(ApprovalBackend.Server);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresAnExpiredListIsEmptyAndTheNextBeginStartsAnother()
    {
        foreach (bool pruned in new[] { false, true })
        {
            await AnExpiredListIsEmptyAndTheNextBeginStartsAnother(
                ApprovalBackend.Server,
                pruned
            );
        }
    }

    // Runs right before the write of the list: a step-up writes its pointer
    // first.
    private static void AtTheList(DeviceKeyApprovalHarness h, Func<Task> run) =>
        h.Store.BeforeUpdate = () =>
        {
            h.Store.BeforeUpdate = run;
            return Task.CompletedTask;
        };

    private static string ListId(DeviceKeyApprovalHarness h) =>
        AuthenticationRules.Hash(
            "device-key-approval-pending:cloud\0test-product\0"
                + AuthenticationRules.SubjectKey(h.Subject)
        );

    private static async Task<DeviceKeyApprovalRequest[]> PendingAsync(
        DeviceKeyApprovalHarness h,
        string binding = DeviceKeyApprovalHarness.PhoneBinding
    ) => [.. await h.PhoneOf(binding).PendingDeviceKeyApprovalsAsync(default)];

    private static async Task<string[]> ListedAsync(
        DeviceKeyApprovalHarness h,
        string binding = DeviceKeyApprovalHarness.PhoneBinding
    ) =>
        [
            .. (await PendingAsync(h, binding)).Select(request =>
                request.ApprovalId
            ),
        ];

    private static Task<DeviceKeyApprovalHarness> CreateAsync() =>
        DeviceKeyApprovalHarness.CreateAsync();

    private static Task<string> CodeAsync(Func<Task> action) =>
        DeviceKeyApprovalHarness.CodeAsync(action);
}
