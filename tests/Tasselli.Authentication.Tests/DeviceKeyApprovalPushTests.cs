using System.Security.Cryptography;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// The handles of the phones and which approvals wake them, up to the queue;
// ApprovalWakeServiceTests goes on from there.
public sealed class DeviceKeyApprovalPushTests
{
    private const string None = "none";
    private const string Unavailable = "Authentication.MethodUnavailable";
    private const string Changed = "Authentication.PushHandleChanged";
    private const string Paused = "Authentication.PushPaused";

    private static readonly string Handle = AuthenticationRules.Token();
    private static readonly string Other = AuthenticationRules.Token();

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task AHandleIsStoredReplacedAndTakenAwayWithoutEndingAnything(
        ApprovalBackend backend
    )
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync(backend);
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        AuthenticationAccount before = await h.AccountAsync();

        await SetAsync(h, Handle);
        await SetAsync(h, Handle);
        Assert.Equal([Handle, None], await HandlesAsync(h));
        Assert.Equal([Changed], await h.AuditAsync());
        await SetAsync(h, Other);
        Assert.Equal([Other, None], await HandlesAsync(h));
        await SetAsync(h, null);
        await SetAsync(h, null);

        Assert.Equal([None, None], await HandlesAsync(h));
        Assert.Equal([Changed, Changed, Changed], await h.AuditAsync());
        AuthenticationAccount after = await h.AccountAsync();
        Assert.Equal(before.Version + 3, after.Version);
        Assert.Equal(before.SecurityVersion, after.SecurityVersion);
        Assert.Equal(before.SessionVersion, after.SessionVersion);
        Assert.Equal(before.CredentialVersion, after.CredentialVersion);
        // The approval that waited all along is still good.
        await h.AdvanceAsync(started, ApprovalStep.Approved);
        Assert.NotNull((await h.PollAsync(started.ApprovalId)).Ticket);
    }

    [Fact]
    public async Task AHandleHasOneFormAndAKeyOfTheSessionsOwnClient()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        foreach (
            string form in new[] { "", Handle[..42], Handle + "A", Bad('+') }
        )
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await CodeAsync(() => SetAsync(h, form))
            );
        }
        foreach (
            Func<Task> refused in new Func<Task>[]
            {
                // Of the other phone, and of nobody.
                () =>
                    h.Phone.SetPushHandleAsync(
                        DeviceKeyHarness.KeyId(h.AndroidKey),
                        Handle,
                        default
                    ),
                () =>
                    h.Phone.SetPushHandleAsync(
                        AuthenticationRules.Token(),
                        Handle,
                        default
                    ),
                () => h.Browser.SetPushHandleAsync(h.KeyId, Handle, default),
                () =>
                {
                    h.Push = null;
                    return SetAsync(h, Handle);
                },
            }
        )
        {
            Assert.Equal(Unavailable, await CodeAsync(refused));
        }

        Assert.Equal([None, None], await HandlesAsync(h));
        Assert.Empty(await h.AuditAsync());

        static string Bad(char character) => Handle[..42] + character;
    }

    [Fact]
    public async Task AnImpersonationSessionSetsNoHandle()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        StrongAuthenticationService phone = h.PhoneOf(
            actor: h.Actor(DeviceKeyApprovalHarness.PhoneBinding, "ios") with
            {
                Impersonator = new(h.Stranger, Guid.NewGuid()),
            }
        );

        Assert.Equal(
            "Impersonation.ActorRefused",
            await CodeAsync(() =>
                phone.SetPushHandleAsync(h.KeyId, Handle, default)
            )
        );
    }

    // A phone that enrolls again must not be woken twice.
    [Fact]
    public async Task AHandleMovesFromTheOldKeyOfThePhone()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        await SeedAsync(h, null, Handle);

        await SetAsync(h, Handle);

        Assert.Equal([Handle, None], await HandlesAsync(h));
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task ABeginWakesEveryPhoneOfTheListedClients(
        ApprovalBackend backend
    )
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync(backend);
        await SeedAsync(h, Handle, Other);

        DeviceKeyApprovalStarted started = await h.BeginAsync();

        Assert.True(started.Notified);
        Assert.Equal(
            [
                new(h.Subject, Handle, started.ExpiresAt),
                new(h.Subject, Other, started.ExpiresAt),
            ],
            Queued(h)
        );
        Assert.Equal(
            ("device-key-approval.wake.subject", TimeSpan.FromHours(1), 5),
            h.Limiter.Acquired.Select(key => (key.Name, key.Window, key.Max))
                .Last()
        );

        h.DeviceKeys.Clients = ["ios"];
        await h.BeginAsync();
        Assert.Equal([Handle], Queued(h).Select(wake => wake.Handle));
    }

    [Theory]
    [InlineData("no handle")]
    [InlineData("not wanted")]
    [InlineData("limit")]
    [InlineData("no list")]
    [InlineData("full queue")]
    public async Task AnApprovalThatWakesNobodySaysSoAndIsAsGood(string why)
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        await SeedAsync(h, why == "no handle" ? null : Handle, null);
        if (why == "limit")
        {
            h.Limiter.FullKey = "device-key-approval.wake.subject";
        }
        else if (why == "full queue")
        {
            while (h.Push!.Queue.TryAdd(new(h.Subject, Other, default))) { }
        }
        else if (why == "no list")
        {
            // A step-up writes its pointer first.
            h.Store.BeforeUpdate = () =>
            {
                h.Store.BeforeUpdate = () =>
                    throw new InvalidOperationException("list");
                return Task.CompletedTask;
            };
        }

        DeviceKeyApprovalStarted started = await h.BeginAsync(
            wake: why != "not wanted"
        );

        Assert.False(started.Notified);
        Assert.DoesNotContain(Queued(h), wake => wake.Handle == Handle);
        if (why is not ("limit" or "full queue"))
        {
            // Only an approval that would wake a phone counts.
            Assert.DoesNotContain(h.Limiter.Acquired, key =>
                key.Name == "device-key-approval.wake.subject"
            );
        }
        Assert.Equal(
            why == "no list" ? 0 : 1,
            (await h.Phone.PendingDeviceKeyApprovalsAsync(default)).Length
        );
        await h.AdvanceAsync(started, ApprovalStep.Approved);
        Assert.NotNull((await h.PollAsync(started.ApprovalId)).Ticket);
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task AReportStopsTheWakesForAWhile(ApprovalBackend backend)
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync(backend);
        await SeedAsync(h, Handle, null);
        await RefuseAsync(h, notMe: false);
        Assert.True((await h.BeginAsync()).Notified);
        DateTimeOffset now = h.Clock.GetUtcNow();

        await RefuseAsync(h, notMe: true);

        Assert.Equal(now.AddHours(1), (await h.AccountAsync()).PushPausedUntil);
        Assert.Single(await h.AuditAsync(), Paused);
        Queued(h);
        h.Clock.Advance(TimeSpan.FromMinutes(59));
        DeviceKeyApprovalStarted silent = await h.BeginAsync();
        Assert.False(silent.Notified);
        Assert.Empty(Queued(h));
        Assert.Single(await h.Phone.PendingDeviceKeyApprovalsAsync(default));

        h.Clock.Advance(TimeSpan.FromMinutes(1));
        Assert.True((await h.BeginAsync()).Notified);
        Assert.Single(Queued(h));
    }

    [Fact]
    public async Task APauseOfZeroOrAHostWithoutThePushWritesNothing()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        h.Push!.Options.PauseAfterReport = TimeSpan.Zero;
        await RefuseAsync(h, notMe: true);
        h.Push = null;
        await RefuseAsync(h, notMe: true);
        await SeedAsync(h, Handle, null);

        Assert.Null((await h.BeginAsync()).Notified);
        Assert.Null((await h.AccountAsync()).PushPausedUntil);
        Assert.DoesNotContain(Paused, await h.AuditAsync());
    }

    [Fact]
    public async Task ARefusalStandsWhenThePauseCannotBeStored()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        h.Store.BeforeCommit = () => throw new InvalidOperationException("no");

        DeviceKeyApprovalStarted started = await RefuseAsync(h, notMe: true);

        Assert.Null(h.Store.BeforeCommit);
        Assert.Equal(
            "Authentication.ApprovalRefused",
            await CodeAsync(() => h.PollAsync(started.ApprovalId))
        );
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task OnlyTheHandleThatWakesNobodyIsForgotten(
        ApprovalBackend backend
    )
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync(backend);
        await SeedAsync(h, Handle, Other);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await h.SeedAsync(
            h.Stranger,
            h.Credential(key, "ios") with
            {
                PushHandle = Other,
            }
        );
        // The service of the host has no session here.
        StrongAuthenticationService service = h.PhoneOf(
            actor: h.Actor("none", null) with
            {
                Subject = null,
            }
        );

        await service.ForgetPushHandleAsync(h.Stranger, Handle, default);
        Assert.Empty(await h.AuditAsync());
        await service.ForgetPushHandleAsync(h.Subject, Handle, default);
        await service.ForgetPushHandleAsync(h.Subject, Handle, default);

        Assert.Equal([None, Other], await HandlesAsync(h));
        Assert.Equal(
            ["Authentication.PushHandleForgotten"],
            await h.AuditAsync()
        );
    }

    // The app stored a new handle between the wake-up and its answer.
    [Fact]
    public async Task ANewHandleThatLandsFirstIsNotForgotten()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        await SeedAsync(h, Handle, null);
        h.Store.BeforeCommit = () => SetAsync(h, Other);

        await h.Phone.ForgetPushHandleAsync(h.Subject, Handle, default);

        Assert.Equal([Other, None], await HandlesAsync(h));
    }

    // A phone that signed out, and one whose session is live.
    [Fact]
    public async Task AnEndedSessionIsNotWokenAndDoesNotCount()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        await SeedAsync(h, Handle, null);
        h.LiveSessions.Clear();

        Assert.False((await h.BeginAsync()).Notified);
        Assert.DoesNotContain(h.Limiter.Acquired, key =>
            key.Name == "device-key-approval.wake.subject"
        );

        // Signed in again, the app sends the same handle.
        AuthenticationActor again = h.Actor("again", "ios") with
        {
            SessionId = Guid.NewGuid(),
        };
        h.LiveSessions.Add(again.SessionId!.Value);
        await h.PhoneOf(actor: again)
            .SetPushHandleAsync(h.KeyId, Handle, default);
        Assert.True((await h.BeginAsync()).Notified);
        Assert.Equal([Handle], Queued(h).Select(wake => wake.Handle));

        h.Push = h.Push! with { FindLive = null };
        Assert.False((await h.BeginAsync()).Notified);
    }

    [Fact]
    public async Task ASessionWithoutAnIdSetsNoHandle()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        await SetAsync(h, Handle);
        StrongAuthenticationService phone = h.PhoneOf(
            actor: h.Actor(DeviceKeyApprovalHarness.PhoneBinding, "ios") with
            {
                SessionId = null,
            }
        );

        Assert.Equal(
            Unavailable,
            await CodeAsync(() =>
                phone.SetPushHandleAsync(h.KeyId, Other, default)
            )
        );
        await phone.SetPushHandleAsync(h.KeyId, null, default);
        Assert.Equal([None, None], await HandlesAsync(h));
    }

    // The account went between the refusal and the pause.
    [Fact]
    public async Task APauseMakesNoAccountAgain()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync(
            ApprovalBackend.Sqlite
        );
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        h.Store.AfterUpdate = h.EraseChallengesAsync;

        await h.Phone.RefuseDeviceKeyApprovalAsync(
            started.ApprovalId,
            true,
            default
        );

        Assert.Null(h.Store.AfterUpdate);
        Assert.Null(await h.Store.ReadAsync(h.Subject, default));
    }

    [Theory]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task AnErasureTakesTheListOfThePerson(ApprovalBackend backend)
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync(backend);
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        string list = DeviceKeyApprovalHarness.PendingId(h.Subject);
        Assert.NotNull(await h.RowAsync(list));

        SubjectErasureStoreReport report = await h.EraseChallengesAsync();

        Assert.Null(await h.RowAsync(list));
        Assert.Null(await h.RowAsync(started.ApprovalId));
        // The approval, its pointer and the list.
        Assert.Equal(3, report.Deleted);
    }

    [Fact]
    public async Task AHandleGoesWithItsKey()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        await SeedAsync(h, Handle, Other);
        DeviceKeyApprovalStarted proof = await h.BeginAsync(
            accountChange: true,
            wake: false
        );
        await h.AdvanceAsync(proof, ApprovalStep.Approved);
        var scope = new AuthenticationActorScope();
        scope.SetAccountChange(
            await h.Browser.RedeemAccountChangeAsync(
                (await h.PollAsync(proof.ApprovalId)).Ticket!.Token,
                h.Subject,
                default
            )
        );
        await h.BrowserOf(
                actor: h.Actor(
                    DeviceKeyApprovalHarness.BrowserBinding,
                    null
                ) with
                {
                    Assurance = AuthenticationAssurance.MultiFactor,
                },
                scope: scope
            )
            .RemoveFactorAsync(h.KeyId);

        Assert.Equal([Other], await HandlesAsync(h));
    }

    [Fact]
    public void NothingShowsAHandle()
    {
        var subject = new AuthenticationSubject("cloud", Guid.NewGuid());
        Assert.DoesNotContain(
            Handle,
            new ApprovalWake(subject, Handle, default).ToString()
        );
        Assert.DoesNotContain(
            Handle,
            new DeviceKeyCredential("id", "n", "k", "a", "c", default)
            {
                PushHandle = Handle,
            }.ToString()
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAHandleIsStoredReplacedAndTakenAwayWithoutEndingAnything() =>
        AHandleIsStoredReplacedAndTakenAwayWithoutEndingAnything(
            ApprovalBackend.Server
        );

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresABeginWakesEveryPhoneOfTheListedClients() =>
        ABeginWakesEveryPhoneOfTheListedClients(ApprovalBackend.Server);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnErasureTakesTheListOfThePerson() =>
        AnErasureTakesTheListOfThePerson(ApprovalBackend.Server);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAReportStopsTheWakesForAWhile() =>
        AReportStopsTheWakesForAWhile(ApprovalBackend.Server);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresOnlyTheHandleThatWakesNobodyIsForgotten() =>
        OnlyTheHandleThatWakesNobodyIsForgotten(ApprovalBackend.Server);

    private static async Task<DeviceKeyApprovalHarness> CreateAsync(
        ApprovalBackend backend = ApprovalBackend.Memory
    )
    {
        DeviceKeyApprovalHarness h = await DeviceKeyApprovalHarness.CreateAsync(
            backend
        );
        h.Push = new(new(), new())
        {
            FindLive = (_, ids, _, _) =>
                Task.FromResult<IReadOnlyList<Guid>>([
                    .. ids.Where(h.LiveSessions.Contains),
                ]),
        };
        return h;
    }

    // The handles of the ios and the android key.
    private static Task SeedAsync(
        DeviceKeyApprovalHarness h,
        string? ios,
        string? android
    ) =>
        h.SeedAsync(
            h.Subject,
            h.Credential(h.Key, "ios") with
            {
                PushHandle = ios,
                PushSessionId = h.SessionId,
            },
            h.Credential(h.AndroidKey, "android") with
            {
                PushHandle = android,
                PushSessionId = h.SessionId,
            }
        );

    private static Task SetAsync(DeviceKeyApprovalHarness h, string? handle) =>
        h.Phone.SetPushHandleAsync(h.KeyId, handle, default);

    private static async Task<string[]> HandlesAsync(
        DeviceKeyApprovalHarness h
    ) =>
        [
            .. (await h.AccountAsync()).DeviceKeys.Select(key =>
                key.PushHandle ?? None
            ),
        ];

    // Takes out what waits in the queue.
    private static List<ApprovalWake> Queued(DeviceKeyApprovalHarness h)
    {
        List<ApprovalWake> wakes = [];
        while (h.Push!.Queue.TryTake(out ApprovalWake? wake))
        {
            wakes.Add(wake);
        }
        return wakes;
    }

    private static async Task<DeviceKeyApprovalStarted> RefuseAsync(
        DeviceKeyApprovalHarness h,
        bool notMe
    )
    {
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.Phone.RefuseDeviceKeyApprovalAsync(
            started.ApprovalId,
            notMe,
            default
        );
        return started;
    }

    private static Task<string> CodeAsync(Func<Task> action) =>
        DeviceKeyApprovalHarness.CodeAsync(action);
}
