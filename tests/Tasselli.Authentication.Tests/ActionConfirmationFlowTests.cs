using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Data.Common;
using System.Diagnostics.Metrics;
using System.Globalization;
using System.Net;
using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.Internal;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.ActionConfirmation;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// RFC 0001 over HTTP: challenge, verification, resume, consume, and the
// guards of confirmable mode, against a product whose projects live in
// memory and whose confirmation tables live in their own SQLite file.
public sealed partial class SessionHttpTests
{
    private const string Verify = Identity + "/action-confirmations/verify";
    private const string TicketHeader = "X-Tasselli-Action-Ticket";
    private const string KeyHeader = "Idempotency-Key";
    private const string ExpectedHeader = "X-Tasselli-Action-Expected";
    private const string OperationKey = "operation-key-0001";
    private const string OtherKey = "operation-key-0002";

    [Fact]
    public async Task AnInvalidOperationKeyIsRefusedWithItsFormat()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        foreach (string key in new[] { "too-short-key", "operation key 0001" })
        {
            using HttpResponseMessage response = await caller.SendAsync(
                "/projects/" + id + "/delete",
                new { },
                (KeyHeader, key)
            );
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            JsonElement error = json.RootElement.GetProperty("error");
            Assert.Equal(
                "Authentication.InvalidInput",
                error.GetProperty("code").GetString()
            );
            Assert.Equal(
                "Send at most one action ticket and one operation key of 16 to 128 characters from A-Z, a-z, 0-9, '_' and '-'.",
                error.GetProperty("description").GetString()
            );
        }
        Assert.Equal(0, projects.Effects);
    }

    [Fact]
    public async Task AConfirmedDeleteRunsOnceAndALostAnswerIsRecognised()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        var signals = new RecordingSignalWriter();
        await StartProjectsAsync(host, projects, signals);
        ActionConfirmationFixture store = ActionStore(host);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        string path = "/projects/" + id + "/delete?purge=true";

        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(path, new { }, (KeyHeader, OperationKey))
        );
        Assert.Equal("required", challenge.GetProperty("reason").GetString());
        Assert.Equal(["totp"], Strings(challenge.GetProperty("methods")));
        Assert.Equal(0, projects.Effects);

        host.State.Base.Clock.Advance();
        string ticket = await TicketAsync(
            caller,
            challenge,
            "billing api",
            (StepUpHeader, await TotpStepUpAsync(caller, host, secret))
        );
        using (
            HttpResponseMessage done = await caller.SendAsync(
                path,
                new { },
                (KeyHeader, OperationKey),
                (TicketHeader, ticket)
            )
        )
        {
            Assert.Equal(HttpStatusCode.NoContent, done.StatusCode);
        }
        Assert.Equal(1, projects.Effects);
        Assert.False(projects.Items.ContainsKey(id));
        Assert.Contains(true, projects.InTransaction);
        Assert.Equal(
            1,
            await store.EventsAsync("Authentication.ActionTicketConsumed")
        );

        // The answer was lost: the same ticket and key say it is done,
        // although Resolve now finds nothing.
        using (
            HttpResponseMessage again = await caller.SendAsync(
                path,
                new { },
                (KeyHeader, OperationKey),
                (TicketHeader, ticket)
            )
        )
        {
            Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
            using var json = JsonDocument.Parse(
                await again.Content.ReadAsStringAsync()
            );
            JsonElement error = json.RootElement.GetProperty("error");
            Assert.Equal(
                "Authentication.ActionAlreadyCompleted",
                error.GetProperty("code").GetString()
            );
            Assert.Equal(
                challenge.GetProperty("challengeId").GetString(),
                error.GetProperty("confirmationId").GetString()
            );
        }
        Assert.Empty(signals.Signals);

        // Another key is another request: a replay, and the resource is gone.
        using (
            HttpResponseMessage replay = await caller.SendAsync(
                path,
                new { },
                (KeyHeader, OtherKey),
                (TicketHeader, ticket)
            )
        )
        {
            Assert.Equal(HttpStatusCode.NotFound, replay.StatusCode);
        }
        Assert.Equal(
            [SecurityRules.ActionTicketReplay],
            signals.Signals.Select(signal => signal.Rule)
        );
        Assert.Equal(1, projects.Effects);
    }

    [Fact]
    public async Task ALostAnswerIsRecognisedAfterTheVersionChanged()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string path = "/projects/" + id + "/rename";
        string ticket = await TicketAsync(
            caller,
            await ChallengeAsync(
                await caller.SendAsync(path, new { name = "New" })
            ),
            null
        );
        using (
            HttpResponseMessage done = await caller.SendAsync(
                path,
                new { name = "New" },
                (TicketHeader, ticket)
            )
        )
        {
            Assert.Equal(HttpStatusCode.OK, done.StatusCode);
        }

        // The rename bumped the version; the resend is still recognised.
        Assert.Equal(
            "Authentication.ActionAlreadyCompleted",
            await EnvelopeAsync(
                await caller.SendAsync(
                    path,
                    new { name = "New" },
                    (TicketHeader, ticket)
                ),
                HttpStatusCode.Conflict
            )
        );
        Assert.Equal(1, projects.Effects);
    }

    [Fact]
    public async Task TheChallengeLimitIsSignalledOncePerHour()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        var signals = new RecordingSignalWriter();
        await StartProjectsAsync(host, projects, signals, options: options =>
            options.ChallengesPerWindow = 1
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string path = "/projects/" + id + "/rename";

        await ChallengeAsync(
            await caller.SendAsync(path, new { name = "New" })
        );
        for (int round = 0; round < 2; round++)
        {
            using HttpResponseMessage limited = await caller.SendAsync(
                path,
                new { name = "New" }
            );
            Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
            Assert.Equal("900", Header(limited, "Retry-After"));
        }
        Assert.Equal(
            [SecurityRules.ActionChallengeLimit],
            signals.Signals.Select(signal => signal.Rule)
        );
    }

    [Fact]
    public async Task AChallengeHasTheDocumentedShape()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await EnrollTotpAsync(caller, host);

        using HttpResponseMessage response = await caller.SendAsync(
            "/projects/" + id + "/delete",
            new { }
        );
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        string body = await response.Content.ReadAsStringAsync();
        using var json = JsonDocument.Parse(body);
        JsonElement error = json.RootElement.GetProperty("error");
        string expected =
            "{\"isSuccess\":false,\"value\":null,\"error\":{"
            + "\"challengeId\":\""
            + error.GetProperty("challengeId").GetString()
            + "\",\"action\":\"project.delete\",\"reason\":\"required\","
            + "\"resource\":{\"kind\":\"project\",\"displayName\":\"Billing API\"},"
            + "\"count\":1,"
            + "\"phrase\":{\"text\":\"Billing API\",\"caseSensitive\":false},"
            + "\"assurance\":{\"level\":\"multiFactor\",\"maximumAgeSeconds\":300},"
            + "\"methods\":[\"totp\"],\"attemptsLeft\":5,"
            + "\"expiresAt\":\""
            + (
                host.State.Base.Clock.GetUtcNow() + TimeSpan.FromMinutes(5)
            ).ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture)
            + "+00:00\","
            + "\"code\":\"Authentication.ActionConfirmationRequired\","
            + "\"description\":\"This action needs confirmation.\",\"type\":5},"
            + "\"traceId\":\""
            + json.RootElement.GetProperty("traceId").GetString()
            + "\"}";
        Assert.Equal(expected, body);
        Assert.Equal(22, error.GetProperty("challengeId").GetString()!.Length);
    }

    // The old metadata returned the copy the filter reads, so these writes
    // dropped the phrase and the assurance and broke Resolve.
    [Fact]
    public async Task ChangingThePolicyOnTheMetadataAfterStartChangesNothing()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await EnrollTotpAsync(caller, host);
        TasselliActionConfirmationMetadata metadata = host
            .App.Services.GetRequiredService<EndpointDataSource>()
            .Endpoints.Select(endpoint =>
                endpoint.Metadata.GetMetadata<TasselliActionConfirmationMetadata>()
            )
            .Single(item => item?.Action == "project.delete")!;
        ActionConfirmationPolicy policy = metadata.Policy;
        policy.Phrase = ActionPhrase.None;
        policy.Assurance = null;
        policy.Resolve = null;
        Assert.NotSame(policy, metadata.Policy);
        Assert.Equal(ActionPhrase.DisplayName, metadata.Policy.Phrase);

        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync("/projects/" + id + "/delete", new { })
        );
        Assert.Equal(
            "Billing API",
            challenge.GetProperty("phrase").GetProperty("text").GetString()
        );
        Assert.Equal(
            "multiFactor",
            challenge.GetProperty("assurance").GetProperty("level").GetString()
        );
    }

    [Fact]
    public async Task APasskeyOnlyAccountVerifiesWithAPasskeyProof()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects, password: false);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollPasskeyAsync(caller, device);
        string path = "/projects/" + id + "/delete";

        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(path, new { })
        );
        Assert.Equal(["passkey"], Strings(challenge.GetProperty("methods")));
        host.State.Base.Clock.Advance();
        string ticket = await TicketAsync(
            caller,
            challenge,
            "Billing API",
            (StepUpHeader, await PasskeyProofAsync(caller, device))
        );
        using HttpResponseMessage done = await caller.SendAsync(
            path,
            new { },
            (TicketHeader, ticket)
        );
        Assert.Equal(HttpStatusCode.NoContent, done.StatusCode);
        Assert.Equal(1, projects.Effects);
    }

    [Fact]
    public async Task WithoutAFactorALevelAbovePrimaryAnswersMfaSetupRequired()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        // An SSO-only account: no password and no factor.
        await StartProjectsAsync(host, projects, password: false);
        ActionConfirmationFixture store = ActionStore(host);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        Assert.Equal(
            "Authentication.MfaSetupRequired",
            await EnvelopeAsync(
                await caller.SendAsync("/projects/" + id + "/delete", new { }),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal(0, await RowsAsync(store));

        // Primary is met through the state's reauthentication block.
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(
                "/projects/" + id + "/export",
                new { },
                (KeyHeader, OperationKey)
            )
        );
        Assert.Equal(["primary"], Strings(challenge.GetProperty("methods")));
        Assert.Equal(
            "primary",
            challenge.GetProperty("assurance").GetProperty("level").GetString()
        );
    }

    [Fact]
    public async Task AnUnknownResourceAnswersNotFoundBeforeAnyChallenge()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects);
        ActionConfirmationFixture store = ActionStore(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        using HttpResponseMessage response = await caller.SendAsync(
            "/projects/" + Guid.NewGuid() + "/rename",
            new { name = "New" }
        );
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.Equal("", await response.Content.ReadAsStringAsync());
        Assert.Equal(0, await RowsAsync(store));
    }

    [Fact]
    public async Task PhraseMismatchesLockAndTheCooldownSpansAReplacement()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        var signals = new RecordingSignalWriter();
        await StartProjectsAsync(host, projects, signals, options: options =>
            options.MaximumAttempts = 2
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string path = "/projects/" + id + "/export";

        JsonElement first = await ChallengeAsync(
            await caller.SendAsync(path, new { }, (KeyHeader, OperationKey))
        );
        JsonElement second = await ChallengeAsync(
            await caller.SendAsync(path, new { }, (KeyHeader, OperationKey))
        );
        // The custom phrase is case sensitive.
        using (
            HttpResponseMessage miss = await caller.SendAsync(
                Verify,
                new
                {
                    challengeId = first.GetProperty("challengeId").GetString(),
                    phrase = "export billing api",
                }
            )
        )
        {
            Assert.Equal(HttpStatusCode.BadRequest, miss.StatusCode);
            using var json = JsonDocument.Parse(
                await miss.Content.ReadAsStringAsync()
            );
            JsonElement error = json.RootElement.GetProperty("error");
            Assert.Equal(
                "Authentication.ActionPhraseMismatch",
                error.GetProperty("code").GetString()
            );
            Assert.Equal(1, error.GetProperty("attemptsLeft").GetInt32());
        }
        using (
            HttpResponseMessage locked = await caller.SendAsync(
                Verify,
                new
                {
                    challengeId = first.GetProperty("challengeId").GetString(),
                    phrase = "wrong",
                }
            )
        )
        {
            Assert.Equal(HttpStatusCode.TooManyRequests, locked.StatusCode);
            Assert.Equal("900", Header(locked, "Retry-After"));
        }
        Assert.Equal(
            [SecurityRules.ActionLocked],
            signals.Signals.Select(signal => signal.Rule)
        );

        // The open replacement is refused before its phrase is compared, and
        // no new challenge is issued while the cooldown runs.
        Assert.Equal(
            "Authentication.ActionConfirmationLimit",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    new
                    {
                        challengeId = second
                            .GetProperty("challengeId")
                            .GetString(),
                        phrase = "EXPORT Billing API",
                    }
                ),
                HttpStatusCode.TooManyRequests
            )
        );
        using HttpResponseMessage refused = await caller.SendAsync(
            path,
            new { },
            (KeyHeader, OperationKey)
        );
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal("no-store", refused.Headers.CacheControl?.ToString());
        Assert.NotNull(Header(refused, "Retry-After"));
        // The locked challenge itself is gone.
        Assert.Equal(
            "Authentication.ActionChallengeExpired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    new
                    {
                        challengeId = first
                            .GetProperty("challengeId")
                            .GetString(),
                        phrase = "EXPORT Billing API",
                    }
                ),
                HttpStatusCode.Conflict
            )
        );
    }

    [Fact]
    public async Task AnAcknowledgementWithAPhraseIsInvalidAndSpendsNothing()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects, options: options =>
            options.MaximumAttempts = 1
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(
                "/projects/" + id + "/rename",
                new { name = "New" }
            )
        );
        Assert.Equal(
            JsonValueKind.Null,
            challenge.GetProperty("phrase").ValueKind
        );
        Assert.Equal(
            JsonValueKind.Null,
            challenge.GetProperty("assurance").ValueKind
        );
        Assert.Equal(
            "Authentication.InvalidInput",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    new
                    {
                        challengeId = challenge
                            .GetProperty("challengeId")
                            .GetString(),
                        phrase = "Billing API",
                    }
                ),
                HttpStatusCode.BadRequest
            )
        );
        // With one attempt, a spent attempt would have locked it.
        await TicketAsync(caller, challenge, null);
    }

    // RFC 0001: an acknowledgement-only challenge is verified with a body
    // that omits phrase, not only with an explicit null.
    [Fact]
    public async Task AnAcknowledgementIsVerifiedWithABodyThatOmitsThePhrase()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(
                "/projects/" + id + "/rename",
                new { name = "New" }
            )
        );

        JsonElement verified = await ValueAsync(
            await caller.SendAsync(
                Verify,
                new
                {
                    challengeId = challenge
                        .GetProperty("challengeId")
                        .GetString(),
                }
            )
        );

        Assert.False(
            string.IsNullOrEmpty(verified.GetProperty("ticket").GetString())
        );
    }

    [Fact]
    public async Task ProofsAreJudgedAsTheAssuranceWrapperJudgesThem()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        string path = "/projects/" + id + "/delete";
        host.State.Base.Clock.Advance();
        string proof = await TotpStepUpAsync(caller, host, secret);

        // A proof sent to the action endpoint is never redeemed there.
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(path, new { }, (StepUpHeader, proof))
        );
        object body = new
        {
            challengeId = challenge.GetProperty("challengeId").GetString(),
            phrase = "Billing API",
        };
        // An empty challenge id, or a body over 2 KB, is invalid input.
        foreach (
            object invalid in new object[]
            {
                new { challengeId = "", phrase = "Billing API" },
                new
                {
                    challengeId = challenge
                        .GetProperty("challengeId")
                        .GetString(),
                    phrase = new string('a', 2100),
                },
            }
        )
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await EnvelopeAsync(
                    await caller.SendAsync(Verify, invalid),
                    HttpStatusCode.BadRequest
                )
            );
        }
        Assert.Equal(
            "Authentication.StepUpRequired",
            await EnvelopeAsync(
                await caller.SendAsync(Verify, body),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    body,
                    (StepUpHeader, "x." + new string('a', 43))
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(
            "Authentication.InvalidInput",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    body,
                    (StepUpHeader, proof),
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );
        string ticket = (
            await ValueAsync(
                await caller.SendAsync(Verify, body, (StepUpHeader, proof))
            )
        )
            .GetProperty("ticket")
            .GetString()!;
        Assert.Equal(66, ticket.Length);
        await using (
            ActionConfirmationContext context = ActionStore(host)
                .CreateDbContext()
        )
        {
            Assert.Equal(
                ["totp"],
                await context
                    .Set<ActionConfirmationRecord>()
                    .Where(row => row.Method != "")
                    .Select(row => row.Method)
                    .ToListAsync()
            );
        }
        // Verified once: the challenge is no longer open.
        Assert.Equal(
            "Authentication.ActionChallengeExpired",
            await EnvelopeAsync(
                await caller.SendAsync(Verify, body),
                HttpStatusCode.Conflict
            )
        );

        // An expired proof.
        JsonElement next = await ChallengeAsync(
            await caller.SendAsync(path, new { })
        );
        host.State.Base.Clock.Advance();
        string late = await TotpStepUpAsync(caller, host, secret);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    new
                    {
                        challengeId = next.GetProperty("challengeId")
                            .GetString(),
                        phrase = "Billing API",
                    },
                    (StepUpHeader, late)
                ),
                HttpStatusCode.BadRequest
            )
        );
    }

    [Fact]
    public async Task APrimaryActionTakesAPasswordProofOnAnOldSession()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects);
        Guid id = projects.Add("Billing API");
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);
        string path = "/projects/" + id + "/export";

        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(path, new { }, (KeyHeader, OperationKey))
        );
        Assert.Equal(
            "EXPORT Billing API",
            challenge.GetProperty("phrase").GetProperty("text").GetString()
        );
        Assert.True(
            challenge
                .GetProperty("phrase")
                .GetProperty("caseSensitive")
                .GetBoolean()
        );
        object body = new
        {
            challengeId = challenge.GetProperty("challengeId").GetString(),
            phrase = " EXPORT Billing API ",
        };
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync(Verify, body),
                HttpStatusCode.Unauthorized
            )
        );
        string ticket = (
            await ValueAsync(
                await caller.SendAsync(
                    Verify,
                    body,
                    (StepUpHeader, await PasswordProofAsync(caller))
                )
            )
        )
            .GetProperty("ticket")
            .GetString()!;
        using HttpResponseMessage done = await caller.SendAsync(
            path,
            new { },
            (KeyHeader, OperationKey),
            (TicketHeader, ticket)
        );
        Assert.Equal(HttpStatusCode.OK, done.StatusCode);
        Assert.Equal(1, projects.Effects);
    }

    // The old filter asked the authority before the fold on every action
    // request, so the refusing host answered the rename 403 AccessDenied
    // instead of a challenge.
    [Fact]
    public async Task OnlyAnActionThatAsksForAssuranceConsultsTheHostPolicy()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        var authority = new StepUpAuthority(host.State.Base.Authority);
        await StartProjectsAsync(host, projects, more: services =>
            services.AddSingleton<IStrongAuthenticationAuthority>(authority)
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await EnrollTotpAsync(caller, host);
        string export = "/projects/" + id + "/export";
        string rename = "/projects/" + id + "/rename";

        // A stricter host policy still folds into a Primary action.
        authority.Level = AuthenticationAssurance.MultiFactor;
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(export, new { }, (KeyHeader, OperationKey))
        );
        Assert.Equal(
            "multiFactor",
            challenge.GetProperty("assurance").GetProperty("level").GetString()
        );
        Assert.Equal(["totp"], Strings(challenge.GetProperty("methods")));

        // A host that refuses step-up denies the assured action only.
        authority.Refuse = true;
        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await caller.SendAsync(
                    export,
                    new { },
                    (KeyHeader, OperationKey)
                ),
                HttpStatusCode.Forbidden
            )
        );
        string ticket = await TicketAsync(
            caller,
            await ChallengeAsync(
                await caller.SendAsync(rename, new { name = "New" })
            ),
            null
        );
        using HttpResponseMessage done = await caller.SendAsync(
            rename,
            new { name = "New" },
            (TicketHeader, ticket)
        );
        Assert.Equal(HttpStatusCode.OK, done.StatusCode);
        Assert.Equal(1, projects.Effects);
    }

    // The host policy is asked again at use: a level or an age stricter than
    // at verification makes the ticket stale.
    [Fact]
    public async Task AHostPolicyStricterAtUseMakesTheTicketStale()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        var authority = new StepUpAuthority(host.State.Base.Authority);
        await StartProjectsAsync(host, projects, more: services =>
            services.AddSingleton<IStrongAuthenticationAuthority>(authority)
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await EnrollTotpAsync(caller, host);
        string export = "/projects/" + id + "/export";

        async Task<string> ReasonAsync(Action stricter, TimeSpan later)
        {
            authority.Level = null;
            authority.MaximumAge = null;
            string ticket = await TicketAsync(
                caller,
                await ChallengeAsync(
                    await caller.SendAsync(
                        export,
                        new { },
                        (KeyHeader, OperationKey)
                    )
                ),
                "EXPORT Billing API"
            );
            stricter();
            host.State.Base.Clock.Advance(later);
            return (
                await ChallengeAsync(
                    await caller.SendAsync(
                        export,
                        new { },
                        (KeyHeader, OperationKey),
                        (TicketHeader, ticket)
                    )
                )
            )
                .GetProperty("reason")
                .GetString()!;
        }

        Assert.Equal(
            "stale",
            await ReasonAsync(
                () => authority.Level = AuthenticationAssurance.MultiFactor,
                TimeSpan.Zero
            )
        );
        Assert.Equal(
            "stale",
            await ReasonAsync(
                () => authority.MaximumAge = TimeSpan.FromMinutes(1),
                TimeSpan.FromSeconds(90)
            )
        );
        Assert.Equal(0, projects.Effects);
    }

    [Fact]
    public async Task TheVerificationRouteRefusesImpersonation()
    {
        await using var host = new HttpFixture();
        await StartImpersonationAsync(
            host,
            new Authorizer(),
            more: services =>
            {
                services.AddTasselliActionConfirmation();
                AddActionStore(services);
            },
            map: app => app.UseTasselliActionConfirmation()
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );

        Assert.Equal(
            (HttpStatusCode.Conflict, ImpersonationActions.ActionConfirmation),
            await RefusalAsync(
                await caller.SendAsync(
                    Verify,
                    new { challengeId = new string('a', 22) }
                )
            )
        );
    }

    [Fact]
    public async Task OtherSchemesAndAnonymousCallersAreRefused()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(
            host,
            projects,
            more: services =>
                services
                    .AddAuthentication()
                    .AddScheme<AuthenticationSchemeOptions, OtherScheme>(
                        OtherScheme.Name,
                        _ => { }
                    ),
            map: app =>
                app.MapPost("/keyed/{id:guid}", (Guid id) => Results.Ok())
                    .RequireAuthorization(policy =>
                        policy
                            .AddAuthenticationSchemes(OtherScheme.Name)
                            .RequireAuthenticatedUser()
                    )
                    .RequireTasselliActionConfirmation(
                        "project.keyed",
                        action => Acknowledge(action, projects)
                    )
        );
        Guid id = projects.Add("Billing API");

        Assert.Equal(
            "Authentication.ActionConfirmationUnavailable",
            await EnvelopeAsync(
                await host.SendAsync(
                    "/keyed/" + id,
                    new { },
                    headers: [(OtherScheme.Header, "machine")]
                ),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal(
            "Authentication.Unauthorized",
            await EnvelopeAsync(
                await host.SendAsync(
                    "/projects/" + id + "/rename",
                    new { name = "New" }
                ),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(0, projects.Effects);
    }

    [Fact]
    public async Task RestrictedSessionsAreRefusedEvenWhereTheEndpointAdmitsThem()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        var facts = new IdentityFactsSource();
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            []
        )
        {
            Restriction = EnrollmentOnly,
        };
        await StartProjectsAsync(host, projects, facts: facts, map: app =>
            app.MapPost("/admitted/{id:guid}", (Guid id) => Results.Ok())
                .AllowRestrictedSession(SessionRestrictionKind.EnrollmentOnly)
                .RequireTasselliActionConfirmation("project.admitted", action =>
                    Acknowledge(action, projects)
                )
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        foreach (
            string path in new[]
            {
                "/admitted/" + id,
                "/projects/" + id + "/rename",
            }
        )
        {
            Assert.Equal(
                "Authentication.SessionRestricted",
                await EnvelopeAsync(
                    await caller.SendAsync(path, new { name = "New" }),
                    HttpStatusCode.Forbidden
                )
            );
        }
        using HttpResponseMessage verify = await caller.SendAsync(
            Verify,
            new { challengeId = new string('a', 22) }
        );
        Assert.Equal(HttpStatusCode.Forbidden, verify.StatusCode);
    }

    [Fact]
    public async Task AChangedBindingAnswersAFreshChallenge()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        var signals = new RecordingSignalWriter();
        await StartProjectsAsync(host, projects, signals);
        Guid id = projects.Add("Billing API", "acme");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string path = "/projects/" + id + "/rename";

        async Task<string> ReasonAsync(
            Action change,
            string sentPath,
            object sentBody,
            string? key = null,
            string? sentKey = null
        )
        {
            (string, string)[] keyed = key is null ? [] : [(KeyHeader, key)];
            string ticket = await TicketAsync(
                caller,
                await ChallengeAsync(
                    await caller.SendAsync(path, new { name = "New" }, keyed)
                ),
                null
            );
            change();
            (string, string)[] resumed =
            [
                (TicketHeader, ticket),
                .. sentKey is null ? [] : new[] { (KeyHeader, sentKey) },
            ];
            return (
                await ChallengeAsync(
                    await caller.SendAsync(sentPath, sentBody, resumed)
                )
            )
                .GetProperty("reason")
                .GetString()!;
        }

        // The state: the version, the name, the admitted tenant.
        Assert.Equal(
            "changed",
            await ReasonAsync(
                () => projects.Bump(id),
                path,
                new { name = "New" }
            )
        );
        Assert.Equal(
            "changed",
            await ReasonAsync(
                () =>
                    projects.Items[id] = projects.Items[id] with
                    {
                        Tenant = "other",
                    },
                path,
                new { name = "New" }
            )
        );
        // The request: the body, the query, the operation key.
        Assert.Equal(
            "changed",
            await ReasonAsync(() => { }, path, new { name = "Other" })
        );
        Assert.Equal(
            "changed",
            await ReasonAsync(() => { }, path + "?note=x", new { name = "New" })
        );
        Assert.Equal(
            "changed",
            await ReasonAsync(
                () => { },
                path,
                new { name = "New" },
                OperationKey,
                OtherKey
            )
        );
        // An expired ticket.
        Assert.Equal(
            "expired",
            await ReasonAsync(
                () => host.State.Base.Clock.Advance(TimeSpan.FromMinutes(3)),
                path,
                new { name = "New" }
            )
        );
        // A renamed resource under a phrase drawn from its name, with the
        // same version.
        await caller.RefreshAsync();
        string export = "/projects/" + id + "/export";
        string ticket = await TicketAsync(
            caller,
            await ChallengeAsync(
                await caller.SendAsync(
                    export,
                    new { },
                    (KeyHeader, OperationKey)
                )
            ),
            "EXPORT Billing API"
        );
        projects.Items[id] = projects.Items[id] with { Name = "Billing" };
        Assert.Equal(
            "changed",
            (
                await ChallengeAsync(
                    await caller.SendAsync(
                        export,
                        new { },
                        (KeyHeader, OperationKey),
                        (TicketHeader, ticket)
                    )
                )
            )
                .GetProperty("reason")
                .GetString()
        );
        // None of it is suspicious, and no handler was entered.
        Assert.Empty(signals.Signals);
        Assert.DoesNotContain(true, projects.InTransaction);
        Assert.Equal(0, projects.Effects);
    }

    [Fact]
    public async Task AnotherSessionCannotUseTheTicket()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        var signals = new RecordingSignalWriter();
        await StartProjectsAsync(host, projects, signals);
        ActionConfirmationFixture store = ActionStore(host);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        Caller other = await Caller.LoginAsync(host, SessionProfile.Native);
        string path = "/projects/" + id + "/rename";
        string ticket = await TicketAsync(
            caller,
            await ChallengeAsync(
                await caller.SendAsync(path, new { name = "New" })
            ),
            null
        );

        Assert.Equal(
            "expired",
            (
                await ChallengeAsync(
                    await other.SendAsync(
                        path,
                        new { name = "New" },
                        (TicketHeader, ticket)
                    )
                )
            )
                .GetProperty("reason")
                .GetString()
        );
        Assert.Equal(
            [SecurityRules.ActionTicketForeign],
            signals.Signals.Select(signal => signal.Rule)
        );
        Assert.Equal(
            1,
            await store.EventsAsync("Authentication.ActionTicketRejected")
        );
        // A wrong secret on a known selector.
        await ChallengeAsync(
            await caller.SendAsync(
                path,
                new { name = "New" },
                (TicketHeader, ticket[..23] + new string('A', 43))
            )
        );
        Assert.Equal(
            SecurityRules.ActionTicketSecret,
            signals.Signals.Last().Rule
        );

        // The owner still uses it.
        using HttpResponseMessage done = await caller.SendAsync(
            path,
            new { name = "New" },
            (TicketHeader, ticket)
        );
        Assert.Equal(HttpStatusCode.OK, done.StatusCode);
        Assert.Equal("New", projects.Items[id].Name);
    }

    // The same refused ticket again: one signal for each rule and one row for
    // each ticket in an hour, whatever the number of requests.
    [Fact]
    public async Task ARefusedTicketSentAgainIsReportedOnceAnHour()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        var signals = new RecordingSignalWriter { Full = true };
        await StartProjectsAsync(host, projects, signals);
        ActionConfirmationFixture store = ActionStore(host);
        Guid id = projects.Add("Billing API");
        string path = "/projects/" + id + "/rename";
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string[] tickets =
        [
            (await store.VerifiedAsync(store.Ask() with { Subject = Target }))
                .Item2
                .Value,
            (await store.VerifiedAsync(store.Ask() with { Subject = Target }))
                .Item2
                .Value,
        ];
        // A queue that is full takes the signal later.
        await SendAsync(tickets[0]);
        Assert.Empty(signals.Signals);
        signals.Full = false;

        for (int attempt = 0; attempt < 3; attempt++)
        {
            await SendAsync(tickets[0]);
            await SendAsync(tickets[1]);
            await SendAsync(tickets[0][..23] + new string('A', 43));
        }

        Assert.Equal(
            [
                SecurityRules.ActionTicketForeign,
                SecurityRules.ActionTicketSecret,
            ],
            signals.Signals.Select(signal => signal.Rule)
        );
        Assert.Equal(
            2,
            await store.EventsAsync("Authentication.ActionTicketRejected")
        );

        async Task SendAsync(string ticket)
        {
            using HttpResponseMessage refused = await caller.SendAsync(
                path,
                new { name = "New" },
                (TicketHeader, ticket)
            );
            Assert.False(refused.IsSuccessStatusCode);
        }
    }

    [Fact]
    public async Task AnotherSubjectsTicketIsRejected()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        var signals = new RecordingSignalWriter();
        await StartProjectsAsync(host, projects, signals);
        ActionConfirmationFixture store = ActionStore(host);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        (_, ActionTicket foreign) = await store.VerifiedAsync(
            store.Ask() with
            {
                Subject = Target,
            }
        );

        Assert.Equal(
            "expired",
            (
                await ChallengeAsync(
                    await caller.SendAsync(
                        "/projects/" + id + "/rename",
                        new { name = "New" },
                        (TicketHeader, foreign.Value)
                    )
                )
            )
                .GetProperty("reason")
                .GetString()
        );
        Assert.Equal(
            [SecurityRules.ActionTicketForeign],
            signals.Signals.Select(signal => signal.Rule)
        );
        Assert.Equal(
            1,
            await store.EventsAsync("Authentication.ActionTicketRejected")
        );
        Assert.Equal(0, projects.Effects);
    }

    [Fact]
    public async Task AContextSwitchAnswersAFreshChallenge()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        var signals = new RecordingSignalWriter();
        await StartProjectsAsync(host, projects, signals, map: app =>
            app.MapPost(
                    "/fixture/select-context",
                    async (
                        HttpContext http,
                        InteractiveSessionService sessions,
                        SessionHttpTransport transport
                    ) =>
                    {
                        SessionClient client = transport.ReadCurrent(http);
                        await sessions.SelectContextAsync(
                            transport.AccessToken(http, client),
                            client,
                            "team-7"
                        );
                        return Results.Ok();
                    }
                )
                .RequireAuthorization()
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string path = "/projects/" + id + "/rename";
        string ticket = await TicketAsync(
            caller,
            await ChallengeAsync(
                await caller.SendAsync(path, new { name = "New" })
            ),
            null
        );
        using (
            HttpResponseMessage selected = await caller.SendAsync(
                "/fixture/select-context",
                new { }
            )
        )
        {
            Assert.Equal(HttpStatusCode.OK, selected.StatusCode);
        }

        Assert.Equal(
            "changed",
            (
                await ChallengeAsync(
                    await caller.SendAsync(
                        path,
                        new { name = "New" },
                        (TicketHeader, ticket)
                    )
                )
            )
                .GetProperty("reason")
                .GetString()
        );
        Assert.Empty(signals.Signals);
        Assert.Equal(0, projects.Effects);
    }

    [Fact]
    public async Task BrowserWritesNeedTheSessionCsrf()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects);
        Guid id = projects.Add("Billing API");
        var browser = new Browser(host);
        await browser.BeginAsync();
        await browser.JsonAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = await browser.PrimaryProofAsync(),
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );
        string path = "/projects/" + id + "/rename";

        foreach (
            (string target, object body) in new (string, object)[]
            {
                (path, new { name = "New" }),
                (Verify, new { challengeId = new string('a', 22) }),
            }
        )
        {
            Assert.Equal(
                "Authentication.InvalidSession",
                await EnvelopeAsync(
                    await browser.SendAsync(target, body, csrf: false),
                    HttpStatusCode.Unauthorized
                )
            );
        }
        await ChallengeAsync(
            await browser.SendAsync(path, new { name = "New" })
        );
    }

    [Fact]
    public async Task AnElevationWindowMeetsOnlyAnActionThatAllowsIt()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(
            host,
            projects,
            identity: options =>
                options.ElevationLifetime = TimeSpan.FromMinutes(5),
            map: app =>
                app.MapPost(
                        "/elevated/{id:guid}",
                        async (Guid id, HttpContext http) =>
                        {
                            await http.ConsumeTasselliActionTicketAsync();
                            projects.Effect();
                            return Results.Ok();
                        }
                    )
                    .RequireTasselliActionConfirmation(
                        "project.elevated",
                        action =>
                        {
                            Acknowledge(action, projects);
                            action.Assurance = new(
                                AuthenticationAssurance.MultiFactor,
                                TimeSpan.FromMinutes(5)
                            );
                            action.AllowElevation = true;
                        }
                    )
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();
        await ElevateAsync(caller, await TotpStepUpAsync(caller, host, secret));
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));

        // The Primary session meets MultiFactor only through its window.
        string ticket = await TicketAsync(
            caller,
            await ChallengeAsync(
                await caller.SendAsync("/elevated/" + id, new { })
            ),
            null
        );
        using (
            HttpResponseMessage done = await caller.SendAsync(
                "/elevated/" + id,
                new { },
                (TicketHeader, ticket)
            )
        )
        {
            Assert.Equal(HttpStatusCode.OK, done.StatusCode);
        }
        Assert.Equal(1, projects.Effects);

        // Without AllowElevation the same session needs a proof.
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync("/projects/" + id + "/delete", new { })
        );
        Assert.Equal(
            "Authentication.StepUpRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    new
                    {
                        challengeId = challenge
                            .GetProperty("challengeId")
                            .GetString(),
                        phrase = "Billing API",
                    }
                ),
                HttpStatusCode.Unauthorized
            )
        );
    }

    [Fact]
    public async Task AnElevatedTicketAgesFromTheStepUpThatOpenedTheWindow()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        // The host asks no more than Primary, so the Primary action is met
        // by the sign-in's level and only its age falls short.
        var authority = new StepUpAuthority(host.State.Base.Authority)
        {
            Level = AuthenticationAssurance.Primary,
        };
        await StartProjectsAsync(
            host,
            projects,
            more: services =>
                services.AddSingleton<IStrongAuthenticationAuthority>(
                    authority
                ),
            identity: options =>
                options.ElevationLifetime = TimeSpan.FromMinutes(5),
            map: app =>
            {
                foreach (
                    (string name, AuthenticationAssurance level) in new[]
                    {
                        ("elevated", AuthenticationAssurance.MultiFactor),
                        ("elevated-primary", AuthenticationAssurance.Primary),
                    }
                )
                {
                    app.MapPost(
                            "/" + name + "/{id:guid}",
                            async (Guid id, HttpContext http) =>
                            {
                                await http.ConsumeTasselliActionTicketAsync();
                                projects.Effect();
                                return Results.Ok();
                            }
                        )
                        .RequireTasselliActionConfirmation(
                            "project." + name,
                            action =>
                            {
                                Acknowledge(action, projects);
                                action.Assurance = new(
                                    level,
                                    TimeSpan.FromMinutes(5)
                                );
                                action.AllowElevation = true;
                            }
                        );
                }
            }
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));
        await ElevateAsync(caller, await TotpStepUpAsync(caller, host, secret));
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(4));
        // A refresh keeps the authentication instant and the window.
        await caller.RefreshAsync();

        // The sign-in is six minutes old and the step-up four: the ticket
        // records the step-up, both where the session's level falls short
        // and where only its age does.
        foreach (string name in new[] { "elevated", "elevated-primary" })
        {
            string usable = await TicketAsync(
                caller,
                await ChallengeAsync(
                    await caller.SendAsync("/" + name + "/" + id, new { })
                ),
                null
            );
            using HttpResponseMessage done = await caller.SendAsync(
                "/" + name + "/" + id,
                new { },
                (TicketHeader, usable)
            );
            Assert.Equal(HttpStatusCode.OK, done.StatusCode);
        }
        projects.InTransaction.Clear();

        // The window still meets five minutes at verification; 90 seconds
        // later the step-up is five and a half minutes old, though the
        // verification is not.
        string ticket = await TicketAsync(
            caller,
            await ChallengeAsync(
                await caller.SendAsync("/elevated/" + id, new { })
            ),
            null
        );
        host.State.Base.Clock.Advance(TimeSpan.FromSeconds(90));
        Assert.Equal(
            "stale",
            (
                await ChallengeAsync(
                    await caller.SendAsync(
                        "/elevated/" + id,
                        new { },
                        (TicketHeader, ticket)
                    )
                )
            )
                .GetProperty("reason")
                .GetString()
        );
        Assert.DoesNotContain(true, projects.InTransaction);
        Assert.Equal(2, projects.Effects);
    }

    [Fact]
    public async Task AnAuthenticationOlderThanTheAgeAtUseIsStale()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(4));
        // A refresh keeps the authentication instant.
        await caller.RefreshAsync();
        string path = "/projects/" + id + "/export";

        // The session's own authentication meets five minutes at verification.
        string ticket = await TicketAsync(
            caller,
            await ChallengeAsync(
                await caller.SendAsync(path, new { }, (KeyHeader, OperationKey))
            ),
            "EXPORT Billing API"
        );
        host.State.Base.Clock.Advance(TimeSpan.FromSeconds(90));
        Assert.Equal(
            "stale",
            (
                await ChallengeAsync(
                    await caller.SendAsync(
                        path,
                        new { },
                        (KeyHeader, OperationKey),
                        (TicketHeader, ticket)
                    )
                )
            )
                .GetProperty("reason")
                .GetString()
        );
        Assert.DoesNotContain(true, projects.InTransaction);
        Assert.Equal(0, projects.Effects);
    }

    [Fact]
    public async Task TheConsumeSharesTheHandlersTransaction()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string path = "/projects/" + id + "/archive";
        string ticket = await TicketAsync(
            caller,
            await ChallengeAsync(await caller.SendAsync(path, new { })),
            null
        );

        // A rollback after the consume leaves the ticket usable.
        projects.FailAfterConsume = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            caller.SendAsync(path, new { }, (TicketHeader, ticket))
        );
        projects.FailAfterConsume = false;

        // A permission lost before the consume: no effect, a fresh challenge.
        projects.DenyInTransaction = true;
        Assert.Equal(
            "changed",
            (
                await ChallengeAsync(
                    await caller.SendAsync(
                        path,
                        new { },
                        (TicketHeader, ticket)
                    )
                )
            )
                .GetProperty("reason")
                .GetString()
        );
        projects.DenyInTransaction = false;
        Assert.Equal(0, projects.Effects);

        using HttpResponseMessage done = await caller.SendAsync(
            path,
            new { },
            (TicketHeader, ticket)
        );
        Assert.Equal(HttpStatusCode.NoContent, done.StatusCode);
        Assert.Equal(1, projects.Effects);
    }

    [Fact]
    public async Task ARefusedConsumeIsAnsweredEvenWhenTheHandlerCatchesIt()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string path = "/projects/" + id + "/swallow";
        string ticket = await TicketAsync(
            caller,
            await ChallengeAsync(await caller.SendAsync(path, new { })),
            null
        );
        projects.DenyInTransaction = true;

        Assert.Equal(
            "changed",
            (
                await ChallengeAsync(
                    await caller.SendAsync(
                        path,
                        new { },
                        (TicketHeader, ticket)
                    )
                )
            )
                .GetProperty("reason")
                .GetString()
        );
        Assert.Equal(0, projects.Effects);
    }

    [Fact]
    public async Task AnUnavailableStoreAnswers503AndTheConsumeRollsBack()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        var failing = new StoreFailures();
        await StartProjectsAsync(host, projects, more: services =>
        {
            services.RemoveAll<IActionConfirmationStore>();
            services.AddScoped<IActionConfirmationStore>(
                provider => new FailingStore(
                    provider.GetRequiredService<
                        EfActionConfirmationStore<ActionConfirmationContext>
                    >(),
                    failing
                )
            );
        });
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string path = "/projects/" + id + "/archive";

        failing.Issue = true;
        await UnavailableAsync(await caller.SendAsync(path, new { }));
        failing.Issue = false;
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(path, new { })
        );

        failing.Verify = true;
        await UnavailableAsync(
            await caller.SendAsync(
                Verify,
                new
                {
                    challengeId = challenge
                        .GetProperty("challengeId")
                        .GetString(),
                    phrase = (string?)null,
                }
            )
        );
        failing.Verify = false;
        string ticket = await TicketAsync(caller, challenge, null);

        failing.Find = true;
        await UnavailableAsync(
            await caller.SendAsync(path, new { }, (TicketHeader, ticket))
        );
        failing.Find = false;

        // The store spends the ticket in the handler's transaction, then
        // fails: the transaction rolls back and the ticket stays usable.
        failing.Consume = true;
        await UnavailableAsync(
            await caller.SendAsync(path, new { }, (TicketHeader, ticket))
        );
        failing.Consume = false;
        Assert.Equal(0, projects.Effects);

        using HttpResponseMessage done = await caller.SendAsync(
            path,
            new { },
            (TicketHeader, ticket)
        );
        Assert.Equal(HttpStatusCode.NoContent, done.StatusCode);
        Assert.Equal(1, projects.Effects);
    }

    [Fact]
    public async Task AHandlerThatForgetsTheConsumeIsReported()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        var signals = new RecordingSignalWriter();
        await StartProjectsAsync(host, projects, signals);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        foreach (
            (string path, HttpStatusCode status) in new[]
            {
                ("/projects/" + id + "/decline", HttpStatusCode.BadRequest),
                ("/projects/" + id + "/forget", HttpStatusCode.OK),
            }
        )
        {
            string ticket = await TicketAsync(
                caller,
                await ChallengeAsync(await caller.SendAsync(path, new { })),
                null
            );
            using HttpResponseMessage response = await caller.SendAsync(
                path,
                new { },
                (TicketHeader, ticket)
            );
            Assert.Equal(status, response.StatusCode);
        }
        // Only the handler that claimed success without a consume.
        Assert.Equal(
            [SecurityRules.ActionUnconsumed],
            signals.Signals.Select(signal => signal.Rule)
        );
        Assert.Equal("project.forget", signals.Signals.Single().Detail);
    }

    [Fact]
    public async Task InDevelopmentAForgottenConsumeThrows()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects, more: services =>
            services.AddSingleton<IHostEnvironment>(
                new HostingEnvironment
                {
                    EnvironmentName = Environments.Development,
                    ApplicationName = "tests",
                    ContentRootPath = AppContext.BaseDirectory,
                    ContentRootFileProvider = new NullFileProvider(),
                }
            )
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string path = "/projects/" + id + "/forget";
        string ticket = await TicketAsync(
            caller,
            await ChallengeAsync(await caller.SendAsync(path, new { })),
            null
        );

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                caller.SendAsync(path, new { }, (TicketHeader, ticket))
            );
        Assert.Contains("ConsumeTasselliActionTicketAsync", error.Message);
    }

    [Fact]
    public async Task ASecondConsumeInTheSameRequestThrows()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects, map: app =>
            app.MapPost("/twice/{id:guid}", async (Guid id, HttpContext http) =>
                {
                    await http.ConsumeTasselliActionTicketAsync();
                    await http.ConsumeTasselliActionTicketAsync();
                    return Results.Ok();
                })
                .RequireTasselliActionConfirmation("project.twice", action =>
                    Acknowledge(action, projects)
                )
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string path = "/twice/" + id;
        string ticket = await TicketAsync(
            caller,
            await ChallengeAsync(await caller.SendAsync(path, new { })),
            null
        );

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                caller.SendAsync(path, new { }, (TicketHeader, ticket))
            );
        Assert.Contains("once per request", error.Message);
    }

    [Fact]
    public async Task GroupFiltersRunInsideTheActionAndSeeTheFoldedRequirement()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        var seen = new List<AssuranceRequirement?>();
        await StartProjectsAsync(host, projects, map: app =>
        {
            RouteGroupBuilder reveal = app.MapGroup("/reveal")
                .RequireTasselliAssurance(
                    AuthenticationAssurance.Primary,
                    TimeSpan.FromMinutes(3)
                )
                .AddEndpointFilter(
                    async (context, next) =>
                    {
                        seen.Add(
                            context
                                .HttpContext.Features.Get<IAssuranceVerifiedFeature>()
                                ?.Requirement
                        );
                        return await next(context);
                    }
                );
            reveal
                .MapPost("/{id:guid}", async (Guid id, HttpContext http) =>
                {
                    await http.ConsumeTasselliActionTicketAsync();
                    return Results.Ok();
                })
                .RequireTasselliActionConfirmation("project.reveal", action =>
                {
                    Acknowledge(action, projects);
                    action.Assurance = new(
                        AuthenticationAssurance.Primary,
                        TimeSpan.FromMinutes(5)
                    );
                });
        });
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync("/reveal/" + id, new { })
        );
        Assert.Equal(
            180,
            challenge
                .GetProperty("assurance")
                .GetProperty("maximumAgeSeconds")
                .GetInt32()
        );
        Assert.Empty(seen);
        string ticket = await TicketAsync(caller, challenge, null);
        using HttpResponseMessage done = await caller.SendAsync(
            "/reveal/" + id,
            new { },
            (TicketHeader, ticket)
        );
        Assert.Equal(HttpStatusCode.OK, done.StatusCode);
        Assert.Equal(
            [
                new AssuranceRequirement(
                    AuthenticationAssurance.Primary,
                    TimeSpan.FromMinutes(3)
                ),
            ],
            seen
        );
    }

    [Fact]
    public async Task TheExpectedHeaderIsRefusedWhereNothingConfirmsIt()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        var signals = new RecordingSignalWriter();
        int plain = 0;
        await StartProjectsAsync(host, projects, signals, map: app =>
            app.MapPost("/plain-write", () =>
                {
                    plain++;
                    return Results.Ok();
                })
                .RequireAuthorization()
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        using (
            HttpResponseMessage refused = await caller.SendAsync(
                "/plain-write",
                new { },
                (ExpectedHeader, "1")
            )
        )
        {
            Assert.Equal("no-store", refused.Headers.CacheControl?.ToString());
            Assert.Equal(
                "Authentication.ActionConfirmationNotConfigured",
                await EnvelopeAsync(refused, HttpStatusCode.BadRequest)
            );
        }
        Assert.Equal(0, plain);
        Assert.Equal(
            [SecurityRules.ActionNotConfigured],
            signals.Signals.Select(signal => signal.Rule)
        );
        Assert.Equal("/plain-write", signals.Signals.Single().Detail);

        // No endpoint, as for every request when the middleware runs before
        // UseRouting: refused too, without a signal.
        Assert.Equal(
            "Authentication.ActionConfirmationNotConfigured",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/no-such-write",
                    new { },
                    (ExpectedHeader, "1")
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Single(signals.Signals);

        // Ignored where an action is declared.
        await ChallengeAsync(
            await caller.SendAsync(
                "/projects/" + id + "/rename",
                new { name = "New" },
                (ExpectedHeader, "1")
            )
        );
        using HttpResponseMessage allowed = await caller.SendAsync(
            "/plain-write",
            new { }
        );
        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
        Assert.Equal(1, plain);
    }

    // Anyone can send the header to a public endpoint, so the signal is
    // raised once per client network and hour; every request is refused.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ARefusedHeaderSignalsOncePerNetworkAndHour(bool detection)
    {
        await using var host = new HttpFixture();
        var signals = new RecordingSignalWriter();
        await StartActionAsync(
            host,
            app =>
            {
                app.Use(
                    (http, next) =>
                    {
                        http.Connection.RemoteIpAddress = IPAddress.Parse(
                            http.Request.Headers["X-Test-Ip"].ToString()
                        );
                        return next(http);
                    }
                );
                app.UseTasselliActionConfirmation();
                app.MapPost("/public-write", () => Results.Ok())
                    .AllowAnonymous();
                app.MapPost("/other-write", () => Results.Ok())
                    .AllowAnonymous();
            },
            more: services =>
            {
                if (detection)
                {
                    services.AddSingleton<ISecuritySignalWriter>(signals);
                }
            }
        );
        using HttpClient client = host.App.GetTestClient();
        async Task SendAsync(string address, string path = "/public-write")
        {
            using HttpRequestMessage request = new(HttpMethod.Post, path);
            request.Headers.Add(ExpectedHeader, "1");
            request.Headers.Add("X-Test-Ip", address);
            Assert.Equal(
                "Authentication.ActionConfirmationNotConfigured",
                await EnvelopeAsync(
                    await client.SendAsync(request),
                    HttpStatusCode.BadRequest
                )
            );
        }

        for (int index = 0; index < 20; index++)
        {
            await SendAsync("198.51.100.7");
        }
        await SendAsync("198.51.100.7", "/other-write");
        if (!detection)
        {
            Assert.Empty(signals.Signals);
            return;
        }
        SecuritySignal first = Assert.Single(signals.Signals);
        Assert.Equal(SecurityRules.ActionNotConfigured, first.Rule);
        Assert.Equal(SecuritySeverity.Medium, first.Severity);
        Assert.Equal("ip:198.51.100.7", first.SourcePartition);
        Assert.Equal("/public-write", first.Detail);

        // One IPv6 /64 is one network.
        await SendAsync("2001:db8:0:1::1");
        await SendAsync("2001:db8:0:1::2");
        Assert.Equal(
            ["ip:198.51.100.7", "ip:2001:db8:0:1::/64"],
            signals.Signals.Select(signal => signal.SourcePartition)
        );

        host.State.Base.Clock.Advance(TimeSpan.FromHours(1));
        await SendAsync("198.51.100.7");
        await SendAsync("198.51.100.7");
        Assert.Equal(3, signals.Signals.Count);

        // A signal the full queue refused is raised by the next request.
        signals.Full = true;
        await SendAsync("203.0.113.9");
        signals.Full = false;
        await SendAsync("203.0.113.9");
        await SendAsync("203.0.113.9");
        Assert.Equal(1, signals.Dropped);
        Assert.Equal(4, signals.Signals.Count);
    }

    [Fact]
    public async Task TheCapabilityNeedsTheMiddleware()
    {
        await using var host = new HttpFixture();
        await StartProjectsAsync(host, new Projects());
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        JsonElement state = await ValueAsync(
            await caller.SendAsync(Identity + "/state")
        );
        Assert.True(
            state
                .GetProperty("features")
                .GetProperty("actionConfirmation")
                .GetBoolean()
        );

        await using var without = new HttpFixture();
        var unguarded = new Projects();
        await StartProjectsAsync(without, unguarded, pipeline: false);
        Caller other = await Caller.LoginAsync(without, SessionProfile.Native);
        // No challenge that could never be verified.
        await UnavailableAsync(
            await other.SendAsync(
                "/projects/" + unguarded.Add("Billing API") + "/archive",
                new { }
            )
        );
        Assert.Equal(0, await RowsAsync(ActionStore(without)));
        Assert.Equal(0, unguarded.Effects);
        Assert.False(
            (
                await ValueAsync(await other.SendAsync(Identity + "/state"))
            ).TryGetProperty("features", out _)
        );
        using HttpResponseMessage verify = await other.SendAsync(
            Verify,
            new { challengeId = new string('a', 22) }
        );
        Assert.Equal(HttpStatusCode.ServiceUnavailable, verify.StatusCode);
        Assert.Equal("no-store", verify.Headers.CacheControl?.ToString());

        // Without the registration there is neither the route nor the member.
        await using var none = new HttpFixture();
        await StartIdentityAsync(none, Admitted(none));
        Caller plain = await Caller.LoginAsync(none, SessionProfile.Native);
        Assert.False(
            (
                await ValueAsync(await plain.SendAsync(Identity + "/state"))
            ).TryGetProperty("features", out _)
        );
        using HttpResponseMessage unmapped = await plain.SendAsync(
            Verify,
            new { challengeId = new string('a', 22) }
        );
        Assert.Equal(HttpStatusCode.NotFound, unmapped.StatusCode);
    }

    [Fact]
    public async Task TheIdentityCorsPolicyAllowsTheTicketAndKeyHeaders()
    {
        await using var host = new HttpFixture();
        await StartProjectsAsync(host, new Projects());

        using HttpResponseMessage preflight = await PreflightAsync(
            host,
            "https://example.test",
            TicketHeader + "," + KeyHeader
        );
        string allowed = Header(preflight, "Access-Control-Allow-Headers")!;
        Assert.Contains(
            TicketHeader,
            allowed,
            StringComparison.OrdinalIgnoreCase
        );
        Assert.Contains(KeyHeader, allowed, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task InvalidRequestsAndProductRecordsAreRefused()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(
            host,
            projects,
            options: options =>
            {
                options.MaximumBatchSize = 1;
                options.MaximumPayloadBytes = 1024;
            },
            map: app =>
            {
                app.MapPost("/large", () => Results.Ok())
                    .RequireTasselliActionConfirmation(
                        "project.large",
                        action =>
                        {
                            action.Describe = _ =>
                                new(
                                    [new("project", "a")],
                                    ActionPayload
                                        .Create()
                                        .Add("blob", new string('a', 1024))
                                );
                            action.Resolve = (_, _, _) =>
                                ValueTask.FromResult<ActionState?>(null);
                        }
                    );
                app.MapPost("/batch", () => Results.Ok())
                    .RequireTasselliActionConfirmation(
                        "project.batch",
                        action =>
                        {
                            action.Describe = _ =>
                                new(
                                    [new("project", "a"), new("project", "b")],
                                    ActionPayload.Create()
                                );
                            action.Resolve = (_, _, _) =>
                                ValueTask.FromResult<ActionState?>(null);
                        }
                    );
                app.MapPost("/unphrased", () => Results.Ok())
                    .RequireTasselliActionConfirmation(
                        "project.unphrased",
                        action =>
                        {
                            action.Phrase = ActionPhrase.Custom;
                            action.Describe = _ =>
                                new(
                                    [new("project", "a")],
                                    ActionPayload.Create()
                                );
                            action.Resolve = (_, _, _) =>
                                ValueTask.FromResult<ActionState?>(
                                    new ActionState([new("1", "a")])
                                );
                        }
                    );
                app.MapPost("/miscounted", () => Results.Ok())
                    .RequireTasselliActionConfirmation(
                        "project.miscounted",
                        action =>
                        {
                            action.Describe = _ =>
                                new(
                                    [new("project", "a")],
                                    ActionPayload.Create()
                                );
                            action.Resolve = (_, _, _) =>
                                ValueTask.FromResult<ActionState?>(
                                    new ActionState([])
                                );
                        }
                    );
            }
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string export = "/projects/" + id + "/export";

        foreach (
            (string Name, string Value)[] headers in new[]
            {
                // The export requires an operation key.
                Array.Empty<(string, string)>(),
                [(KeyHeader, "short")],
                [(KeyHeader, OperationKey + "!")],
                [(KeyHeader, OperationKey), (KeyHeader, OtherKey)],
                [
                    (KeyHeader, OperationKey),
                    (TicketHeader, "a"),
                    (TicketHeader, "b"),
                ],
            }
        )
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await EnvelopeAsync(
                    await caller.SendAsync(export, new { }, headers),
                    HttpStatusCode.BadRequest
                )
            );
        }
        foreach (string path in new[] { "/batch", "/large" })
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await EnvelopeAsync(
                    await caller.SendAsync(path, new { }),
                    HttpStatusCode.BadRequest
                )
            );
        }
        // Resolve answers the wrong number of targets, or no custom phrase.
        foreach (string path in new[] { "/miscounted", "/unphrased" })
        {
            using HttpResponseMessage invalid = await caller.SendAsync(
                path,
                new { }
            );
            Assert.Equal(
                HttpStatusCode.InternalServerError,
                invalid.StatusCode
            );
        }
    }

    [Fact]
    public async Task ConfirmationsAreCountedOnTheAuthenticationMeter()
    {
        var seen = new ConcurrentQueue<(string, string)>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meters) =>
        {
            if (
                instrument.Meter.Name == "Tasselli.Authentication"
                && instrument.Name.StartsWith(
                    "tasselli.action.",
                    StringComparison.Ordinal
                )
            )
            {
                meters.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (instrument, _, tags, _) =>
            {
                Dictionary<string, string?> values = [];
                foreach (KeyValuePair<string, object?> tag in tags)
                {
                    values[tag.Key] = tag.Value?.ToString();
                }
                if (values.GetValueOrDefault("action") == "project.metered")
                {
                    seen.Enqueue(
                        (
                            instrument.Name,
                            values.GetValueOrDefault("reason")
                                ?? values.GetValueOrDefault("outcome")
                                ?? values.GetValueOrDefault("status")
                                ?? ""
                        )
                    );
                }
            }
        );
        listener.Start();
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects, map: app =>
            app.MapPost(
                    "/metered/{id:guid}",
                    async (Guid id, HttpContext http) =>
                    {
                        await http.ConsumeTasselliActionTicketAsync();
                        return Results.Ok();
                    }
                )
                .RequireTasselliActionConfirmation("project.metered", action =>
                    Acknowledge(action, projects)
                )
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string ticket = await TicketAsync(
            caller,
            await ChallengeAsync(
                await caller.SendAsync("/metered/" + id, new { })
            ),
            null
        );
        using HttpResponseMessage done = await caller.SendAsync(
            "/metered/" + id,
            new { },
            (TicketHeader, ticket)
        );
        Assert.Equal(HttpStatusCode.OK, done.StatusCode);

        Assert.Equal(
            [
                ("tasselli.action.challenges", "required"),
                ("tasselli.action.verifications", "verified"),
                ("tasselli.action.consumptions", "consumed"),
            ],
            seen
        );
    }

    [Fact]
    public async Task TheSweepPurgesWithTheLifetimesOfTheOptions()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects, options: options =>
            options.ChallengeLifetime = TimeSpan.FromMinutes(2)
        );
        ActionConfirmationFixture store = ActionStore(host);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(
                "/projects/" + id + "/rename",
                new { name = "New" }
            )
        );
        // The store issued with the lifetime set on the action options.
        Assert.Equal(
            host.State.Base.Clock.GetUtcNow() + TimeSpan.FromMinutes(2),
            challenge.GetProperty("expiresAt").GetDateTimeOffset()
        );

        object sweep = host
            .App.Services.GetServices<IHostedService>()
            .Single(service =>
                service.GetType().Name == "ActionConfirmationSweep"
            );
        Task<int> PurgeAsync() =>
            (Task<int>)
                sweep
                    .GetType()
                    .GetMethod(
                        "PurgeOnceAsync",
                        BindingFlags.NonPublic | BindingFlags.Instance
                    )!
                    .Invoke(sweep, [CancellationToken.None])!;

        Assert.Equal(0, await PurgeAsync());
        Assert.Equal(1, await RowsAsync(store));
        host.State.Base.Clock.Advance(TimeSpan.FromDays(2));
        Assert.Equal(1, await PurgeAsync());
        Assert.Equal(0, await RowsAsync(store));
    }

    [Fact]
    public async Task AStoreConfigureThatDisagreesFailsAtStart()
    {
        await using var host = new HttpFixture();
        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                StartProjectsAsync(host, new Projects(), more: services =>
                    services.Configure<ActionConfirmationStoreOptions>(
                        options => options.MaximumAttempts = 3
                    )
                )
            );
        Assert.Contains(
            "Set the action confirmation lifetimes and limits in AddTasselliActionConfirmation; the store's own configure sets different values.",
            error.Failures
        );

        // The same values in both places start, and so does a value only
        // the action options set.
        await using var same = new HttpFixture();
        await StartProjectsAsync(
            same,
            new Projects(),
            options: options =>
            {
                options.MaximumAttempts = 3;
                options.Cooldown = TimeSpan.FromMinutes(30);
            },
            more: services =>
                services.Configure<ActionConfirmationStoreOptions>(options =>
                    options.MaximumAttempts = 3
                )
        );
    }

    private static async Task UnavailableAsync(HttpResponseMessage response)
    {
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.Equal(
            "Authentication.ActionConfirmationUnavailable",
            await EnvelopeAsync(response, HttpStatusCode.ServiceUnavailable)
        );
    }

    private static Task StartProjectsAsync(
        HttpFixture host,
        Projects projects,
        RecordingSignalWriter? signals = null,
        Action<TasselliActionConfirmationOptions>? options = null,
        Action<IServiceCollection>? more = null,
        Action<WebApplication>? map = null,
        IAuthenticationFactsSource? facts = null,
        bool pipeline = true,
        bool password = true,
        Action<TasselliIdentityOptions>? identity = null
    ) =>
        StartActionAsync(
            host,
            app =>
            {
                if (pipeline)
                {
                    app.UseTasselliActionConfirmation();
                }
                MapProjects(app, projects);
                map?.Invoke(app);
            },
            identity: identity,
            options: options,
            facts: facts,
            more: services =>
            {
                if (signals is not null)
                {
                    services.AddSingleton<ISecuritySignalWriter>(signals);
                }
                more?.Invoke(services);
            },
            password: password
        );

    // The product: delete in a transaction with a typed name and a second
    // factor, rename without one and without a phrase, export with a custom
    // phrase, Primary and an operation key, and handlers that roll back,
    // catch the refusal, fail or forget the consume.
    private static void MapProjects(WebApplication app, Projects projects)
    {
        RouteGroupBuilder group = app.MapGroup("/projects/{id:guid}");
        group
            .MapPost(
                "/delete",
                async (
                    Guid id,
                    bool? purge,
                    ActionConfirmationContext db,
                    HttpContext http,
                    CancellationToken cancellationToken
                ) =>
                {
                    await using IDbContextTransaction transaction =
                        await db.Database.BeginTransactionAsync(
                            cancellationToken
                        );
                    await http.ConsumeTasselliActionTicketAsync(
                        cancellationToken
                    );
                    projects.Items.TryRemove(id, out _);
                    projects.Effect();
                    await transaction.CommitAsync(cancellationToken);
                    return Results.NoContent();
                }
            )
            .RequireTasselliActionConfirmation("project.delete", action =>
            {
                action.Phrase = ActionPhrase.DisplayName;
                action.Assurance = new(
                    AuthenticationAssurance.MultiFactor,
                    TimeSpan.FromMinutes(5)
                );
                action.Describe = context =>
                    new(
                        [new("project", context.Argument<Guid>(0).ToString())],
                        ActionPayload
                            .Create()
                            .Add("purge", context.Argument<bool?>(1) ?? false)
                    );
                action.Resolve = projects.ResolveAsync;
            });
        group
            .MapPost(
                "/rename",
                async (
                    Guid id,
                    string? note,
                    RenameInput body,
                    HttpContext http
                ) =>
                {
                    await http.ConsumeTasselliActionTicketAsync();
                    projects.Items[id] = projects.Items[id] with
                    {
                        Name = body.Name,
                        Version = projects.Items[id].Version + 1,
                    };
                    projects.Effect();
                    return Results.Ok();
                }
            )
            .RequireTasselliActionConfirmation("project.rename", action =>
            {
                action.Describe = context =>
                    new(
                        [new("project", context.Argument<Guid>(0).ToString())],
                        ActionPayload
                            .Create()
                            .Add("name", context.Argument<RenameInput>(2).Name)
                            .Add("note", context.Argument<string?>(1))
                    );
                action.Resolve = projects.ResolveAsync;
            });
        group
            .MapPost("/export", async (Guid id, HttpContext http) =>
            {
                await http.ConsumeTasselliActionTicketAsync();
                projects.Effect();
                return Results.Ok();
            })
            .RequireTasselliActionConfirmation("project.export", action =>
            {
                Acknowledge(action, projects);
                action.Phrase = ActionPhrase.Custom;
                action.PhraseCaseSensitive = true;
                action.RequireOperationKey = true;
                action.Assurance = new(
                    AuthenticationAssurance.Primary,
                    TimeSpan.FromMinutes(5)
                );
                action.Resolve = async (context, request, cancellationToken) =>
                    await projects.ResolveAsync(
                        context,
                        request,
                        cancellationToken
                    )
                        is { } state
                        ? state with
                        {
                            Phrase = "EXPORT " + state.Targets[0].DisplayName,
                        }
                        : null;
            });
        group
            .MapPost(
                "/archive",
                async (
                    Guid id,
                    ActionConfirmationContext db,
                    HttpContext http
                ) =>
                {
                    await using IDbContextTransaction transaction =
                        await db.Database.BeginTransactionAsync();
                    await http.ConsumeTasselliActionTicketAsync();
                    if (projects.FailAfterConsume)
                    {
                        throw new InvalidOperationException(
                            "The product change failed."
                        );
                    }
                    projects.Effect();
                    await transaction.CommitAsync();
                    return Results.NoContent();
                }
            )
            .RequireTasselliActionConfirmation("project.archive", action =>
                Acknowledge(action, projects)
            );
        group
            .MapPost("/swallow", async (Guid id, HttpContext http) =>
            {
                try
                {
                    await http.ConsumeTasselliActionTicketAsync();
                }
                catch (ActionConfirmationException)
                {
                    return Results.Ok("swallowed");
                }
                projects.Effect();
                return Results.Ok();
            })
            .RequireTasselliActionConfirmation("project.swallow", action =>
                Acknowledge(action, projects)
            );
        group
            .MapPost("/forget", (Guid id) => Results.Ok())
            .RequireTasselliActionConfirmation("project.forget", action =>
                Acknowledge(action, projects)
            );
        group
            .MapPost("/decline", (Guid id) => Results.BadRequest())
            .RequireTasselliActionConfirmation("project.decline", action =>
                Acknowledge(action, projects)
            );
    }

    // An acknowledgement-only action on the project named by argument 0.
    private static void Acknowledge(
        ActionConfirmationPolicy action,
        Projects projects
    )
    {
        action.Describe = context =>
            new(
                [new("project", context.Argument<Guid>(0).ToString())],
                ActionPayload.Create()
            );
        action.Resolve = projects.ResolveAsync;
    }

    private static async Task<JsonElement> ChallengeAsync(
        HttpResponseMessage response
    )
    {
        using (response)
        {
            string body = await response.Content.ReadAsStringAsync();
            Assert.True(
                response.StatusCode == HttpStatusCode.Forbidden,
                response.StatusCode + " " + body
            );
            Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
            using var json = JsonDocument.Parse(body);
            JsonElement error = json.RootElement.GetProperty("error");
            Assert.Equal(
                "Authentication.ActionConfirmationRequired",
                error.GetProperty("code").GetString()
            );
            return error.Clone();
        }
    }

    private static async Task<string> TicketAsync(
        Caller caller,
        JsonElement challenge,
        string? phrase,
        params (string Name, string Value)[] headers
    ) =>
        (
            await ValueAsync(
                await caller.SendAsync(
                    Verify,
                    new
                    {
                        challengeId = challenge
                            .GetProperty("challengeId")
                            .GetString(),
                        phrase,
                    },
                    headers
                )
            )
        )
            .GetProperty("ticket")
            .GetString()!;

    private static async Task<string> EnrollTotpAsync(
        Caller caller,
        HttpFixture host
    )
    {
        JsonElement totp = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" }
            )
        );
        string secret = totp.GetProperty("sharedSecret").GetString()!;
        await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment/complete",
                new
                {
                    challengeId = totp.GetProperty("challengeId").GetString(),
                    code = host.State.Base.Code(secret),
                }
            )
        );
        return secret;
    }

    private static async Task<string> PasskeyProofAsync(
        Caller caller,
        PasskeyTests.SoftwareAuthenticator device
    )
    {
        JsonElement options = await ValueAsync(
            await caller.SendAsync(Identity + "/step-up/passkey", new { })
        );
        using var assertion = JsonDocument.Parse(
            device.Assert(options.GetProperty("publicKey").GetRawText())
        );
        return (
            await ValueAsync(
                await caller.SendAsync(
                    Identity + "/step-up/passkey/complete",
                    new
                    {
                        challengeId = options
                            .GetProperty("challengeId")
                            .GetString(),
                        credential = assertion.RootElement.Clone(),
                    }
                )
            )
        )
            .GetProperty("proof")
            .GetString()!;
    }

    private static async Task<int> RowsAsync(ActionConfirmationFixture store)
    {
        await using ActionConfirmationContext context = store.CreateDbContext();
        return await context.Set<ActionConfirmationRecord>().CountAsync();
    }

    private sealed record RenameInput(string Name);

    private sealed record Project(string Name, long Version, string? Tenant);

    // The test authority, with a step-up level the test raises and a switch
    // that refuses step-up for every subject.
    private sealed class StepUpAuthority(IStrongAuthenticationAuthority inner)
        : IStrongAuthenticationAuthority
    {
        public AuthenticationAssurance? Level { get; set; }

        public TimeSpan? MaximumAge { get; set; }

        public bool Refuse { get; set; }

        public Task<AuthenticationActor> GetActorAsync(
            CancellationToken cancellationToken
        ) => inner.GetActorAsync(cancellationToken);

        public async Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationActor actor,
            AuthenticationSubject? subject,
            AuthenticationOperation operation,
            CancellationToken cancellationToken
        )
        {
            AuthenticationPolicy policy = await inner.AuthorizeAsync(
                actor,
                subject,
                operation,
                cancellationToken
            );
            if (operation != AuthenticationOperation.StepUp)
            {
                return policy;
            }
            if (Refuse)
            {
                throw new StrongAuthenticationException(
                    "Authentication.AccessDenied"
                );
            }
            return policy with
            {
                RequiredAssurance = Level ?? policy.RequiredAssurance,
                MaximumAuthenticationAge = MaximumAge
                    ?? policy.MaximumAuthenticationAge,
            };
        }
    }

    private sealed class StoreFailures
    {
        public bool Issue { get; set; }
        public bool Verify { get; set; }
        public bool Find { get; set; }
        public bool Consume { get; set; }
    }

    private sealed class StoreDownException()
        : DbException("The store is down.");

    // The EF store with switches that fail a call as the provider would; the
    // consume fails after the inner store spent the ticket.
    private sealed class FailingStore(
        IActionConfirmationStore inner,
        StoreFailures failing
    ) : IActionConfirmationStore
    {
        public Task<ActionIssueOutcome> IssueAsync(
            ActionChallengeRequest request,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) =>
            failing.Issue
                ? throw new DbUpdateException(
                    "wrapped",
                    new StoreDownException()
                )
                : inner.IssueAsync(request, now, cancellationToken);

        public Task<ActionChallenge?> FindChallengeAsync(
            string challengeId,
            AuthenticationSubject subject,
            Guid sessionId,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) =>
            inner.FindChallengeAsync(
                challengeId,
                subject,
                sessionId,
                now,
                cancellationToken
            );

        public Task<ActionMismatchOutcome> RecordMismatchAsync(
            ActionChallenge challenge,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => inner.RecordMismatchAsync(challenge, now, cancellationToken);

        public Task<ActionTicket?> VerifyAsync(
            ActionChallenge challenge,
            ActionVerification verification,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) =>
            failing.Verify
                ? throw new StoreDownException()
                : inner.VerifyAsync(
                    challenge,
                    verification,
                    now,
                    cancellationToken
                );

        public Task<ActionTicketLookup> FindTicketAsync(
            string ticket,
            AuthenticationSubject subject,
            Guid sessionId,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) =>
            failing.Find
                ? throw new StoreDownException()
                : inner.FindTicketAsync(
                    ticket,
                    subject,
                    sessionId,
                    now,
                    cancellationToken
                );

        public Task RecordRejectedTicketAsync(
            ActionTicketLookup lookup,
            AuthenticationSubject subject,
            Guid sessionId,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) =>
            inner.RecordRejectedTicketAsync(
                lookup,
                subject,
                sessionId,
                now,
                cancellationToken
            );

        public async Task<ActionConsumption> ConsumeAsync(
            ActionConsumeRequest request,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        )
        {
            ActionConsumption consumed = await inner.ConsumeAsync(
                request,
                now,
                cancellationToken
            );
            return failing.Consume ? throw new StoreDownException() : consumed;
        }

        public Task<int> PurgeAsync(
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => inner.PurgeAsync(now, cancellationToken);
    }

    private sealed class Projects
    {
        private int _effects;

        public ConcurrentDictionary<Guid, Project> Items { get; } = new();

        public ConcurrentQueue<bool> InTransaction { get; } = new();

        public int Effects => Volatile.Read(ref _effects);

        public bool FailAfterConsume { get; set; }

        // Resolve inside the consume's transaction finds the project no
        // longer allowed; outside it, still allowed.
        public bool DenyInTransaction { get; set; }

        public Guid Add(string name, string? tenant = null)
        {
            var id = Guid.NewGuid();
            Items[id] = new(name, 1, tenant);
            return id;
        }

        public void Bump(Guid id) =>
            Items[id] = Items[id] with { Version = Items[id].Version + 1 };

        public void Effect() => Interlocked.Increment(ref _effects);

        public ValueTask<ActionState?> ResolveAsync(
            ActionResolutionContext context,
            ActionRequest request,
            CancellationToken cancellationToken
        )
        {
            InTransaction.Enqueue(context.InTransaction);
            return ValueTask.FromResult<ActionState?>(
                Items.TryGetValue(
                    context.Argument<Guid>(0),
                    out Project? project
                ) && !(context.InTransaction && DenyInTransaction)
                    ? new ActionState([
                        new(
                            project.Version.ToString(
                                CultureInfo.InvariantCulture
                            ),
                            project.Name
                        ),
                    ])
                    {
                        TenantId = project.Tenant,
                    }
                    : null
            );
        }
    }
}
