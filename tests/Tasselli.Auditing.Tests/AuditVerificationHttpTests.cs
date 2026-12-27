using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;
using Tasselli.Auditing.AspNetCore;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed partial class SessionHttpTests
{
    private const string Verifications =
        "/audit/access/verifications?partition=default";

    [Fact]
    public async Task AVerificationIsAcceptedReadAndDeletedByItsOwner()
    {
        await using AccessChainFixture<VerificationContext> chain =
            await VerifiableChainAsync();
        await using var host = new HttpFixture();
        var actor = new SwitchActorSource();
        await StartVerificationsAsync(host, chain, actor);
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);
        // The step-up is asked at the start only.
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync(Verifications, new { }),
                HttpStatusCode.Unauthorized
            )
        );
        string location;
        string id;
        using (
            HttpResponseMessage accepted = await caller.SendAsync(
                Verifications,
                new { },
                (StepUpHeader, await StepUpAsync(caller))
            )
        )
        {
            Assert.Equal(HttpStatusCode.Accepted, accepted.StatusCode);
            Assert.Equal(
                "5",
                accepted.Headers.GetValues("Retry-After").Single()
            );
            Assert.True(accepted.Headers.CacheControl!.NoStore);
            using var json = JsonDocument.Parse(
                await accepted.Content.ReadAsStringAsync()
            );
            id = json.RootElement.GetProperty("id").GetString()!;
            Assert.Equal(
                "waiting",
                json.RootElement.GetProperty("state").GetString()
            );
            Assert.False(json.RootElement.TryGetProperty("report", out _));
            location = accepted.Headers.Location!.OriginalString;
        }
        Assert.Equal(
            "/audit/access/verifications/" + id + "?partition=default",
            location
        );
        using (HttpResponseMessage waiting = await caller.SendAsync(location))
        {
            waiting.EnsureSuccessStatusCode();
            Assert.Equal(
                "5",
                waiting.Headers.GetValues("Retry-After").Single()
            );
            Assert.True(waiting.Headers.CacheControl!.NoStore);
        }

        using (
            HttpResponseMessage busy = await caller.SendAsync(
                Verifications,
                new { toSequence = 1 },
                (StepUpHeader, await StepUpAsync(caller))
            )
        )
        {
            Assert.Equal(HttpStatusCode.TooManyRequests, busy.StatusCode);
            Assert.Equal("5", busy.Headers.GetValues("Retry-After").Single());
            using var json = JsonDocument.Parse(
                await busy.Content.ReadAsStringAsync()
            );
            Assert.Equal(
                id,
                json.RootElement.GetProperty("value")
                    .GetProperty("id")
                    .GetString()
            );
            // The address of the active one, for a start on any chain.
            Assert.Equal(
                "access",
                json.RootElement.GetProperty("value")
                    .GetProperty("stream")
                    .GetString()
            );
            Assert.Equal(
                "default",
                json.RootElement.GetProperty("value")
                    .GetProperty("partition")
                    .GetString()
            );
            Assert.Equal(
                AuditErrorCodes.VerificationBusy,
                json.RootElement.GetProperty("error")
                    .GetProperty("code")
                    .GetString()
            );
        }

        // The synchronous report, without the field of the limit.
        JsonElement sync;
        using (
            HttpResponseMessage response = await caller.SendAsync(
                "/audit/access/verify?partition=default",
                new { },
                (StepUpHeader, await StepUpAsync(caller))
            )
        )
        {
            response.EnsureSuccessStatusCode();
            sync = JsonDocument
                .Parse(await response.Content.ReadAsStringAsync())
                .RootElement.Clone();
        }
        Assert.False(sync.TryGetProperty("issueCounts", out _));
        await RunVerificationAsync(host, chain);
        using (HttpResponseMessage done = await caller.SendAsync(location))
        {
            done.EnsureSuccessStatusCode();
            Assert.False(done.Headers.Contains("Retry-After"));
            using var json = JsonDocument.Parse(
                await done.Content.ReadAsStringAsync()
            );
            Assert.Equal(
                "done",
                json.RootElement.GetProperty("state").GetString()
            );
            JsonElement report = json.RootElement.GetProperty("report");
            Assert.Equal(
                sync.EnumerateObject()
                    .Select(property => property.Name)
                    .Append("issueCounts")
                    .Order(),
                report
                    .EnumerateObject()
                    .Select(property => property.Name)
                    .Order()
            );
        }

        // Under impersonation the same person owns nothing of this.
        actor.OnBehalfOf = "someone-else";
        await NotFoundAsync(caller, location);
        actor.OnBehalfOf = null;
        actor.Person = "another-person";
        await NotFoundAsync(caller, location);
        using (HttpResponseMessage other = await caller.DeleteAsync(location))
        {
            Assert.Equal(HttpStatusCode.NotFound, other.StatusCode);
        }
        actor.Person = "person";
        await NotFoundAsync(
            caller,
            location.Replace("partition=default", "partition=other")
        );
        using (HttpResponseMessage deleted = await caller.DeleteAsync(location))
        {
            Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);
            Assert.True(deleted.Headers.CacheControl!.NoStore);
        }
        await NotFoundAsync(caller, location);
    }

    [Fact]
    public async Task AVerificationRefusesAtTheStartWhatTheCheckRefuses()
    {
        await using AccessChainFixture<VerificationContext> chain =
            await VerifiableChainAsync();
        await using var host = new HttpFixture();
        var actor = new SwitchActorSource();
        await StartVerificationsAsync(host, chain, actor);
        using (
            HttpResponseMessage anonymous = await host.SendAsync(
                Verifications,
                new { }
            )
        )
        {
            Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        }
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);
        await RefusedAsync(
            HttpStatusCode.Forbidden,
            "/audit-denied/access/verifications?partition=default",
            new { }
        );
        await RefusedAsync(
            HttpStatusCode.BadRequest,
            "/audit/other/verifications?partition=default",
            new { }
        );
        await RefusedAsync(
            HttpStatusCode.BadRequest,
            "/audit/access/verifications?partition=a%3Ab",
            new { }
        );
        await RefusedAsync(
            HttpStatusCode.BadRequest,
            "/audit/access/verifications",
            new { }
        );
        await RefusedAsync(
            HttpStatusCode.BadRequest,
            Verifications + "&database=0",
            new { }
        );
        // No source holds the records stream in this host.
        await RefusedAsync(
            HttpStatusCode.NotFound,
            "/audit/records/verifications?partition=default",
            new { }
        );
        await RefusedAsync(
            HttpStatusCode.BadRequest,
            Verifications,
            new RawJson("{")
        );
        await RefusedAsync(
            HttpStatusCode.BadRequest,
            Verifications,
            new
            {
                trustedCheckpoints = new object?[
                    AuditVerifyInput.MaxTrustedCheckpoints + 1
                ],
            }
        );
        await RefusedAsync(
            HttpStatusCode.BadRequest,
            Verifications,
            new { fromSequence = 3, toSequence = 2 }
        );
        await RefusedAsync(
            HttpStatusCode.RequestEntityTooLarge,
            Verifications,
            new RawJson("{\"pad\":\"" + new string('x', 256 * 1024) + "\"}")
        );
        // The same without a length.
        await RefusedAsync(
            HttpStatusCode.RequestEntityTooLarge,
            Verifications,
            new RawJson("{\"pad\":\"" + new string('x', 256 * 1024) + "\"}"),
            ("Transfer-Encoding", "chunked")
        );
        // Longer than a key may be: nobody the audit event could name.
        actor.Person = new string('p', 129);
        await RefusedAsync(HttpStatusCode.Forbidden, Verifications, new { });
        await using VerificationContext context = chain.CreateDbContext();
        Assert.Empty(
            await context.Set<AuditVerificationRecord>().ToListAsync()
        );

        async Task RefusedAsync(
            HttpStatusCode status,
            string path,
            object body,
            params (string, string)[] headers
        )
        {
            using HttpResponseMessage response = await caller.SendAsync(
                path,
                body,
                [(StepUpHeader, await StepUpAsync(caller)), .. headers]
            );
            Assert.Equal(status, response.StatusCode);
        }
    }

    [Fact]
    public async Task TheVerificationRoutesNeedTheirRegistrationAndOptions()
    {
        await using var host = new HttpFixture();
        await host.StartAsync(
            services: services => services.AddTasselliAssurance(),
            map: app =>
            {
                Assert.Throws<InvalidOperationException>(() =>
                    app.MapTasselliAuditVerifications(options =>
                    {
                        options.VerifyPermission = "test.secret.read";
                        options.RequireStepUp = _ => { };
                    })
                );
                Assert.Throws<InvalidOperationException>(() =>
                    app.MapTasselliAuditVerifications(options =>
                        options.VerifyPermission = "test.secret.read"
                    )
                );
            }
        );
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);
        await NotFoundAsync(caller, Verifications);
    }

    private static async Task NotFoundAsync(Caller caller, string path)
    {
        using HttpResponseMessage response = await caller.SendAsync(path);
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    private static async Task<
        AccessChainFixture<VerificationContext>
    > VerifiableChainAsync()
    {
        var chain = new AccessChainFixture<VerificationContext>(
            options => new(options),
            false,
            true,
            null,
            null
        );
        await chain.InitializeAsync();
        await chain.FailAsync();
        await chain.FailAsync();
        await chain.SealAsync();
        await chain.SignHeadAsync();
        return chain;
    }

    private static Task StartVerificationsAsync(
        HttpFixture host,
        AccessChainFixture<VerificationContext> chain,
        IAuditActorSource actor
    ) =>
        host.StartAsync(
            services: services =>
            {
                services.AddTasselliAssurance();
                services.AddSingleton(actor);
                services.AddSingleton<IDbContextFactory<VerificationContext>>(
                    chain
                );
                services.AddSingleton<IAuditChainSource>(chain.Source);
                services.AddSingleton<IAuditCheckpointSigner>(chain.Signer);
                services.AddTasselliAuditExport();
                services.AddTasselliAuditInspectionRecorder<VerificationContext>();
                services.AddTasselliAuditVerifications<VerificationContext>(
                    options => options.Execute = false
                );
            },
            map: app =>
            {
                app.MapTasselliAuditExport(options =>
                {
                    options.ExportPermission = "test.secret.read";
                    options.VerifyPermission = "test.secret.read";
                    options.ProtectedValuesPermission = "test.secret.denied";
                    options.RequireStepUp = Primary;
                });
                foreach (
                    (string prefix, string permission) in new[]
                    {
                        ("/audit", "test.secret.read"),
                        ("/audit-denied", "test.secret.denied"),
                    }
                )
                {
                    app.MapTasselliAuditVerifications(options =>
                    {
                        options.Prefix = prefix;
                        options.VerifyPermission = permission;
                        options.RequireStepUp = Primary;
                    });
                }

                static void Primary(IEndpointConventionBuilder routes) =>
                    routes.RequireTasselliAssurance(
                        AuthenticationAssurance.Primary,
                        TimeSpan.FromMinutes(5)
                    );
            }
        );

    private static async Task RunVerificationAsync(
        HttpFixture host,
        AccessChainFixture<VerificationContext> chain
    )
    {
        using var worker = new AuditVerificationWorker<VerificationContext>(
            chain,
            host.App.Services.GetRequiredService<IServiceScopeFactory>(),
            Microsoft.Extensions.Options.Options.Create(
                new AuditVerificationWorkerOptions()
            ),
            host.App.Services.GetRequiredService<TimeProvider>(),
            NullLogger<AuditVerificationWorker<VerificationContext>>.Instance
        );
        Assert.True(await worker.RunOnceAsync(default));
    }

    private sealed class SwitchActorSource : IAuditActorSource
    {
        public string Person { get; set; } = "person";

        public string? OnBehalfOf { get; set; }

        public ValueTask<AuditActor?> GetCurrentAsync(
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult<AuditActor?>(
                new(Person, AuditActorKind.User) { OnBehalfOfKey = OnBehalfOf }
            );
    }
}
