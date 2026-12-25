using System.Net;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;
using Tasselli.Auditing.AspNetCore;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

public sealed partial class SessionHttpTests
{
    private const string EntryList = "/records/entries?partition=default";
    private const string EntryReveal =
        "/records/entries/reveal?partition=default";

    [Fact]
    public async Task AuditEntriesListAndGetPlainValuesOnly()
    {
        await using AuditFixture records = await EntryDataAsync();
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        await using var host = new HttpFixture();
        await StartEntriesAsync(host, records, chain);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        JsonElement page;
        using (
            HttpResponseMessage listed = await caller.SendAsync(
                "/audit" + EntryList + "&limit=2"
            )
        )
        {
            Assert.Equal(HttpStatusCode.OK, listed.StatusCode);
            Assert.Contains(
                "no-store",
                listed.Headers.CacheControl?.ToString() ?? ""
            );
            page = await JsonOfAsync(listed);
        }
        JsonElement[] items = [.. page.GetProperty("items").EnumerateArray()];
        Assert.Equal(2, items.Length);
        Assert.Equal(3, items[0].GetProperty("sequence").GetInt64());
        Assert.True(items[0].GetProperty("sealed").GetBoolean());
        Assert.Equal("Created", items[0].GetProperty("action").GetString());
        Assert.Equal(
            "User",
            items[0].GetProperty("actor").GetProperty("kind").GetString()
        );
        JsonElement note = Field(items[0], "Note");
        Assert.Equal("protected", note.GetProperty("capture").GetString());
        Assert.False(note.TryGetProperty("new", out _));
        Assert.False(note.TryGetProperty("revealed", out _));
        JsonElement secret = Field(items[0], "Secret");
        Assert.Equal("excluded", secret.GetProperty("capture").GetString());
        Assert.False(secret.TryGetProperty("new", out _));
        Assert.Equal(
            "B-2",
            Field(items[0], "Name").GetProperty("new").GetString()
        );
        string text = page.GetRawText();
        Assert.DoesNotContain("note 2", text, StringComparison.Ordinal);
        Assert.DoesNotContain("hidden", text, StringComparison.Ordinal);

        JsonElement rest = await JsonOfAsync(
            await caller.SendAsync(
                "/audit"
                    + EntryList
                    + "&limit=2&cursor="
                    + page.GetProperty("nextCursor").GetString()
            )
        );
        Assert.Equal(
            1,
            Assert
                .Single(rest.GetProperty("items").EnumerateArray())
                .GetProperty("sequence")
                .GetInt64()
        );
        Assert.Equal(
            JsonValueKind.Null,
            rest.GetProperty("nextCursor").ValueKind
        );

        string id = items[1].GetProperty("id").GetString()!;
        JsonElement single = await JsonOfAsync(
            await caller.SendAsync(
                "/audit/records/entries/" + id + "?partition=default"
            )
        );
        Assert.Equal(id, single.GetProperty("id").GetString());
        // An id is never looked up outside its partition.
        await StatusAsync(
            caller,
            "/audit/records/entries/" + id + "?partition=other",
            HttpStatusCode.NotFound
        );
        Assert.Equal(0, await chain.CountAsync(AuditInspection.Viewed));

        foreach (
            (string path, HttpStatusCode status) in new (
                string,
                HttpStatusCode
            )[]
            {
                // The access port answers null: unknown, not forbidden.
                (
                    "/audit/records/entries?partition=nobody",
                    HttpStatusCode.NotFound
                ),
                (
                    "/audit/records/entries/" + id + "?partition=nobody",
                    HttpStatusCode.NotFound
                ),
                ("/audit-noread" + EntryList, HttpStatusCode.Forbidden),
                (
                    "/audit/records/entries?partition=Default",
                    HttpStatusCode.BadRequest
                ),
                (
                    "/audit/records/entries/" + id + "?partition=Default",
                    HttpStatusCode.BadRequest
                ),
                (
                    "/audit" + EntryList + "&fromUtc=yesterday",
                    HttpStatusCode.BadRequest
                ),
                ("/audit" + EntryList + "&limit=0", HttpStatusCode.BadRequest),
                (
                    "/audit" + EntryList + "&limit=101",
                    HttpStatusCode.BadRequest
                ),
                (
                    "/audit" + EntryList + "&order=random",
                    HttpStatusCode.BadRequest
                ),
                ("/audit" + EntryList + "&action=1", HttpStatusCode.BadRequest),
                (
                    "/audit" + EntryList + "&cursor=abc",
                    HttpStatusCode.BadRequest
                ),
                (
                    "/audit" + EntryList + "&entityKey=x",
                    HttpStatusCode.BadRequest
                ),
                (
                    "/audit" + EntryList + "&limit=1&limit=2",
                    HttpStatusCode.BadRequest
                ),
            }
        )
        {
            await StatusAsync(caller, path, status);
        }
        Assert.Equal(
            2,
            (
                await JsonOfAsync(
                    await caller.SendAsync(
                        "/audit"
                            + EntryList
                            + "&entityType=batch&action=created&order=sequence&limit=2"
                    )
                )
            )
                .GetProperty("items")
                .GetArrayLength()
        );
    }

    [Fact]
    public async Task AuditEntriesShowReasonTargetGeneratedAndUnreadableFields()
    {
        await using AuditFixture records = await EntryDataAsync();
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        await using var host = new HttpFixture();
        await StartEntriesAsync(host, records, chain);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        var target = Guid.NewGuid();
        await using (AuditTestContext context = records.CreateDbContext())
        {
            AuditEntryRecord corrected = AuditEntryReaderTests.Row(
                "Records:other",
                "batch",
                AuditFixture.Start.UtcTicks,
                """[{"name":"Id","storeGenerated":true}]"""
            );
            corrected.ReasonCode = "fix";
            corrected.ReasonText = "typo";
            corrected.TargetEntryId = target;
            context.Add(corrected);
            context.Add(
                AuditEntryReaderTests.Row(
                    "Records:other",
                    "broken",
                    AuditFixture.Start.UtcTicks,
                    "{}"
                )
            );
            await context.SaveChangesAsync();
        }

        JsonElement[] items =
        [
            .. (
                await JsonOfAsync(
                    await caller.SendAsync(
                        "/audit/records/entries?partition=other&fromUtc=2000-01-01T00:00:00Z"
                    )
                )
            )
                .GetProperty("items")
                .EnumerateArray(),
        ];
        Assert.Equal(2, items.Length);
        JsonElement entry = items.Single(item =>
            item.GetProperty("entityType").GetString() == "batch"
        );
        Assert.Equal(
            "fix",
            entry.GetProperty("reason").GetProperty("code").GetString()
        );
        Assert.Equal(
            "typo",
            entry.GetProperty("reason").GetProperty("text").GetString()
        );
        Assert.Equal(target, entry.GetProperty("targetEntryId").GetGuid());
        Assert.True(
            Field(entry, "Id").GetProperty("storeGenerated").GetBoolean()
        );
        Assert.Equal(
            "invalid",
            items
                .Single(item =>
                    item.GetProperty("entityType").GetString() == "broken"
                )
                .GetProperty("fieldsError")
                .GetString()
        );
    }

    [Fact]
    public async Task AuditEntriesAndTheirRevealTakeAReasonCode()
    {
        await using AuditFixture records = await EntryDataAsync();
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        await using var host = new HttpFixture();
        await StartEntriesAsync(host, records, chain);
        (Caller caller, string secret) = await MultiFactorCallerAsync(host);
        string id = (await records.EntriesAsync())[1].Id.ToString();
        await using (AuditTestContext context = records.CreateDbContext())
        {
            Assert.Equal(
                1,
                await context
                    .Set<AuditEntryRecord>()
                    .Where(row => row.Id == new Guid(id))
                    .ExecuteUpdateAsync(update =>
                        update.SetProperty(
                            row => row.ReasonCode,
                            "order.refunded"
                        )
                    )
            );
        }
        const string filter = "&reasonCode=order.refunded";

        JsonElement listed = await JsonOfAsync(
            await caller.SendAsync("/audit-viewed" + EntryList + filter)
        );
        JsonElement revealed = await JsonOfAsync(
            await caller.SendAsync(
                "/audit" + EntryReveal + filter,
                null,
                (StepUpHeader, await FreshProofAsync(host, caller, secret))
            )
        );

        foreach (JsonElement page in new[] { listed, revealed })
        {
            Assert.Equal(
                id,
                Assert
                    .Single(page.GetProperty("items").EnumerateArray())
                    .GetProperty("id")
                    .GetString()
            );
        }
        // Each record names the query with its code.
        AuditEntryQuery query = new("default")
        {
            ReasonCode = "order.refunded",
        };
        await using (AccessChainContext db = chain.CreateDbContext())
        {
            Assert.Equal(
                [
                    "reveal:"
                        + (
                            query with
                            {
                                Limit = AuditEntryQuery.MaximumRevealLimit,
                            }
                        ).Hash(),
                    "view:" + query.Hash(),
                ],
                await db.Set<AuthenticationAuditInspectionRecord>()
                    .Select(row => row.Format)
                    .OrderBy(format => format)
                    .ToListAsync()
            );
        }
        foreach (
            string refused in new[]
            {
                "&reasonCode=",
                "&reasonCode=" + new string('a', 101),
                filter + filter,
            }
        )
        {
            await StatusAsync(
                caller,
                "/audit" + EntryList + refused,
                HttpStatusCode.BadRequest
            );
        }
        // The filter stays inside the partition and behind its access.
        Assert.Empty(
            (
                await JsonOfAsync(
                    await caller.SendAsync(
                        "/audit/records/entries?partition=other" + filter
                    )
                )
            )
                .GetProperty("items")
                .EnumerateArray()
        );
        await StatusAsync(
            caller,
            "/audit/records/entries?partition=nobody" + filter,
            HttpStatusCode.NotFound
        );
    }

    [Fact]
    public async Task AuditViewsAreRecordedOnlyWithRecordViews()
    {
        await using AuditFixture records = await EntryDataAsync();
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        await using var host = new HttpFixture();
        await StartEntriesAsync(host, records, chain);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        await StatusAsync(caller, "/audit" + EntryList, HttpStatusCode.OK);
        Assert.Equal(0, await chain.CountAsync(AuditInspection.Viewed));
        await StatusAsync(
            caller,
            "/audit-viewed" + EntryList,
            HttpStatusCode.OK
        );
        Assert.Equal(1, await chain.CountAsync(AuditInspection.Viewed));
        await using AccessChainContext db = chain.CreateDbContext();
        AuthenticationAuditInspectionRecord viewed =
            await db.Set<AuthenticationAuditInspectionRecord>().SingleAsync();
        Assert.Equal(
            "view:" + new AuditEntryQuery("default").Hash(),
            viewed.Format
        );
        Assert.False(viewed.IncludesProtectedValues);
        Assert.Equal("Records:default", viewed.ChainId);
        Assert.Equal((1L, 3L), (viewed.FromSequence, viewed.ToSequence));
    }

    [Fact]
    public async Task AuditViewsRecordAViewerKeyOfUpTo128Characters()
    {
        await using AuditFixture records = await EntryDataAsync();
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        var recorder = new ListRecorder();
        string subject = new('s', 128);
        await using var host = new HttpFixture();
        await StartEntriesAsync(
            host,
            records,
            chain,
            recorder: false,
            more: services =>
            {
                services.AddSingleton<IAuditActorSource>(
                    new FixedActorSource(
                        new AuditActor(subject, AuditActorKind.User)
                        {
                            OnBehalfOfKey = "",
                        }
                    )
                );
                services.AddSingleton<IAuditInspectionRecorder>(recorder);
            }
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        await StatusAsync(
            caller,
            "/audit-viewed" + EntryList,
            HttpStatusCode.OK
        );
        AuditInspection viewed = Assert.Single(recorder.Inspections);
        Assert.Equal(subject, viewed.SubjectKey);
        // An empty key is no key.
        Assert.Null(viewed.OnBehalfOfKey);
    }

    [Fact]
    public async Task AuditRevealNeedsAFreshMultiFactorStepUpAndIsRecorded()
    {
        await using AuditFixture records = await EntryDataAsync();
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        await using var host = new HttpFixture();
        await StartEntriesAsync(host, records, chain);
        (Caller caller, string secret) = await MultiFactorCallerAsync(host);

        // Without a proof the old session is refused.
        Assert.Equal(
            "Authentication.StepUpRequired",
            await EnvelopeAsync(
                await caller.SendAsync("/audit" + EntryReveal),
                HttpStatusCode.Unauthorized
            )
        );
        // A proof older than the floor is stale.
        host.State.Base.Clock.Advance();
        string stale = await TotpStepUpAsync(caller, host, secret);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(6));
        await caller.RefreshAsync();
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/audit" + EntryReveal,
                    null,
                    (StepUpHeader, stale)
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(0, await chain.CountAsync(AuditInspection.Revealed));

        string proof = await FreshProofAsync(host, caller, secret);
        JsonElement page = await JsonOfAsync(
            await caller.SendAsync(
                "/audit" + EntryReveal,
                null,
                (StepUpHeader, proof)
            )
        );
        JsonElement[] items = [.. page.GetProperty("items").EnumerateArray()];
        Assert.Equal(3, items.Length);
        JsonElement note = Field(items[0], "Note");
        Assert.Equal(
            "note 2",
            note.GetProperty("revealed").GetProperty("new").GetString()
        );
        Assert.False(note.TryGetProperty("new", out _));
        Assert.False(
            Field(items[0], "Secret").TryGetProperty("revealed", out _)
        );
        Assert.Equal(1, await chain.CountAsync(AuditInspection.Revealed));
        await using (AccessChainContext db = chain.CreateDbContext())
        {
            AuthenticationAuditInspectionRecord revealed =
                await db.Set<AuthenticationAuditInspectionRecord>()
                    .SingleAsync();
            Assert.Equal(
                "reveal:"
                    + new AuditEntryQuery("default")
                    {
                        Limit = AuditEntryQuery.MaximumRevealLimit,
                    }.Hash(),
                revealed.Format
            );
            Assert.Equal(71, revealed.Format!.Length);
            Assert.True(revealed.IncludesProtectedValues);
            Assert.Equal(
                (1L, 3L),
                (revealed.FromSequence, revealed.ToSequence)
            );
        }

        // A header proof serves one request.
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/audit" + EntryReveal,
                    null,
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );

        // One entry by id.
        string id = items[1].GetProperty("id").GetString()!;
        JsonElement single = await JsonOfAsync(
            await caller.SendAsync(
                "/audit/records/entries/" + id + "/reveal?partition=default",
                null,
                (StepUpHeader, await FreshProofAsync(host, caller, secret))
            )
        );
        Assert.Equal(
            "note 1",
            Field(single, "Note")
                .GetProperty("revealed")
                .GetProperty("new")
                .GetString()
        );
        Assert.Equal(2, await chain.CountAsync(AuditInspection.Revealed));

        foreach (
            (string path, HttpStatusCode status) in new (
                string,
                HttpStatusCode
            )[]
            {
                // The read and reveal permissions, then the reveal right of
                // the port.
                ("/audit-noread" + EntryReveal, HttpStatusCode.Forbidden),
                ("/audit-denied" + EntryReveal, HttpStatusCode.Forbidden),
                (
                    "/audit/records/entries/reveal?partition=readonly",
                    HttpStatusCode.Forbidden
                ),
                (
                    "/audit/records/entries/reveal?partition=nobody",
                    HttpStatusCode.NotFound
                ),
                (
                    "/audit" + EntryReveal + "&limit=21",
                    HttpStatusCode.BadRequest
                ),
            }
        )
        {
            using HttpResponseMessage refused = await caller.SendAsync(
                path,
                null,
                (StepUpHeader, await FreshProofAsync(host, caller, secret))
            );
            Assert.Equal(status, refused.StatusCode);
        }
        Assert.Equal(2, await chain.CountAsync(AuditInspection.Revealed));
    }

    [Fact]
    public async Task AuditRevealAcceptsAnElevationWindowForSeveralPages()
    {
        await using AuditFixture records = await EntryDataAsync();
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        await using var host = new HttpFixture();
        await StartEntriesAsync(host, records, chain);
        (Caller caller, string secret) = await MultiFactorCallerAsync(host);
        using (
            HttpResponseMessage elevated = await caller.SendAsync(
                "/auth/session/" + caller.Path + "/elevate",
                new { proof = await FreshProofAsync(host, caller, secret) }
            )
        )
        {
            elevated.EnsureSuccessStatusCode();
        }

        JsonElement first = await JsonOfAsync(
            await caller.SendAsync("/audit" + EntryReveal + "&limit=2")
        );
        JsonElement second = await JsonOfAsync(
            await caller.SendAsync(
                "/audit"
                    + EntryReveal
                    + "&limit=2&cursor="
                    + first.GetProperty("nextCursor").GetString()
            )
        );
        Assert.Equal(
            "note 0",
            Field(second.GetProperty("items")[0], "Note")
                .GetProperty("revealed")
                .GetProperty("new")
                .GetString()
        );
        Assert.Equal(2, await chain.CountAsync(AuditInspection.Revealed));

        // A value the protector refuses is reported, the others still shown.
        await using (AuditTestContext context = records.CreateDbContext())
        {
            context.Add(
                AuditEntryReaderTests.Row(
                    "Records:other",
                    "batch",
                    AuditFixture.Start.UtcTicks,
                    """[{"name":"Cleared","capture":"protected","new":null},{"name":"Name","new":"X"},{"name":"Note","capture":"protected","new":"not-a-cipher"}]"""
                )
            );
            await context.SaveChangesAsync();
        }
        JsonElement broken = (
            await JsonOfAsync(
                await caller.SendAsync(
                    "/audit/records/entries/reveal?partition=other"
                )
            )
        ).GetProperty("items")[0];
        Assert.Equal(
            "unavailable",
            Field(broken, "Note").GetProperty("revealError").GetString()
        );
        Assert.Equal("X", Field(broken, "Name").GetProperty("new").GetString());
        Assert.Equal(
            JsonValueKind.Null,
            Field(broken, "Cleared")
                .GetProperty("revealed")
                .GetProperty("new")
                .ValueKind
        );
        Assert.Equal(3, await chain.CountAsync(AuditInspection.Revealed));

        // The window closes.
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(6));
        await caller.RefreshAsync();
        Assert.Equal(
            "Authentication.StepUpRequired",
            await EnvelopeAsync(
                await caller.SendAsync("/audit" + EntryReveal),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(3, await chain.CountAsync(AuditInspection.Revealed));
    }

    [Fact]
    public async Task AuditRevealIsRefusedUnderImpersonation()
    {
        await using AuditFixture records = await EntryDataAsync();
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        await using var host = new HttpFixture();
        await StartEntriesAsync(host, records, chain, impersonation: true);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );

        // The assurance wrapper refuses it, and so does the route when a
        // convention lets impersonation through.
        foreach (string prefix in new[] { "/audit", "/audit-lenient" })
        {
            (HttpStatusCode status, string? action) = await RefusalAsync(
                await caller.SendAsync(prefix + EntryReveal)
            );
            Assert.Equal(HttpStatusCode.Conflict, status);
            Assert.Equal(
                prefix == "/audit"
                    ? "tasselli.step-up"
                    : "tasselli.audit-reveal",
                action
            );
        }
        Assert.Equal(0, await chain.CountAsync(AuditInspection.Revealed));
    }

    [Fact]
    public async Task AuditRevealRecordsBeforeTheBodyAndAFailedRecordRevealsNothing()
    {
        await using AuditFixture records = await EntryDataAsync();
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        var order = new OrderRecorder();
        await using (var host = new HttpFixture())
        {
            await StartEntriesAsync(host, records, chain, more: services =>
            {
                services.AddHttpContextAccessor();
                services.AddSingleton<IAuditInspectionRecorder>(provider =>
                {
                    order.Http =
                        provider.GetRequiredService<IHttpContextAccessor>();
                    return order;
                });
            });
            (Caller caller, string secret) = await MultiFactorCallerAsync(host);
            await StatusAsync(
                caller,
                "/audit" + EntryReveal,
                HttpStatusCode.OK,
                await FreshProofAsync(host, caller, secret)
            );
        }
        Assert.Equal([false], order.ResponseStarted);
        Assert.Equal(1, await chain.CountAsync(AuditInspection.Revealed));

        await using (var host = new HttpFixture())
        {
            await StartEntriesAsync(
                host,
                records,
                chain,
                recorder: false,
                more: services =>
                    services.AddSingleton<IAuditInspectionRecorder>(
                        new FailingRecorder()
                    )
            );
            (Caller caller, string secret) = await MultiFactorCallerAsync(host);
            using HttpResponseMessage failed = await caller.SendAsync(
                "/audit" + EntryReveal,
                null,
                (StepUpHeader, await FreshProofAsync(host, caller, secret))
            );
            Assert.Equal(HttpStatusCode.ServiceUnavailable, failed.StatusCode);
            string body = await failed.Content.ReadAsStringAsync();
            Assert.Contains(
                "Audit.RecordUnavailable",
                body,
                StringComparison.Ordinal
            );
            Assert.DoesNotContain("note", body, StringComparison.Ordinal);
            Assert.DoesNotContain("B-", body, StringComparison.Ordinal);

            // Views fail closed the same way; plain reads need no record.
            await StatusAsync(
                caller,
                "/audit-viewed" + EntryList,
                HttpStatusCode.ServiceUnavailable
            );
            await StatusAsync(caller, "/audit" + EntryList, HttpStatusCode.OK);
        }
        Assert.Equal(1, await chain.CountAsync(AuditInspection.Revealed));
    }

    [Fact]
    public async Task ARevealShowsBothValuesOfAnObjectReplacedWhole()
    {
        await using AuditFixture records = await EntryDataAsync();
        using (records.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = records.CreateDbContext();
            static AuditFieldChange Side(string? before, string? after) =>
                new(
                    "Address.City",
                    before is null
                        ? null
                        : JsonSerializer.SerializeToElement(before),
                    after is null
                        ? null
                        : JsonSerializer.SerializeToElement(after),
                    AuditFieldCapture.Protected
                );
            await records.Trail.AppendAsync(
                db,
                new AuditEntryDraft(AuditAction.Modified, "batch", "[\"b-9\"]")
                {
                    Changes = [Side(null, "Turin"), Side("Rome", null)],
                },
                default
            );
            await db.SaveChangesAsync();
        }
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        await using var host = new HttpFixture();
        await StartEntriesAsync(host, records, chain);
        (Caller caller, string secret) = await MultiFactorCallerAsync(host);
        using HttpResponseMessage response = await caller.SendAsync(
            "/audit" + EntryReveal + "&limit=1",
            null,
            (StepUpHeader, await FreshProofAsync(host, caller, secret))
        );
        using var body = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        JsonElement[] sides =
        [
            .. body
                .RootElement.GetProperty("items")[0]
                .GetProperty("fields")
                .EnumerateArray()
                .Select(field => field.GetProperty("revealed")),
        ];
        Assert.Equal("Turin", sides[0].GetProperty("new").GetString());
        Assert.False(sides[0].TryGetProperty("old", out _));
        Assert.Equal("Rome", sides[1].GetProperty("old").GetString());
        Assert.False(sides[1].TryGetProperty("new", out _));
    }

    [Fact]
    public async Task AuditRevealHasItsOwnRateLimit()
    {
        await using AuditFixture records = await EntryDataAsync();
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        await using var host = new HttpFixture();
        await StartEntriesAsync(host, records, chain);
        (Caller caller, string secret) = await MultiFactorCallerAsync(host);
        await StatusAsync(
            caller,
            "/audit-once" + EntryReveal,
            HttpStatusCode.OK,
            await FreshProofAsync(host, caller, secret)
        );
        await StatusAsync(
            caller,
            "/audit-once" + EntryReveal,
            (HttpStatusCode)StatusCodes.Status429TooManyRequests,
            await FreshProofAsync(host, caller, secret)
        );
        // Reads keep their own policy.
        await StatusAsync(caller, "/audit-once" + EntryList, HttpStatusCode.OK);
        Assert.Equal(1, await chain.CountAsync(AuditInspection.Revealed));
    }

    [Fact]
    public async Task AuditReadsHaveTheirOwnRateLimit()
    {
        await using AuditFixture records = await EntryDataAsync();
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        await using var host = new HttpFixture();
        await StartEntriesAsync(host, records, chain, map: app =>
            app.MapTasselliAuditEntries(options =>
            {
                EntryOptions(
                    options,
                    "test.secret.read",
                    "audit-reveal",
                    "/audit-readonce"
                );
                options.ReadRateLimitPolicy = "audit-reveal-once";
            })
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await StatusAsync(
            caller,
            "/audit-readonce" + EntryList,
            HttpStatusCode.OK
        );
        await StatusAsync(
            caller,
            "/audit-readonce" + EntryList,
            (HttpStatusCode)StatusCodes.Status429TooManyRequests
        );
    }

    [Fact]
    public void AuditEntryRoutesRefuseAWeakRevealFloorAtMapping()
    {
        foreach (
            (Action<AuditEntryRouteOptions> configure, string? error) in new (
                Action<AuditEntryRouteOptions>,
                string?
            )[]
            {
                (_ => { }, null),
                (
                    options =>
                        options.RequireStepUp = routes =>
                            routes.RequireTasselliAssurance(
                                AuthenticationAssurance.Primary,
                                TimeSpan.FromMinutes(5)
                            ),
                    "MultiFactor"
                ),
                (
                    options =>
                        options.RequireStepUp = routes =>
                            routes.RequireTasselliAssurance(
                                AuthenticationAssurance.MultiFactor,
                                TimeSpan.FromMinutes(10)
                            ),
                    "MultiFactor"
                ),
                (
                    options =>
                    {
                        options.RevealMaximumAge = TimeSpan.FromMinutes(10);
                        options.RequireStepUp = routes =>
                            routes.RequireTasselliAssurance(
                                AuthenticationAssurance.PhishingResistant,
                                TimeSpan.FromMinutes(10)
                            );
                    },
                    null
                ),
                (
                    options =>
                        options.RevealMaximumAge = TimeSpan.FromMinutes(16),
                    "15 minutes"
                ),
                (
                    options => options.RevealMaximumAge = TimeSpan.Zero,
                    "above zero"
                ),
                (
                    options =>
                    {
                        options.RevealMaximumAge = TimeSpan.FromMinutes(15);
                        options.RequireStepUp = routes =>
                            routes.RequireTasselliAssurance(
                                AuthenticationAssurance.MultiFactor,
                                TimeSpan.FromMinutes(15)
                            );
                    },
                    null
                ),
                (options => options.RequireStepUp = _ => { }, "MultiFactor"),
                (options => options.RequireStepUp = null, "RequireStepUp"),
                (
                    options => options.RevealRateLimitPolicy = "",
                    "rate limiting"
                ),
                (options => options.RevealPermission = " ", "permissions"),
            }
        )
        {
            WebApplication app = EntryMappingApp(access: true);
            void Map() =>
                app.MapTasselliAuditEntries(options =>
                {
                    EntryOptions(options, "test.secret.read", "audit-reveal");
                    configure(options);
                });
            if (error is null)
            {
                Map();
            }
            else
            {
                Assert.Contains(
                    error,
                    Assert.Throws<InvalidOperationException>(Map).Message,
                    StringComparison.Ordinal
                );
            }
        }
        WebApplication bare = EntryMappingApp(access: false);
        Assert.Contains(
            "IAuditReadAccess",
            Assert
                .Throws<InvalidOperationException>(() =>
                    bare.MapTasselliAuditEntries(options =>
                        EntryOptions(
                            options,
                            "test.secret.read",
                            "audit-reveal"
                        )
                    )
                )
                .Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AConventionThatLowersTheRevealFloorAfterMappingIsRefusedPerRequest()
    {
        await using AuditFixture records = await EntryDataAsync();
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        await using var host = new HttpFixture();
        await StartEntriesAsync(host, records, chain, map: app =>
        {
            IEndpointConventionBuilder lowered = app.MapTasselliAuditEntries(
                options =>
                    EntryOptions(
                        options,
                        "test.secret.read",
                        "audit-reveal",
                        "/audit-lowered"
                    )
            );
            lowered.Finally(endpoint =>
            {
                foreach (
                    object item in endpoint
                        .Metadata.OfType<IAssuranceRequirementMetadata>()
                        .ToList()
                )
                {
                    endpoint.Metadata.Remove(item);
                }
                endpoint.Metadata.Add(
                    new WeakRequirement(
                        new(
                            AuthenticationAssurance.Primary,
                            TimeSpan.FromMinutes(5)
                        )
                    )
                );
            });
        });
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                caller.SendAsync("/audit-lowered" + EntryReveal)
            );
        Assert.Contains("MultiFactor", error.Message, StringComparison.Ordinal);
        await StatusAsync(
            caller,
            "/audit-lowered" + EntryList,
            HttpStatusCode.OK
        );
        Assert.Equal(0, await chain.CountAsync(AuditInspection.Revealed));
    }

    [Fact]
    public async Task AuditRevealRefusesARequirementThatNothingEnforces()
    {
        await using AuditFixture records = await EntryDataAsync();
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        await using var host = new HttpFixture();
        // A host type that claims MultiFactor: it passes the mapping check,
        // but no assurance wrapper enforces it.
        await StartEntriesAsync(host, records, chain, map: app =>
            app.MapTasselliAuditEntries(options =>
            {
                EntryOptions(
                    options,
                    "test.secret.read",
                    "audit-reveal",
                    "/audit-claimed"
                );
                options.RequireStepUp = routes =>
                {
                    routes.RequireAuthorization();
                    routes.Add(endpoint =>
                        endpoint.Metadata.Add(
                            new WeakRequirement(
                                new(
                                    AuthenticationAssurance.MultiFactor,
                                    TimeSpan.FromMinutes(5)
                                )
                            )
                        )
                    );
                };
            })
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                caller.SendAsync("/audit-claimed" + EntryReveal)
            );
        Assert.Contains("enforced", error.Message, StringComparison.Ordinal);
        Assert.Equal(0, await chain.CountAsync(AuditInspection.Revealed));
    }

    [Fact]
    public Task AuditEntriesOfAnotherCompanyOrDatabaseAnswer404() =>
        OtherCompanyAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAuditEntriesOfAnotherCompanyOrDatabaseAnswer404() =>
        OtherCompanyAsync(true);

    private static async Task OtherCompanyAsync(bool postgres)
    {
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        await using TestTenants tenants =
            await AuditTenantExportTests.TenantDatabasesAsync(
                postgres,
                chain.Signer
            );
        await AuditTenantExportTests.AddEntriesAsync(
            tenants.Tenants[1],
            "s1.c-beta",
            2
        );
        await using var host = new HttpFixture();
        var readers = new EntryReaders();
        foreach (
            string partition in new[]
            {
                "s1.c-acme",
                "s1.c-beta",
                "s2.c-acme",
                "s9.c-acme",
                "default",
            }
        )
        {
            readers.Readers[partition] = new("auditor-1", true);
        }
        await host.StartAsync(
            services: services =>
            {
                services.AddSingleton<ITenantDatabaseRouter>(tenants.Router);
                services.Configure<AuditPartitionOptions>(options =>
                    options.PrefixedPartitionsOnly = true
                );
                AddEntryServices(services, readers, chain, recorder: true);
            },
            map: app =>
                app.MapTasselliAuditEntries(options =>
                    EntryOptions(options, "test.secret.read", "audit-reveal")
                )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        JsonElement acme = await JsonOfAsync(
            await caller.SendAsync("/audit/records/entries?partition=s1.c-acme")
        );
        Assert.Equal(3, acme.GetProperty("items").GetArrayLength());
        JsonElement beta = await JsonOfAsync(
            await caller.SendAsync("/audit/records/entries?partition=s1.c-beta")
        );
        Assert.Equal(2, beta.GetProperty("items").GetArrayLength());
        string betaId = beta.GetProperty("items")[0]
            .GetProperty("id")
            .GetString()!;
        string acmeId = acme.GetProperty("items")[0]
            .GetProperty("id")
            .GetString()!;
        await StatusAsync(
            caller,
            "/audit/records/entries/" + betaId + "?partition=s1.c-beta",
            HttpStatusCode.OK
        );
        foreach (
            string path in new[]
            {
                // Company B's id under company A, in the same database.
                "/audit/records/entries/" + betaId + "?partition=s1.c-acme",
                // Another database never serves a partition it does not name.
                "/audit/records/entries/" + acmeId + "?partition=s2.c-acme",
                "/audit/records/entries?partition=s9.c-acme",
                // Unprefixed partitions name no database under the opt-in.
                "/audit/records/entries?partition=default",
            }
        )
        {
            await StatusAsync(caller, path, HttpStatusCode.NotFound);
        }
    }

    private static async Task<AuditFixture> EntryDataAsync()
    {
        var records = new AuditFixture();
        await records.InitializeAsync();
        using (records.Scope.RunAs(AuditFixture.Staff))
        {
            for (int index = 0; index < 3; index++)
            {
                await using AuditTestContext context =
                    records.CreateDbContext();
                context.Add(
                    new AuditBatch
                    {
                        Name = "B-" + index,
                        Note = "note " + index,
                        Secret = "hidden",
                    }
                );
                await context.SaveChangesAsync();
                records.Clock.Advance(TimeSpan.FromSeconds(1));
            }
        }
        await AuditEntryReaderTests.SealAllAsync(records);
        return records;
    }

    // /audit reveals with test.secret.read, /audit-denied lacks the reveal
    // permission, /audit-noread the read one, /audit-once allows one reveal
    // an hour, /audit-viewed records views and /audit-lenient lets
    // impersonation through its step-up convention.
    private static Task StartEntriesAsync(
        HttpFixture host,
        AuditFixture records,
        AccessChainFixture<AccessChainContext> chain,
        bool impersonation = false,
        bool recorder = true,
        Action<IServiceCollection>? more = null,
        Action<WebApplication>? map = null
    )
    {
        var readers = new EntryReaders();
        readers.Readers["default"] = new("auditor-1", true);
        readers.Readers["other"] = new("auditor-1", true);
        readers.Readers["readonly"] = new("auditor-1", false);
        void Services(IServiceCollection services)
        {
            services.AddSingleton<IDbContextFactory<AuditTestContext>>(records);
            AddEntryServices(services, readers, chain, recorder);
            more?.Invoke(services);
        }
        void Map(WebApplication app)
        {
            app.UseRateLimiter();
            foreach (
                (
                    string prefix,
                    string read,
                    string reveal,
                    string limit
                ) in new[]
                {
                    (
                        "/audit",
                        "test.secret.read",
                        "test.secret.read",
                        "audit-reveal"
                    ),
                    (
                        "/audit-denied",
                        "test.secret.read",
                        "test.secret.denied",
                        "audit-reveal"
                    ),
                    (
                        "/audit-noread",
                        "test.secret.denied",
                        "test.secret.read",
                        "audit-reveal"
                    ),
                    (
                        "/audit-once",
                        "test.secret.read",
                        "test.secret.read",
                        "audit-reveal-once"
                    ),
                    (
                        "/audit-viewed",
                        "test.secret.read",
                        "test.secret.read",
                        "audit-reveal"
                    ),
                    (
                        "/audit-lenient",
                        "test.secret.read",
                        "test.secret.read",
                        "audit-reveal"
                    ),
                }
            )
            {
                app.MapTasselliAuditEntries(options =>
                {
                    EntryOptions(options, reveal, limit, prefix);
                    options.ReadPermission = read;
                    options.RecordViews = prefix == "/audit-viewed";
                    if (prefix == "/audit-lenient")
                    {
                        options.RequireStepUp = routes =>
                            routes
                                .RequireTasselliAssurance(
                                    AuthenticationAssurance.MultiFactor,
                                    TimeSpan.FromMinutes(5),
                                    allowElevation: true
                                )
                                .AllowImpersonation();
                    }
                });
            }
            map?.Invoke(app);
        }
        return impersonation
            ? StartImpersonationAsync(
                host,
                new Authorizer(),
                options => options.ElevationLifetime = TimeSpan.FromMinutes(5),
                Services,
                Map
            )
            : StartIdentityAsync(
                host,
                Admitted(host),
                options => options.ElevationLifetime = TimeSpan.FromMinutes(5),
                Services,
                map: Map
            );
    }

    private static void AddEntryServices(
        IServiceCollection services,
        EntryReaders readers,
        AccessChainFixture<AccessChainContext> chain,
        bool recorder
    )
    {
        services.AddTasselliAssurance();
        services.AddTasselliAuditEntryReader<AuditTestContext>();
        services.AddSingleton<IAuditReadAccess>(readers);
        services.AddSingleton<ISecretProtector>(AuditFixture.Protector);
        services.AddSingleton<IDbContextFactory<AccessChainContext>>(chain);
        if (recorder)
        {
            services.AddTasselliAuditInspectionRecorder<AccessChainContext>();
        }
        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.AddPolicy("audit-read", _ =>
                RateLimitPartition.GetNoLimiter("read")
            );
            options.AddPolicy("audit-reveal", _ =>
                RateLimitPartition.GetNoLimiter("reveal")
            );
            options.AddPolicy("audit-reveal-once", _ =>
                RateLimitPartition.GetFixedWindowLimiter(
                    "once",
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = 1,
                        Window = TimeSpan.FromHours(1),
                        QueueLimit = 0,
                    }
                )
            );
        });
    }

    private static void EntryOptions(
        AuditEntryRouteOptions options,
        string revealPermission,
        string revealLimit,
        string prefix = "/audit"
    )
    {
        options.Prefix = prefix;
        options.ReadPermission = "test.secret.read";
        options.RevealPermission = revealPermission;
        options.ReadRateLimitPolicy = "audit-read";
        options.RevealRateLimitPolicy = revealLimit;
        options.RequireStepUp = routes =>
            routes.RequireTasselliAssurance(
                AuthenticationAssurance.MultiFactor,
                TimeSpan.FromMinutes(5),
                allowElevation: true
            );
    }

    private static WebApplication EntryMappingApp(bool access)
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Services.AddTasselliAuditEntryReader<AuditTestContext>();
        if (access)
        {
            builder.Services.AddSingleton<IAuditReadAccess>(new EntryReaders());
        }
        builder.Services.AddSingleton<IAuditInspectionRecorder>(
            new FailingRecorder()
        );
        builder.Services.AddSingleton<ISecretProtector>(AuditFixture.Protector);
        return builder.Build();
    }

    // A TOTP user whose session is older than the reveal floor.
    private static async Task<(Caller, string)> MultiFactorCallerAsync(
        HttpFixture host
    )
    {
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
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
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(20));
        await caller.RefreshAsync();
        return (caller, secret);
    }

    private static Task<string> FreshProofAsync(
        HttpFixture host,
        Caller caller,
        string secret
    )
    {
        host.State.Base.Clock.Advance();
        return TotpStepUpAsync(caller, host, secret);
    }

    private static async Task StatusAsync(
        Caller caller,
        string path,
        HttpStatusCode status,
        string? proof = null
    )
    {
        using HttpResponseMessage response = proof is null
            ? await caller.SendAsync(path)
            : await caller.SendAsync(path, null, (StepUpHeader, proof));
        Assert.Equal(status, response.StatusCode);
        if (
            status
            is HttpStatusCode.OK
                or HttpStatusCode.BadRequest
                or HttpStatusCode.NotFound
                or HttpStatusCode.ServiceUnavailable
        )
        {
            Assert.Contains(
                "no-store",
                response.Headers.CacheControl?.ToString() ?? ""
            );
        }
    }

    private static async Task<JsonElement> JsonOfAsync(
        HttpResponseMessage response
    )
    {
        using (response)
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            return json.RootElement.Clone();
        }
    }

    private static JsonElement Field(JsonElement entry, string key) =>
        entry
            .GetProperty("fields")
            .EnumerateArray()
            .Single(field => field.GetProperty("key").GetString() == key);

    private sealed class EntryReaders : IAuditReadAccess
    {
        public Dictionary<string, AuditReader> Readers { get; } = [];

        public ValueTask<AuditReader?> ResolveReaderAsync(
            System.Security.Claims.ClaimsPrincipal principal,
            string partition,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(Readers.GetValueOrDefault(partition));
    }

    // Records whether the response had started when the event was written.
    private sealed class OrderRecorder : IAuditInspectionRecorder
    {
        public List<bool> ResponseStarted { get; } = [];
        public IHttpContextAccessor? Http { get; set; }

        public ValueTask RecordAsync(
            AuditInspection inspection,
            CancellationToken cancellationToken
        )
        {
            ResponseStarted.Add(Http?.HttpContext?.Response.HasStarted ?? true);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class ListRecorder : IAuditInspectionRecorder
    {
        public List<AuditInspection> Inspections { get; } = [];

        public ValueTask RecordAsync(
            AuditInspection inspection,
            CancellationToken cancellationToken
        )
        {
            Inspections.Add(inspection);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FailingRecorder : IAuditInspectionRecorder
    {
        public ValueTask RecordAsync(
            AuditInspection inspection,
            CancellationToken cancellationToken
        ) => throw new InvalidOperationException("The access chain is down.");
    }

    private sealed class WeakRequirement(AssuranceRequirement requirement)
        : IAssuranceRequirementMetadata
    {
        public AssuranceRequirement? Requirement { get; } = requirement;
    }
}
