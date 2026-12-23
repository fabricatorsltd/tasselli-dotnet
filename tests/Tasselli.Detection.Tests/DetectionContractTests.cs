using System.Collections.Immutable;
using System.Globalization;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Security.Credentials;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Detection;
using Tasselli.Detection.AspNetCore;
using Tasselli.Detection.Drill;
using Tasselli.Detection.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The frozen detection contracts: redaction, rule names, the drill token and
// report format, the table mappings and the optional decoy hooks of the
// authentication services.
public sealed class DetectionContractTests
{
    private const string Secret = "do-not-print-this";

    private static readonly byte[] DrillKey =
    [
        .. Enumerable.Range(0, 32).Select(i => (byte)(0x40 + i)),
    ];

    private static readonly JsonSerializerOptions Web = new(
        JsonSerializerDefaults.Web
    );

    private static readonly Guid RunId = Guid.Parse(
        "6f1c7d2e-35a4-4b8e-9c0d-1e2f3a4b5c6d"
    );

    private const string Nonce = "00112233445566778899aabbccddeeff";

    // HMAC-SHA256 over the 4-byte big-endian length-prefixed fields
    // "fab-drill/1", "POST", the path and query, SHA-256 of the body, the run
    // id bytes in RFC order, the nonce and the 8-byte big-endian timestamp;
    // computed independently of DrillTokenFormat.
    private const string KnownToken =
        "Drill 6f1c7d2e35a44b8e9c0d1e2f3a4b5c6d.00112233445566778899aabbccddeeff"
        + ".1800000000.m7JlrPckCkNboHr34+j0S1IWlGzzbpkD7JV6yoKS3FE=";

    [Fact]
    public void EveryRecordAndOptionsClassRedactsToString()
    {
        AuthenticationSubject subject = new("cloud", TestUserIds.Of(Secret));
        object[] values =
        [
            new AuthenticationAttempt(
                AuthenticationAttemptMethod.Password,
                AuthenticationAttemptOutcome.Rejected,
                DetectionTestTime.Start
            )
            {
                Subject = subject,
                NetworkPartition = Secret,
                ActorKey = Secret,
            },
            new DecoyEntry(
                Guid.NewGuid(),
                DecoyKind.Credential,
                Secret,
                1,
                DetectionTestTime.Start
            )
            {
                PlantedSecret = Secret,
                Login = Secret,
            },
            new DecoyExclusions([Secret], [Secret], [Secret], [Secret]),
            new DecoyAccountSpec(subject, Secret, Secret, Secret),
            new DecoyPersona(Secret, Secret, Secret),
            new PlantedCredential(Guid.NewGuid(), Secret),
            new SecuritySignal(
                Guid.NewGuid(),
                Secret,
                SecuritySeverity.High,
                DetectionTestTime.Start
            )
            {
                Detail = Secret,
                SourcePartition = Secret,
            },
            new SecurityAlert(
                Guid.NewGuid(),
                Secret,
                SecuritySeverity.High,
                DetectionTestTime.Start,
                DetectionTestTime.Start,
                1
            )
            {
                SourceAddress = Secret,
                Detail = Secret,
            },
            new DecoyOptions { ProvisioningActorKey = Secret },
            new DetectionOptions(),
            new DrillOptions { AllowedEnvironments = [Secret] },
            new MailSinkOptions { Sender = Secret },
            new HoneypotOptions { IgnoredSources = [Secret] },
            new WebhookSinkOptions { Secrets = [Secret] },
            new DrillRequest(RunId),
            new DrillReport(
                RunId,
                false,
                [new(Secret, DrillStepStatus.Failed, Secret)]
            ),
            new DrillStepResult(Secret, DrillStepStatus.Failed, Secret),
            new RegistryShard(0, Secret, [1, 2, 3], 1),
        ];
        foreach (object value in values)
        {
            string text = value.ToString()!;
            Assert.StartsWith("[", text, StringComparison.Ordinal);
            Assert.DoesNotContain(Secret, text, StringComparison.Ordinal);
            Assert.DoesNotContain(
                RunId.ToString("D", CultureInfo.InvariantCulture),
                text,
                StringComparison.Ordinal
            );
        }
    }

    [Theory]
    [InlineData("decoy.login.attempt", true)]
    [InlineData("decoy.second-factor.attempt", true)]
    [InlineData("acme.export.bulk-download", true)]
    [InlineData("a.b", true)]
    [InlineData("decoy", false)]
    [InlineData("Decoy.login", false)]
    [InlineData("decoy..login", false)]
    [InlineData("decoy.login.", false)]
    [InlineData(".decoy.login", false)]
    [InlineData("-decoy.login", false)]
    [InlineData("decoy.lo_gin", false)]
    [InlineData("decoy.login attempt", false)]
    [InlineData("", false)]
    public void RuleNamesAreLowercaseDottedIdentifiers(string rule, bool valid)
    {
        Assert.Equal(valid, SecurityRules.IsValid(rule));
    }

    [Fact]
    public void RuleNamesAreAtMost64Characters()
    {
        string name = "a." + new string('b', 62);
        Assert.True(SecurityRules.IsValid(name));
        Assert.False(SecurityRules.IsValid(name + "c"));
    }

    [Fact]
    public void TasselliRuleNamesAreValidAndReserved()
    {
        string[] rules =
        [
            .. typeof(SecurityRules)
                .GetFields(BindingFlags.Public | BindingFlags.Static)
                .Where(field => field.IsLiteral)
                .Select(field => (string)field.GetRawConstantValue()!),
        ];
        Assert.Equal(51, rules.Length);
        Assert.Equal(rules.Length, rules.Distinct().Count());
        foreach (string rule in rules)
        {
            Assert.True(SecurityRules.IsValid(rule), rule);
            Assert.Equal(
                rule != SecurityRules.DecoyCollision,
                SecurityRules.IsReserved(rule)
            );
        }
        Assert.True(SecurityRules.IsReserved("fab.custom"));
        Assert.True(SecurityRules.IsReserved("tasselli.custom"));
        Assert.True(SecurityRules.IsReserved("honeypot.custom"));
        Assert.True(SecurityRules.IsReserved("decoy.custom"));
        Assert.False(SecurityRules.IsReserved("acme.decoy.custom"));
        Assert.False(SecurityRules.IsReserved("fabric.custom"));
    }

    [Fact]
    public void AccessRuleNamesAreFrozen()
    {
        Assert.Equal(
            [
                "tasselli.access.deny",
                "tasselli.access.zone.widened",
                "tasselli.access.address.unknown",
                "tasselli.access.address.dominant",
                "tasselli.access.block.hit",
                "tasselli.access.block.standing",
                "tasselli.access.block.permanent",
                "tasselli.access.country.denied",
                "tasselli.access.gate.late",
                "tasselli.access.gate.missing",
                "tasselli.access.zone.dangling",
                "tasselli.access.remembered.outside",
            ],
            [
                SecurityRules.AccessDeny,
                SecurityRules.AccessZoneWidened,
                SecurityRules.AccessAddressUnknown,
                SecurityRules.AccessAddressDominant,
                SecurityRules.AccessBlockHit,
                SecurityRules.AccessBlockStanding,
                SecurityRules.AccessBlockPermanent,
                SecurityRules.AccessCountryDenied,
                SecurityRules.AccessGateLate,
                SecurityRules.AccessGateMissing,
                SecurityRules.AccessZoneDangling,
                SecurityRules.AccessRememberedOutside,
            ]
        );
    }

    [Fact]
    public void DeviceKeyRuleNamesAreFrozen()
    {
        Assert.Equal(
            [
                "tasselli.device-key.signature",
                "tasselli.device-key.foreign",
                "tasselli.device-key.attestation",
                "tasselli.device-key.attestation-unavailable",
            ],
            [
                SecurityRules.DeviceKeySignature,
                SecurityRules.DeviceKeyForeign,
                SecurityRules.DeviceKeyAttestation,
                SecurityRules.DeviceKeyAttestationUnavailable,
            ]
        );
    }

    [Fact]
    public void DeviceKeyApprovalRuleNamesAreFrozen()
    {
        string[] rules =
        [
            SecurityRules.DeviceKeyApprovalReported,
            SecurityRules.DeviceKeyApprovalMismatch,
            SecurityRules.DeviceKeyApprovalForeign,
        ];
        Assert.Equal(
            [
                "tasselli.device-key-approval.reported",
                "tasselli.device-key-approval.mismatch",
                "tasselli.device-key-approval.foreign",
            ],
            rules
        );
        Assert.All(rules, rule =>
        {
            Assert.True(SecurityRules.IsValid(rule));
            Assert.True(SecurityRules.IsReserved(rule));
        });
    }

    [Fact]
    public void AccountChangeRuleNameIsFrozen() =>
        Assert.Equal(
            "tasselli.account-change.refused",
            SecurityRules.AccountChangeRefused
        );

    [Fact]
    public void ProviderTokenRuleNamesAreFrozen()
    {
        Assert.Equal(
            "tasselli.provider-token.revocation-rejected",
            SecurityRules.ProviderTokenRevocationRejected
        );
        Assert.True(
            SecurityRules.IsValid(SecurityRules.ProviderTokenRevocationRejected)
        );
        Assert.True(
            SecurityRules.IsReserved(
                SecurityRules.ProviderTokenRevocationRejected
            )
        );
        Assert.Equal(
            "tasselli.provider-token.subject-mismatch",
            SecurityRules.ProviderTokenSubjectMismatch
        );
        Assert.True(
            SecurityRules.IsValid(SecurityRules.ProviderTokenSubjectMismatch)
        );
        Assert.True(
            SecurityRules.IsReserved(SecurityRules.ProviderTokenSubjectMismatch)
        );
    }

    [Fact]
    public void ErrorCodesAreUnderTheDetectionPrefix()
    {
        string[] codes =
        [
            .. typeof(DetectionErrors)
                .GetFields(BindingFlags.Public | BindingFlags.Static)
                .Select(field => (string)field.GetRawConstantValue()!),
        ];
        Assert.Equal(12, codes.Length);
        Assert.All(codes, code =>
            Assert.StartsWith("Detection.", code, StringComparison.Ordinal)
        );
    }

    [Fact]
    public void TheDrillTokenMatchesItsKnownAnswer()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        string token = DrillTokenFormat.Create(
            DrillKey,
            "post",
            "/auth/identity/login/browser/password?x=1",
            "{\"login\":\"drill@example.test\"}"u8,
            RunId,
            Nonce,
            now
        );
        Assert.Equal(KnownToken, token);
        Assert.True(
            DrillTokenFormat.TryVerify(
                DrillKey,
                token,
                "POST",
                "/auth/identity/login/browser/password?x=1",
                "{\"login\":\"drill@example.test\"}"u8,
                now.AddMinutes(5),
                out Guid runId,
                out string nonce
            )
        );
        Assert.Equal(RunId, runId);
        Assert.Equal(Nonce, nonce);

        // A fresh nonce per request.
        string first = DrillTokenFormat.Create(
            DrillKey,
            "GET",
            "/",
            [],
            RunId,
            now
        );
        string second = DrillTokenFormat.Create(
            DrillKey,
            "GET",
            "/",
            [],
            RunId,
            now
        );
        Assert.NotEqual(first, second);
    }

    [Fact]
    public void EveryBoundFieldOfTheDrillTokenIsChecked()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        byte[] body = Encoding.UTF8.GetBytes("{\"a\":1}");
        string token = DrillTokenFormat.Create(
            DrillKey,
            "POST",
            "/drill",
            body,
            RunId,
            Nonce,
            now
        );
        Assert.True(Verify(token, "POST", "/drill", body, now));

        Assert.False(Verify(token, "PUT", "/drill", body, now));
        Assert.False(Verify(token, "POST", "/drill?x", body, now));
        Assert.False(
            Verify(
                token,
                "POST",
                "/drill",
                Encoding.UTF8.GetBytes("{\"a\":2}"),
                now
            )
        );
        Assert.False(
            Verify(token, "POST", "/drill", body, now.AddSeconds(301))
        );
        Assert.False(
            Verify(token, "POST", "/drill", body, now.AddSeconds(-301))
        );
        Assert.False(
            DrillTokenFormat.TryVerify(
                [.. DrillKey.Select(value => (byte)(value ^ 1))],
                token,
                "POST",
                "/drill",
                body,
                now,
                out _,
                out _
            )
        );
        string[] parts = token["Drill ".Length..].Split('.');
        string otherRun = Guid.NewGuid()
            .ToString("N", CultureInfo.InvariantCulture);
        string otherNonce = "ffeeddccbbaa99887766554433221100";
        string[] tampered =
        [
            Join(otherRun, parts[1], parts[2], parts[3]),
            Join(parts[0], otherNonce, parts[2], parts[3]),
            Join(
                parts[0],
                parts[1],
                (
                    long.Parse(parts[2], CultureInfo.InvariantCulture) + 1
                ).ToString(CultureInfo.InvariantCulture),
                parts[3]
            ),
            Join(parts[0], parts[1], parts[2], Flip(parts[3])),
            "Bearer " + token["Drill ".Length..],
            token + ".x",
            token.ToUpperInvariant(),
        ];
        foreach (string value in tampered)
        {
            Assert.False(Verify(value, "POST", "/drill", body, now), value);
        }
        Assert.False(Verify(null, "POST", "/drill", body, now));
    }

    [Fact]
    public void ADrillTokenNeedsAKeyARunIdAndAHexNonce()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);

        Assert.Throws<ArgumentException>(() =>
            DrillTokenFormat.Create([], "POST", "/drill", [], RunId, Nonce, now)
        );
        Assert.Throws<ArgumentException>(() =>
            DrillTokenFormat.Create(
                DrillKey,
                "POST",
                "/drill",
                [],
                Guid.Empty,
                Nonce,
                now
            )
        );
        Assert.Throws<ArgumentException>(() =>
            DrillTokenFormat.Create(
                DrillKey,
                "POST",
                "/drill",
                [],
                RunId,
                "not-a-nonce",
                now
            )
        );
    }

    // A timestamp five minutes ahead still verifies, a zero-padded timestamp
    // of 19 digits parses to the same instant, and a 16-letter method and a
    // 2048-character path are the longest a token binds.
    [Fact]
    public void ADrillTokenHoldsAtTheEdgesOfItsBounds()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        byte[] body = Encoding.UTF8.GetBytes("{\"a\":1}");
        string token = DrillTokenFormat.Create(
            DrillKey,
            "POST",
            "/drill",
            body,
            RunId,
            Nonce,
            now
        );
        string[] parts = token["Drill ".Length..].Split('.');

        Assert.True(
            Verify(token, "POST", "/drill", body, now.AddSeconds(-300))
        );
        Assert.True(
            Verify(
                Join(parts[0], parts[1], parts[2].PadLeft(19, '0'), parts[3]),
                "POST",
                "/drill",
                body,
                now
            )
        );
        Assert.False(
            Verify(
                Join(parts[0], parts[1], parts[2].PadLeft(20, '0'), parts[3]),
                "POST",
                "/drill",
                body,
                now
            )
        );

        string method = new('M', 16);
        string path = "/" + new string('p', 2047);
        string longest = DrillTokenFormat.Create(
            DrillKey,
            method,
            path,
            body,
            RunId,
            Nonce,
            now
        );
        Assert.True(Verify(longest, method, path, body, now));
        Assert.Throws<ArgumentException>(() =>
            DrillTokenFormat.Create(
                DrillKey,
                method + "M",
                path,
                body,
                RunId,
                Nonce,
                now
            )
        );
        Assert.Throws<ArgumentException>(() =>
            DrillTokenFormat.Create(
                DrillKey,
                method,
                path + "p",
                body,
                RunId,
                Nonce,
                now
            )
        );
    }

    [Fact]
    public void TheDrillReportJsonUsesCamelCaseAndStatusNames()
    {
        var report = new DrillReport(
            RunId,
            false,
            [
                new(
                    SecurityRules.DecoyLoginAttempt,
                    DrillStepStatus.Passed,
                    null
                ),
                new(
                    SecurityRules.HoneypotHits,
                    DrillStepStatus.Skipped,
                    "proxy"
                ),
            ]
        );
        string json = JsonSerializer.Serialize(report, Web);
        Assert.Equal(
            "{\"runId\":\"6f1c7d2e-35a4-4b8e-9c0d-1e2f3a4b5c6d\",\"passed\":false,"
                + "\"steps\":[{\"rule\":\"decoy.login.attempt\",\"status\":\"Passed\",\"reason\":null},"
                + "{\"rule\":\"honeypot.hits\",\"status\":\"Skipped\",\"reason\":\"proxy\"}]}",
            json
        );
        DrillReport back = JsonSerializer.Deserialize<DrillReport>(json, Web)!;
        Assert.Equal(DrillStepStatus.Skipped, back.Steps[1].Status);
    }

    [Fact]
    public void ExclusionsParseUserIdsOncePerKeyType()
    {
        var exclusions = new DecoyExclusions(["1", "2"], [], [], []);
        int parses = 0;
        ImmutableArray<long> first = exclusions.UserIdsAs(value =>
        {
            parses++;
            return long.Parse(value, CultureInfo.InvariantCulture);
        });
        ImmutableArray<long> second = exclusions.UserIdsAs(value =>
        {
            parses++;
            return long.Parse(value, CultureInfo.InvariantCulture);
        });
        Assert.Equal<long>([1, 2], first);
        Assert.Equal(first, second);
        Assert.Equal(2, parses);
        Assert.Equal<string>(["1", "2"], exclusions.UserIdsAs(value => value));

        // A copy with other ids parses its own.
        DecoyExclusions copy = exclusions with { UserIds = ["3"] };
        Assert.Equal<long>(
            [3],
            copy.UserIdsAs(value =>
                long.Parse(value, CultureInfo.InvariantCulture)
            )
        );
        Assert.Equal(exclusions, exclusions with { });
        Assert.Empty(
            new DecoyExclusions(default, [], [], []).UserIdsAs(value =>
                long.Parse(value, CultureInfo.InvariantCulture)
            )
        );
    }

    [Fact]
    public void AGateWithoutACatalogMatchesNothingAndObserverFailuresAreSwallowed()
    {
        var disabled = DecoyGate.Create(null, [new RecordingAttemptObserver()]);
        Assert.Same(DecoyGate.Disabled, disabled);
        Assert.False(disabled.Enabled);
        Assert.False(
            disabled.TryMatchSubject(
                new("cloud", TestUserIds.Of("user-1")),
                out _
            )
        );
        Assert.False(disabled.TryMatchLogin("alice@example.com", out _));
        Assert.Null(disabled.MatchCredential("selector"));

        var catalog = new FakeDecoyCatalog();
        DecoyEntry entry = catalog.AddAccount(
            new("cloud", TestUserIds.Of("decoy-1")),
            "decoy@example.test"
        );
        var throwing = new RecordingAttemptObserver { Throw = true };
        var recording = new RecordingAttemptObserver();
        var gate = DecoyGate.Create(catalog, [throwing, recording]);
        Assert.True(
            gate.TryMatchSubject(
                new("cloud", TestUserIds.Of("decoy-1")),
                out Guid id
            )
        );
        Assert.Equal(entry.Id, id);
        Assert.True(gate.TryMatchLogin("decoy@example.test", out id));
        Assert.Equal(entry.Id, id);
        // The catalog compares the login as the path normalized it.
        Assert.False(gate.TryMatchLogin("DECOY@example.test", out _));
        Assert.False(gate.TryMatchSubject(null, out _));
        gate.Report(Attempt());
        Assert.Single(throwing.Attempts);
        Assert.Single(recording.Attempts);
    }

    [Fact]
    public void ACatalogThatThrowsIsTreatedAsNoDecoy()
    {
        var gate = DecoyGate.Create(new ThrowingDecoyCatalog(), []);
        Assert.True(gate.Enabled);
        Assert.False(
            gate.TryMatchSubject(
                new("cloud", TestUserIds.Of("user-1")),
                out Guid id
            )
        );
        Assert.Equal(Guid.Empty, id);
        Assert.False(gate.TryMatchLogin("alice@example.com", out id));
        Assert.Equal(Guid.Empty, id);
        Assert.Null(gate.MatchCredential("selector"));
    }

    [Fact]
    public void SinkNamesAreValidatedAndUniqueAcrossSinkPackages()
    {
        var services = new ServiceCollection();
        var builder = new SecurityAlertsBuilder(services);
        builder.AddMailSink("ops.mail", MailSink);
        builder.AddWebhookSink("ops-hook", WebhookSink);
        Assert.Throws<InvalidOperationException>(() =>
            builder.AddWebhookSink("ops.mail", WebhookSink)
        );
        Assert.Throws<InvalidOperationException>(() =>
            new SecurityAlertsBuilder(services).AddMailSink(
                "ops-hook",
                MailSink
            )
        );
        Assert.Throws<ArgumentException>(() =>
            builder.AddMailSink("Ops", MailSink)
        );
        Assert.Throws<ArgumentException>(() =>
            builder.AddWebhookSink(new string('a', 65), WebhookSink)
        );
        builder.AddWebhookSink(new string('a', 64), WebhookSink);
        Assert.Throws<ArgumentException>(() =>
            builder.AddMailSink("", MailSink)
        );
        // Another host keeps its own names.
        new SecurityAlertsBuilder(new ServiceCollection()).AddMailSink(
            "ops.mail",
            MailSink
        );
    }

    [Theory]
    [InlineData(null)]
    [InlineData("det")]
    public void TheTablesMapAsDesignedOnSqlite(string? schema)
    {
        using var context = new DetectionModelContext(
            new DbContextOptionsBuilder<DetectionModelContext>()
                .UseSqlite("Data Source=:memory:")
                .EnableServiceProviderCaching(false)
                .Options,
            schema
        );
        IModel model = context.Model;

        IEntityType registry = Entity<DecoyRegistryShardRecord>(
            model,
            "security_decoy_registry",
            schema
        );
        Column(registry, "ShardId", "INTEGER", null, false);
        Column(registry, "KeyId", "TEXT", 64, false);
        Column(registry, "Ciphertext", "BLOB", 4 * 1024 * 1024 + 28, false);
        Column(registry, "Version", "INTEGER", null, false);
        Column(registry, "UpdatedUtcTicks", "INTEGER", null, false);
        Assert.True(registry.FindProperty("Version")!.IsConcurrencyToken);
        Key(registry, "ShardId");
        Indexes(registry);

        IEntityType signals = Entity<SecuritySignalRecord>(
            model,
            "security_signals",
            schema
        );
        Column(signals, "Id", "TEXT", null, false);
        Column(signals, "HourBucket", "INTEGER", null, false);
        Column(signals, "SubjectTag", "TEXT", 64, true);
        Column(signals, "PlacementTag", "TEXT", 64, true);
        Column(signals, "Sealed", "BLOB", 1052, false);
        Column(signals, "DrillRunId", "TEXT", null, true);
        Column(signals, "ExpiresBucket", "INTEGER", null, false);
        Key(signals, "Id");
        Indexes(
            signals,
            "HourBucket",
            "ExpiresBucket",
            "SubjectTag,HourBucket",
            "DrillRunId"
        );

        IEntityType markers = Entity<SecurityAlertMarkerRecord>(
            model,
            "security_alert_markers",
            schema
        );
        Column(markers, "Key", "TEXT", 64, false);
        Column(markers, "AlertId", "TEXT", null, true);
        Column(markers, "Count", "INTEGER", null, false);
        Column(markers, "DeliveredCount", "INTEGER", null, false);
        Column(markers, "WindowEndBucket", "INTEGER", null, false);
        Column(markers, "ExpiresBucket", "INTEGER", null, false);
        Column(markers, "DrillRunId", "TEXT", null, true);
        Key(markers, "Key");
        Indexes(markers, "WindowEndBucket", "ExpiresBucket", "DrillRunId");

        IEntityType deliveries = Entity<SecurityAlertDeliveryRecord>(
            model,
            "security_alert_deliveries",
            schema
        );
        Column(deliveries, "Id", "TEXT", null, false);
        Column(deliveries, "AlertId", "TEXT", null, false);
        Column(deliveries, "Sink", "TEXT", 64, false);
        Column(deliveries, "State", "INTEGER", null, false);
        Column(deliveries, "Attempts", "INTEGER", null, false);
        Column(deliveries, "DueUtcTicks", "INTEGER", null, false);
        Column(deliveries, "LeaseToken", "TEXT", null, true);
        Column(deliveries, "LeaseExpiresUtcTicks", "INTEGER", null, true);
        Column(deliveries, "LastStatusCode", "INTEGER", null, true);
        Column(deliveries, "LastFailure", "INTEGER", null, true);
        Column(deliveries, "Sealed", "BLOB", 4124, false);
        Column(deliveries, "CreatedBucket", "INTEGER", null, false);
        Column(deliveries, "CompletedBucket", "INTEGER", null, true);
        Column(deliveries, "DrillRunId", "TEXT", null, true);
        Key(deliveries, "Id");
        Indexes(
            deliveries,
            "State,DueUtcTicks",
            "State,LeaseExpiresUtcTicks",
            "DrillRunId"
        );
        Assert.Equal(4, model.GetEntityTypes().Count());
    }

    [Fact]
    public void TheTablesUseTheDesignedSqlServerTypes()
    {
        using var context = new DetectionModelContext(
            new DbContextOptionsBuilder<DetectionModelContext>()
                .UseSqlServer("Server=unused;Database=unused")
                .EnableServiceProviderCaching(false)
                .Options,
            null
        );
        IModel model = context.Model;
        IEntityType registry = model.FindEntityType(
            typeof(DecoyRegistryShardRecord)
        )!;
        IEntityType signals = model.FindEntityType(
            typeof(SecuritySignalRecord)
        )!;
        IEntityType deliveries = model.FindEntityType(
            typeof(SecurityAlertDeliveryRecord)
        )!;
        Assert.Equal(
            "varbinary(max)",
            registry.FindProperty("Ciphertext")!.GetColumnType()
        );
        Assert.Equal(
            "nvarchar(64)",
            registry.FindProperty("KeyId")!.GetColumnType()
        );
        Assert.Equal("int", registry.FindProperty("ShardId")!.GetColumnType());
        Assert.Equal(
            "varbinary(1052)",
            signals.FindProperty("Sealed")!.GetColumnType()
        );
        Assert.Equal(
            "uniqueidentifier",
            signals.FindProperty("Id")!.GetColumnType()
        );
        Assert.Equal(
            "bigint",
            signals.FindProperty("HourBucket")!.GetColumnType()
        );
        Assert.Equal(
            "varbinary(4124)",
            deliveries.FindProperty("Sealed")!.GetColumnType()
        );
        Assert.Equal("int", deliveries.FindProperty("State")!.GetColumnType());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EveryGatedServiceResolvesWithAndWithoutDetection(
        bool detection
    )
    {
        var catalog = new FakeDecoyCatalog();
        var observer = new RecordingAttemptObserver();
        LoginHost prepared = await LoginHost.PrepareAsync(
            identity: options => options.Password.ResetEnabled = true,
            services: services =>
            {
                services.AddSingleton<IEmailLinkLoginMailer>(
                    new EmailLinkLoginTests.LinkMailer()
                );
                services.AddSingleton(Inert<ICredentialStore>());
                services.AddSingleton(Inert<ICredentialAuthority>());
                services.AddTasselliCredentials();
                if (detection)
                {
                    services.AddSingleton<IDecoyCatalog>(catalog);
                    services.AddSingleton<IAuthenticationAttemptObserver>(
                        observer
                    );
                }
            }
        );
        await using (prepared)
        {
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.WebHost.UseTestServer();
            builder.Host.UseDefaultServiceProvider(options =>
            {
                options.ValidateOnBuild = true;
                options.ValidateScopes = true;
            });
            prepared.AddServices(builder.Services);
            await using WebApplication app = builder.Build();
            using IServiceScope scope = app.Services.CreateScope();
            IServiceProvider services = scope.ServiceProvider;
            DecoyGate[] gates =
            [
                services.GetRequiredService<PasswordCredentialService>().Decoys,
                services.GetRequiredService<LoginFlowService>().Decoys,
                services.GetRequiredService<EmailLinkLoginService>().Decoys,
                services.GetRequiredService<PasswordResetService>().Decoys,
                services.GetRequiredService<CredentialService>().Decoys,
                services.GetRequiredService<InteractiveSessionService>().Decoys,
                services.GetRequiredService<DecoyGate>(),
            ];
            Assert.NotNull(services.GetRequiredService<LoginNetworkKeys>());
            foreach (DecoyGate gate in gates)
            {
                Assert.Equal(detection, gate.Enabled);
                gate.Report(Attempt());
            }
            Assert.Equal(detection ? gates.Length : 0, observer.Attempts.Count);
        }
    }

    [Fact]
    public void ARegistrationStateIsSharedByOneServiceCollection()
    {
        var services = new ServiceCollection();
        Assert.Same(
            DetectionRegistrationState.For(services),
            DetectionRegistrationState.For(services)
        );
        Assert.NotSame(
            DetectionRegistrationState.For(services),
            DetectionRegistrationState.For(new ServiceCollection())
        );
    }

    [Fact]
    public void ATableNameMustBeNonBlankAndAtMost128Characters()
    {
        foreach (string table in new[] { " ", new string('t', 129) })
        {
            ArgumentException error = Assert.Throws<ArgumentException>(() =>
                new ModelBuilder().ApplyConfiguration(
                    new SecuritySignalConfiguration(table: table)
                )
            );
            Assert.Equal("table", error.ParamName);
        }
        new ModelBuilder().ApplyConfiguration(
            new SecuritySignalConfiguration(table: new string('t', 128))
        );
    }

    private static void MailSink(MailSinkOptions options)
    {
        options.Recipients = ["security@example.test"];
        options.Sender = "alerts@example.test";
    }

    private static void WebhookSink(WebhookSinkOptions options)
    {
        options.Endpoint = new Uri("https://alerts.example.test/hook");
        options.Secrets = ["whsec_" + Convert.ToBase64String(new byte[32])];
    }

    private static AuthenticationAttempt Attempt() =>
        new(
            AuthenticationAttemptMethod.Password,
            AuthenticationAttemptOutcome.Rejected,
            DetectionTestTime.Start
        );

    private static bool Verify(
        string? token,
        string method,
        string path,
        byte[] body,
        DateTimeOffset now
    ) =>
        DrillTokenFormat.TryVerify(
            DrillKey,
            token,
            method,
            path,
            body,
            now,
            out _,
            out _
        );

    private static string Join(params string[] parts) =>
        "Drill " + string.Join('.', parts);

    private static string Flip(string base64)
    {
        byte[] mac = Convert.FromBase64String(base64);
        mac[0] ^= 1;
        return Convert.ToBase64String(mac);
    }

    private static IEntityType Entity<T>(
        IModel model,
        string table,
        string? schema
    )
    {
        IEntityType entity = model.FindEntityType(typeof(T))!;
        Assert.Equal(table, entity.GetTableName());
        Assert.Equal(schema, entity.GetSchema());
        return entity;
    }

    private static void Column(
        IEntityType entity,
        string name,
        string type,
        int? maxLength,
        bool nullable
    )
    {
        IProperty property = entity.FindProperty(name)!;
        Assert.NotNull(property);
        Assert.Equal(type, property.GetColumnType());
        Assert.Equal(maxLength, property.GetMaxLength());
        Assert.Equal(nullable, property.IsNullable);
        Assert.Null(property.GetDefaultValueSql());
        Assert.NotEqual(true, property.IsFixedLength());
    }

    private static void Key(IEntityType entity, string name)
    {
        IKey key = entity.FindPrimaryKey()!;
        Assert.Equal(name, Assert.Single(key.Properties).Name);
        Assert.Equal(ValueGenerated.Never, key.Properties[0].ValueGenerated);
    }

    private static void Indexes(IEntityType entity, params string[] expected)
    {
        IIndex[] indexes = [.. entity.GetIndexes()];
        Assert.Equal(
            expected.Order(StringComparer.Ordinal),
            indexes
                .Select(index =>
                    string.Join(',', index.Properties.Select(p => p.Name))
                )
                .Order(StringComparer.Ordinal)
        );
        Assert.All(indexes, index => Assert.Null(index.GetFilter()));
        Assert.All(indexes, index => Assert.False(index.IsUnique));
        Assert.Empty(entity.GetForeignKeys());
    }

    private static T Inert<T>()
        where T : class => DispatchProxy.Create<T, InertProxy>();

    public class InertProxy : DispatchProxy
    {
        protected override object? Invoke(
            MethodInfo? targetMethod,
            object?[]? args
        ) => throw new NotSupportedException();
    }

    private sealed class DetectionModelContext(
        DbContextOptions<DetectionModelContext> options,
        string? schema
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.AddTasselliSecurityAlertTables(schema);
            modelBuilder.AddTasselliDecoyRegistryTable(schema);
        }
    }
}
