using System.Collections.Immutable;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Recovery;

namespace Tasselli.Integrations.Tests;

public sealed class RecoveryContractsTests
{
    [Fact]
    public void Events_and_requests_print_no_data()
    {
        var subject = new AuthenticationSubject("authority", Guid.NewGuid());
        RecoveryEvent[] events =
        [
            new SubjectErased(
                new SubjectErasureRequest(subject, "ops:someone")
            ),
            new SubjectToSecure(subject, true, FactorResetScope.Passkeys),
            new ApiKeyRevoked("key-id"),
            new WebhookWithdrawn(Guid.NewGuid()),
            new MailboxDisconnected("mailbox-id"),
            new CalendarDisconnected("calendar-id"),
        ];

        Assert.All(events, item =>
            Assert.Equal("[recovery event]", item.ToString())
        );
        Assert.Equal(
            "[recovery request]",
            new RecoveryRequest(
                FakeRecoveryContext.RestorePoint,
                "ops:someone"
            ).ToString()
        );
    }

    [Fact]
    public void A_report_names_each_step_with_its_counts_in_order()
    {
        var run = Guid.NewGuid();
        var erasure = Guid.NewGuid();
        var report = new RecoveryReport(
            run,
            RecoveryPurpose.Production,
            true,
            false,
            FakeRecoveryContext.RestorePoint,
            [
                new(
                    "tasselli.mail",
                    new(
                        RecoveryOutcome.Done,
                        ImmutableDictionary<string, long>
                            .Empty.Add("skipped", 3)
                            .Add("later", 20)
                            .Add("held", 1500)
                            .Add("expiring", 4)
                    )
                ),
                new("tasselli.alerts", new(RecoveryOutcome.NotApplicable, [])),
            ],
            [erasure]
        );

        Assert.Equal(
            [
                $"Recovery {run:D}, purpose Production: failed",
                "Newest row: 2026-11-18 11:00:00Z",
                "tasselli.mail: Done (expiring 4, held 1500, later 20, skipped 3)",
                "tasselli.alerts: NotApplicable",
                $"Incomplete erasures: {erasure:D}",
                "",
            ],
            report.ToText().Split(Environment.NewLine)
        );
    }

    // A step names the type that refused, and a store its table.
    [Fact]
    public void A_count_can_have_spaces_and_the_name_of_a_type()
    {
        var report = new RecoveryReport(
            Guid.NewGuid(),
            RecoveryPurpose.Production,
            true,
            false,
            null,
            [
                new(
                    "tasselli.passwords",
                    new(
                        RecoveryOutcome.Failed,
                        ImmutableDictionary<string, long>
                            .Empty.Add("refused by VaultPasswords`1", 1)
                            .Add("product.users/user rows", 2)
                    )
                ),
            ],
            []
        );

        Assert.Contains(
            "tasselli.passwords: Failed (product.users/user rows 2, refused by VaultPasswords`1 1)",
            report.ToText().Split(Environment.NewLine)
        );
    }

    // An operator who reads "succeeded" starts the hosts.
    [Theory]
    [InlineData(true, true, ": succeeded")]
    [InlineData(true, false, ": failed")]
    [InlineData(false, true, ", dry run: nothing was written, no step failed")]
    [InlineData(false, false, ", dry run: nothing was written, a step failed")]
    public void The_first_line_says_whether_the_run_wrote(
        bool applied,
        bool succeeded,
        string text
    )
    {
        var run = Guid.NewGuid();
        foreach (RecoveryPurpose purpose in Enum.GetValues<RecoveryPurpose>())
        {
            var report = new RecoveryReport(
                run,
                purpose,
                applied,
                succeeded,
                null,
                default,
                default
            );

            Assert.Equal(
                [
                    $"Recovery {run:D}, purpose {purpose}{text}",
                    "Newest row: not known",
                    "",
                ],
                report.ToText().Split(Environment.NewLine)
            );
        }
    }
}
