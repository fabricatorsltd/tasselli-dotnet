using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Mailing.MicrosoftGraph;
using Tasselli.Security.DataProtection;

namespace Tasselli.Integrations.Tests;

public sealed class MailboxGrantTests
{
    private static readonly DateTimeOffset At = new(
        2026,
        12,
        26,
        9,
        0,
        0,
        TimeSpan.Zero
    );
    private static readonly MailboxConsentRequest Request = new(
        "microsoft-mail",
        "mailbox",
        null,
        3,
        MailCapability.Send,
        "/settings/mailboxes"
    );
    private static readonly MailboxGrant Grant = new(
        "mailbox",
        null,
        At.UtcTicks,
        "google-mail",
        new string('a', 64),
        MailCapability.Send,
        true,
        At,
        null,
        "sealed"
    );
    private static readonly ProviderAccountKey Account = new(
        "google-mail",
        "https://accounts.google.com",
        "123"
    );
    private static readonly MailboxConsent Consent = new(
        "mailbox",
        null,
        3,
        new AuthenticationSubject("authority", Guid.NewGuid()),
        Account,
        MailProvider.MicrosoftGraph,
        "person@example.com",
        "person@example.com",
        MailCapability.Send,
        At,
        Grant
    );
    private static readonly MailboxGrantSecret Secret = new(
        Account,
        "client",
        ["openid", "email"],
        "refresh-token"
    );

    private readonly DataProtectionSecretProtector _protector = new(
        new EphemeralDataProtectionProvider()
    );

    [Fact]
    public void A_request_asks_for_large_messages_unless_told_otherwise()
    {
        Assert.True(Request.LargeMessages);
        Assert.True(Request.IsValid());
        Assert.True((Request with { LargeMessages = false }).IsValid());
        Assert.True(
            (
                Request with
                {
                    DatabaseIndex = 0,
                    ConnectionId = new string('m', 200),
                    LoginHint = "person@example.com",
                }
            ).IsValid()
        );
    }

    [Theory]
    [InlineData(MailCapability.Send)]
    [InlineData(MailCapability.Read)]
    [InlineData(MailCapability.ListFolders)]
    [InlineData(MailCapability.Send | MailCapability.Read)]
    [InlineData(MailCapability.Read | MailCapability.ListFolders)]
    [InlineData(
        MailCapability.Send | MailCapability.Read | MailCapability.ListFolders
    )]
    public void A_request_and_its_grant_take_the_same_capabilities(
        MailCapability capabilities
    )
    {
        Assert.True((Request with { Capabilities = capabilities }).IsValid());
        Assert.True((Grant with { Capabilities = capabilities }).IsValid());
    }

    [Theory]
    [InlineData("sales@example.com", true)]
    [InlineData("Sales.Team+eu_1@mail-1.example.com", true)]
    [InlineData("", false)]
    [InlineData("sales", false)]
    [InlineData("@example.com", false)]
    [InlineData("..", false)]
    [InlineData("Sales <sales@example.com>", false)]
    [InlineData(" sales@example.com", false)]
    [InlineData("sales@example.com\r\n", false)]
    [InlineData("sales/../me@example.com", false)]
    [InlineData("sales%2F@example.com", false)]
    [InlineData("sales@example.com?x=1", false)]
    [InlineData("sales'@example.com", false)]
    [InlineData("s\u00e8@example.com", false)]
    public void A_shared_mailbox_is_an_address_that_fits_in_a_path(
        string address,
        bool valid
    )
    {
        Assert.Equal(
            valid,
            (Request with { SharedMailbox = address }).IsValid()
        );
        // What is accepted here has to be accepted by the sender and the
        // reader too.
        Assert.True(!valid || GraphSendMail.IsMailboxId(address));
        Assert.False(
            (
                Request with
                {
                    SharedMailbox = new string('a', 309) + "@example.com",
                }
            ).IsValid()
        );
        Assert.DoesNotContain(
            "sales",
            (Request with { SharedMailbox = address }).ToString(),
            StringComparison.OrdinalIgnoreCase
        );
    }

    // The exact text of a grant stored before there were shared mailboxes.
    [Fact]
    public void A_grant_without_a_shared_mailbox_is_sealed_as_before()
    {
        const string before =
            """{"Version":1,"ProviderId":"google-mail","Issuer":"https://accounts.google.com","Subject":"123","ClientId":"client","Scopes":["openid","email"],"RefreshToken":"refresh-token"}""";
        SecretProtectionScope scope = MailboxGrantSeal.Grant("mailbox", null);
        Assert.Equal(
            before,
            _protector.Unprotect(
                scope,
                MailboxGrantSeal.Protect(_protector, scope, Secret)
            )
        );
        MailboxGrantSecret opened = MailboxGrantSeal.Open(
            _protector,
            scope,
            _protector.Protect(scope, before)
        )!;
        Assert.Null(opened.SharedMailbox);
        Assert.True(opened.IsSameMailbox(null));
        Assert.False(opened.IsSameMailbox("sales@example.com"));
    }

    [Fact]
    public void A_shared_mailbox_is_sealed_with_the_grant()
    {
        SecretProtectionScope scope = MailboxGrantSeal.Grant("mailbox", null);
        var shared = new MailboxGrantSecret(
            Account,
            "client",
            ["openid"],
            "refresh-token",
            "sales@example.com"
        );
        MailboxGrantSecret opened = MailboxGrantSeal.Open(
            _protector,
            scope,
            MailboxGrantSeal.Protect(
                _protector,
                scope,
                shared.WithRefreshToken("new")
            )
        )!;
        Assert.Equal("new", opened.RevealRefreshToken());
        Assert.True(opened.IsSameMailbox("Sales@Example.com"));
        Assert.False(opened.IsSameMailbox("support@example.com"));
        Assert.False(opened.IsSameMailbox(null));
        Assert.Throws<ArgumentException>(() =>
            new MailboxGrantSecret(Account, "client", ["openid"], "t", "../me")
        );
    }

    [Fact]
    public void A_request_outside_its_bounds_is_refused() =>
        Assert.All(
            [
                Request with
                {
                    ProviderId = "",
                },
                Request with
                {
                    ProviderId = "Microsoft",
                },
                Request with
                {
                    ProviderId = new string('p', 65),
                },
                Request with
                {
                    ConnectionId = " ",
                },
                Request with
                {
                    ConnectionId = null!,
                },
                Request with
                {
                    ConnectionId = "mail\nbox",
                },
                Request with
                {
                    ConnectionId = new string('m', 201),
                },
                Request with
                {
                    DatabaseIndex = -1,
                },
                Request with
                {
                    ConnectionRevision = -1,
                },
                Request with
                {
                    Capabilities = MailCapability.None,
                },
                Request with
                {
                    Capabilities = MailCapability.VerifyConnection,
                },
                Request with
                {
                    Capabilities =
                        MailCapability.Read | MailCapability.VerifyConnection,
                },
                Request with
                {
                    Capabilities =
                        MailCapability.Send | MailCapability.ListFolders,
                },
                Request with
                {
                    ReturnPath = "https://example.com/",
                },
                Request with
                {
                    ReturnPath = "//example.com",
                },
                // The callback adds the query of its own.
                Request with
                {
                    ReturnPath = "/settings?tab=mail",
                },
                Request with
                {
                    LoginHint = "",
                },
                Request with
                {
                    LoginHint = "person\r\n@example.com",
                },
                Request with
                {
                    LoginHint = new string('a', 321),
                },
            ],
            request => Assert.False(request.IsValid())
        );

    [Fact]
    public void Only_an_ended_grant_can_lack_its_payload_or_its_person()
    {
        MailboxGrant ended = Grant with { EndedAt = At };
        Assert.True(Grant.IsValid());
        Assert.True(ended.IsValid());
        Assert.True(
            (
                ended with
                {
                    SubjectKey = null,
                    ProtectedPayload = null,
                }
            ).IsValid()
        );
        Assert.All(
            [
                Grant with
                {
                    ProtectedPayload = null,
                },
                Grant with
                {
                    SubjectKey = null,
                },
                Grant with
                {
                    SubjectKey = new string('A', 64),
                },
                Grant with
                {
                    SubjectKey = "a",
                },
                Grant with
                {
                    ProtectedPayload = "",
                },
                Grant with
                {
                    ProtectedPayload = new string(
                        'x',
                        MailboxGrant.MaximumPayloadLength + 1
                    ),
                },
                Grant with
                {
                    Version = 0,
                },
                Grant with
                {
                    ProviderId = "Google",
                },
                Grant with
                {
                    ConnectionId = "",
                },
                Grant with
                {
                    DatabaseIndex = -1,
                },
                Grant with
                {
                    Capabilities = MailCapability.None,
                },
                Grant with
                {
                    Capabilities =
                        MailCapability.Send | MailCapability.ListFolders,
                },
                Grant with
                {
                    Capabilities =
                        MailCapability.Read | MailCapability.VerifyConnection,
                },
            ],
            grant => Assert.False(grant.IsValid())
        );
    }

    [Fact]
    public void A_consent_and_its_grant_speak_of_one_connection()
    {
        Assert.True(Consent.IsValid());
        Assert.All(
            [
                Consent with
                {
                    ConnectionId = "Mailbox",
                },
                Consent with
                {
                    DatabaseIndex = 1,
                },
                Consent with
                {
                    ConnectionRevision = -1,
                },
                Consent with
                {
                    Account = Account with { ProviderId = "microsoft-mail" },
                },
                Consent with
                {
                    Account = Account with { Subject = "" },
                },
                Consent with
                {
                    Subject = new AuthenticationSubject(
                        "authority",
                        Guid.Empty
                    ),
                },
                Consent with
                {
                    Provider = (MailProvider)99,
                },
                Consent with
                {
                    MailboxId = "",
                },
                Consent with
                {
                    Address = "a\tb",
                },
                Consent with
                {
                    Capabilities = MailCapability.Read,
                },
                Consent with
                {
                    Grant = Grant with { EndedAt = At },
                },
                Consent with
                {
                    Grant = null!,
                },
            ],
            consent => Assert.False(consent.IsValid())
        );
    }

    [Fact]
    public void A_sealed_grant_opens_for_its_own_row_only()
    {
        string value = MailboxGrantSeal.Protect(
            _protector,
            MailboxGrantSeal.Grant("mailbox", 1),
            Secret
        );

        MailboxGrantSecret opened = Open(MailboxGrantSeal.Grant("mailbox", 1))!;
        Assert.Equal("refresh-token", opened.RevealRefreshToken());
        Assert.Equal("client", opened.ClientId);
        Assert.Equal(Secret.Scopes.AsEnumerable(), opened.Scopes);
        Assert.Equal(Account, opened.Account);
        Assert.Null(Open(MailboxGrantSeal.Grant("Mailbox", 1)));
        Assert.Null(Open(MailboxGrantSeal.Grant("mailbox", 2)));
        Assert.Null(Open(MailboxGrantSeal.Grant("mailbox", null)));
        var id = Guid.NewGuid();
        // A connection can have the id of a revocation.
        string revocation = MailboxGrantSeal.Protect(
            _protector,
            MailboxGrantSeal.Revocation(id, 1),
            Secret
        );
        Assert.NotNull(
            MailboxGrantSeal.Open(
                _protector,
                MailboxGrantSeal.Revocation(id, 1),
                revocation
            )
        );
        Assert.Null(
            MailboxGrantSeal.Open(
                _protector,
                MailboxGrantSeal.Grant(id.ToString("D"), 1),
                revocation
            )
        );

        MailboxGrantSecret? Open(SecretProtectionScope scope) =>
            MailboxGrantSeal.Open(_protector, scope, value);
    }

    [Fact]
    public void Damage_reads_as_nothing_and_an_outage_passes()
    {
        SecretProtectionScope scope = MailboxGrantSeal.Grant("mailbox", null);

        Assert.All(["", "damaged", _protector.Protect(scope, "{}")], value =>
            Assert.Null(MailboxGrantSeal.Open(_protector, scope, value))
        );
        // Whole but for its format, which only a later version can read.
        string later = _protector
            .Unprotect(
                scope,
                MailboxGrantSeal.Protect(_protector, scope, Secret)
            )
            .Replace(
                "\"Version\":1",
                "\"Version\":2",
                StringComparison.Ordinal
            );
        Assert.Contains("\"Version\":2", later, StringComparison.Ordinal);
        Assert.Null(
            MailboxGrantSeal.Open(
                _protector,
                scope,
                _protector.Protect(scope, later)
            )
        );
        Assert.Throws<CryptographicException>(() =>
            MailboxGrantSeal.Open(
                new Unreachable(
                    new CryptographicException("key", new IOException("store"))
                ),
                scope,
                "sealed"
            )
        );
        Assert.Throws<TimeoutException>(() =>
            MailboxGrantSeal.Open(
                new Unreachable(new TimeoutException()),
                scope,
                "sealed"
            )
        );
    }

    // Each can go away by itself, so nothing may be given up for it. Data
    // Protection wraps it as cryptographic.
    [Theory]
    [InlineData(typeof(InvalidOperationException), true)]
    [InlineData(typeof(ObjectDisposedException), false)]
    [InlineData(typeof(ArgumentException), true)]
    public void A_key_store_that_fails_is_no_lost_key(
        Type type,
        bool acceptable
    )
    {
        SecretProtectionScope scope = MailboxGrantSeal.Grant("mailbox", null);
        var error = (Exception)Activator.CreateInstance(type, "")!;
        foreach (
            Exception thrown in new[]
            {
                error,
                new CryptographicException("key", error),
            }
        )
        {
            var protector = new Unreachable(thrown);
            Assert.Same(
                thrown,
                Assert.Throws(thrown.GetType(), () =>
                    MailboxGrantSeal.Open(protector, scope, "sealed")
                )
            );
            // Only a recovery whose operator accepted lost keys.
            object? Accepted() =>
                MailboxGrantSeal.Open(protector, scope, "sealed", true);
            if (acceptable)
            {
                Assert.Null(Accepted());
            }
            else
            {
                Assert.Throws(thrown.GetType(), Accepted);
            }
        }
    }

    // The real one, whose keys are away for a while and then come back.
    [Fact]
    public void A_key_ring_without_keys_gives_nothing_up()
    {
        DirectoryInfo keys = Directory.CreateTempSubdirectory("tasselli-");
        try
        {
            SecretProtectionScope scope = MailboxGrantSeal.Grant("box", null);
            string value = MailboxGrantSeal.Protect(Ring(), scope, Secret);
            string file = Assert.Single(keys.GetFiles()).FullName;
            File.Move(file, file + ".away");

            CryptographicException error =
                Assert.Throws<CryptographicException>(() =>
                    MailboxGrantSeal.Open(Ring(fixedKeys: true), scope, value)
                );
            Assert.IsType<InvalidOperationException>(error.InnerException);

            File.Move(file + ".away", file);
            Assert.NotNull(
                MailboxGrantSeal.Open(Ring(fixedKeys: true), scope, value)
            );
        }
        finally
        {
            keys.Delete(recursive: true);
        }

        DataProtectionSecretProtector Ring(bool fixedKeys = false) =>
            new(DataProtectionProvider.Create(keys, builder =>
                {
                    if (fixedKeys)
                    {
                        builder.DisableAutomaticKeyGeneration();
                    }
                }));
    }

    [Fact]
    public void An_account_is_its_issuer_and_subject()
    {
        Assert.True(
            Secret.IsSameAccount(Account with { ProviderId = "google-other" })
        );
        Assert.False(Secret.IsSameAccount(Account with { Subject = "124" }));
        Assert.False(
            Secret.IsSameAccount(Account with { Issuer = "https://other" })
        );
        MailboxGrantSecret renewed = Secret.WithRefreshToken("new");
        Assert.Equal("new", renewed.RevealRefreshToken());
        Assert.True(renewed.IsSameAccount(Account));
        Assert.DoesNotContain(
            "refresh-token",
            Secret.ToString(),
            StringComparison.Ordinal
        );
    }

    // What was sealed has to fit the request that revokes it.
    [Fact]
    public void A_secret_outside_its_bounds_is_refused()
    {
        Assert.All<Func<MailboxGrantSecret>>(
            [
                () => new(Account, "client", ["openid"], ""),
                () => new(Account, "client", ["openid"], new('t', 16_385)),
                () => new(Account, "client", ["openid"], "a\nb"),
                () => new(Account, " ", ["openid"], "t"),
                () => new(Account, "client", [], "t"),
                () => new(Account, "client", default, "t"),
                () => new(Account, "client", ["openid email"], "t"),
                () => new(Account with { Issuer = "" }, "c", ["openid"], "t"),
                () => new(null!, "client", ["openid"], "t"),
            ],
            create => Assert.Throws<ArgumentException>(create)
        );
        var longest = new MailboxGrantSecret(
            Account,
            new string('c', 256),
            ["openid"],
            new string('t', 16_384)
        );
        _ = new ProviderTokenRevocationRequest(
            longest.Account,
            longest.ClientId,
            longest.RevealRefreshToken(),
            ProviderTokenType.RefreshToken
        );
    }

    [Fact]
    public void A_hold_survives_the_name_of_the_transport()
    {
        var plain = new MailSubmissionException(
            MailFailure.AuthenticationRequired
        );
        var held = new MailSubmissionException(
            MailFailure.AuthenticationRequired
        )
        {
            Hold = true,
        };

        Assert.False(plain.WithTransport(MailTransportNames.Graph).Hold);
        Assert.True(held.WithTransport(MailTransportNames.Graph).Hold);
        Assert.True(
            new MailFailureVerdict(MailRetryDecision.Retry, "x").SpendsAttempt
        );
    }

    [Fact]
    public async Task A_source_without_the_new_member_leaves_large_mail_to_the_options()
    {
        IMailAccessTokenSource source = new Source();

        Assert.Null(
            await source.AllowsLargeMessagesAsync(
                new MailConnection(
                    "mailbox",
                    1,
                    MailProvider.MicrosoftGraph,
                    MailboxOwnership.User,
                    MailAuthentication.DelegatedOAuth,
                    "id",
                    MailCapability.Send,
                    []
                ),
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task A_source_without_the_member_does_not_know_what_is_allowed()
    {
        IMailAccessTokenSource source = new Source();

        Assert.Null(
            await source.AllowsAsync(null!, MailCapability.Read, default)
        );
    }

    // The store the tests of the token source and of the flow use.
    [Fact]
    public async Task A_grant_of_a_later_consent_is_never_written_over()
    {
        var grants = new MemoryMailboxGrants();
        grants.Save(Grant);
        MailboxGrant read = (
            await grants.FindAsync("mailbox", null, CancellationToken.None)
        )!;
        grants.Remove("mailbox");
        grants.Save(Grant with { Version = Grant.Version + 1 });

        Assert.False(
            await grants.TryRenewAsync(read, "old", At, CancellationToken.None)
        );
        Assert.False(
            await grants.TryEndAsync(read, At, CancellationToken.None)
        );
        MailboxGrant current = grants.Get("mailbox")!;
        Assert.Equal("sealed", current.ProtectedPayload);
        Assert.True(
            await grants.TryEndAsync(current, At, CancellationToken.None)
        );
        Assert.Equal(current.Version + 1, grants.Get("mailbox")!.Version);
        Assert.False(
            await grants.TryRenewAsync(
                grants.Get("mailbox")!,
                "new",
                At,
                CancellationToken.None
            )
        );
    }

    private sealed class Source : IMailAccessTokenSource
    {
        public Task<MailAccessToken> GetAsync(
            MailConnection connection,
            MailTokenAudience audience,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class Unreachable(Exception error) : ISecretProtector
    {
        public string Protect(SecretProtectionScope scope, string plaintext) =>
            throw error;

        public string Unprotect(
            SecretProtectionScope scope,
            string ciphertext
        ) => throw error;
    }
}
