using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

public sealed class MailboxRenewalTests
{
    private const string Id = "mailbox";
    private const string Client = "6f1a7c1e-93f5-4a0b-8b0f-7a1c2d3e4f50";
    private const string Directory = "0b3f0f5c-2f8e-4a57-9d5e-3c1b7a9d2e11";
    private const string MicrosoftIssuer =
        "https://login.microsoftonline.com/" + Directory + "/v2.0";
    private const string Google = "google-mail";
    private const string Microsoft = "microsoft-mail";
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(60);

    [Fact]
    public async Task MicrosoftIsAskedAtTheDirectoryOfTheAccountWithTheSealedScopes()
    {
        await using var f = new Fixture();
        f.Provider.Answer = _ => Tokens("access-1", "refresh-2");
        MailboxGrant grant = f.Save(f.Grant(Microsoft));
        f.Clock.Now += TimeSpan.FromMinutes(5);

        MailboxRenewal renewal = await f.RenewAsync(grant);

        Assert.Equal("access-1", renewal.RevealAccessToken());
        Assert.Equal(MailTokenAudience.MicrosoftGraph, renewal.Audience);
        Assert.Equal(f.Clock.Now.AddHours(1), renewal.ExpiresAt);
        SeenRequest request = Assert.Single(f.Provider.Seen);
        Assert.Equal(
            "https://login.microsoftonline.com/"
                + Directory
                + "/oauth2/v2.0/token",
            request.Uri.AbsoluteUri
        );
        Assert.Equal(
            new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = "refresh-1",
                ["scope"] = "openid Mail.Send",
                ["client_id"] = Client,
                ["client_secret"] = "web-secret",
            },
            request.Form
        );
        MailboxGrant stored = f.Store.Get(Id)!;
        Assert.Equal(grant.Version + 1, stored.Version);
        Assert.Equal(f.Clock.Now, stored.RenewedAt);
        MailboxGrantSecret secret = f.Open(stored);
        Assert.Equal("refresh-2", secret.RevealRefreshToken());
        Assert.Equal<string>(["openid", "Mail.Send"], secret.Scopes);
        Assert.Equal(Client.ToUpperInvariant(), secret.ClientId);
    }

    // Lost here, the next flow could connect any other mailbox.
    [Fact]
    public async Task ARenewalKeepsTheSharedMailboxAndSaysWhatTheConsentCovers()
    {
        await using var f = new Fixture();
        f.Provider.Answer = _ => Tokens("access", "refresh-2");
        MailboxGrant own = f.Grant(Microsoft);
        MailboxGrantSecret secret = f.Open(own);
        MailboxGrant grant = f.Save(
            own with
            {
                Capabilities = MailCapability.Read,
                ProtectedPayload = MailboxGrantSeal.Protect(
                    f.Protector,
                    MailboxGrantSeal.Grant(Id, null),
                    new(
                        secret.Account,
                        secret.ClientId,
                        ["openid", "Mail.Read.Shared"],
                        "refresh-1",
                        "sales@example.com"
                    )
                ),
            }
        );

        MailboxRenewal renewal = await f.RenewAsync(grant);

        Assert.Equal("sales@example.com", renewal.MailboxId);
        Assert.Equal(MailCapability.Read, renewal.Capabilities);
        MailboxGrantSecret stored = f.Open(f.Store.Get(Id)!);
        Assert.Equal("refresh-2", stored.RevealRefreshToken());
        Assert.Equal("sales@example.com", stored.SharedMailbox);
        Assert.Equal(
            "openid Mail.Read.Shared",
            Assert.Single(f.Provider.Seen).Form["scope"]
        );

        Assert.Equal(
            secret.Account.Subject,
            (await f.RenewAsync(f.Grant(Microsoft))).MailboxId
        );
    }

    [Theory]
    [InlineData(null)]
    [InlineData("refresh-1")]
    public async Task ATokenThatDidNotChangeStoresTheTimeOnceADay(
        string? returned
    )
    {
        await using var f = new Fixture();
        f.Provider.Answer = _ => Tokens("access", returned);
        MailboxGrant grant = f.Save(f.Grant(Google));
        f.Clock.Now += TimeSpan.FromHours(23);
        MailboxRenewal renewal = await f.RenewAsync(grant);
        Assert.Equal(MailTokenAudience.Gmail, renewal.Audience);
        Assert.Equal(
            FixedRevocationTransport.GoogleToken,
            Assert.Single(f.Provider.Seen).Uri
        );
        Assert.Equal(grant, f.Store.Get(Id));

        f.Clock.Now += TimeSpan.FromHours(1);
        await f.RenewAsync(grant);
        MailboxGrant stored = f.Store.Get(Id)!;
        Assert.Equal(grant.Version + 1, stored.Version);
        Assert.Equal(f.Clock.Now, stored.RenewedAt);
        Assert.Equal(grant.ProtectedPayload, stored.ProtectedPayload);

        await f.RenewAsync(stored);
        Assert.Equal(1, f.Store.Writes);
    }

    [Theory]
    [InlineData(Google, 400, "invalid_grant", "AuthenticationRequired", true)]
    [InlineData(
        Microsoft,
        400,
        "invalid_grant",
        "AuthenticationRequired",
        true
    )]
    [InlineData(
        Microsoft,
        400,
        "interaction_required",
        "AuthenticationRequired",
        true
    )]
    [InlineData(
        Microsoft,
        400,
        "consent_required",
        "AuthenticationRequired",
        true
    )]
    [InlineData(
        Google,
        400,
        "admin_policy_enforced",
        "AuthenticationRequired",
        true
    )]
    [InlineData(
        Microsoft,
        400,
        "admin_policy_enforced",
        "InvalidConfiguration",
        false
    )]
    [InlineData(Google, 401, "invalid_client", "InvalidConfiguration", false)]
    [InlineData(
        Microsoft,
        400,
        "unauthorized_client",
        "InvalidConfiguration",
        false
    )]
    [InlineData(Microsoft, 400, null, "InvalidConfiguration", false)]
    [InlineData(Google, 429, "invalid_grant", "Throttled", false)]
    [InlineData(Microsoft, 400, "temporarily_unavailable", "Throttled", false)]
    [InlineData(Google, 408, "invalid_grant", "Unavailable", false)]
    [InlineData(Google, 500, "invalid_grant", "Unavailable", false)]
    [InlineData(
        Microsoft,
        503,
        "temporarily_unavailable",
        "Unavailable",
        false
    )]
    [InlineData(Google, 302, null, "Unavailable", false)]
    public async Task EveryRefusalHasItsFailureAndOnlyFourCodesEndTheConsent(
        string provider,
        int status,
        string? code,
        string failure,
        bool ends
    )
    {
        await using var f = new Fixture();
        f.Provider.Answer = _ => Refusal(status, code);
        MailboxGrant grant = f.Save(f.Grant(provider));
        MailSubmissionException error = await f.FailureAsync(grant);
        Assert.Equal(failure, error.Failure.ToString());
        Assert.False(error.Hold);
        Assert.DoesNotContain("canary", error.ToString());
        Assert.Single(f.Provider.Seen);
        if (status != 302)
        {
            Assert.Equal(status, error.StatusCode);
            Assert.Equal(code, error.ProviderErrorCode);
            Assert.Equal(TimeSpan.FromSeconds(30), error.RetryAfter);
        }
        MailboxGrant stored = f.Store.Get(Id)!;
        Assert.Equal(
            ends
                ? grant with
                {
                    Version = grant.Version + 1,
                    EndedAt = f.Clock.Now,
                }
                : grant,
            stored
        );
        if (ends)
        {
            await f.FailureAsync(stored);
            Assert.Single(f.Provider.Seen);
        }
    }

    [Fact]
    public async Task AProviderThatDoesNotAnswerChangesNothing()
    {
        await using var f = new Fixture();
        MailboxGrant grant = f.Save(f.Grant(Google));
        foreach (
            Exception failure in new Exception[]
            {
                new HttpRequestException("canary"),
                new TaskCanceledException("canary"),
            }
        )
        {
            f.Provider.Failure = failure;
            MailSubmissionException error = await f.FailureAsync(grant);
            Assert.Equal(MailFailure.Unavailable, error.Failure);
            Assert.DoesNotContain("canary", error.ToString());
        }
        f.Provider.Failure = null;
        foreach (
            string body in new[]
            {
                "",
                "[]",
                "<html>",
                """{"access_token":"\ud800","token_type":"Bearer","expires_in":3600}""",
                """{"access_token":"a","token_type":"mac","expires_in":3600}""",
                """{"access_token":"a b","token_type":"Bearer","expires_in":3600}""",
                """{"access_token":"a","token_type":"Bearer"}""",
                """{"access_token":"a","token_type":"Bearer","expires_in":1}""",
                """{"token_type":"Bearer","expires_in":3600}""",
            }
        )
        {
            f.Provider.Answer = _ =>
                RevocationProvider.Json(HttpStatusCode.OK, body);
            MailSubmissionException error = await f.FailureAsync(grant);
            Assert.Equal(MailFailure.Unavailable, error.Failure);
            Assert.Equal(MailTransportCause.Protocol, error.Diagnostics?.Cause);
        }
        Assert.Equal(grant, f.Store.Get(Id));
    }

    [Fact]
    public async Task ARefreshTokenOutOfBoundsIsDroppedAndTheAccessTokenUsed()
    {
        await using var f = new Fixture();
        MailboxGrant grant = f.Save(f.Grant(Microsoft));
        foreach (string token in new[] { new string('a', 16_385), "a b", "" })
        {
            f.Provider.Answer = _ => Tokens("access", token);
            Assert.Equal(
                "access",
                (await f.RenewAsync(grant)).RevealAccessToken()
            );
        }
        Assert.Equal(grant, f.Store.Get(Id));
    }

    [Fact]
    public async Task AGrantOfAnotherClientOrAccountKindIsNotSent()
    {
        await using var f = new Fixture();
        foreach (
            MailboxGrant grant in new[]
            {
                f.Grant(Google, client: "GOOGLE-CLIENT"),
                f.Grant(Microsoft, client: Guid.NewGuid().ToString("D")),
                // The provider of the row was changed, or the issuer is not
                // one of that provider.
                f.Grant(Google) with
                {
                    ProviderId = Microsoft,
                },
                f.Grant(Google) with
                {
                    ProviderId = "google-other",
                },
                f.Grant(Google) with
                {
                    ProviderId = "unknown",
                },
                f.Grant(Google, issuer: MicrosoftIssuer),
                f.Grant(Microsoft, issuer: "https://accounts.google.com"),
                f.Grant(
                    Microsoft,
                    issuer: "https://login.microsoftonline.com/"
                        + OidcProvider.MicrosoftConsumerTenant
                        + "/v2.0"
                ),
                f.Grant(
                    Microsoft,
                    issuer: "https://login.microsoftonline.com/v2.0"
                ),
                f.Grant(
                    Microsoft,
                    issuer: "https://login.microsoftonline.com/../evil/v2.0"
                ),
                // Of a directory this provider no longer admits.
                f.Grant("one-directory"),
            }
        )
        {
            f.Save(grant);
            Assert.Equal(
                MailFailure.InvalidConfiguration,
                (await f.FailureAsync(grant)).Failure
            );
            Assert.Equal(grant, f.Store.Get(Id));
        }
        Assert.Empty(f.Provider.Seen);
    }

    [Fact]
    public async Task ARowCopiedElsewhereOrAnOutageOfTheKeysSendsNothing()
    {
        await using var f = new Fixture();
        MailboxGrant grant = f.Grant(Google);
        foreach (
            MailboxGrant copy in new[]
            {
                grant with
                {
                    ConnectionId = "another",
                },
                grant with
                {
                    DatabaseIndex = 2,
                },
                grant with
                {
                    ProtectedPayload = null,
                },
            }
        )
        {
            f.Save(copy);
            Assert.Equal(
                MailFailure.Unavailable,
                (await f.FailureAsync(copy)).Failure
            );
            Assert.Null(
                f.Store.Get(copy.ConnectionId, copy.DatabaseIndex)!.EndedAt
            );
        }
        f.Save(grant);
        f.Protector.Failure = new IOException("canary");
        MailSubmissionException error = await f.FailureAsync(grant);
        Assert.Equal(MailFailure.Unavailable, error.Failure);
        Assert.DoesNotContain("canary", error.ToString());
        Assert.Empty(f.Provider.Seen);
    }

    [Fact]
    public async Task ASecretThatCannotBeReadSendsNothing()
    {
        await using var f = new Fixture(new ThrowingClientSecretSource());
        MailboxGrant grant = f.Save(f.Grant(Google));
        Assert.Equal(
            MailFailure.Unavailable,
            (await f.FailureAsync(grant)).Failure
        );
        Assert.Empty(f.Provider.Seen);
    }

    [Fact]
    public async Task TwoNodesRenewAtOnceAndTheFirstTokenStays()
    {
        await using var f = new Fixture();
        int answers = 0;
        f.Provider.Answer = _ =>
        {
            int number = Interlocked.Increment(ref answers);
            return Tokens("access-" + number, "new-" + number);
        };
        MailboxGrant grant = f.Save(f.Grant(Microsoft));
        // Both have their answer before either writes.
        int waiting = 0;
        var both = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        f.Store.BeforeWrite = () =>
        {
            if (Interlocked.Increment(ref waiting) == 2)
            {
                both.SetResult();
            }
            return both.Task.WaitAsync(Guard);
        };
        MailboxRenewal[] renewals = await Task.WhenAll(
            f.RenewAsync(grant),
            f.RenewAsync(grant)
        );
        Assert.Equal(
            ["access-1", "access-2"],
            renewals.Select(renewal => renewal.RevealAccessToken()).Order()
        );
        Assert.Equal(1, f.Store.Writes);
        Assert.Equal(grant.Version + 1, f.Store.Get(Id)!.Version);
        Assert.StartsWith(
            "new-",
            f.Open(f.Store.Get(Id)!).RevealRefreshToken()
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ARenewalThatCrossesAnotherConsentOrADisconnectWritesNothing(
        bool reconnected
    )
    {
        await using var f = new Fixture();
        f.Provider.Answer = _ => Tokens("access", "of-the-old-consent");
        MailboxGrant grant = f.Save(f.Grant(Microsoft));
        MailboxGrant? after = reconnected
            ? f.Grant(Microsoft, token: "of-the-new-consent") with
            {
                Version = grant.Version + 1000,
            }
            : null;
        f.Store.BeforeWrite = () =>
        {
            f.Store.Remove(Id);
            if (after is not null)
            {
                f.Store.Save(after);
            }
            return Task.CompletedTask;
        };
        Assert.Equal("access", (await f.RenewAsync(grant)).RevealAccessToken());
        Assert.Equal(after, f.Store.Get(Id));
    }

    [Fact]
    public async Task ARefusedTokenThatWasReplacedMeanwhileIsTriedOnceMore()
    {
        await using var f = new Fixture();
        MailboxGrant grant = f.Save(f.Grant(Microsoft));
        MailboxGrant newer = f.Grant(Microsoft, token: "newer") with
        {
            Version = grant.Version + 1,
        };
        f.Provider.Answer = seen =>
        {
            f.Store.Save(newer);
            return seen.Form["refresh_token"] == "newer"
                ? Tokens("access", null)
                : Refusal(400, "invalid_grant");
        };
        Assert.Equal("access", (await f.RenewAsync(grant)).RevealAccessToken());
        Assert.Equal(newer, f.Store.Get(Id));
        Assert.Equal(2, f.Provider.Seen.Count);

        // Refused again: never a third try, and the end is of that version.
        f.Save(grant);
        long version = newer.Version;
        f.Provider.Answer = _ =>
        {
            f.Store.Save(newer with { Version = version++ });
            return Refusal(400, "invalid_grant");
        };
        MailSubmissionException error = await f.FailureAsync(grant);
        // The row moved again under the second try, so it is not ended.
        Assert.Equal(MailFailure.Unavailable, error.Failure);
        Assert.Equal(4, f.Provider.Seen.Count);
        Assert.Null(f.Store.Get(Id)!.EndedAt);

        f.Save(grant);
        f.Provider.Answer = _ =>
        {
            f.Store.Save(newer);
            return Refusal(400, "invalid_grant");
        };
        Assert.Equal(
            MailFailure.AuthenticationRequired,
            (await f.FailureAsync(grant)).Failure
        );
        Assert.Equal(6, f.Provider.Seen.Count);
        Assert.Equal(f.Clock.Now, f.Store.Get(Id)!.EndedAt);
    }

    [Theory]
    [InlineData("reconnected", "Unavailable")]
    [InlineData("disconnected", "AuthenticationRequired")]
    [InlineData("ended", "AuthenticationRequired")]
    public async Task TheEndOfAConsentNeverOverwritesWhatCameInBetween(
        string change,
        string failure
    )
    {
        foreach (bool beforeTheRead in new[] { true, false })
        {
            if (beforeTheRead && change == "reconnected")
            {
                // The test above.
                continue;
            }
            await using var f = new Fixture();
            MailboxGrant grant = f.Save(f.Grant(Google));
            MailboxGrant? after = change switch
            {
                "reconnected" => grant with { Version = grant.Version + 1000 },
                "ended" => grant with
                {
                    Version = grant.Version + 1,
                    EndedAt = f.Clock.Now.AddHours(-1),
                },
                _ => null,
            };
            void Change()
            {
                f.Store.Remove(Id);
                if (after is not null)
                {
                    f.Store.Save(after);
                }
            }
            f.Provider.Answer = _ =>
            {
                if (beforeTheRead)
                {
                    Change();
                }
                return Refusal(400, "invalid_grant");
            };
            f.Store.BeforeWrite = () =>
            {
                Assert.False(beforeTheRead);
                Change();
                return Task.CompletedTask;
            };
            Assert.Equal(
                failure,
                (await f.FailureAsync(grant)).Failure.ToString()
            );
            Assert.Equal(after, f.Store.Get(Id));
            Assert.Single(f.Provider.Seen);
        }
    }

    [Fact]
    public async Task AStoreThatFailsNeitherLosesTheAccessTokenNorEndsAnything()
    {
        await using var f = new Fixture();
        MailboxGrant grant = f.Save(f.Grant(Microsoft));
        f.Store.BeforeWrite = () =>
            throw new MailSubmissionException(MailFailure.UnknownOutcome);
        f.Provider.Answer = _ => Tokens("access", "new");
        Assert.Equal("access", (await f.RenewAsync(grant)).RevealAccessToken());
        f.Provider.Answer = _ => Refusal(400, "invalid_grant");
        Assert.Equal(
            MailFailure.Unavailable,
            (await f.FailureAsync(grant)).Failure
        );
        Assert.Equal(grant, f.Store.Get(Id));
    }

    [Fact]
    public async Task TheCancellationOfTheCallerPasses()
    {
        await using var f = new Fixture();
        MailboxGrant grant = f.Save(f.Grant(Google));
        using var cancel = new CancellationTokenSource();
        f.Provider.Answer = _ =>
        {
            cancel.Cancel();
            throw new OperationCanceledException(cancel.Token);
        };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            f.RenewAsync(grant, cancel.Token)
        );
        Assert.Equal(grant, f.Store.Get(Id));
    }

    [Fact]
    public async Task LogsAndCountersNameOnlyTheProviderAndTheOutcome()
    {
        using var metrics = new RenewalMetrics();
        await using var f = new Fixture(provider: "google-counted");
        MailboxGrant grant = f.Save(f.Grant("google-counted"));
        f.Provider.Answer = _ => Tokens("access-canary", "refresh-canary");
        await f.RenewAsync(grant);
        f.Store.BeforeWrite = () => throw new IOException("canary");
        await f.RenewAsync(f.Store.Get(Id)! with { RenewedAt = default });
        f.Store.BeforeWrite = null;
        f.Provider.Answer = _ => Refusal(400, "invalid_grant");
        await f.FailureAsync(f.Store.Get(Id)!);
        Assert.Equal(
            [
                "tasselli.mail.mailbox.renewals google-counted renewed",
                "tasselli.mail.mailbox.renewals google-counted renewed",
                "tasselli.mail.mailbox.consents_ended google-counted",
                "tasselli.mail.mailbox.renewals google-counted ended",
            ],
            metrics.Of("google-counted")
        );
        Assert.Equal(2, f.Logs.Count);
        Assert.All(f.Logs, line =>
        {
            Assert.Contains("google-counted", line);
            Assert.DoesNotContain("canary", line);
            Assert.DoesNotContain("refresh-1", line);
            Assert.DoesNotContain(Id + " ", line.Replace("a mailbox ", ""));
        });
    }

    [Fact]
    public async Task AHostWithItsOwnStoreRenewsAndSeesWhatBecameOfTheGrant()
    {
        await using var f = new Fixture();
        await using AsyncServiceScope scope = f.Services.CreateAsyncScope();
        MailboxGrants grants =
            scope.ServiceProvider.GetRequiredService<MailboxGrants>();
        MailboxGrant grant = f.Save(f.Grant(Microsoft));
        f.Provider.Answer = _ => Tokens("access", "new");
        MailboxGrant? renewed = await grants.RenewAsync(grant);
        Assert.Equal(grant.Version + 1, renewed!.Version);
        Assert.Equal(f.Store.Get(Id), renewed);

        f.Provider.Answer = _ => Refusal(503, null);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                grants.RenewAsync(renewed)
            );
        Assert.Equal(MailFailure.Unavailable, error.Failure);

        f.Provider.Answer = _ => Refusal(400, "invalid_grant");
        MailboxGrant? ended = await grants.RenewAsync(renewed);
        Assert.Equal(f.Clock.Now, ended!.EndedAt);
        int calls = f.Provider.Seen.Count;
        Assert.Equal(ended, await grants.RenewAsync(ended));
        f.Store.Remove(Id);
        Assert.Null(await grants.RenewAsync(ended));
        Assert.Equal(calls, f.Provider.Seen.Count);
    }

    [Fact]
    public async Task AHostWithItsOwnStoreRevokesTheSealedToken()
    {
        await using var f = new Fixture();
        await using AsyncServiceScope scope = f.Services.CreateAsyncScope();
        MailboxGrants grants =
            scope.ServiceProvider.GetRequiredService<MailboxGrants>();
        async Task<ProviderTokenRevocationOutcome> RevokeAsync(
            MailboxGrant grant
        ) => (await grants.RevokeAsync(grant)).Outcome;

        MailboxGrant google = f.Grant(Google);
        Assert.Equal(
            ProviderTokenRevocationOutcome.Revoked,
            await RevokeAsync(google)
        );
        SeenRequest request = Assert.Single(f.Provider.Seen);
        Assert.Equal(FixedRevocationTransport.Google, request.Uri);
        Assert.Equal("refresh-1", request.Form["token"]);

        foreach (
            MailboxGrant grant in new[]
            {
                f.Grant(Microsoft),
                google with
                {
                    ProtectedPayload = null,
                },
                google with
                {
                    ConnectionId = "another",
                },
            }
        )
        {
            Assert.Equal(
                ProviderTokenRevocationOutcome.Unsupported,
                await RevokeAsync(grant)
            );
        }
        f.Protector.Failure = new IOException();
        Assert.Equal(
            ProviderTokenRevocationOutcome.Unavailable,
            await RevokeAsync(google)
        );
        Assert.Single(f.Provider.Seen);
    }

    private static HttpResponseMessage Tokens(string access, string? refresh)
    {
        var body = new Dictionary<string, object>
        {
            ["token_type"] = "Bearer",
            ["expires_in"] = 3600,
            ["access_token"] = access,
            // Less than what was asked for, which ends nothing by itself.
            ["scope"] = "openid",
        };
        if (refresh is not null)
        {
            body["refresh_token"] = refresh;
        }
        return RevocationProvider.Json(
            HttpStatusCode.OK,
            JsonSerializer.Serialize(body)
        );
    }

    private static HttpResponseMessage Refusal(int status, string? code)
    {
        HttpResponseMessage response = RevocationProvider.Json(
            (HttpStatusCode)status,
            JsonSerializer.Serialize(
                new Dictionary<string, string?>
                {
                    ["error"] = code,
                    ["error_description"] = "canary",
                }
            )
        );
        response.Headers.RetryAfter = new(TimeSpan.FromSeconds(30));
        return response;
    }

    private sealed class Fixture : IAsyncDisposable
    {
        public ManualTime Clock { get; } = new();
        public RevocationProvider Provider { get; } = new();
        public MemoryMailboxGrants Store { get; } = new();
        public BoundProtector Protector { get; } = new();
        public ConcurrentQueue<string> Logs { get; } = new();
        public ServiceProvider Services { get; }

        public Fixture(
            IOidcClientSecretSource? secrets = null,
            string provider = "google-other"
        )
        {
            var origin = new Uri("https://app.example.test");
            var services = new ServiceCollection();
            services.AddSingleton<TimeProvider>(Clock);
            services.AddSingleton<IMailboxGrantStore>(Store);
            services.AddSingleton<ISecretProtector>(Protector);
            services.AddSingleton(secrets ?? new CountingClientSecretSource());
            services.AddSingleton(_ => new FixedRevocationTransport(_ =>
                Provider
            ));
            services.AddLogging(logging =>
                logging.AddProvider(new Lines(Logs))
            );
            services.AddTasselliMailboxProviders(
                new(
                    Microsoft,
                    OidcProviderProfile.Microsoft,
                    Client,
                    origin,
                    "organizations"
                ),
                new(
                    "one-directory",
                    OidcProviderProfile.Microsoft,
                    Client,
                    origin,
                    Guid.NewGuid().ToString("D")
                ),
                new(
                    Google,
                    OidcProviderProfile.Google,
                    "google-client",
                    origin
                ),
                new(
                    provider,
                    OidcProviderProfile.Google,
                    "google-client",
                    origin
                )
            );
            Services = services.BuildServiceProvider(
                new ServiceProviderOptions
                {
                    ValidateOnBuild = true,
                    ValidateScopes = true,
                }
            );
        }

        public MailboxGrant Grant(
            string provider,
            string token = "refresh-1",
            string? client = null,
            string? issuer = null
        )
        {
            bool google = provider.StartsWith(
                "google",
                StringComparison.Ordinal
            );
            return new(
                Id,
                null,
                1,
                provider,
                new string('a', 64),
                MailCapability.Send,
                true,
                Clock.Now,
                null,
                MailboxGrantSeal.Protect(
                    Protector,
                    MailboxGrantSeal.Grant(Id, null),
                    new(
                        new(
                            provider,
                            issuer
                                ?? (
                                    google
                                        ? "https://accounts.google.com"
                                        : MicrosoftIssuer
                                ),
                            "account"
                        ),
                        client
                            ?? (
                                google
                                    ? "google-client"
                                    : Client.ToUpperInvariant()
                            ),
                        ["openid", google ? "gmail.send" : "Mail.Send"],
                        token
                    )
                )
            );
        }

        public MailboxGrant Save(MailboxGrant grant)
        {
            Store.Save(grant);
            return grant;
        }

        public MailboxGrantSecret Open(MailboxGrant grant) =>
            MailboxGrantSeal.Open(
                Protector,
                MailboxGrantSeal.Grant(grant.ConnectionId, grant.DatabaseIndex),
                grant.ProtectedPayload!
            )!;

        public async Task<MailboxRenewal> RenewAsync(
            MailboxGrant grant,
            CancellationToken cancellationToken = default
        )
        {
            await using AsyncServiceScope scope = Services.CreateAsyncScope();
            return await scope
                .ServiceProvider.GetRequiredService<IMailboxGrantRenewal>()
                .RenewAsync(grant, cancellationToken);
        }

        public Task<MailSubmissionException> FailureAsync(MailboxGrant grant) =>
            Assert.ThrowsAsync<MailSubmissionException>(() =>
                RenewAsync(grant)
            );

        public ValueTask DisposeAsync() => Services.DisposeAsync();
    }

    // Opens only under the scope it was sealed with, as the real one.
    private sealed class BoundProtector : ISecretProtector
    {
        public Exception? Failure { get; set; }

        public string Protect(SecretProtectionScope scope, string plaintext) =>
            JsonSerializer.Serialize(new[] { Name(scope), plaintext });

        public string Unprotect(SecretProtectionScope scope, string ciphertext)
        {
            if (Failure is not null)
            {
                throw Failure;
            }
            string[] parts = JsonSerializer.Deserialize<string[]>(ciphertext)!;
            return parts[0] == Name(scope)
                ? parts[1]
                : throw new CryptographicException();
        }

        private static string Name(SecretProtectionScope scope) =>
            JsonSerializer.Serialize(scope.Purposes.Prepend(scope.Authority));
    }

    private sealed class Lines(ConcurrentQueue<string> lines)
        : ILoggerProvider,
            ILogger
    {
        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) => lines.Enqueue(formatter(state, exception) + exception);

        public void Dispose() { }
    }

    private sealed class RenewalMetrics : IDisposable
    {
        private readonly MeterListener _listener = new();
        private readonly ConcurrentQueue<string> _values = new();

        public RenewalMetrics()
        {
            _listener.InstrumentPublished = (instrument, listener) =>
            {
                if (
                    instrument.Meter.Name == "Tasselli.Mailing"
                    && instrument.Name.StartsWith(
                        "tasselli.mail.mailbox.",
                        StringComparison.Ordinal
                    )
                )
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            };
            _listener.SetMeasurementEventCallback<long>(
                (instrument, _, tags, _) =>
                {
                    string line = instrument.Name;
                    foreach (KeyValuePair<string, object?> tag in tags)
                    {
                        line += " " + tag.Value;
                    }
                    _values.Enqueue(line);
                }
            );
            _listener.Start();
        }

        // The meter is one for the process: other tests count too.
        public string[] Of(string provider) =>
            [.. _values.Where(line => line.Contains(provider))];

        public void Dispose() => _listener.Dispose();
    }
}
