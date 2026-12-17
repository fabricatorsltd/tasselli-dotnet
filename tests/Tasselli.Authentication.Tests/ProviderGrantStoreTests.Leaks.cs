using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The RFC 0009 leak test: across the sink, the binding, the replacement, the
// pruner (revoked, rejected, unavailable, unreadable) and the erasure, no log
// line, signal or audit row holds a token, the provider subject, the issuer
// or a client id.
public sealed partial class ProviderGrantStoreTests
{
    private static readonly string[] Canaries =
    [
        "canary-refresh",
        "canary-access",
        "apple-subject-1",
        "appleid.apple.com",
        "com.example",
    ];

    [Fact]
    public async Task NoLogSignalOrAuditRowCarriesATokenASubjectAnIssuerOrAClientId()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(
            false,
            options => options.MaximumUnlinkAttempts = 2
        );
        await h.Store.AcceptAsync(
            h.Tokens(client: Web, refresh: "canary-refresh-1"),
            default
        );
        await h.Store.AcceptAsync(
            h.Tokens(client: Web, refresh: "canary-refresh-2"),
            default
        );
        await h.Store.AcceptAsync(
            h.Tokens(
                purpose: OidcLoginPurpose.Link,
                refresh: "canary-refresh-3"
            ),
            default
        );
        await h.Store.BindAsync(h.Account(), h.Subject, default);
        await h.Store.AcceptAsync(
            h.Tokens(
                client: App,
                refresh: "canary-refresh-4",
                bound: h.Subject
            ),
            default
        );
        await h.Store.ReplaceAsync(
            h.Account(),
            App,
            "canary-refresh-5",
            ProviderTokenType.RefreshToken,
            default
        );
        await h.Store.AcceptAsync(
            h.Tokens(
                provider: "github",
                subject: "apple-subject-1",
                refresh: null,
                access: "canary-access-1",
                bound: h.Subject
            ),
            default
        );

        // Pruner: unavailable then exhausted, rejected, unsupported, revoked.
        h.Revocation.Answer = request =>
            request.Account.ProviderId == "github"
                ? new(ProviderTokenRevocationOutcome.Unsupported)
            : request.OAuthClientId == App
                ? new(ProviderTokenRevocationOutcome.Rejected)
                {
                    ProviderError = "invalid_client",
                }
            : new(ProviderTokenRevocationOutcome.Unavailable)
            {
                RetryAfter = TimeSpan.FromMinutes(2),
            };
        await h.Store.QueueRevocationAsync(h.Subject, null, default);
        await h.PassAsync();
        h.F.Clock.Advance(TimeSpan.FromHours(1));
        await h.PassAsync();

        // An unreadable row, in the pruner and in an erasure.
        await h.Store.AcceptAsync(
            h.Tokens(
                client: Web,
                refresh: "canary-refresh-6",
                bound: h.Subject
            ),
            default
        );
        await h.Store.QueueRevocationAsync(h.Subject, null, default);
        h.Protector.Broken = true;
        await h.PassAsync();
        // An erasure that is told to keep, then to give up.
        h.Protector.Broken = false;
        h.Revocation.Answer = _ =>
            new(ProviderTokenRevocationOutcome.Unavailable);
        await Erase(h, h.Subject);
        h.Protector.Broken = true;
        await Erase(h, h.Subject);

        // Something was logged and signalled, so the assertions bite.
        Assert.NotEmpty(h.Log.Lines);
        Assert.NotEmpty(h.Signals.Written);
        List<string> text = [.. h.Log.Lines];
        foreach (SecuritySignal signal in h.Signals.Written)
        {
            text.Add(
                signal.Rule + " " + signal.Detail + " " + signal.SubjectKey
            );
        }
        foreach (AuthenticationAuditRecord audit in await h.GrantAuditsAsync())
        {
            text.Add(
                audit.EventCode + " " + audit.AccountKey + " " + audit.ActorKey
            );
        }
        foreach (ProviderGrantRecord row in await h.RowsAsync())
        {
            text.Add(
                row.ProviderId
                    + row.AccountHash
                    + row.SubjectKey
                    + row.ProtectedPayload
            );
        }
        foreach (string line in text)
        {
            foreach (string canary in Canaries)
            {
                Assert.DoesNotContain(canary, line, StringComparison.Ordinal);
            }
        }
    }
}
