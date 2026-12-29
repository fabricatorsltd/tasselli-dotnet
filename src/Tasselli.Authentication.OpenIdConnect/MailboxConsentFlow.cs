using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;

namespace Tasselli.Authentication.OpenIdConnect;

/// <summary>
/// Connects the mailbox of a signed-in person by consent, or a shared one they
/// have rights on. The host maps two POST routes, one that calls BeginAsync and
/// one that calls FinishAsync, and decides in the first who may connect which
/// mailbox. AddTasselliMailboxConsent registers it, one per scope.
/// </summary>
public sealed class MailboxConsentFlow
{
    private readonly ConsentFlow<MailboxConsentState, MailboxGrant> _flow;

    internal MailboxConsentFlow(IServiceProvider services)
    {
        _flow = new(
            MailboxConsentFeature.Instance,
            services.GetRequiredService<MailboxProviders>(),
            services
        );
    }

    /// <summary>
    /// Starts the consent for the mailbox of request and answers 200 with {
    /// "authorizationUrl": "..." }, the address the page goes to. Call it from
    /// a POST with a JSON body, after the host has checked that the person may
    /// connect this mailbox. The person needs a recent sign-in by the step-up
    /// policy of the host: the sign-in itself, an elevation window, or a proof
    /// that RequireTasselliAssurance accepted on this route.
    /// AcceptTasselliStepUp alone is not enough. Throws
    /// StrongAuthenticationException when nobody is signed in, the sign-in is
    /// too old or too weak, or the session is an impersonation;
    /// ArgumentException for a request that is not valid, or that wants to read
    /// or a shared mailbox at Google; and InvalidOperationException for a
    /// request that does not come from the site of the provider. The person
    /// comes back to ReturnPath with ?mailbox=finish, denied or failed.
    /// </summary>
    public async Task BeginAsync(
        HttpContext http,
        MailboxConsentRequest request
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(request);
        if (
            !request.IsValid()
            || _flow.Provider(request.ProviderId) is not { } provider
        )
        {
            throw new ArgumentException("Invalid mailbox consent request.");
        }
        await _flow.BeginAsync(
            http,
            provider,
            MailboxConsentState.For(request),
            request.LoginHint
        );
    }

    /// <summary>
    /// Finishes the consent the person came back from. Call it from a POST with
    /// a JSON body, as soon as the page finds ?mailbox=finish and has renewed
    /// its session. Answers 200 with { "mailbox": "..." }: connected;
    /// missing-permission, when the person left out a permission;
    /// other-account, when the mailbox has a consent of another account;
    /// other-mailbox, when it has one of the same account for another mailbox,
    /// shared or their own; no-access, when the person cannot open the shared
    /// mailbox; try-again, when access to this account is being ended, for up
    /// to two minutes, or Microsoft did not answer about the account or the
    /// shared mailbox; repeated, when this flow was already finished or there
    /// is none, as after a reload: read the mailbox again for some seconds; or
    /// failed. Throws StrongAuthenticationException when nobody is signed in or
    /// the session is an impersonation, and InvalidOperationException for a
    /// request from another site. cancellationToken stops only the checks: once
    /// the flow is taken, it goes on for up to a minute without the browser.
    /// </summary>
    public async Task FinishAsync(
        HttpContext http,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        await _flow.FinishAsync(http, cancellationToken);
    }
}
