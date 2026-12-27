using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.AspNetCore;

// What counts as another way to sign in when a person removes one: the one
// rule of the factor removal and of the unlink. Without IOtherLoginMethods a
// stored password or passkey counts even when its login is off, because the
// host may check it in a login of its own; a host with the port answers for
// those itself. A link always counts, also while its provider is disabled.
internal static class LastLoginMethod
{
    // Asked when the last passkey goes. True also where Tasselli cannot know
    // the answer: a wrong refusal would keep a passkey the person wants gone.
    internal static async Task<bool> RemainsWithoutPasskeysAsync(
        HttpContext http,
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        IServiceProvider services = http.RequestServices;
        if ((On(services) & LoginMethods.Passkey) == 0)
        {
            return true;
        }
        IOtherLoginMethods? others = services.GetService<IOtherLoginMethods>();
        ILoginProviderLinks? links = services.GetService<ILoginProviderLinks>();
        if (others is null && (links is null || EmailLinkOn(services)))
        {
            return true;
        }
        return await HasPasswordAsync(
                services,
                others,
                subject,
                cancellationToken
            )
            || links is not null
                && !(
                    await links.ListLinkedProvidersAsync(
                        subject,
                        cancellationToken
                    )
                ).IsDefaultOrEmpty
            || others is not null
                && await others.AnyAsync(subject, cancellationToken);
    }

    // Asked before an unlink; the links port counts the other links itself.
    internal static async Task<bool> RemainsWithoutLinksAsync(
        HttpContext http,
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        IServiceProvider services = http.RequestServices;
        IOtherLoginMethods? others = services.GetService<IOtherLoginMethods>();
        return await HasPasswordAsync(
                services,
                others,
                subject,
                cancellationToken
            )
            || Counts(services, others, LoginMethods.Passkey)
                && (
                    await services
                        .GetRequiredService<IStrongAuthenticationStore>()
                        .ReadAsync(subject, cancellationToken)
                )
                    ?.Passkeys
                    .IsDefaultOrEmpty == false
            || others is not null
                && await others.AnyAsync(subject, cancellationToken);
    }

    // Email link login answers only with Primary among the strong methods.
    internal static bool EmailLinkOn(IServiceProvider services) =>
        (
            services
                .GetRequiredService<IOptions<TasselliIdentityOptions>>()
                .Value.LoginMethods & LoginMethods.EmailLink
        ) != 0
        && (
            services
                .GetRequiredService<IOptions<StrongAuthenticationOptions>>()
                .Value.Methods & StrongAuthenticationMethods.Primary
        ) != 0;

    // A third-party host may run without the password services.
    private static async Task<bool> HasPasswordAsync(
        IServiceProvider services,
        IOtherLoginMethods? others,
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    ) =>
        Counts(services, others, LoginMethods.Password)
        && services.GetService<IPasswordCredentialStore>() is { } passwords
        && await passwords.ReadAsync(subject, cancellationToken) is not null;

    private static bool Counts(
        IServiceProvider services,
        IOtherLoginMethods? others,
        LoginMethods method
    ) => others is null || (On(services) & method) != 0;

    private static LoginMethods On(IServiceProvider services) =>
        services
            .GetRequiredService<AuthenticationPolicyEvaluator>()
            .LoginMethods;
}
