using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MicrosoftGraph;

public static class GraphMailConnectionVerifierRegistration
{
    /// <summary>
    /// Adds the check of app-only Graph connections to
    /// IConnectedMailConnectionVerifier. It needs
    /// AddTasselliGraphConnectionTokens and no other verifier for Graph.
    /// </summary>
    public static IServiceCollection AddTasselliGraphConnectionVerifier(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddTasselliConnectedMail();
        services.AddTransient<
            IMailConnectionVerifier,
            GraphMailConnectionVerifier
        >();
        services
            .AddOptions<GraphConnectionVerifierStart>()
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(GraphConnectionTokenCache)),
                "AddTasselliGraphConnectionVerifier needs AddTasselliGraphConnectionTokens."
            )
            .Validate<IServiceScopeFactory>(
                (_, scopes) => IsOnlyVerifier(scopes),
                "More than one IMailConnectionVerifier answers for MicrosoftGraph."
            )
            .ValidateOnStart();
        return services;
    }

    private static bool IsOnlyVerifier(IServiceScopeFactory scopes)
    {
        // The host's services may only have an asynchronous disposal.
        AsyncServiceScope scope = scopes.CreateAsyncScope();
        try
        {
            // Without the token cache the verifier cannot be built, and the
            // check before this one already says why.
            return scope.ServiceProvider.GetService<GraphConnectionTokenCache>()
                    is null
                || scope
                    .ServiceProvider.GetServices<IMailConnectionVerifier>()
                    .Count(verifier =>
                        verifier.Provider == MailProvider.MicrosoftGraph
                    ) == 1;
        }
        finally
        {
            scope.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }
}

/// <summary>
/// Requests a Graph token for an app-only connection and sends nothing. It
/// cannot tell whether the application may send from the mailbox.
/// </summary>
internal sealed class GraphMailConnectionVerifier(
    IMailConnectionAuthority authority,
    GraphConnectionTokenCache tokens,
    TimeProvider clock
) : IMailConnectionVerifier
{
    public MailProvider Provider => MailProvider.MicrosoftGraph;

    public async Task<MailConnectionVerification> VerifyAsync(
        MailConnection connection,
        CancellationToken cancellationToken = default
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            MailMessageComposer.RequireConnectionSnapshot(
                connection,
                Provider,
                MailCapability.VerifyConnection
            );
            if (
                connection.Authentication != MailAuthentication.ApplicationOAuth
                || !GraphSendMail.IsMailboxId(connection.MailboxId)
            )
            {
                throw new MailSubmissionException(
                    MailFailure.InvalidConfiguration
                );
            }
            await authority.EnsureCurrentAsync(
                connection,
                MailCapability.VerifyConnection,
                cancellationToken
            );
            await tokens.CheckAsync(connection, cancellationToken);
            return new(
                connection.Id,
                connection.Revision,
                Provider,
                clock.GetUtcNow()
            )
            {
                Scope = MailVerificationScope.Credentials,
            };
        }
        catch (MailSubmissionException error)
        {
            throw new MailConnectionVerificationException(error.Failure)
            {
                Diagnostics = error.Diagnostics,
                StatusCode = error.StatusCode,
            };
        }
    }
}

/// <summary>Marks a start check; the options hold nothing.</summary>
internal sealed class GraphConnectionVerifierStart;
