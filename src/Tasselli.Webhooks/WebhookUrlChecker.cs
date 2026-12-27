using System.Net;
using Microsoft.Extensions.Options;
using Tasselli.Kernel.Net;

namespace Tasselli.Webhooks;

// Resolves a name for the subscription check; tests replace it.
internal interface IWebhookNameResolver
{
    Task<IPAddress[]> ResolveAsync(
        string host,
        CancellationToken cancellationToken
    );
}

internal sealed class SystemNameResolver : IWebhookNameResolver
{
    public Task<IPAddress[]> ResolveAsync(
        string host,
        CancellationToken cancellationToken
    ) => Dns.GetHostAddressesAsync(host, cancellationToken);
}

// The courtesy check of a subscription URL at create and change: the guarded
// client's pre-network rules with the host's options, one resolution whose
// addresses must all pass the address rule and the host's denials, and the
// destination callback. ResolveNamesAtUrlCheck off leaves out the resolution.
// Every failure, DNS included, is the same false. The binding check runs at
// every connect.
internal sealed class WebhookUrlChecker(
    IOptions<WebhookOptions> options,
    IWebhookNameResolver resolver,
    TimeProvider? clock = null
)
{
    // The system's resolver can wait far longer, and ignores a cancellation
    // while it does.
    internal static readonly TimeSpan ResolveTimeout = TimeSpan.FromSeconds(5);

    public async Task<bool> IsAcceptableAsync(
        string scope,
        Guid? subscriptionId,
        Uri url,
        CancellationToken cancellationToken
    )
    {
        WebhookOptions settings = options.Value;
        GuardedPrivateNetwork network = settings.AllowPrivateNetwork
            ? GuardedPrivateNetwork.AllowPrivate
            : GuardedPrivateNetwork.Refuse;
        Func<IPAddress, bool>? denied = GuardedHttpClientFactory.Denial(
            settings.DeniedNetworks,
            settings.DenyAddress
        );
        bool Admit(IPAddress address) =>
            GuardedHttpClientFactory.IsAllowed(address, network)
            && (denied is null || !denied(address));
        try
        {
            if (
                !GuardedHttpClientFactory.UrlAcceptable(
                    url,
                    settings.RequireHttps,
                    settings.AllowedPorts,
                    Admit
                )
            )
            {
                return false;
            }
            if (
                settings.ResolveNamesAtUrlCheck
                && url.HostNameType == UriHostNameType.Dns
            )
            {
                IPAddress[] addresses = await resolver
                    .ResolveAsync(url.IdnHost, cancellationToken)
                    .WaitAsync(
                        ResolveTimeout,
                        clock ?? TimeProvider.System,
                        cancellationToken
                    );
                if (addresses.Length == 0 || !addresses.All(Admit))
                {
                    return false;
                }
            }
            return settings.AllowedDestinations is not { } allow
                || await allow(
                    new WebhookDestination(scope, subscriptionId, url),
                    cancellationToken
                );
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            return false;
        }
    }
}
