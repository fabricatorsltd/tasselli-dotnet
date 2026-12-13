using System.Collections.Immutable;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Tasselli.Authentication.Access;

namespace Tasselli.Integrations.Tests;

// The socket peer a request arrives from, and whether it carries an
// original-for header, which makes the gate untrustworthy for it.
internal sealed class AccessPeer
{
    public string? Address { get; set; }

    public bool OriginalFor { get; set; }
}

internal sealed class AccessPeerFilter(AccessPeer peer) : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(
        Action<IApplicationBuilder> next
    ) =>
        app =>
        {
            app.Use(
                (http, call) =>
                {
                    if (peer.Address is not null)
                    {
                        http.Connection.RemoteIpAddress = IPAddress.Parse(
                            peer.Address
                        );
                    }
                    if (peer.OriginalFor)
                    {
                        http.Request.Headers["X-Original-For"] =
                            "198.51.100.200";
                    }
                    return call(http);
                }
            );
            next(app);
        };
}

// No runtime blocks; the standing ones are the whole policy.
internal sealed class NoAccessStore : IAccessPolicyStore
{
    public Task<ImmutableArray<SourceBlock>> ListBlocksAsync(
        CancellationToken cancellationToken
    ) => Task.FromResult(ImmutableArray<SourceBlock>.Empty);

    public Task<AccessTenantPolicy> GetTenantPolicyAsync(
        string tenantId,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public Task<AccessTenantSettings> GetTenantSettingsAsync(
        string tenantId,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public Task PutTenantSettingsAsync(
        string tenantId,
        AccessTenantSettings settings,
        AccessChangeContext change,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public Task PutZoneAsync(
        string tenantId,
        TenantNetworkZone zone,
        AccessChangeContext change,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public Task<bool> DeleteZoneAsync(
        string tenantId,
        string zoneId,
        AccessChangeContext change,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public Task PutRuleAsync(
        string tenantId,
        AccessRule rule,
        AccessChangeContext change,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public Task<bool> DeleteRuleAsync(
        string tenantId,
        string ruleId,
        AccessChangeContext change,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public Task PutCountriesAsync(
        string tenantId,
        CountryConditions countries,
        AccessChangeContext change,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public Task PutBlockAsync(
        SourceBlock block,
        AccessChangeContext change,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public Task<bool> DeleteBlockAsync(
        string blockId,
        AccessChangeContext change,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();
}
