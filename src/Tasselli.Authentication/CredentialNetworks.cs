using System.Net;
using System.Net.Sockets;
using Fabricators.Application.Security.Credentials;

namespace Fabricators.Authentication;

public static class CredentialNetworks
{
    public static void Validate(CredentialNetworkPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (
            !Enum.IsDefined(policy.Mode)
            || policy.Networks.IsDefault
            || policy.Networks.Length > 64
            || policy.Mode == CredentialNetworkMode.Unrestricted
                && policy.Networks.Length != 0
        )
        {
            throw new CredentialException("Credentials.InvalidNetworkPolicy");
        }
        foreach (string value in policy.Networks)
        {
            _ = Parse(value);
        }
    }

    public static bool Allows(
        CredentialNetworkPolicy policy,
        IPAddress? address
    )
    {
        Validate(policy);
        if (
            address is null
            || address.AddressFamily == AddressFamily.InterNetworkV6
                && address.ScopeId != 0
        )
        {
            return false;
        }
        if (policy.Mode == CredentialNetworkMode.Unrestricted)
        {
            return true;
        }
        IPAddress normalized = address.IsIPv4MappedToIPv6
            ? address.MapToIPv4()
            : address;
        return policy.Networks.Any(value => Parse(value).Contains(normalized));
    }

    private static IPNetwork Parse(string? value)
    {
        if (
            string.IsNullOrWhiteSpace(value)
            || value.Length > 64
            || value.Contains('%')
        )
        {
            throw new CredentialException("Credentials.InvalidNetworkPolicy");
        }
        string cidr = value;
        if (!value.Contains('/'))
        {
            if (!IPAddress.TryParse(value, out IPAddress? address))
            {
                throw new CredentialException(
                    "Credentials.InvalidNetworkPolicy"
                );
            }
            address = address.IsIPv4MappedToIPv6
                ? address.MapToIPv4()
                : address;
            cidr =
                address
                + (
                    address.AddressFamily == AddressFamily.InterNetwork
                        ? "/32"
                        : "/128"
                );
        }
        if (
            !IPNetwork.TryParse(cidr, out IPNetwork network)
            || network.BaseAddress.IsIPv4MappedToIPv6
            || !IPAddress.TryParse(cidr.Split('/')[0], out IPAddress? supplied)
            || !supplied.Equals(network.BaseAddress)
        )
        {
            throw new CredentialException("Credentials.InvalidNetworkPolicy");
        }
        return network;
    }
}
