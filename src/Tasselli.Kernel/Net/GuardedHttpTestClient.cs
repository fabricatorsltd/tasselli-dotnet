using System.Net;
using System.Net.Sockets;

namespace Tasselli.Kernel.Net;

/// <summary>
/// Creates the guarded client for a product's tests against a receiver on the test machine. The client keeps
/// every rule of GuardedHttpClientFactory, but it resolves only the names the test gives and connects only to
/// one port of 127.0.0.1, so it can reach nothing else, wherever it runs. No option or registration selects it.
/// </summary>
public static class GuardedHttpTestClient
{
    /// <summary>
    /// A client for the options, checked as GuardedHttpClientFactory.Create checks them. The addresses given for
    /// a name pass the address rule and the denials as DNS answers do; when they pass, the connection goes to
    /// the receiver on 127.0.0.1 in their place, whatever port the URL names. A name that is not listed does not
    /// resolve. The caller owns and disposes the client.
    /// </summary>
    /// <param name="options">The options of the client under test.</param>
    /// <param name="receiverPort">The port of the test's receiver on 127.0.0.1, 1 to 65535.</param>
    /// <param name="names">The host names the client resolves, each with its addresses, such as a public one.</param>
    /// <returns>The client.</returns>
    public static HttpClient Create(
        GuardedHttpOptions options,
        int receiverPort,
        IReadOnlyDictionary<string, IPAddress[]> names
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentOutOfRangeException.ThrowIfLessThan(receiverPort, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(receiverPort, 65535);
        ArgumentNullException.ThrowIfNull(names);
        var answers = names.ToDictionary(
            name => name.Key,
            name => name.Value.ToArray(),
            StringComparer.OrdinalIgnoreCase
        );
        return GuardedHttpClientFactory.Create(options, settings =>
            settings with
            {
                Resolve = (host, _) =>
                    Task.FromResult(answers.GetValueOrDefault(host) ?? []),
                Connect = (socket, _, cancellationToken) =>
                    ConnectAsync(socket, receiverPort, cancellationToken),
            }
        );
    }

    // The socket has the family of the address that passed the rule; an IPv6
    // one reaches 127.0.0.1 through its mapped form.
    private static ValueTask ConnectAsync(
        Socket socket,
        int port,
        CancellationToken cancellationToken
    )
    {
        IPAddress loopback = IPAddress.Loopback;
        if (socket.AddressFamily == AddressFamily.InterNetworkV6)
        {
            socket.DualMode = true;
            loopback = loopback.MapToIPv6();
        }
        return socket.ConnectAsync(
            new IPEndPoint(loopback, port),
            cancellationToken
        );
    }
}
