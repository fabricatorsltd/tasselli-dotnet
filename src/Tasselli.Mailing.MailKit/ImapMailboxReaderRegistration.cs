using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Mailing;
using Tasselli.Kernel.Net;

namespace Tasselli.Mailing.MailKit;

/// <summary>How a connection to an IMAP server is encrypted.</summary>
public enum ImapSecurity
{
    /// <summary>TLS from the first byte, usually on port 993.</summary>
    Tls,

    /// <summary>STARTTLS, usually on port 143. A server without it is refused before the password is sent.</summary>
    StartTls,

    /// <summary>No encryption, to a loopback address only and only with ImapMailboxReaderOptions.AllowUnencryptedLoopback. For tests.</summary>
    UnencryptedLoopback,
}

/// <summary>
/// The IMAP server of one connection and its sign-in: UserName and Password
/// for MailAuthentication.Password, OAuthUserName alone for the two OAuth
/// ones, whose token has the audience MailTokenAudience.Imap. Host, port and
/// user name are the account of a mailbox: another one of them makes every
/// saved cursor and key belong to another account. The case of the host and a
/// final point do not matter; the user name is compared exactly.
/// </summary>
public sealed record ImapConnectionSettings(string Host)
{
    private readonly int? _port;

    /// <summary>When it is not set, 143 with ImapSecurity.StartTls and 993 otherwise.</summary>
    public int Port
    {
        get => _port ?? (Security == ImapSecurity.StartTls ? 143 : 993);
        init => _port = value;
    }

    public ImapSecurity Security { get; init; } = ImapSecurity.Tls;
    public string? UserName { get; init; }
    public string? Password { get; init; }
    public string? OAuthUserName { get; init; }

    public override string ToString() => "[IMAP connection settings]";
}

/// <summary>Return runtime-only settings for the exact trusted connection snapshot.</summary>
public interface IImapConnectionSettingsSource
{
    Task<ImapConnectionSettings> ResolveAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    );
}

/// <summary>Trusted host configuration of the IMAP reader; no connection can change it.</summary>
public sealed class ImapMailboxReaderOptions
{
    /// <summary>Ports a connection may use besides 993 and 143.</summary>
    public ImmutableArray<int> AdditionalPorts { get; set; } = [];

    /// <summary>
    /// Whether a connection may go to this address; null allows public
    /// addresses only, by GuardedHttpClientFactory.IsPublicAddress. It
    /// replaces that rule and is asked for every address of the server, an
    /// IPv4-mapped one as IPv4. False or an exception for one of them refuses
    /// the server with InvalidConfiguration and opens no connection. Keep the
    /// function quick and free of I/O.
    /// </summary>
    public Func<IPAddress, bool>? AllowAddress { get; set; }

    /// <summary>
    /// Accepts ImapSecurity.UnencryptedLoopback, for tests. Such a connection
    /// goes to loopback addresses only, whatever AllowAddress says.
    /// </summary>
    public bool AllowUnencryptedLoopback { get; set; }

    // A test gives its own answers, its own root certificate and its own times.
    internal Func<
        string,
        CancellationToken,
        Task<IPAddress[]>
    > Resolve { get; set; } = Dns.GetHostAddressesAsync;
    internal Func<X509ChainPolicy> ChainPolicy { get; set; } =
        GuardedConnector.ChainPolicy;
    internal ImapTimeouts Timeouts { get; set; } = ImapTimeouts.Default;

    internal bool IsValid() =>
        AdditionalPorts.IsDefaultOrEmpty
        || AdditionalPorts.All(port => port is > 0 and <= 65535);
}

public static class ImapMailboxReaderRegistration
{
    /// <summary>
    /// Registers IMailboxReader for the connections of MailProvider.Imap, with
    /// the server and sign-in TSettings gives for each of them. The mailbox is
    /// never changed. An IMailAccessTokenSource is needed for OAuth only.
    /// </summary>
    public static IServiceCollection AddTasselliImapMailboxReader<
        [DynamicallyAccessedMembers(
            DynamicallyAccessedMemberTypes.PublicConstructors
        )]
            TSettings
    >(this IServiceCollection services)
        where TSettings : class, IImapConnectionSettingsSource
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddTasselliMailboxReader();
        services
            .AddOptions<ImapMailboxReaderOptions>()
            .Validate(
                options => options.IsValid(),
                "Invalid IMAP mailbox reader configuration."
            )
            .ValidateOnStart();
        services.TryAddSingleton<ImapConnectionPlaces>();
        services.AddScoped<IImapConnectionSettingsSource, TSettings>();
        services.AddTransient<IMailboxProviderReader, ImapMailboxReader>();
        return services;
    }

    /// <summary>Registers the IMAP reader with the options of the host, such as the addresses it may connect to; use instead of the overload without options.</summary>
    public static IServiceCollection AddTasselliImapMailboxReader<
        [DynamicallyAccessedMembers(
            DynamicallyAccessedMemberTypes.PublicConstructors
        )]
            TSettings
    >(
        this IServiceCollection services,
        Action<ImapMailboxReaderOptions> configure
    )
        where TSettings : class, IImapConnectionSettingsSource
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services.AddOptions<ImapMailboxReaderOptions>().Configure(configure);
        return services.AddTasselliImapMailboxReader<TSettings>();
    }
}
