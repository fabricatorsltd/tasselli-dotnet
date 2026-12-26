using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using MimeKit;
using Tasselli.Mailing.MailKit;

namespace Tasselli.Integrations.Tests;

/// <summary>A message of the scripted server, with the bytes it stores.</summary>
internal sealed record ScriptedMessage(
    uint Uid,
    byte[] Bytes,
    DateTimeOffset ReceivedAt
)
{
    public bool Seen { get; set; }
}

internal sealed class ScriptedFolder
{
    public uint Epoch { get; set; } = 7;
    public uint LastUid { get; set; }
    public List<ScriptedMessage> Messages { get; } = [];

    public ScriptedMessage Add(byte[] bytes, DateTimeOffset receivedAt)
    {
        var message = new ScriptedMessage(++LastUid, bytes, receivedAt);
        lock (Messages)
        {
            Messages.Add(message);
        }
        return message;
    }
}

/// <summary>One command a client sent, and the way to answer it by hand.</summary>
internal sealed class ImapExchange(
    ScriptedImapServer server,
    Stream stream,
    int connection,
    string line
)
{
    private readonly string[] _parts = line.Split(' ', 3);

    public int Connection => connection;
    public string Line => line;
    public string Tag => _parts[0];
    public string Verb => _parts.ElementAtOrDefault(1) ?? string.Empty;

    /// <summary>The command without its tag.</summary>
    public string Command =>
        line[(line.IndexOf(' ', StringComparison.Ordinal) + 1)..];

    public Task SendAsync(string text) =>
        stream
            .WriteAsync(Encoding.Latin1.GetBytes(text), server.Stopped)
            .AsTask();

    public Task CompleteAsync(string text = "") =>
        SendAsync($"{text}{Tag} OK done\r\n");

    /// <summary>Sends the text until the client has enough of it.</summary>
    public async Task FloodAsync(string text)
    {
        byte[] block = Encoding.Latin1.GetBytes(
            string.Concat(Enumerable.Repeat(text, 65_536 / text.Length))
        );
        while (true)
        {
            await stream.WriteAsync(block, server.Stopped);
            server.Flooded += block.Length;
        }
    }

    /// <summary>Tells the test and says nothing more until the client leaves.</summary>
    public async Task FallSilentAsync()
    {
        server.Silent.Release();
        byte[] ignored = new byte[1024];
        while (await stream.ReadAsync(ignored, server.Stopped) > 0) { }
        throw new IOException("The client left.");
    }
}

/// <summary>
/// An IMAP server on loopback. It is honest unless On answers a command: true
/// says that it did, and the server then adds nothing.
/// </summary>
internal sealed partial class ScriptedImapServer : IAsyncDisposable
{
    public const string UserName = "mailbox@example.test";
    public const string Password = "imap-password-canary";

    private static readonly X509Certificate2 Root = NewRoot();
    private static readonly X509Certificate2 Certificate = NewCertificate();

    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentDictionary<int, Task> _sessions = [];
    private readonly Task _accepting;
    private int _connections;
    private int _open;

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
    public bool ImplicitTls { get; }
    public CancellationToken Stopped => _stop.Token;
    public ConcurrentDictionary<string, ScriptedFolder> Folders { get; } =
        new(StringComparer.Ordinal) { ["INBOX"] = new() };

    public string Capabilities { get; set; } =
        "IMAP4rev1 AUTH=PLAIN SASL-IR NAMESPACE";

    /// <summary>The first line; without one the server falls silent.</summary>
    public string Greeting { get; set; } = "* OK ready\r\n";
    public string ExamineCode { get; set; } = "[READ-ONLY] ";

    /// <summary>Runs before TLS and the greeting; true when nothing more is to happen.</summary>
    public Func<ImapExchange, Task<bool>>? OnConnect { get; set; }

    public Func<ImapExchange, Task<bool>>? On { get; set; }

    public ConcurrentQueue<string> Commands { get; } = new();
    public ConcurrentQueue<string> Passwords { get; } = new();
    public SemaphoreSlim Silent { get; } = new(0);
    public long Flooded { get; set; }

    public int Connections => Volatile.Read(ref _connections);
    public int OpenConnections => Volatile.Read(ref _open);

    public ScriptedImapServer(bool tls = true)
    {
        ImplicitTls = tls;
        _listener.Start();
        _accepting = AcceptAsync();
    }

    /// <summary>The policy of the reader with the root of these servers as the only one it trusts.</summary>
    public static X509ChainPolicy ChainPolicy()
    {
        X509ChainPolicy policy = new ImapMailboxReaderOptions().ChainPolicy();
        policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        policy.CustomTrustStore.Add(Root);
        return policy;
    }

    public ScriptedMessage Deliver(
        string message,
        DateTimeOffset? receivedAt = null,
        string folder = "INBOX"
    ) =>
        Folders[folder]
            .Add(
                Encoding.Latin1.GetBytes(message.ReplaceLineEndings("\r\n")),
                receivedAt ?? new(2026, 12, 1, 10, 30, 0, TimeSpan.Zero)
            );

    /// <summary>The client closes first, and the server sees that a moment later.</summary>
    public async Task DrainAsync()
    {
        long started = TimeProvider.System.GetTimestamp();
        while (
            OpenConnections > 0
            && TimeProvider.System.GetElapsedTime(started)
                < TimeSpan.FromSeconds(10)
        )
        {
            await Task.Delay(2);
        }
    }

    /// <summary>The honest answer to the items of a FETCH command.</summary>
    public static string Items(ScriptedMessage message, string command)
    {
        List<string> items = [$"UID {message.Uid}"];
        if (command.Contains("INTERNALDATE", StringComparison.Ordinal))
        {
            items.Add(
                "INTERNALDATE \""
                    + message.ReceivedAt.UtcDateTime.ToString(
                        "dd-MMM-yyyy HH:mm:ss",
                        CultureInfo.InvariantCulture
                    )
                    + " +0000\""
            );
        }
        if (command.Contains("RFC822.SIZE", StringComparison.Ordinal))
        {
            items.Add($"RFC822.SIZE {message.Bytes.Length}");
        }
        if (command.Contains("BODYSTRUCTURE", StringComparison.Ordinal))
        {
            items.Add("BODYSTRUCTURE " + ScriptedMime.Structure(message.Bytes));
        }
        Match body = Body().Match(command);
        if (body.Success)
        {
            message.Seen |= !body.Groups["peek"].Success;
            byte[]? section = ScriptedMime.Section(
                message.Bytes,
                body.Groups["section"].Value
            );
            string origin = string.Empty;
            if (section is not null && body.Groups["offset"].Success)
            {
                int offset = Number(body.Groups["offset"].Value);
                origin = $"<{offset}>";
                offset = Math.Min(offset, section.Length);
                int end = Math.Min(
                    offset + Number(body.Groups["count"].Value),
                    section.Length
                );
                section = section[offset..end];
            }
            items.Add(
                $"BODY[{body.Groups["section"].Value}]{origin} "
                    + (
                        section is null
                            ? "NIL"
                            : $"{{{section.Length}}}\r\n{Encoding.Latin1.GetString(section)}"
                    )
            );
        }
        return string.Join(' ', items);
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Stop();
        await _accepting;
        await Task.WhenAll(_sessions.Values);
        _listener.Dispose();
        _stop.Dispose();
        Silent.Dispose();
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (true)
            {
                TcpClient client = await _listener.AcceptTcpClientAsync(
                    Stopped
                );
                client.NoDelay = true;
                int number = Interlocked.Increment(ref _connections);
                Interlocked.Increment(ref _open);
                _sessions[number] = ServeAsync(client, number);
            }
        }
        catch (Exception error)
            when (error is OperationCanceledException or SocketException) { }
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The session disposes the socket under it."
    )]
    private async Task ServeAsync(TcpClient client, int number)
    {
        try
        {
            using TcpClient owned = client;
            Stream stream = client.GetStream();
            if (
                OnConnect is { } connect
                && await connect(new(this, stream, number, "0 CONNECT"))
            )
            {
                return;
            }
            if (ImplicitTls)
            {
                stream = await EncryptAsync(stream);
            }
            if (Greeting.Length == 0)
            {
                await new ImapExchange(
                    this,
                    stream,
                    number,
                    "0 GREETING"
                ).FallSilentAsync();
            }
            await stream.WriteAsync(
                Encoding.Latin1.GetBytes(Greeting),
                Stopped
            );
            ScriptedFolder? folder = null;
            while (await LineAsync(stream) is { } line)
            {
                Commands.Enqueue(line);
                var exchange = new ImapExchange(this, stream, number, line);
                if (On is { } on && await on(exchange))
                {
                    continue;
                }
                switch (exchange.Verb.ToUpperInvariant())
                {
                    case "STARTTLS":
                        await exchange.CompleteAsync();
                        stream = await EncryptAsync(stream);
                        break;
                    case "AUTHENTICATE":
                        await AuthenticateAsync(exchange, stream);
                        break;
                    case "EXAMINE":
                    case "SELECT":
                        folder = await OpenAsync(exchange);
                        break;
                    case "LOGOUT":
                        await exchange.CompleteAsync("* BYE\r\n");
                        return;
                    default:
                        await AnswerAsync(exchange, folder);
                        break;
                }
            }
        }
        catch (Exception error)
            when (error
                    is OperationCanceledException
                        or IOException
                        or SocketException
                        or System
                            .Security
                            .Authentication
                            .AuthenticationException
            )
        {
            // The client left or the test ended.
        }
        finally
        {
            Interlocked.Decrement(ref _open);
        }
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The session disposes the socket under it."
    )]
    private async Task<Stream> EncryptAsync(Stream stream)
    {
        var tls = new SslStream(stream);
        await tls.AuthenticateAsServerAsync(
            new SslServerAuthenticationOptions
            {
                ServerCertificate = Certificate,
            },
            Stopped
        );
        return tls;
    }

    private async Task<string?> LineAsync(Stream stream)
    {
        List<byte> line = [];
        byte[] one = new byte[1];
        while (await stream.ReadAsync(one, Stopped) == 1)
        {
            if (one[0] == '\n')
            {
                return Encoding.Latin1.GetString([.. line]).TrimEnd('\r');
            }
            line.Add(one[0]);
        }
        return null;
    }

    private async Task AuthenticateAsync(ImapExchange exchange, Stream stream)
    {
        string[] parts = exchange.Line.Split(' ');
        string answer = parts.ElementAtOrDefault(3) ?? string.Empty;
        if (answer.Length == 0)
        {
            await exchange.SendAsync("+ \r\n");
            answer = await LineAsync(stream) ?? string.Empty;
        }
        string[] fields = Encoding
            .UTF8.GetString(Convert.FromBase64String(answer))
            .Split('\0');
        Passwords.Enqueue(fields[^1]);
        await (
            parts[2] == "XOAUTH2" || fields is [_, UserName, Password]
                ? exchange.CompleteAsync()
                : exchange.SendAsync(
                    $"{exchange.Tag} NO [AUTHENTICATIONFAILED] server-text-canary\r\n"
                )
        );
    }

    private async Task<ScriptedFolder?> OpenAsync(ImapExchange exchange)
    {
        string name = Unquote(exchange.Line.Split(' ', 3)[2]);
        if (!Folders.TryGetValue(name, out ScriptedFolder? folder))
        {
            await exchange.SendAsync(
                $"{exchange.Tag} NO server-text-canary\r\n"
            );
            return null;
        }
        await exchange.SendAsync(
            $"* {folder.Messages.Count} EXISTS\r\n* 0 RECENT\r\n"
                + "* FLAGS (\\Seen)\r\n"
                + $"* OK [UIDVALIDITY {folder.Epoch}] ok\r\n"
                + $"{exchange.Tag} OK {ExamineCode}done\r\n"
        );
        return folder;
    }

    private async Task AnswerAsync(
        ImapExchange exchange,
        ScriptedFolder? folder
    )
    {
        string command = exchange.Command;
        if (command == "CAPABILITY")
        {
            await exchange.CompleteAsync($"* CAPABILITY {Capabilities}\r\n");
        }
        else if (command.StartsWith("LOGIN ", StringComparison.Ordinal))
        {
            string[] words = command.Split(' ');
            Passwords.Enqueue(Unquote(words[2]));
            await exchange.CompleteAsync();
        }
        else if (command == "NAMESPACE")
        {
            await exchange.CompleteAsync(
                "* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n"
            );
        }
        else if (command.StartsWith("LIST ", StringComparison.Ordinal))
        {
            string pattern = Unquote(command[(command.LastIndexOf(' ') + 1)..]);
            await exchange.CompleteAsync(
                string.Concat(
                    Folders
                        .Keys.Where(name => pattern == "*" || name == pattern)
                        .Order(StringComparer.Ordinal)
                        .Select(name => $"* LIST () \"/\" \"{name}\"\r\n")
                )
            );
        }
        else if (command.StartsWith("UID SEARCH ", StringComparison.Ordinal))
        {
            await exchange.CompleteAsync(
                $"* SEARCH{string.Concat(Search(folder!, command).Select(message => $" {message.Uid}"))}\r\n"
            );
        }
        else if (
            command.StartsWith("UID FETCH ", StringComparison.Ordinal)
            || command.StartsWith("FETCH ", StringComparison.Ordinal)
        )
        {
            await exchange.CompleteAsync(Fetch(folder!, command));
        }
        else
        {
            await exchange.CompleteAsync();
        }
    }

    private static IEnumerable<ScriptedMessage> Search(
        ScriptedFolder folder,
        string command
    )
    {
        string uids = UidSet().Match(command).Groups[1].Value;
        Match since = Since().Match(command);
        return folder.Messages.Where(message =>
            Holds(uids, message.Uid)
            && (
                !since.Success
                || message.ReceivedAt.UtcDateTime.Date
                    >= DateTime.ParseExact(
                        since.Groups[1].Value,
                        "d-MMM-yyyy",
                        CultureInfo.InvariantCulture
                    )
            )
        );
    }

    private static string Fetch(ScriptedFolder folder, string command)
    {
        bool byUid = command.StartsWith("UID", StringComparison.Ordinal);
        string set = command.Split(' ')[byUid ? 2 : 1];
        var answer = new StringBuilder();
        for (int index = 0; index < folder.Messages.Count; index++)
        {
            ScriptedMessage message = folder.Messages[index];
            if (Holds(set, byUid ? message.Uid : (uint)index + 1))
            {
                answer.Append(
                    CultureInfo.InvariantCulture,
                    $"* {index + 1} FETCH ({Items(message, command)})\r\n"
                );
            }
        }
        return answer.ToString();
    }

    private static int Number(string text) =>
        int.Parse(text, CultureInfo.InvariantCulture);

    private static bool Holds(string set, uint number) =>
        set.Split(',')
            .Select(range => range.Split(':'))
            .Any(range =>
                number >= uint.Parse(range[0], CultureInfo.InvariantCulture)
                && (
                    range[^1] == "*"
                    || number
                        <= uint.Parse(range[^1], CultureInfo.InvariantCulture)
                )
            );

    private static string Unquote(string text) => text.Trim('"');

    [GeneratedRegex(@" UID ([0-9:,*]+)")]
    private static partial Regex UidSet();

    [GeneratedRegex(@" SINCE (\S+)")]
    private static partial Regex Since();

    [GeneratedRegex(
        @"BODY(?<peek>\.PEEK)?\[(?<section>[^\]]*)\](<(?<offset>\d+)\.(?<count>\d+)>)?"
    )]
    private static partial Regex Body();

    private static X509Certificate2 NewRoot()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=Scripted IMAP root",
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(true, false, 0, true)
        );
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true)
        );
        return request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30)
        );
    }

    private static X509Certificate2 NewCertificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=localhost",
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(
                [new Oid("1.3.6.1.5.5.7.3.1")],
                false
            )
        );
        using X509Certificate2 signed = request.Create(
            Root,
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(20),
            RandomNumberGenerator.GetBytes(8)
        );
        using X509Certificate2 pair = signed.CopyWithPrivateKey(key);
        // The key has to be in a store of the platform for a TLS server.
        return X509CertificateLoader.LoadPkcs12(
            pair.Export(X509ContentType.Pkcs12),
            null
        );
    }
}

/// <summary>What an honest server says about the parts of a message.</summary>
internal static class ScriptedMime
{
    public static string Structure(byte[] bytes) => Structure(Load(bytes).Body);

    public static byte[]? Section(byte[] bytes, string section)
    {
        string text = Encoding.Latin1.GetString(bytes);
        string header = text[
            ..(text.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4)
        ];
        if (section.Length == 0)
        {
            return bytes;
        }
        if (section == "HEADER")
        {
            return Encoding.Latin1.GetBytes(header);
        }
        if (section.StartsWith("HEADER.FIELDS (", StringComparison.Ordinal))
        {
            string[] names = section[15..^1].Split(' ');
            return Encoding.Latin1.GetBytes(
                string.Concat(
                    header
                        .Replace("\r\n ", "\n ", StringComparison.Ordinal)
                        .Split("\r\n")
                        .Where(line =>
                            names.Contains(
                                line.Split(':')[0].Trim('"'),
                                StringComparer.OrdinalIgnoreCase
                            )
                        )
                        .Select(line =>
                            line.Replace(
                                "\n ",
                                "\r\n ",
                                StringComparison.Ordinal
                            ) + "\r\n"
                        )
                ) + "\r\n"
            );
        }
        MimeEntity? part = Load(bytes).Body;
        string[] numbers = section.Split('.');
        for (int depth = 0; depth < numbers.Length; depth++)
        {
            int index = int.Parse(numbers[depth], CultureInfo.InvariantCulture);
            if (part is Multipart multipart)
            {
                part = multipart.ElementAtOrDefault(index - 1);
            }
            else if (index != 1 || depth > 0)
            {
                part = null;
            }
        }
        return part is null ? null : Encoded(part);
    }

    private static MimeMessage Load(byte[] bytes)
    {
        using var stream = new MemoryStream(bytes);
        return MimeMessage.Load(
            new ParserOptions { MaxHeaderLength = 1_000_000 },
            stream
        );
    }

    private static byte[] Encoded(MimeEntity part)
    {
        using var content = new MemoryStream();
        if (part is MessagePart { Message: { } inner })
        {
            inner.WriteTo(content);
        }
        else if (part is MimePart { Content: { } leaf })
        {
            leaf.Stream!.Position = 0;
            leaf.Stream.CopyTo(content);
        }
        return content.ToArray();
    }

    private static string Structure(MimeEntity? part)
    {
        if (part is Multipart multipart)
        {
            return "("
                + string.Concat(multipart.Select(Structure))
                + $" \"{multipart.ContentType.MediaSubtype}\" {Parameters(multipart.ContentType.Parameters)} {Disposition(part)} NIL NIL)";
        }
        ContentType type = part!.ContentType;
        int size = Encoded(part).Length;
        string encoding = part.Headers[HeaderId.ContentTransferEncoding]
            ?? "7BIT";
        string more = part switch
        {
            MessagePart { Message: { } inner } =>
                $" (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL) {Structure(inner.Body)} 1",
            TextPart => " 1",
            _ => string.Empty,
        };
        return $"(\"{type.MediaType}\" \"{type.MediaSubtype}\" {Parameters(type.Parameters)} {Quote(part.ContentId is { } id ? $"<{id}>" : null)} NIL \"{encoding}\" {size}{more} NIL {Disposition(part)} NIL NIL)";
    }

    private static string Disposition(MimeEntity part) =>
        part.ContentDisposition is { } disposition
            ? $"(\"{disposition.Disposition}\" {Parameters(disposition.Parameters)})"
            : "NIL";

    private static string Parameters(ParameterList parameters) =>
        parameters.Count == 0
            ? "NIL"
            : $"({string.Join(' ', parameters.Select(parameter => $"{Quote(parameter.Name)} {Quote(parameter.Value)}"))})";

    private static string Quote(string? text) =>
        text is null
            ? "NIL"
            : $"\"{text.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal)}\"";
}
