using System.Buffers.Binary;
using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Tasselli.Push.Tests;

// A subscription, which decrypts as RFC 8291 says for the user agent, step by
// step and with none of the code under test.
internal sealed class Browser : IDisposable
{
    private readonly ECDiffieHellman _key = ECDiffieHellman.Create(
        ECCurve.NamedCurves.nistP256
    );
    private readonly byte[] _auth = RandomNumberGenerator.GetBytes(16);

    // Unique, so a leak can be searched for.
    public string Secret { get; } =
        Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(24));

    public string Endpoint { get; }

    public string P256dh => Base64Url.EncodeToString(PublicKey);

    public string Auth => Base64Url.EncodeToString(_auth);

    public PushTarget Target => PushTarget.ForWeb(Endpoint, P256dh, Auth);

    private byte[] PublicKey
    {
        get
        {
            ECPoint point = _key.ExportParameters(false).Q;
            return [4, .. point.X!, .. point.Y!];
        }
    }

    public Browser(string host = WebApp.Host, int length = 0)
    {
        string endpoint = $"https://{host}/send/{Secret}";
        Endpoint = endpoint.PadRight(length, 'x');
    }

    public string Decrypt(byte[] body)
    {
        byte[] salt = body[..16];
        uint record = BinaryPrimitives.ReadUInt32BigEndian(body.AsSpan(16));
        Assert.Equal(65, body[20]);
        byte[] sender = body[21..86];
        byte[] sealedRecord = body[86..];
        Assert.InRange(sealedRecord.Length, 18, (int)record);

        using var other = ECDiffieHellman.Create(
            new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new() { X = sender[1..33], Y = sender[33..] },
            }
        );
        byte[] shared = _key.DeriveRawSecretAgreement(other.PublicKey);
        byte[] input = Mac(
            Mac(_auth, shared),
            [.. "WebPush: info\0"u8, .. PublicKey, .. sender, 1]
        );
        byte[] random = Mac(salt, input);
        byte[] key = Mac(random, [.. "Content-Encoding: aes128gcm\0"u8, 1]);
        byte[] nonce = Mac(random, [.. "Content-Encoding: nonce\0"u8, 1]);

        byte[] plaintext = new byte[sealedRecord.Length - 16];
        using var aes = new AesGcm(key[..16], 16);
        aes.Decrypt(
            nonce[..12],
            sealedRecord[..^16],
            sealedRecord[^16..],
            plaintext
        );
        int delimiter = plaintext.AsSpan().LastIndexOfAnyExcept((byte)0);
        Assert.Equal(2, plaintext[delimiter]);
        return Encoding.UTF8.GetString(plaintext, 0, delimiter);
    }

    public void Dispose() => _key.Dispose();

    private static byte[] Mac(byte[] key, byte[] data) =>
        HMACSHA256.HashData(key, data);
}

// The web part of the app of a host, whose guarded client reaches the fake
// service under public names.
internal static class WebApp
{
    public const string Host = "push.example.com";
    public const string OtherHost = "eu.push.example.net";
    public const string Subject = "mailto:push@example.com";

    private static readonly IPAddress[] Public = [new([93, 184, 215, 14])];

    public static VapidKeyPair Keys { get; } = VapidKeys.Generate();

    public static void Add(
        FakeProviders providers,
        PushOptions options,
        IPAddress[]? addresses = null
    )
    {
        options.Apps["main"].Web = new()
        {
            PrivateKey = Keys.PrivateKey,
            Subject = Subject,
        };
        options.Resolve = (_, _) => Task.FromResult(addresses ?? Public);
        options.Connect = (socket, _, token) =>
            socket.ConnectAsync(
                new IPEndPoint(IPAddress.Loopback, providers.Address.Port),
                token
            );
    }

    public static Task<PushHost> StartAsync(
        IPAddress[]? addresses = null,
        Action<PushOptions>? change = null
    ) =>
        PushHost.StartAsync(
            (host, options) =>
            {
                Add(host.Providers, options, addresses);
                change?.Invoke(options);
            }
        );

    public static PushRequest Request(
        PushHost host,
        PushTarget target,
        string payload = """{"title":"hello","n":1}""",
        string? collapseId = null,
        PushKind kind = PushKind.Alert,
        TimeSpan? life = null
    ) =>
        new()
        {
            App = "main",
            Platform = PushPlatform.Web,
            Kind = kind,
            Payload = payload,
            CollapseId = collapseId,
            ExpiresAt = host.Clock.Now + (life ?? TimeSpan.FromSeconds(60)),
            Target = _ => ValueTask.FromResult<PushTarget?>(target),
        };
}
