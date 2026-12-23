using System.Buffers.Text;
using System.Text.Json.Serialization;
using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Kernel.Common;
using Tasselli.Kernel.Common.Pagination;
using Tasselli.Security.DataProtection;

namespace Tasselli.Integrations.Tests;

public sealed class OpaqueTokenTests
{
    private const string Alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    private static readonly TimeSpan Hour = TimeSpan.FromHours(1);
    private static readonly OpaqueTokenBinding Tenant = OpaqueTokenBinding.To(
        "tenant-1"
    );

    private readonly ManualClock _clock = new();
    private readonly EphemeralDataProtectionProvider _provider = new();

    [Fact]
    public void ATokenRoundTripsAsUrlSafeTextAndHidesItsRecord()
    {
        OpaqueTokenProtector<OpaquePosition> tokens = Positions();
        var position = new OpaquePosition(
            42,
            "citt\u00e0 plainly-visible-name"
        );

        string token = tokens.Issue(position, Tenant, Hour);
        OpaqueTokenResult<OpaquePosition> read = tokens.Read(token, Tenant);

        Assert.True(read.IsValid);
        Assert.Equal(OpaqueTokenStatus.Valid, read.Status);
        Assert.Equal(position, read.Value);
        Assert.All(token, value => Assert.Contains(value, Alphabet));
        Assert.Equal(
            -1,
            Base64Url
                .DecodeFromChars(token)
                .AsSpan()
                .IndexOf("plainly-visible-name"u8)
        );
        Assert.Equal("[opaque token result]", read.ToString());
        Assert.Equal("[opaque token binding]", Tenant.ToString());
    }

    [Fact]
    public void EveryTamperedByteIsInvalid()
    {
        OpaqueTokenProtector<OpaquePosition> tokens = Positions();
        byte[] bytes = Base64Url.DecodeFromChars(Token(tokens));

        for (int index = 0; index < bytes.Length; index++)
        {
            byte[] tampered = [.. bytes];
            tampered[index] ^= 1;
            AssertInvalid(
                tokens.Read(Base64Url.EncodeToString(tampered), Tenant)
            );
        }
        for (int length = 0; length < bytes.Length; length++)
        {
            AssertInvalid(
                tokens.Read(
                    Base64Url.EncodeToString(bytes.AsSpan(0, length)),
                    Tenant
                )
            );
        }
    }

    // The three sizes leave 0, 2 and 4 unused bits in the last character.
    [Theory]
    [InlineData(0)]
    [InlineData(16)]
    [InlineData(32)]
    public void ATokenHasOneSpelling(int padding)
    {
        OpaqueTokenProtector<OpaquePosition> tokens = Positions();
        string token = tokens.Issue(
            new(1, new string('x', padding)),
            Tenant,
            Hour
        );
        foreach (char last in Alphabet.Where(value => value != token[^1]))
        {
            AssertInvalid(tokens.Read(token[..^1] + last, Tenant));
        }
        foreach (
            string other in (string[])
                [
                    token + "=",
                    token + "==",
                    token + " ",
                    " " + token,
                    token + "\n",
                    token.Insert(8, " "),
                    token + "A",
                    token + ".",
                ]
        )
        {
            AssertInvalid(tokens.Read(other, Tenant));
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("A")]
    [InlineData("AAAA")]
    [InlineData("not base64!")]
    [InlineData("\ud800\0\u00e9")]
    [InlineData(
        "CfDJ8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    )]
    public void MalformedInputIsInvalid(string? token) =>
        AssertInvalid(Positions().Read(token, Tenant));

    [Fact]
    public void ATokenIsNeverLongerThanTheBoundAndLongerInputIsInvalid()
    {
        OpaqueTokenProtector<OpaquePosition> tokens = Positions();
        int longest = 0;
        ArgumentException? refusal = null;
        for (int length = 1200; refusal is null; length++)
        {
            var position = new OpaquePosition(1, new string('x', length));
            refusal =
                Record.Exception(() =>
                {
                    string token = tokens.Issue(position, Tenant, Hour);
                    longest = Math.Max(longest, token.Length);
                    Assert.Equal(position, tokens.Read(token, Tenant).Value);
                }) as ArgumentException;
        }

        Assert.Equal("value", refusal.ParamName);
        Assert.InRange(
            longest,
            OpaqueTokenLimits.MaximumLength - 32,
            OpaqueTokenLimits.MaximumLength
        );
        // The bound comes before any other work: the provider is not asked.
        var counting = new CountingProvider(_provider);
        var counted = new OpaqueTokenProtector<OpaquePosition>(
            counting,
            _clock,
            "orders.cursor",
            1,
            OpaqueTokenJson.Default.OpaquePosition
        );
        AssertInvalid(
            counted.Read(
                new string('A', OpaqueTokenLimits.MaximumLength + 1),
                Tenant
            )
        );
        Assert.Equal(0, counting.Unprotected);
        AssertInvalid(
            counted.Read(
                new string('A', OpaqueTokenLimits.MaximumLength),
                Tenant
            )
        );
        Assert.Equal(1, counting.Unprotected);
    }

    [Fact]
    public void AnotherPurposeVersionOrRecordTypeIsInvalid()
    {
        string token = Token(Positions());

        AssertInvalid(Positions("orders.Cursor").Read(token, Tenant));
        AssertInvalid(Positions("orders.sync").Read(token, Tenant));
        AssertInvalid(Positions(version: 2).Read(token, Tenant));
        // The same JSON shape under another type.
        AssertInvalid(
            new OpaqueTokenProtector<OpaqueOtherPosition>(
                _provider,
                _clock,
                "orders.cursor",
                1,
                OpaqueTokenJson.Default.OpaqueOtherPosition
            ).Read(token, Tenant)
        );
        Assert.True(Positions().Read(token, Tenant).IsValid);
    }

    [Fact]
    public void ATokenExpiresExactlyAtItsExpiry()
    {
        OpaqueTokenProtector<OpaquePosition> tokens = Positions();
        string token = Token(tokens);
        DateTimeOffset expiry = _clock.Now + Hour;

        _clock.Now = expiry - TimeSpan.FromTicks(1);
        Assert.Equal(
            OpaqueTokenStatus.Valid,
            tokens.Read(token, Tenant).Status
        );

        _clock.Now = expiry;
        OpaqueTokenResult<OpaquePosition> read = tokens.Read(token, Tenant);
        Assert.Equal(OpaqueTokenStatus.Expired, read.Status);
        Assert.False(read.IsValid);
        Assert.Null(read.Value);

        // Only its owner learns that it expired.
        AssertInvalid(tokens.Read(token, OpaqueTokenBinding.To("tenant-2")));
        AssertInvalid(Positions("orders.sync").Read(token, Tenant));
    }

    [Fact]
    public void ATokenReadsOnlyWithItsBinding()
    {
        OpaqueTokenProtector<OpaquePosition> tokens = Positions();
        OpaqueTokenBinding[] bindings =
        [
            OpaqueTokenBinding.None,
            OpaqueTokenBinding.To("none"),
            OpaqueTokenBinding.To("a"),
            OpaqueTokenBinding.To("a", [null]),
            OpaqueTokenBinding.To("a", ""),
            OpaqueTokenBinding.To("a", "", ""),
            OpaqueTokenBinding.To("a", "bc"),
            OpaqueTokenBinding.To("ab", "c"),
            OpaqueTokenBinding.To("abc"),
            OpaqueTokenBinding.To("a", "b", "c"),
            OpaqueTokenBinding.To("a", "c", "b"),
            // Lone surrogates neither throw nor become the same text.
            OpaqueTokenBinding.To("a", "\ud800"),
            OpaqueTokenBinding.To("a", "\ud801"),
            OpaqueTokenBinding.To("a", "\ufffd"),
        ];
        for (int issued = 0; issued < bindings.Length; issued++)
        {
            string token = tokens.Issue(new(1, "x"), bindings[issued], Hour);
            for (int read = 0; read < bindings.Length; read++)
            {
                Assert.Equal(
                    issued == read,
                    tokens.Read(token, bindings[read]).IsValid
                );
            }
        }
        Assert.True(
            tokens
                .Read(Token(tokens), OpaqueTokenBinding.To("tenant-1"))
                .IsValid
        );
    }

    [Fact]
    public void ARecordThatNoLongerFitsIsInvalid()
    {
        // Two metadata sources for one type stand for a record that changed
        // without a new version.
        var loose = new OpaqueTokenProtector<OpaqueRequired>(
            _provider,
            _clock,
            "shape",
            1,
            OpaqueTokenJson.Default.OpaqueRequired
        );
        var strict = new OpaqueTokenProtector<OpaqueRequired>(
            _provider,
            _clock,
            "shape",
            1,
            OpaqueTokenStrictJson.Default.OpaqueRequired
        );
        string token = loose.Issue(new() { Name = null }, Tenant, Hour);

        Assert.True(loose.Read(token, Tenant).IsValid);
        AssertInvalid(strict.Read(token, Tenant));
    }

    [Fact]
    public void InvalidArgumentsThrow()
    {
        OpaqueTokenProtector<OpaquePosition> tokens = Positions();
        var position = new OpaquePosition(1, "x");

        foreach (
            TimeSpan lifetime in (TimeSpan[])
                [
                    TimeSpan.Zero,
                    TimeSpan.FromTicks(-1),
                    OpaqueTokenLimits.MaximumLifetime + TimeSpan.FromTicks(1),
                ]
        )
        {
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                tokens.Issue(position, Tenant, lifetime)
            );
        }
        Assert.NotEmpty(
            tokens.Issue(position, Tenant, OpaqueTokenLimits.MaximumLifetime)
        );
        Assert.Throws<ArgumentNullException>(() =>
            tokens.Issue(null!, Tenant, Hour)
        );
        Assert.Throws<ArgumentNullException>(() =>
            tokens.Issue(position, null!, Hour)
        );
        Assert.Throws<ArgumentNullException>(() => tokens.Read("A", null!));
        Assert.Throws<ArgumentOutOfRangeException>(() => Positions(version: 0));
        foreach (
            string purpose in (string[])
                ["", " ", "a b", "\u00e9", "a/b", new string('a', 129)]
        )
        {
            Assert.Throws<ArgumentException>(() => Positions(purpose));
        }
        Assert.NotNull(Positions(new string('a', 128)));
        Assert.Throws<ArgumentException>(() => OpaqueTokenBinding.To(" "));
        Assert.Throws<ArgumentNullException>(() =>
            OpaqueTokenBinding.To(null!)
        );
    }

    // Data Protection may serve a cached ring while it reads the new one, so
    // every step uses a new instance over the same stored keys.
    [Fact]
    public async Task ATokenOutlivesAKeyRotationButNotTheRevocationOfItsKey()
    {
        var store = new Store();
        await using ServiceProvider first = Ring(store);
        AddKey(first, days: -2);
        string old = Token(Positions(first));

        await using ServiceProvider second = Ring(store);
        AddKey(second, days: -1);
        string current = Token(Positions(second));

        Assert.NotEqual(KeyId(old), KeyId(current));
        Assert.True(Positions(second).Read(old, Tenant).IsValid);
        Assert.True(Positions(second).Read(current, Tenant).IsValid);

        await using ServiceProvider third = Ring(store);
        third.GetRequiredService<IKeyManager>().RevokeKey(KeyId(old));
        AssertInvalid(Positions(third).Read(old, Tenant));
        Assert.True(Positions(third).Read(current, Tenant).IsValid);

        // Another ring does not hold the key at all.
        await using ServiceProvider other = Ring(new());
        AssertInvalid(Positions(other).Read(current, Tenant));
    }

    [Fact]
    public async Task ARingThatCannotBeReadMakesATokenInvalid()
    {
        var store = new Store();
        await using ServiceProvider first = Ring(store);
        string token = Token(Positions(first));
        store.Fails = true;
        await using ServiceProvider second = Ring(store);

        AssertInvalid(Positions(second).Read(token, Tenant));
    }

    [Fact]
    public void ACursorContinuesTheSameQueryOfTheSameSubject()
    {
        OpaqueTokenProtector<OpaquePosition> tokens = Positions();
        ProtectedCursor<OpaquePosition> cursor = Cursor(tokens, "ada", "open");
        CursorRequest first = Request(null);

        Result start = cursor.Read(first, out OpaquePosition? position);
        Assert.True(start.IsSuccess);
        Assert.Null(position);

        var page = CursorPage<long>.FromWindow(first, [1, 2, 3], id =>
            cursor.Write(new(id, "x"))
        );
        // Another limit is still the same query.
        CursorRequest next = Request(page.NextCursor, limit: 5);

        Assert.True(cursor.Read(next, out position).IsSuccess);
        Assert.Equal(new OpaquePosition(2, "x"), position);
        AssertRefused(Cursor(tokens, "ada", "closed"), next);
        AssertRefused(Cursor(tokens, "ada", null), next);
        AssertRefused(Cursor(tokens, "bob", "open"), next);
        AssertRefused(cursor, Request("tampered"));

        _clock.Now += Hour;
        AssertRefused(cursor, next, ProtectedCursorErrors.Expired);
        AssertRefused(Cursor(tokens, "bob", "open"), next);
    }

    private static ProtectedCursor<OpaquePosition> Cursor(
        OpaqueTokenProtector<OpaquePosition> tokens,
        string subject,
        string? filter
    ) => new(tokens, OpaqueTokenBinding.To(subject, filter), Hour);

    private static CursorRequest Request(string? after, int limit = 2) =>
        Assert.IsType<CursorRequest>(
            PaginationParser
                .Parse(new PaginationInput(After: after, Limit: limit))
                .Value
        );

    private static void AssertRefused(
        ProtectedCursor<OpaquePosition> cursor,
        CursorRequest request,
        string code = PaginationParser.InvalidRequestCode
    )
    {
        Result result = cursor.Read(request, out OpaquePosition? position);
        Assert.Equal(code, result.Error.Code);
        Assert.Equal(ErrorType.Validation, result.Error.Type);
        Assert.Null(position);
    }

    private static void AssertInvalid<T>(OpaqueTokenResult<T> read)
        where T : class
    {
        Assert.Equal(OpaqueTokenStatus.Invalid, read.Status);
        Assert.False(read.IsValid);
        Assert.Null(read.Value);
    }

    private static string Token(OpaqueTokenProtector<OpaquePosition> tokens) =>
        tokens.Issue(new(1, "x"), Tenant, Hour);

    // Data Protection writes a 4-byte header and then the id of the key.
    private static Guid KeyId(string token) =>
        new(Base64Url.DecodeFromChars(token).AsSpan(4, 16));

    private static void AddKey(ServiceProvider services, int days)
    {
        DateTimeOffset activation = DateTimeOffset.UtcNow.AddDays(days);
        services
            .GetRequiredService<IKeyManager>()
            .CreateNewKey(activation, activation.AddDays(90));
    }

    private static ServiceProvider Ring(Store store)
    {
        var services = new ServiceCollection();
        services.AddDataProtection().SetApplicationName("opaque-tokens");
        services.Configure<KeyManagementOptions>(options =>
            options.XmlRepository = store
        );
        return services.BuildServiceProvider(validateScopes: true);
    }

    private OpaqueTokenProtector<OpaquePosition> Positions(
        ServiceProvider ring
    ) =>
        Positions(provider: ring.GetRequiredService<IDataProtectionProvider>());

    private OpaqueTokenProtector<OpaquePosition> Positions(
        string purpose = "orders.cursor",
        int version = 1,
        IDataProtectionProvider? provider = null
    ) =>
        new(
            provider ?? _provider,
            _clock,
            purpose,
            version,
            OpaqueTokenJson.Default.OpaquePosition
        );

    private sealed class Store : IXmlRepository
    {
        private readonly List<XElement> _elements = [];

        public bool Fails { get; set; }

        public IReadOnlyCollection<XElement> GetAllElements() =>
            Fails ? throw new InvalidOperationException() : [.. _elements];

        public void StoreElement(XElement element, string friendlyName) =>
            _elements.Add(element);
    }

    private sealed class CountingProvider(IDataProtectionProvider inner)
        : IDataProtectionProvider
    {
        public int Unprotected { get; private set; }

        public IDataProtector CreateProtector(string purpose) =>
            new Protector(this, inner.CreateProtector(purpose));

        private sealed class Protector(
            CountingProvider owner,
            IDataProtector inner
        ) : IDataProtector
        {
            public IDataProtector CreateProtector(string purpose) =>
                new Protector(owner, inner.CreateProtector(purpose));

            public byte[] Protect(byte[] plaintext) => inner.Protect(plaintext);

            public byte[] Unprotect(byte[] protectedData)
            {
                owner.Unprotected++;
                return inner.Unprotect(protectedData);
            }
        }
    }
}

internal sealed record OpaquePosition(long Id, string Name);

internal sealed record OpaqueOtherPosition(long Id, string Name);

internal sealed class OpaqueRequired
{
    public string? Name { get; init; }
}

[JsonSerializable(typeof(OpaquePosition))]
[JsonSerializable(typeof(OpaqueOtherPosition))]
[JsonSerializable(typeof(OpaqueRequired))]
internal sealed partial class OpaqueTokenJson : JsonSerializerContext;

// Refuses the member the other context writes.
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
)]
[JsonSerializable(typeof(OpaqueRequired))]
internal sealed partial class OpaqueTokenStrictJson : JsonSerializerContext;
