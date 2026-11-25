using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Detection;

namespace Tasselli.Integrations.Tests;

// Shared doubles of the detection tests. An in-memory catalog, recording
// observer and writer, and test crypto and codecs that keep the real layout
// and padded sizes (sealed = 12-byte nonce || plaintext || 16-byte tag)
// without the real keys.
internal sealed class FakeDecoyCatalog : IDecoyCatalog
{
    private readonly ConcurrentDictionary<
        AuthenticationSubject,
        Guid
    > _accounts = new();
    private readonly ConcurrentDictionary<string, Guid> _logins = new(
        StringComparer.Ordinal
    );
    private readonly ConcurrentDictionary<string, DecoyEntry> _credentials =
        new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<Guid, DecoyEntry> _entries = new();

    public int Refreshes { get; private set; }

    // Set to make the fail-closed lookups answer Unavailable, as a catalog
    // whose first load or a shard failed would.
    public bool Unavailable { get; set; }

    // Set to make the login check throw, as a catalog mid-reload might.
    public bool LoginCheckThrows { get; set; }

    // Adds a decoy account entry and returns it.
    public DecoyEntry AddAccount(
        AuthenticationSubject subject,
        string login,
        string placementKey = "tenant.test",
        bool drill = false
    )
    {
        var entry = new DecoyEntry(
            Guid.NewGuid(),
            DecoyKind.Account,
            placementKey,
            1,
            DateTimeOffset.UnixEpoch
        )
        {
            UserId = subject.UserId,
            Login = login,
            Drill = drill,
        };
        _entries[entry.Id] = entry;
        _accounts[subject] = entry.Id;
        _logins[login] = entry.Id;
        return entry;
    }

    // Adds a planted credential entry and returns it.
    public DecoyEntry AddCredential(
        string selector,
        string secret,
        string placementKey = "tenant.test"
    )
    {
        var entry = new DecoyEntry(
            Guid.NewGuid(),
            DecoyKind.Credential,
            placementKey,
            1,
            DateTimeOffset.UnixEpoch
        )
        {
            CredentialSelector = selector,
            PlantedSecret = secret,
        };
        _entries[entry.Id] = entry;
        _credentials[selector] = entry;
        return entry;
    }

    public bool IsDecoySubject(AuthenticationSubject subject) =>
        TryFindAccount(subject, out _);

    public bool TryFindAccount(
        AuthenticationSubject subject,
        out Guid entryId
    ) => _accounts.TryGetValue(subject, out entryId);

    public bool IsDecoyLogin(string login) =>
        LoginCheckThrows
            ? throw new InvalidOperationException("Catalog failure.")
            : TryFindLogin(login, out _);

    public bool TryFindLogin(string login, out Guid entryId) =>
        _logins.TryGetValue(login, out entryId);

    public bool IsDecoyAccountKey(string accountKey) =>
        _accounts.Keys.Any(subject =>
            AuthenticationRules.SubjectKey(subject) == accountKey
        );

    public DecoyEntry? FindCredential(string selector) =>
        _credentials.GetValueOrDefault(selector);

    public DecoyExclusions GetExclusions(string placementKey) =>
        Exclusions(
            _entries.Values.Where(entry => entry.PlacementKey == placementKey)
        );

    public DecoyExclusions GetAllExclusions() => Exclusions(_entries.Values);

    public int Count(
        DecoyKind kind,
        Func<string, bool>? placementFilter = null
    ) =>
        _entries.Values.Count(entry =>
            entry.Kind == kind
            && (placementFilter is null || placementFilter(entry.PlacementKey))
        );

    public Task RefreshAsync(CancellationToken cancellationToken)
    {
        Refreshes++;
        return Task.CompletedTask;
    }

    public Task<DecoyLookup> FindAccountFreshAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        Refreshes++;
        return Task.FromResult(
            Unavailable ? DecoyLookup.Unavailable
            : TryFindAccount(subject, out Guid entryId)
                ? new DecoyLookup(DecoyLookupResult.Decoy, entryId)
            : DecoyLookup.NotDecoy
        );
    }

    public Task<DecoyLookup> FindAccountKeyFreshAsync(
        string accountKey,
        CancellationToken cancellationToken
    )
    {
        Refreshes++;
        return Task.FromResult(
            Unavailable ? DecoyLookup.Unavailable
            : IsDecoyAccountKey(accountKey)
                ? new DecoyLookup(DecoyLookupResult.Decoy)
            : DecoyLookup.NotDecoy
        );
    }

    private static DecoyExclusions Exclusions(IEnumerable<DecoyEntry> entries)
    {
        DecoyEntry[] list = [.. entries];
        return new(
            [
                .. list.Where(e => e.UserId is not null)
                    .Select(e => e.UserId!.Value.ToString("D")),
            ],
            [.. list.Where(e => e.Login is not null).Select(e => e.Login!)],
            [
                .. list.Where(e => e.CredentialSelector is not null)
                    .Select(e => e.CredentialSelector!),
            ],
            [
                .. list.Where(e => e.RecordKey is not null)
                    .Select(e => e.RecordKey!),
            ]
        );
    }
}

// Every lookup throws, as a broken catalog would.
internal sealed class ThrowingDecoyCatalog : IDecoyCatalog
{
    public bool IsDecoySubject(AuthenticationSubject subject) =>
        throw new InvalidOperationException("Catalog failure.");

    public bool TryFindAccount(
        AuthenticationSubject subject,
        out Guid entryId
    ) => throw new InvalidOperationException("Catalog failure.");

    public bool IsDecoyLogin(string login) =>
        throw new InvalidOperationException("Catalog failure.");

    public bool TryFindLogin(string login, out Guid entryId) =>
        throw new InvalidOperationException("Catalog failure.");

    public bool IsDecoyAccountKey(string accountKey) =>
        throw new InvalidOperationException("Catalog failure.");

    public DecoyEntry? FindCredential(string selector) =>
        throw new InvalidOperationException("Catalog failure.");

    public DecoyExclusions GetExclusions(string placementKey) =>
        throw new InvalidOperationException("Catalog failure.");

    public DecoyExclusions GetAllExclusions() =>
        throw new InvalidOperationException("Catalog failure.");

    public int Count(
        DecoyKind kind,
        Func<string, bool>? placementFilter = null
    ) => throw new InvalidOperationException("Catalog failure.");

    public Task RefreshAsync(CancellationToken cancellationToken) =>
        throw new InvalidOperationException("Catalog failure.");

    public Task<DecoyLookup> FindAccountFreshAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("Catalog failure.");

    public Task<DecoyLookup> FindAccountKeyFreshAsync(
        string accountKey,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("Catalog failure.");
}

internal sealed class RecordingAttemptObserver : IAuthenticationAttemptObserver
{
    public ConcurrentQueue<AuthenticationAttempt> Attempts { get; } = new();

    // Throws after recording, to prove the gate swallows it.
    public bool Throw { get; set; }

    public void OnAttempt(AuthenticationAttempt attempt)
    {
        Attempts.Enqueue(attempt);
        if (Throw)
        {
            throw new InvalidOperationException("Observer failure.");
        }
    }
}

internal sealed class RecordingSignalWriter : ISecuritySignalWriter
{
    private int _dropped;

    public ConcurrentQueue<SecuritySignal> Signals { get; } = new();

    // A full queue: TryWrite refuses and counts.
    public bool Full { get; set; }

    public int Dropped => _dropped;

    public bool TryWrite(SecuritySignal signal)
    {
        ArgumentNullException.ThrowIfNull(signal);
        if (Full)
        {
            Interlocked.Increment(ref _dropped);
            return false;
        }
        Signals.Enqueue(signal);
        return true;
    }
}

// Deterministic test crypto under a fixed key: HMAC tags, and a sealed
// layout of nonce || plaintext || HMAC tag, so tampering is detected and
// sizes match the real AES-GCM output.
internal sealed class PlainDetectionCrypto(TimeSpan? bucketSize = null)
    : IDetectionCrypto
{
    public const int NonceBytes = 12;
    public const int TagBytes = 16;

    private static readonly byte[] Key =
    [
        .. Enumerable.Range(1, 32).Select(i => (byte)i),
    ];

    private readonly long _bucketTicks = (
        bucketSize ?? TimeSpan.FromHours(1)
    ).Ticks;

    public long Bucket(DateTimeOffset instant) =>
        instant.UtcTicks / _bucketTicks * _bucketTicks;

    public string Tag(string purpose, string value, long bucket) =>
        Convert.ToHexStringLower(
            HMACSHA256.HashData(
                Key,
                Encoding.UTF8.GetBytes(purpose + "\0" + value + "\0" + bucket)
            )
        );

    public string SlotTag(
        string purpose,
        string value,
        long bucket,
        int slot
    ) =>
        Convert.ToHexStringLower(
            HMACSHA256.HashData(
                Key,
                Encoding.UTF8.GetBytes(
                    purpose + "\0" + value + "\0" + bucket + "\0" + slot
                )
            )
        );

    public string RandomTag() =>
        Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));

    public string MarkerKey(
        string purpose,
        ReadOnlySpan<string> parts,
        long bucket
    ) => Tag(purpose, string.Join('\0', parts.ToArray()), bucket);

    public byte[] Seal(
        string table,
        Guid id,
        ReadOnlySpan<byte> paddedPlaintext
    )
    {
        byte[] sealedValue = new byte[
            NonceBytes + paddedPlaintext.Length + TagBytes
        ];
        RandomNumberGenerator.Fill(sealedValue.AsSpan(0, NonceBytes));
        paddedPlaintext.CopyTo(sealedValue.AsSpan(NonceBytes));
        Mac(
                table,
                id,
                sealedValue.AsSpan(0, NonceBytes + paddedPlaintext.Length)
            )
            .CopyTo(sealedValue.AsSpan(NonceBytes + paddedPlaintext.Length));
        return sealedValue;
    }

    public byte[] Unseal(string table, Guid id, ReadOnlySpan<byte> sealedValue)
    {
        if (sealedValue.Length < NonceBytes + TagBytes)
        {
            throw new CryptographicException("Sealed value too short.");
        }
        int body = sealedValue.Length - TagBytes;
        if (
            !CryptographicOperations.FixedTimeEquals(
                Mac(table, id, sealedValue[..body]),
                sealedValue[body..]
            )
        )
        {
            throw new CryptographicException("Sealed value tampered.");
        }
        return sealedValue[NonceBytes..body].ToArray();
    }

    private static byte[] Mac(string table, Guid id, ReadOnlySpan<byte> body)
    {
        byte[] aad = Encoding.UTF8.GetBytes(table + "\0" + id.ToString("N"));
        byte[] input = [.. aad, .. body];
        return HMACSHA256.HashData(Key, input)[..TagBytes];
    }
}

// Test codecs: a 4-byte length and UTF-8 JSON, zero padded to the real sizes.
internal sealed class PlainSignalCodec : ISignalPlaintextCodec
{
    public const int Size = 1024;

    public byte[] Encode(SecuritySignal signal) =>
        PlainCodec.Encode(signal, Size);

    public SecuritySignal Decode(ReadOnlySpan<byte> plaintext) =>
        PlainCodec.Decode<SecuritySignal>(plaintext, Size);
}

internal sealed class PlainAlertCodec : IAlertPlaintextCodec
{
    public const int Size = 4096;

    public byte[] Encode(SecurityAlert alert) => PlainCodec.Encode(alert, Size);

    public SecurityAlert Decode(ReadOnlySpan<byte> plaintext) =>
        PlainCodec.Decode<SecurityAlert>(plaintext, Size);
}

internal static class PlainCodec
{
    public static byte[] Encode<T>(T value, int size)
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(value);
        if (json.Length > size - 4)
        {
            throw new ArgumentException("Value too large for its size class.");
        }
        byte[] padded = new byte[size];
        BinaryPrimitives.WriteInt32BigEndian(padded, json.Length);
        json.CopyTo(padded, 4);
        return padded;
    }

    public static T Decode<T>(ReadOnlySpan<byte> plaintext, int size)
    {
        if (plaintext.Length != size)
        {
            throw new ArgumentException("Wrong plaintext size.");
        }
        int length = BinaryPrimitives.ReadInt32BigEndian(plaintext);
        return JsonSerializer.Deserialize<T>(plaintext.Slice(4, length))!;
    }
}

// The fixed start of detection tests, on an exact hour.
internal static class DetectionTestTime
{
    public static readonly DateTimeOffset Start = new(
        2026,
        11,
        24,
        10,
        0,
        0,
        TimeSpan.Zero
    );

    public static TestClock Clock() => new(Start);

    public static ImmutableArray<byte> Key(byte seed) =>
        [.. Enumerable.Range(0, 32).Select(i => (byte)(seed + i))];
}
