using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tasselli.Application.Security.Credentials;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Detection;
using Tasselli.Detection.Crypto;
using Tasselli.Detection.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Sealing, tags, codecs, the registry cipher and decoy values. The
// known-answer values were computed outside .NET (Python hmac and hashlib,
// RFC 5869 HKDF with a zero salt) except the sealed-signal digest, which
// pins the AES-GCM output against drift only.
public sealed class DetectionCryptoTests
{
    private static readonly ImmutableArray<byte> DetectionKey =
        DetectionTestTime.Key(0x10);

    private static readonly ImmutableArray<byte> DecoyKey =
        DetectionTestTime.Key(0x40);

    private static readonly Guid SignalId = Guid.Parse(
        "3b0f6c1e-7a52-4d0e-9a41-5c2d8e7f6a10"
    );

    private static readonly Guid DecoyId = Guid.Parse(
        "9d4e2a7b-1c3f-4e58-8b6a-0f2e4d6c8a1b"
    );

    private static readonly DateTimeOffset Instant = DetectionTestTime
        .Start.AddMinutes(17)
        .AddTicks(1234);

    [Theory]
    [InlineData(
        "fab-detect/1/seal",
        "dfee31141d5d5cda0fc65ef7569f775f2f8129803db24b81598630a3cff05d80"
    )]
    [InlineData(
        "fab-detect/1/tag",
        "84e07537fe6b3f133352c1ea2cfea01b246a8e4615f27d6fa75ccab613a459c0"
    )]
    [InlineData(
        "fab-detect/1/dedup",
        "630e68a4d8c28b08df04910fb34f540a01eec19cfc0b0cd40e96e80c39de9c64"
    )]
    public void DetectionSubkeysMatchKnownAnswers(string label, string hex)
    {
        Assert.Equal(
            hex,
            Convert.ToHexStringLower(
                CryptoFields.Subkey(DetectionKey.AsSpan(), label)
            )
        );
    }

    [Theory]
    [InlineData(
        "fab-decoy/1/registry",
        "5ce369da65463499673fbe2a3afa7595e12179982c546ef260741031c4931a5f"
    )]
    [InlineData(
        "fab-decoy/1/shard",
        "5cdc2864c4ad65f70211ab8143418a226e383698379881ac1e6755eb5aac46be"
    )]
    [InlineData(
        "fab-decoy/1/values",
        "88b52fe0bd25e97f4e279cc07c798604e74123018ca0ebad7785e348319cb591"
    )]
    [InlineData(
        "fab-decoy/1/key-id",
        "4bb9ddd417f8eed99681877a1c7e437d0a10a45b13ca427ae1aee836ba4c773f"
    )]
    public void DecoySubkeysMatchKnownAnswers(string label, string hex)
    {
        Assert.Equal(
            hex,
            Convert.ToHexStringLower(
                CryptoFields.Subkey(DecoyKey.AsSpan(), label)
            )
        );
    }

    [Fact]
    public void LabelsAreTheSpecifiedOnes()
    {
        Assert.Equal("fab-detect/1/seal", DetectionCrypto.SealLabel);
        Assert.Equal("fab-detect/1/tag", DetectionCrypto.TagLabel);
        Assert.Equal("fab-detect/1/dedup", DetectionCrypto.DedupLabel);
        Assert.Equal("fab-decoy/1/registry", DecoyRegistryCipher.RegistryLabel);
        Assert.Equal("fab-decoy/1/shard", DecoyRegistryCipher.ShardLabel);
        Assert.Equal("fab-decoy/1/values", DecoyValueGenerator.ValuesLabel);
        Assert.Equal("fab-decoy/1/key-id", DecoyRegistryCipher.KeyIdLabel);
    }

    [Fact]
    public void TagsAndMarkerKeysMatchKnownAnswers()
    {
        using DetectionCrypto crypto = Crypto();
        long bucket = crypto.Bucket(Instant);

        Assert.Equal(639_311_112_000_000_000, bucket);
        Assert.Equal(
            "a54ac97a1596eafbe3d70dcbea3445cb8e4025b0b0e53ae2d7d2c439345a17f4",
            crypto.Tag("subject", "acct-1", bucket)
        );
        Assert.Equal(
            "d122492c15950cf72ebc2f9efdbc898a1d1ebe00ac63ec52e55b412618944564",
            crypto.MarkerKey(
                "dedup",
                ["decoy.login.attempt", null!, "ip:192.0.2.1"],
                bucket
            )
        );
    }

    // Computed outside .NET from the documented layout: HKDF-SHA256 of the
    // key with an empty salt and the frozen tag label, then HMAC-SHA256 of
    // Fields("subject", "acct-1", int64 bucket, int32 slot).
    [Theory]
    [InlineData(
        0,
        "8f2d311d71f6211ba135abdefc65692c7336d78e27fcbfaecb50ad808f6b2044"
    )]
    [InlineData(
        7,
        "3a8e46d8f1132987f2fafd62733871c239121fb10c3b745709510b2599b08620"
    )]
    public void SlotTagsMatchKnownAnswers(int slot, string hex)
    {
        using DetectionCrypto crypto = Crypto();

        Assert.Equal(
            hex,
            crypto.SlotTag("subject", "acct-1", crypto.Bucket(Instant), slot)
        );
    }

    [Fact]
    public void SlotTagsDifferPerSlotAndFromTheSlotlessTag()
    {
        using DetectionCrypto crypto = Crypto();
        long bucket = crypto.Bucket(Instant);
        var tags = new List<string>();

        SubjectTags.AddAll(tags, crypto, "acct-1", bucket);

        Assert.Equal(SubjectTags.PerBucket, tags.Count);
        Assert.Equal(tags.Count, tags.Distinct().Count());
        Assert.Equal(crypto.Tag("subject", "acct-1", bucket), tags[^1]);
        Assert.All(tags, tag => Assert.Equal(64, tag.Length));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            crypto.SlotTag("subject", "acct-1", bucket, -1)
        );
    }

    [Fact]
    public void WrittenSubjectTagsCoverEverySlotOfTheBucket()
    {
        using DetectionCrypto crypto = Crypto();
        long bucket = crypto.Bucket(Instant);
        var all = new List<string>();
        SubjectTags.AddAll(all, crypto, "acct-1", bucket);

        // 8 * (7/8)^400 is below 1e-22: every slot is drawn.
        string[] written =
        [
            .. Enumerable
                .Range(0, 400)
                .Select(_ => SubjectTags.Write(crypto, "acct-1", bucket)),
        ];

        Assert.Equal(SubjectTags.Slots, written.Distinct().Count());
        Assert.All(written, tag => Assert.Contains(tag, all[..^1]));
    }

    [Fact]
    public void RegistryValuesMatchKnownAnswers()
    {
        using var cipher = new DecoyRegistryCipher(DecoyKey, []);
        using var values = new DecoyValueGenerator(DecoyKey, DefaultPolicy());

        Assert.Equal("4bb9ddd417f8eed99681877a1c7e437d", cipher.CurrentKeyId);
        Assert.Equal(46, cipher.ShardOf("tenant-a"));
        Assert.Equal(
            "e7b29a57cb8c02d30d1e57b7531776342ab38eb68cd1e3432616bc549818ee0a",
            Convert.ToHexStringLower(values.Seed("tenant-a", "account", 1, 0))
        );
    }

    // Pins the codec layout and the seal (fixed nonce) together.
    [Fact]
    public void SealedSignalMatchesKnownAnswer()
    {
        using DetectionCrypto crypto = Crypto();
        var codec = new SignalPlaintextCodec();
        byte[] nonce = [.. Enumerable.Range(0, 12).Select(i => (byte)i)];

        byte[] sealedValue = crypto.Seal(
            DetectionTableNames.Signals,
            SignalId,
            codec.Encode(FullSignal()),
            nonce
        );

        Assert.Equal(1052, sealedValue.Length);
        Assert.Equal(
            "8fc5ab1ff04889d16b867ae6eb67633c2adc03e85cd547d4704e9c420c360fdc",
            Convert.ToHexStringLower(SHA256.HashData(sealedValue))
        );
        Assert.Equal(
            FullSignal(),
            codec.Decode(
                crypto.Unseal(
                    DetectionTableNames.Signals,
                    SignalId,
                    sealedValue
                )
            )
        );
    }

    [Fact]
    public void SealRoundTripsBothSizeClasses()
    {
        using DetectionCrypto crypto = Crypto();
        var alerts = new AlertPlaintextCodec();
        SecurityAlert alert = FullAlert();

        byte[] signal = crypto.Seal(
            DetectionTableNames.Signals,
            SignalId,
            new SignalPlaintextCodec().Encode(FullSignal())
        );
        byte[] delivery = crypto.Seal(
            DetectionTableNames.Deliveries,
            alert.Id,
            alerts.Encode(alert)
        );

        Assert.Equal(1052, signal.Length);
        Assert.Equal(4124, delivery.Length);
        Assert.Equal(
            alert,
            alerts.Decode(
                crypto.Unseal(
                    DetectionTableNames.Deliveries,
                    alert.Id,
                    delivery
                )
            )
        );
    }

    [Fact]
    public void AnyTamperFailsTheSeal()
    {
        using DetectionCrypto crypto = Crypto();
        byte[] sealedValue = crypto.Seal(
            DetectionTableNames.Signals,
            SignalId,
            new SignalPlaintextCodec().Encode(FullSignal())
        );

        for (int i = 0; i < sealedValue.Length; i++)
        {
            byte[] tampered = [.. sealedValue];
            tampered[i] ^= 0x01;
            Assert.ThrowsAny<CryptographicException>(() =>
                crypto.Unseal(DetectionTableNames.Signals, SignalId, tampered)
            );
        }
        Assert.ThrowsAny<CryptographicException>(() =>
            crypto.Unseal(DetectionTableNames.Signals, DecoyId, sealedValue)
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            crypto.Unseal(DetectionTableNames.Deliveries, SignalId, sealedValue)
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            crypto.Unseal(
                DetectionTableNames.Signals,
                SignalId,
                sealedValue.AsSpan(0, 1051)
            )
        );
        Assert.Throws<ArgumentException>(() =>
            crypto.Unseal(DetectionTableNames.Markers, SignalId, sealedValue)
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            new DetectionCrypto(
                DetectionTestTime.Key(0x11),
                TimeSpan.FromHours(1)
            ).Unseal(DetectionTableNames.Signals, SignalId, sealedValue)
        );
    }

    // Opens a seal with the documented key and hand-built associated data:
    // length-prefixed "security_signals" and the id in RFC byte order. A
    // copy of the row under another table name does not open.
    [Fact]
    public void SealOpensWithTheDocumentedLayout()
    {
        byte[] plaintext = new SignalPlaintextCodec().Encode(FullSignal());
        using DetectionCrypto crypto = Crypto();
        byte[] signal = crypto.Seal(
            DetectionTableNames.Signals,
            SignalId,
            plaintext
        );
        using var aes = new AesGcm(
            Convert.FromHexString(
                "dfee31141d5d5cda0fc65ef7569f775f2f8129803db24b81598630a3cff05d80"
            ),
            16
        );
        byte[] opened = new byte[1024];

        aes.Decrypt(
            signal.AsSpan(0, 12),
            signal.AsSpan(12, 1024),
            signal.AsSpan(1036),
            opened,
            TableAad("security_signals")
        );

        Assert.Equal(plaintext, opened);
        Assert.ThrowsAny<CryptographicException>(() =>
            aes.Decrypt(
                signal.AsSpan(0, 12),
                signal.AsSpan(12, 1024),
                signal.AsSpan(1036),
                opened,
                TableAad("security_signals_copy")
            )
        );
    }

    [Fact]
    public void SealedDeliveryMatchesKnownAnswer()
    {
        using DetectionCrypto crypto = Crypto();
        var codec = new AlertPlaintextCodec();
        SecurityAlert alert = FullAlert();
        byte[] nonce = [.. Enumerable.Range(0, 12).Select(i => (byte)(i + 12))];

        byte[] sealedValue = crypto.Seal(
            DetectionTableNames.Deliveries,
            alert.Id,
            codec.Encode(alert),
            nonce
        );

        Assert.Equal(4124, sealedValue.Length);
        Assert.Equal(
            "620913d390e49a96553ea92f01d61922c0734b8f4ad47018822a5e1878c92f00",
            Convert.ToHexStringLower(SHA256.HashData(sealedValue))
        );
    }

    // Every frozen rule name fits the Rule limit, and the plaintexts keep
    // their size at minimum and maximum fields for each of them.
    [Fact]
    public void EveryRuleKeepsTheSizeClasses()
    {
        var signals = new SignalPlaintextCodec();
        var alerts = new AlertPlaintextCodec();
        string[] rules =
        [
            .. typeof(SecurityRules)
                .GetFields(BindingFlags.Public | BindingFlags.Static)
                .Where(f => f.IsLiteral && f.FieldType == typeof(string))
                .Select(f => (string)f.GetRawConstantValue()!),
        ];

        Assert.True(rules.Length >= 15);
        foreach (string rule in rules)
        {
            SecuritySignal minimum = new(
                Guid.NewGuid(),
                rule,
                SecuritySeverity.Info,
                Instant
            );
            SecuritySignal maximum = MaximumSignal() with { Rule = rule };
            SecurityAlert alert = FullAlert() with
            {
                Rule = rule,
                Detail = new string('d', 400),
            };

            Assert.Equal(1024, signals.Encode(minimum).Length);
            Assert.Equal(1024, signals.Encode(maximum).Length);
            Assert.Equal(maximum, signals.Decode(signals.Encode(maximum)));
            Assert.Equal(4096, alerts.Encode(alert).Length);
        }
    }

    // Opens a shard with the documented key, layout and hand-built
    // associated data: "fab-decoy/1", int32 shard, key id, int64 version,
    // each length-prefixed.
    [Fact]
    public void RegistryShardOpensWithTheDocumentedLayout()
    {
        using var cipher = new DecoyRegistryCipher(DecoyKey, []);
        byte[] json = RegistryPlaintext.Encode(Entries());
        byte[] sealedValue = cipher.Encrypt(7, cipher.CurrentKeyId, 3, json);
        byte[] aad =
        [
            0,
            0,
            0,
            11,
            .. "fab-decoy/1"u8,
            0,
            0,
            0,
            4,
            0,
            0,
            0,
            7,
            0,
            0,
            0,
            32,
            .. "4bb9ddd417f8eed99681877a1c7e437d"u8,
            0,
            0,
            0,
            8,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            3,
        ];
        using var aes = new AesGcm(
            Convert.FromHexString(
                "5ce369da65463499673fbe2a3afa7595e12179982c546ef260741031c4931a5f"
            ),
            16
        );
        byte[] plaintext = new byte[4096];

        aes.Decrypt(
            sealedValue.AsSpan(0, 12),
            sealedValue.AsSpan(12, 4096),
            sealedValue.AsSpan(12 + 4096),
            plaintext,
            aad
        );

        Assert.Equal(
            json.Length,
            BinaryPrimitives.ReadInt32BigEndian(plaintext)
        );
        Assert.Equal(json, plaintext.AsSpan(4, json.Length).ToArray());
    }

    [Fact]
    public void RegistryJsonMatchesKnownAnswer()
    {
        const string Expected =
            "[{\"createdAt\":639311122200001234,"
            + "\"credentialSelector\":\""
            + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            + "\","
            + "\"drill\":true,\"environment\":3,\"environmentRetired\":true,"
            + "\"generation\":2,\"id\":\"3b0f6c1e-7a52-4d0e-9a41-5c2d8e7f6a10\","
            + "\"kind\":2,\"label\":\"ci-variables\",\"placementKey\":\"tenant-b\","
            + "\"plantedSecret\":\"fpat_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa."
            + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"recordKey\":\"rk\"},"
            + "{\"createdAt\":639311122200001234,\"generation\":1,"
            + "\"id\":\"9d4e2a7b-1c3f-4e58-8b6a-0f2e4d6c8a1b\",\"kind\":1,"
            + "\"label\":\"vault\",\"login\":\"river42.stone@example.test\","
            + "\"placementKey\":\"tenant-a\",\"userId\":\"a24a7f55-f278-4d49-bb1f-99c5507800cb\"}]";
        DecoyEntry[] entries =
        [
            Entries()[0] with
            {
                UserId = new Guid("a24a7f55-f278-4d49-bb1f-99c5507800cb"),
                Login = "river42.stone@example.test",
                Label = "vault",
            },
            Entries()[1],
        ];

        Assert.Equal(
            Expected,
            Encoding.UTF8.GetString(RegistryPlaintext.Encode(entries))
        );
    }

    [Fact]
    public void SealsUseFreshNoncesUnderConcurrency()
    {
        using DetectionCrypto crypto = Crypto();
        byte[] plaintext = new SignalPlaintextCodec().Encode(FullSignal());
        var nonces = new ConcurrentDictionary<string, byte>();

        Parallel.For(0, 2000, _ =>
        {
            byte[] sealedValue = crypto.Seal(
                DetectionTableNames.Signals,
                SignalId,
                plaintext
            );
            Assert.True(
                nonces.TryAdd(Convert.ToHexString(sealedValue, 0, 12), 0)
            );
            Assert.Equal(
                plaintext,
                crypto.Unseal(
                    DetectionTableNames.Signals,
                    SignalId,
                    sealedValue
                )
            );
        });

        Assert.Equal(2000, nonces.Count);
    }

    [Fact]
    public void TagsChangeAcrossBucketsAndHoldWithinOne()
    {
        using DetectionCrypto crypto = Crypto();
        long first = crypto.Bucket(Instant);
        long second = crypto.Bucket(Instant.AddHours(1));
        string tag = crypto.Tag("subject", "acct-1", first);

        Assert.Equal(first, crypto.Bucket(Instant.AddMinutes(40)));
        Assert.Equal(tag, crypto.Tag("subject", "acct-1", first));
        Assert.NotEqual(tag, crypto.Tag("subject", "acct-1", second));
        Assert.NotEqual(tag, crypto.Tag("placement", "acct-1", first));
        Assert.NotEqual(
            crypto.MarkerKey("dedup", ["a", "b"], first),
            crypto.MarkerKey("dedup", ["a", "b"], second)
        );
        Assert.NotEqual(
            crypto.MarkerKey("dedup", ["ab", ""], first),
            crypto.MarkerKey("dedup", ["a", "b"], first)
        );
        Assert.NotEqual(
            crypto.MarkerKey("dedup", [null!], first),
            crypto.MarkerKey("dedup", [""], first)
        );
        Assert.NotEqual(
            crypto.MarkerKey("cap", ["a"], first),
            crypto.Tag("cap", "a", first)
        );
    }

    [Fact]
    public void RandomTagHasTheTagFormat()
    {
        using DetectionCrypto crypto = Crypto();
        string tag = crypto.Tag("subject", "acct-1", 0);
        string random = crypto.RandomTag();

        Assert.Equal(64, random.Length);
        Assert.Equal(tag.Length, random.Length);
        Assert.Matches("^[0-9a-f]{64}$", tag);
        Assert.Matches("^[0-9a-f]{64}$", random);
        Assert.NotEqual(random, crypto.RandomTag());
    }

    [Fact]
    public void BucketsFloorToTheBucketSize()
    {
        using var crypto = new DetectionCrypto(
            DetectionKey,
            TimeSpan.FromMinutes(15)
        );

        Assert.Equal(
            DetectionTestTime.Start.AddMinutes(15).UtcTicks,
            crypto.Bucket(Instant)
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new DetectionCrypto(DetectionKey, TimeSpan.FromHours(2))
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new DetectionCrypto(DetectionKey, TimeSpan.FromMinutes(4))
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new DetectionCrypto(DetectionKey, TimeSpan.FromMinutes(25))
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new DetectionCrypto(DetectionKey, TimeSpan.FromMinutes(7))
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new DetectionCrypto(DetectionKey, TimeSpan.FromSeconds(330))
        );
        using var five = new DetectionCrypto(
            DetectionKey,
            TimeSpan.FromMinutes(5)
        );
        Assert.Equal(
            DetectionTestTime.Start.AddMinutes(15).UtcTicks,
            five.Bucket(Instant)
        );
    }

    // Dispose waits for operations in flight: every result computed while
    // another thread disposes equals the result under the intact key, and
    // the rest refuse with ObjectDisposedException.
    [Fact]
    public async Task ConcurrentDisposeNeverUsesAZeroedKey()
    {
        using DetectionCrypto reference = Crypto();
        using var referenceCipher = new DecoyRegistryCipher(DecoyKey, []);
        using var referenceValues = new DecoyValueGenerator(
            DecoyKey,
            DefaultPolicy()
        );
        string tag = reference.Tag("subject", "acct-1", 0);
        byte[] seed = referenceValues.Seed("p", "account", 1, 0);
        byte[] json = RegistryPlaintext.Encode(Entries());
        int total = 0;

        for (int round = 0; round < 20; round++)
        {
            DetectionCrypto crypto = Crypto();
            var cipher = new DecoyRegistryCipher(DecoyKey, []);
            var values = new DecoyValueGenerator(DecoyKey, DefaultPolicy());
            using var start = new Barrier(5);
            int completed = 0;
            Task[] workers =
            [
                .. Enumerable
                    .Range(0, 4)
                    .Select(_ =>
                        Task.Run(() =>
                        {
                            start.SignalAndWait();
                            try
                            {
                                while (true)
                                {
                                    Assert.Equal(
                                        tag,
                                        crypto.Tag("subject", "acct-1", 0)
                                    );
                                    Assert.Equal(
                                        seed,
                                        values.Seed("p", "account", 1, 0)
                                    );
                                    byte[] sealedValue = cipher.Encrypt(
                                        1,
                                        cipher.CurrentKeyId,
                                        1,
                                        json
                                    );
                                    Assert.Equal(
                                        json,
                                        referenceCipher.Decrypt(
                                            1,
                                            referenceCipher.CurrentKeyId,
                                            1,
                                            sealedValue
                                        )
                                    );
                                    Interlocked.Increment(ref completed);
                                }
                            }
                            catch (ObjectDisposedException) { }
                        })
                    ),
            ];
            start.SignalAndWait();
            await Task.Delay(1);
            crypto.Dispose();
            values.Dispose();
            cipher.Dispose();
            cipher.Dispose();

            await Task.WhenAll(workers);
            total += completed;
        }

        Assert.True(total > 0);
    }

    [Fact]
    public void DisposeZeroesSubkeysAndRefusesUse()
    {
        using DetectionCrypto crypto = Crypto();
        using var cipher = new DecoyRegistryCipher(DecoyKey, [DetectionKey]);
        using var values = new DecoyValueGenerator(DecoyKey, DefaultPolicy());
        byte[][] keys =
        [
            .. SubkeyFields(crypto),
            .. SubkeyFields(cipher),
            .. SubkeyFields(values),
        ];

        crypto.Dispose();
        cipher.Dispose();
        values.Dispose();

        Assert.Equal(7, keys.Length);
        Assert.All(keys, key => Assert.All(key, b => Assert.Equal(0, b)));
        Assert.Throws<ObjectDisposedException>(() =>
            crypto.Tag("subject", "acct-1", 0)
        );
        Assert.Throws<ObjectDisposedException>(() =>
            crypto.Seal(DetectionTableNames.Signals, SignalId, new byte[1024])
        );
        Assert.Throws<ObjectDisposedException>(() => cipher.ShardOf("p"));
        Assert.Throws<ObjectDisposedException>(() =>
            values.Seed("p", "account", 1, 0)
        );
    }

    [Fact]
    public void ShortOrMissingKeysFailWithKeyMissing()
    {
        ImmutableArray<byte> shortKey = [.. new byte[31]];
        string[] codes =
        [
            Assert
                .Throws<InvalidOperationException>(() =>
                    new DetectionCrypto(shortKey, TimeSpan.FromHours(1))
                )
                .Message,
            Assert
                .Throws<InvalidOperationException>(() =>
                    new DetectionCrypto(default, TimeSpan.FromHours(1))
                )
                .Message,
            Assert
                .Throws<InvalidOperationException>(() =>
                    new DecoyRegistryCipher(shortKey, [])
                )
                .Message,
            Assert
                .Throws<InvalidOperationException>(() =>
                    new DecoyRegistryCipher(DecoyKey, [shortKey])
                )
                .Message,
            Assert
                .Throws<InvalidOperationException>(() =>
                    new DecoyValueGenerator(shortKey, DefaultPolicy())
                )
                .Message,
        ];

        Assert.All(codes, code =>
            Assert.Equal(DetectionErrors.KeyMissing, code)
        );
    }

    [Fact]
    public void SignalSizeIsConstantForMinimumAndMaximumFields()
    {
        var codec = new SignalPlaintextCodec();
        var minimum = new SecuritySignal(
            Guid.NewGuid(),
            "x",
            SecuritySeverity.Info,
            Instant
        );
        // Escape-heavy and multi-byte text at the byte limits.
        SecuritySignal maximum = FullSignal() with
        {
            Rule = new string('r', 64),
            PlacementKey = new string('p', 128),
            SourcePartition = new string('s', 64),
            SubjectKey = new string('k', 128),
            ActorKey = new string('a', 128),
            Detail = string.Concat(Enumerable.Repeat("\"\\\u0001é", 80)),
        };

        Assert.Equal(400, Encoding.UTF8.GetByteCount(maximum.Detail!));
        Assert.Equal(1024, codec.Encode(minimum).Length);
        Assert.Equal(1024, codec.Encode(maximum).Length);
        Assert.Equal(minimum, codec.Decode(codec.Encode(minimum)));
        Assert.Equal(maximum, codec.Decode(codec.Encode(maximum)));
        using DetectionCrypto crypto = Crypto();
        Assert.Equal(
            crypto
                .Seal(
                    DetectionTableNames.Signals,
                    SignalId,
                    codec.Encode(minimum)
                )
                .Length,
            crypto
                .Seal(
                    DetectionTableNames.Signals,
                    SignalId,
                    codec.Encode(maximum)
                )
                .Length
        );
    }

    [Fact]
    public void AlertSizeIsConstantForMinimumAndMaximumFields()
    {
        var codec = new AlertPlaintextCodec();
        var minimum = new SecurityAlert(
            Guid.NewGuid(),
            "x",
            SecuritySeverity.Info,
            Instant,
            Instant,
            0
        );
        SecurityAlert maximum = FullAlert() with
        {
            Rule = new string('r', 64),
            PlacementKey = new string('p', 128),
            SourceAddress = new string('s', 64),
            Detail = new string('\u0001', 400),
            Count = int.MaxValue,
        };

        Assert.Equal(4096, codec.Encode(minimum).Length);
        Assert.Equal(4096, codec.Encode(maximum).Length);
        Assert.Equal(minimum, codec.Decode(codec.Encode(minimum)));
        Assert.Equal(maximum, codec.Decode(codec.Encode(maximum)));
    }

    [Fact]
    public void OversizedOrInvalidFieldsAreRefusedWithoutTheirValue()
    {
        var codec = new SignalPlaintextCodec();
        const string Marker = "secret-marker";
        SecuritySignal[] refused =
        [
            FullSignal() with
            {
                Detail = Marker + new string('d', 388),
            },
            FullSignal() with
            {
                Detail = Marker + new string('é', 194),
            },
            FullSignal() with
            {
                ActorKey = Marker + new string('a', 116),
            },
            FullSignal() with
            {
                Rule = Marker + new string('r', 52),
            },
            FullSignal() with
            {
                SubjectKey = Marker + "\ud800",
            },
            FullSignal() with
            {
                Rule = "",
            },
            FullSignal() with
            {
                Severity = (SecuritySeverity)9,
            },
        ];

        Assert.Equal(401, Encoding.UTF8.GetByteCount(refused[0].Detail!));
        Assert.Equal(401, Encoding.UTF8.GetByteCount(refused[1].Detail!));
        foreach (SecuritySignal signal in refused)
        {
            ArgumentException exception = Assert.Throws<ArgumentException>(() =>
                codec.Encode(signal)
            );
            Assert.DoesNotContain(
                Marker,
                exception.Message,
                StringComparison.Ordinal
            );
        }
        Assert.Throws<ArgumentException>(() =>
            new AlertPlaintextCodec().Encode(
                FullAlert() with
                {
                    Detail = new string('d', 401),
                }
            )
        );
        Assert.Throws<ArgumentException>(() =>
            new AlertPlaintextCodec().Encode(FullAlert() with { Count = -1 })
        );
    }

    [Fact]
    public void MalformedPlaintextsAreRefused()
    {
        var codec = new SignalPlaintextCodec();
        byte[] plaintext = codec.Encode(FullSignal());
        byte[] version = [.. plaintext];
        version[0] = 2;
        byte[] padding = [.. plaintext];
        padding[^1] = 1;
        byte[] flags = [.. plaintext];
        flags[1] = 0x80;

        Assert.Throws<FormatException>(() => codec.Decode(version));
        Assert.Throws<FormatException>(() => codec.Decode(padding));
        Assert.Throws<FormatException>(() => codec.Decode(flags));
        Assert.Throws<FormatException>(() => codec.Decode(plaintext.AsSpan(1)));
        Assert.Throws<FormatException>(() =>
            new AlertPlaintextCodec().Decode(new byte[4096])
        );
    }

    [Fact]
    public void AFieldOverItsBoundOrNotUtf8IsMalformed()
    {
        var codec = new SignalPlaintextCodec();
        byte[] plaintext = codec.Encode(MaximumSignal());
        // Detail: its length at 581, its 400 bytes up to 983.
        Assert.Equal(
            400,
            BinaryPrimitives.ReadUInt16BigEndian(plaintext.AsSpan(581))
        );
        byte[] longer = [.. plaintext];
        BinaryPrimitives.WriteUInt16BigEndian(longer.AsSpan(581), 401);
        longer[983] = (byte)'d';
        byte[] invalid = [.. plaintext];
        invalid[583] = 0xFF;

        Assert.Throws<FormatException>(() => codec.Decode(longer));
        Assert.Throws<FormatException>(() => codec.Decode(invalid));
    }

    // Past the end of the plaintext is malformed too, not an argument error.
    [Fact]
    public void AReadPastTheEndIsMalformed() =>
        Assert.Throws<FormatException>(() =>
            new PlaintextReader([1, 0, 0, 0, 0, 0, 0, 0], 8, 1).Int64()
        );

    [Fact]
    public void AReadThatEndsExactlyAtTheEndIsAccepted() =>
        Assert.Equal(5, new PlaintextReader([1, 0, 0, 0, 5], 5, 1).Int32());

    [Fact]
    public void AnInstantIsReadUpToTheLimitsOfDateTimeOffset()
    {
        Assert.Equal(DateTimeOffset.MinValue, PlaintextReader.Utc(0));
        Assert.Equal(
            DateTimeOffset.MaxValue,
            PlaintextReader.Utc(DateTimeOffset.MaxValue.UtcTicks)
        );
        Assert.Throws<FormatException>(() => PlaintextReader.Utc(-1));
        Assert.Throws<FormatException>(() =>
            PlaintextReader.Utc(DateTimeOffset.MaxValue.UtcTicks + 1)
        );
    }

    [Fact]
    public void AnAlertWithUnknownFlagsSeverityOrANegativeCountIsMalformed()
    {
        var codec = new AlertPlaintextCodec();
        byte[] plaintext = codec.Encode(FullAlert());
        Assert.Equal(FullAlert(), codec.Decode(plaintext));
        byte[] flags = [.. plaintext];
        flags[1] = 0x80;
        byte[] severity = [.. plaintext];
        severity[2] = 9;
        byte[] count = [.. plaintext];
        // Count follows the version, flags, severity, id and two instants.
        BinaryPrimitives.WriteInt32BigEndian(count.AsSpan(35), -1);

        Assert.Throws<FormatException>(() => codec.Decode(flags));
        Assert.Throws<FormatException>(() => codec.Decode(severity));
        Assert.Throws<FormatException>(() => codec.Decode(count));
    }

    [Fact]
    public void AnAlertWithoutARuleIsRefused()
    {
        var codec = new AlertPlaintextCodec();

        Assert.Equal(
            "The alert has no rule.",
            Assert
                .Throws<ArgumentException>(() =>
                    codec.Encode(FullAlert() with { Rule = "" })
                )
                .Message
        );
    }

    [Fact]
    public void SealRefusesPlaintextsOutsideTheSizeClass()
    {
        using DetectionCrypto crypto = Crypto();

        // AesGcm refuses a wrong length too; the message shows the check
        // ran before the key was used.
        const string refused =
            "The plaintext is not the size class of its table.";
        Assert.Equal(
            refused,
            Assert
                .Throws<ArgumentException>(() =>
                    crypto.Seal(
                        DetectionTableNames.Signals,
                        SignalId,
                        new byte[1023]
                    )
                )
                .Message
        );
        Assert.Equal(
            refused,
            Assert
                .Throws<ArgumentException>(() =>
                    crypto.Seal(
                        DetectionTableNames.Signals,
                        SignalId,
                        new byte[1024],
                        new byte[11]
                    )
                )
                .Message
        );
        Assert.Throws<ArgumentException>(() =>
            crypto.Seal(
                DetectionTableNames.Deliveries,
                SignalId,
                new byte[1024]
            )
        );
        Assert.Throws<ArgumentException>(() =>
            crypto.Seal(DetectionTableNames.Registry, SignalId, new byte[1024])
        );
    }

    [Theory]
    [InlineData(0, 4096)]
    [InlineData(4092, 4096)]
    [InlineData(4093, 16384)]
    [InlineData(16380, 16384)]
    [InlineData(16381, 65536)]
    [InlineData(65533, 262144)]
    [InlineData(262141, 1048576)]
    [InlineData(1048573, 4194304)]
    [InlineData(4194300, 4194304)]
    public void RegistryBucketIsTheSmallestThatFits(int jsonBytes, int bucket)
    {
        Assert.Equal(bucket, DecoyRegistryCipher.BucketOf(jsonBytes));
    }

    [Fact]
    public void RegistryRefusesAShardOverTheCap()
    {
        using var cipher = new DecoyRegistryCipher(DecoyKey, []);

        Assert.Throws<ArgumentException>(() =>
            DecoyRegistryCipher.BucketOf(4194301)
        );
        Assert.Throws<ArgumentException>(() =>
            cipher.Encrypt(0, cipher.CurrentKeyId, 1, new byte[4194301])
        );
        Assert.Equal(
            4194304 + 28,
            cipher.Encrypt(0, cipher.CurrentKeyId, 1, new byte[4194300]).Length
        );
    }

    [Fact]
    public void RegistryRoundTripsAndBindsShardKeyAndVersion()
    {
        using var cipher = new DecoyRegistryCipher(DecoyKey, []);
        byte[] json = RegistryPlaintext.Encode(Entries());

        byte[] sealedValue = cipher.Encrypt(7, cipher.CurrentKeyId, 3, json);

        Assert.Equal(4096 + 28, sealedValue.Length);
        Assert.Equal(
            json,
            cipher.Decrypt(7, cipher.CurrentKeyId, 3, sealedValue)
        );
        Assert.Equal(
            Entries().OrderBy(e => e.Id.ToString("N"), StringComparer.Ordinal),
            RegistryPlaintext.Decode(
                cipher.Decrypt(7, cipher.CurrentKeyId, 3, sealedValue)
            )
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            cipher.Decrypt(8, cipher.CurrentKeyId, 3, sealedValue)
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            cipher.Decrypt(7, cipher.CurrentKeyId, 4, sealedValue)
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            cipher.Decrypt(7, new string('0', 32), 3, sealedValue)
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            cipher.Decrypt(64, cipher.CurrentKeyId, 3, sealedValue)
        );
        sealedValue[100] ^= 1;
        Assert.ThrowsAny<CryptographicException>(() =>
            cipher.Decrypt(7, cipher.CurrentKeyId, 3, sealedValue)
        );
        Assert.Throws<ArgumentException>(() =>
            cipher.Encrypt(7, new string('0', 32), 3, json)
        );
    }

    [Fact]
    public void RegistryShardsStopAtSixtyThree()
    {
        using var cipher = new DecoyRegistryCipher(DecoyKey, []);
        byte[] json = RegistryPlaintext.Encode(Entries());

        Assert.Equal(
            json,
            cipher.Decrypt(
                63,
                cipher.CurrentKeyId,
                3,
                cipher.Encrypt(63, cipher.CurrentKeyId, 3, json)
            )
        );
        Assert.Throws<ArgumentException>(() =>
            cipher.Encrypt(64, cipher.CurrentKeyId, 3, json)
        );
        // Sealed by hand for shard 64: the tag verifies, the id is refused.
        Assert.Equal(
            json,
            cipher.Decrypt(
                63,
                cipher.CurrentKeyId,
                3,
                SealShardByHand(63, cipher.CurrentKeyId, 3, json)
            )
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            cipher.Decrypt(
                64,
                cipher.CurrentKeyId,
                3,
                SealShardByHand(64, cipher.CurrentKeyId, 3, json)
            )
        );
    }

    [Theory]
    [InlineData(0)]
    [InlineData(4092)]
    public void RegistryShardsRoundTripAtTheEdgesOfTheFirstBucket(int length)
    {
        using var cipher = new DecoyRegistryCipher(DecoyKey, []);
        byte[] json = new byte[length];
        Array.Fill(json, (byte)'x');

        byte[] sealedValue = cipher.Encrypt(5, cipher.CurrentKeyId, 2, json);

        Assert.Equal(4096 + 28, sealedValue.Length);
        Assert.Equal(
            json,
            cipher.Decrypt(5, cipher.CurrentKeyId, 2, sealedValue)
        );
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(4093)]
    [InlineData(4100)]
    public void AShardLengthOutsideItsBucketIsRejected(int length)
    {
        using var cipher = new DecoyRegistryCipher(DecoyKey, []);

        Assert.Throws<CryptographicException>(() =>
            cipher.Decrypt(
                7,
                cipher.CurrentKeyId,
                3,
                SealShardByHand(7, cipher.CurrentKeyId, 3, [], length)
            )
        );
    }

    [Fact]
    public void RetiredKeysStillDecrypt()
    {
        ImmutableArray<byte> next = DetectionTestTime.Key(0x80);
        using var old = new DecoyRegistryCipher(DecoyKey, []);
        using var rotated = new DecoyRegistryCipher(next, [DecoyKey]);
        byte[] json = RegistryPlaintext.Encode(Entries());
        byte[] sealedValue = old.Encrypt(5, old.CurrentKeyId, 2, json);

        Assert.NotEqual(old.CurrentKeyId, rotated.CurrentKeyId);
        Assert.Equal(
            json,
            rotated.Decrypt(5, old.CurrentKeyId, 2, sealedValue)
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            new DecoyRegistryCipher(next, []).Decrypt(
                5,
                old.CurrentKeyId,
                2,
                sealedValue
            )
        );
        byte[] rekeyed = rotated.Encrypt(5, rotated.CurrentKeyId, 3, json);
        Assert.Equal(
            json,
            rotated.Decrypt(5, rotated.CurrentKeyId, 3, rekeyed)
        );
    }

    [Fact]
    public void ShardsSpreadOverAllSixtyFour()
    {
        using var cipher = new DecoyRegistryCipher(DecoyKey, []);
        int[] counts = new int[64];

        for (int i = 0; i < 6400; i++)
        {
            counts[cipher.ShardOf("tenant-" + i)]++;
        }

        Assert.All(counts, count => Assert.InRange(count, 50, 160));
        Assert.Equal(cipher.ShardOf("tenant-1"), cipher.ShardOf("tenant-1"));
    }

    [Fact]
    public void RegistryJsonIsCanonical()
    {
        DecoyEntry[] entries = [.. Entries()];
        byte[] json = RegistryPlaintext.Encode(entries);
        byte[] reversed = RegistryPlaintext.Encode(entries.Reverse());
        string text = Encoding.UTF8.GetString(json);
        using var document = JsonDocument.Parse(json);

        Assert.Equal(json, reversed);
        Assert.DoesNotContain(" ", text, StringComparison.Ordinal);
        Assert.DoesNotContain("\n", text, StringComparison.Ordinal);
        foreach (JsonElement entry in document.RootElement.EnumerateArray())
        {
            string[] names = [.. entry.EnumerateObject().Select(p => p.Name)];
            Assert.Equal(names.Order(StringComparer.Ordinal), names);
        }
        Assert.Equal(entries.Length, RegistryPlaintext.Decode(json).Length);
        Assert.Equal(
            "[]",
            Encoding.UTF8.GetString(RegistryPlaintext.Encode([]))
        );
    }

    [Fact]
    public void MalformedRegistryJsonIsRefused()
    {
        string[] malformed =
        [
            "{}",
            "[{}]",
            "[{\"id\":\"x\",\"kind\":1,\"placementKey\":\"p\",\"generation\":1,\"createdAt\":0}]",
            "[{\"id\":\"9d4e2a7b-1c3f-4e58-8b6a-0f2e4d6c8a1b\",\"kind\":9,\"placementKey\":\"p\",\"generation\":1,\"createdAt\":0}]",
            "[",
            "[{\"id\":null,\"kind\":1,\"placementKey\":\"p\",\"generation\":1,\"createdAt\":0}]",
            "[{\"id\":\"9d4e2a7b-1c3f-4e58-8b6a-0f2e4d6c8a1b\",\"kind\":1,\"placementKey\":\"p\",\"generation\":1,\"createdAt\":-1}]",
            "[{\"id\":\"9d4e2a7b-1c3f-4e58-8b6a-0f2e4d6c8a1b\",\"kind\":1,\"placementKey\":\"p\",\"generation\":1,\"createdAt\":0,\"environment\":8}]",
        ];

        foreach (string json in malformed)
        {
            Assert.Throws<FormatException>(() =>
                RegistryPlaintext.Decode(Encoding.UTF8.GetBytes(json))
            );
        }
    }

    [Fact]
    public void SeedsAreDeterministicPerKeyAndInput()
    {
        using var values = new DecoyValueGenerator(DecoyKey, DefaultPolicy());
        using var other = new DecoyValueGenerator(
            DetectionTestTime.Key(0x41),
            DefaultPolicy()
        );
        byte[] seed = values.Seed("tenant-a", "account", 1, 0);

        Assert.Equal(32, seed.Length);
        Assert.Equal(seed, values.Seed("tenant-a", "account", 1, 0));
        Assert.NotEqual(seed, values.Seed("tenant-a", "account", 1, 1));
        Assert.NotEqual(seed, values.Seed("tenant-a", "account", 2, 0));
        Assert.NotEqual(seed, values.Seed("tenant-a", "credential", 1, 0));
        Assert.NotEqual(seed, values.Seed("tenant-b", "account", 1, 0));
        Assert.NotEqual(seed, other.Seed("tenant-a", "account", 1, 0));
    }

    [Fact]
    public void RandomPasswordsHaveTwentyFourCharactersOfEveryClass()
    {
        using var values = new DecoyValueGenerator(DecoyKey, DefaultPolicy());
        PasswordPolicy strict = DefaultPolicy() with
        {
            MinimumCharacterClasses = 4,
        };
        var seen = new HashSet<string>(StringComparer.Ordinal);

        for (int i = 0; i < 100; i++)
        {
            string password = values.RandomPassword();
            Assert.Equal(24, password.Length);
            Assert.Equal(
                PasswordPolicyResult.Accepted,
                PasswordPolicyChecker.Measure(password, strict)
            );
            Assert.True(seen.Add(password));
        }
    }

    [Theory]
    [InlineData(32, 128, 32)]
    [InlineData(12, 20, 20)]
    [InlineData(64, 64, 64)]
    public void RandomPasswordsFollowThePolicyLength(
        int minimum,
        int maximum,
        int length
    )
    {
        PasswordPolicy policy = new(minimum, maximum)
        {
            MinimumCharacterClasses = 4,
        };
        using var values = new DecoyValueGenerator(DecoyKey, policy);

        for (int i = 0; i < 20; i++)
        {
            string password = values.RandomPassword();
            Assert.Equal(length, password.Length);
            Assert.Equal(
                PasswordPolicyResult.Accepted,
                PasswordPolicyChecker.Measure(password, policy)
            );
        }
        using var unsatisfiable = new DecoyValueGenerator(
            DecoyKey,
            new PasswordPolicy(12, 11)
        );
        string message = Assert
            .Throws<InvalidOperationException>(unsatisfiable.RandomPassword)
            .Message;
        Assert.StartsWith(
            DetectionErrors.CrackableUnavailable + ":",
            message,
            StringComparison.Ordinal
        );
        Assert.Contains("MaximumLength", message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(3)]
    [InlineData(0)]
    [InlineData(-1)]
    public void APolicyMaximumUnderFourCharactersAdmitsNoRandomPassword(
        int maximum
    )
    {
        using var values = new DecoyValueGenerator(
            DecoyKey,
            new PasswordPolicy(8, maximum)
        );

        string message = Assert
            .Throws<InvalidOperationException>(values.RandomPassword)
            .Message;
        Assert.StartsWith(
            DetectionErrors.CrackableUnavailable + ":",
            message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void HundredCrackableCandidatesPassTheDefaultPolicy()
    {
        using var values = new DecoyValueGenerator(DecoyKey, DefaultPolicy());
        var seen = new HashSet<string>(StringComparer.Ordinal);

        for (int i = 0; i < 100; i++)
        {
            string password = values.CrackablePassword(
                values.Seed("tenant-a", "account", 1, i)
            );
            Assert.Equal(
                PasswordPolicyResult.Accepted,
                PasswordPolicyChecker.Measure(password, DefaultPolicy())
            );
            Assert.True(
                password.Length >= new PasswordCredentialOptions().MinimumLength
            );
            Assert.All(password, c => Assert.True(char.IsAscii(c)));
            seen.Add(password);
        }

        Assert.True(seen.Count >= 98);
        byte[] seed = values.Seed("tenant-a", "account", 1, 0);
        Assert.Equal(
            values.CrackablePassword(seed),
            values.CrackablePassword(seed)
        );
    }

    [Fact]
    public void ACrackablePasswordHasNoWordMoreThanTheMinimumNeeds()
    {
        const int Minimum = 20;
        int longest = Wordlist.Words.Max(word => word.Length);
        using var values = new DecoyValueGenerator(
            DecoyKey,
            new PasswordPolicy(Minimum, 128)
        );

        // Without its last word the password is under the minimum.
        Assert.All(
            Enumerable
                .Range(0, 2000)
                .Select(i =>
                    values.CrackablePassword(values.Seed("p", "account", 1, i))
                ),
            password =>
                Assert.InRange(password.Length, Minimum, Minimum - 1 + longest)
        );
    }

    [Theory]
    [InlineData(20, 0)]
    [InlineData(12, 4)]
    [InlineData(64, 3)]
    public void CrackableCandidatesFollowStricterPolicies(
        int minimum,
        int classes
    )
    {
        PasswordPolicy policy = new(minimum, 128)
        {
            MinimumCharacterClasses = classes,
        };
        using var values = new DecoyValueGenerator(DecoyKey, policy);

        for (int i = 0; i < 100; i++)
        {
            Assert.Equal(
                PasswordPolicyResult.Accepted,
                PasswordPolicyChecker.Measure(
                    values.CrackablePassword(values.Seed("p", "account", 1, i)),
                    policy
                )
            );
        }
    }

    [Fact]
    public void UnsatisfiablePolicyFailsWithCrackableUnavailable()
    {
        using var values = new DecoyValueGenerator(DecoyKey, DefaultPolicy());
        using var impossible = new DecoyValueGenerator(
            DecoyKey,
            new PasswordPolicy(12, 11)
        );

        Assert.Equal(
            DetectionErrors.CrackableUnavailable,
            Assert
                .Throws<InvalidOperationException>(() =>
                    impossible.CrackablePassword(
                        values.Seed("p", "account", 1, 0)
                    )
                )
                .Message
        );
        Assert.Throws<ArgumentException>(() =>
            values.CrackablePassword(new byte[15])
        );
    }

    [Fact]
    public void ASixteenByteSeedIsTheShortestAccepted()
    {
        using var values = new DecoyValueGenerator(DecoyKey, DefaultPolicy());

        Assert.Throws<ArgumentException>(() =>
            values.CrackablePassword(new byte[15])
        );
        Assert.NotEmpty(values.CrackablePassword(new byte[16]));
    }

    // The first 64 candidates of this seed fail the policy and the 65th
    // would pass: the search stops after 64.
    [Fact]
    public void TheCrackableSearchStopsAfterSixtyFourCandidates()
    {
        using var values = new DecoyValueGenerator(
            DecoyKey,
            new PasswordPolicy(16, 16) { MinimumCharacterClasses = 4 }
        );

        Assert.Equal(
            DetectionErrors.CrackableUnavailable,
            Assert
                .Throws<InvalidOperationException>(() =>
                    values.CrackablePassword(
                        values.Seed("p", "account", 1, 140)
                    )
                )
                .Message
        );
    }

    // Words are appended only while the candidate is below the minimum, so
    // a candidate can land exactly on it.
    [Fact]
    public void SomeCrackableCandidatesHaveExactlyThePolicyMinimum()
    {
        using var values = new DecoyValueGenerator(DecoyKey, DefaultPolicy());
        int minimum = DefaultPolicy().MinimumLength;

        Assert.Contains(Enumerable.Range(0, 100), i =>
            values
                .CrackablePassword(values.Seed("tenant-a", "account", 1, i))
                .Length == minimum
        );
    }

    // A decoy's values must be reproducible from the key on every node and
    // release, so the derivation is pinned: twelve words draw more than one
    // HMAC block of choices.
    [Fact]
    public void ACrackableCandidateIsPinnedAcrossReleases()
    {
        using var values = new DecoyValueGenerator(
            DecoyKey,
            new PasswordPolicy(64, 128)
        );

        Assert.Equal(
            "cANYONORGANWHEATSTOCKCATCHPLATEMINUTEEFFORTWINEMODERNDESKPROCESS$3",
            values.CrackablePassword(values.Seed("p", "account", 1, 0))
        );
    }

    // Four characters is the shortest length that holds every class. Each
    // call draws 64 candidates and about 7 in 100 hold all four classes, so
    // five calls all failing has odds near 1e-10.
    [Fact]
    public void APolicyMaximumOfFourCharactersAdmitsARandomPassword()
    {
        using var values = new DecoyValueGenerator(
            DecoyKey,
            new PasswordPolicy(4, 4) { MinimumCharacterClasses = 4 }
        );
        string? password = null;

        for (int i = 0; i < 5 && password is null; i++)
        {
            try
            {
                password = values.RandomPassword();
            }
            catch (InvalidOperationException) { }
        }

        Assert.NotNull(password);
        Assert.Equal(4, password.Length);
    }

    [Theory]
    [InlineData(CredentialKind.PersonalAccessToken, "fpat_")]
    [InlineData(CredentialKind.MachineClientSecret, "fmcs_")]
    public void CredentialsHaveTheIssuedFormat(
        CredentialKind kind,
        string prefix
    )
    {
        using var values = new DecoyValueGenerator(DecoyKey, DefaultPolicy());

        (string selector, string secret) = values.Credential(kind);

        Assert.Matches("^[0-9a-f]{32}$", selector);
        var id = Guid.ParseExact(selector, "N");
        Assert.Equal(4, id.Version);
        Assert.Contains(selector[16], "89ab");
        Assert.Equal(81, secret.Length);
        Assert.StartsWith(
            prefix + selector + ".",
            secret,
            StringComparison.Ordinal
        );
        Assert.Matches("^[A-Za-z0-9_-]{43}$", secret[38..]);
        Assert.NotEqual(secret, values.Credential(kind).Secret);
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            values.Credential((CredentialKind)7)
        );
    }

    [Fact]
    public void WordlistIsLowercaseUniqueAndLargeEnough()
    {
        ImmutableArray<string> words = Wordlist.Words;

        Assert.True(words.Length >= 900);
        Assert.Equal(
            words.Length,
            words.Distinct(StringComparer.Ordinal).Count()
        );
        Assert.All(words, word => Assert.Matches("^[a-z]{4,10}$", word));
        Assert.DoesNotContain("robin", words);
        Assert.DoesNotContain("ruby", words);
    }

    // Words is loaded once per process; the loader itself runs again here so
    // its length check is exercised on every run.
    [Fact]
    public void TheWordlistLoaderKeepsTheFourLetterWords()
    {
        var loaded =
            (ImmutableArray<string>)
                typeof(Wordlist)
                    .GetMethod(
                        "Load",
                        BindingFlags.NonPublic | BindingFlags.Static
                    )!
                    .Invoke(null, null)!;

        Assert.True(Wordlist.Words.SequenceEqual(loaded));
        Assert.Contains(loaded, word => word.Length == 4);
    }

    [Fact]
    public void CryptoTypesPrintNoKeyMaterial()
    {
        using DetectionCrypto crypto = Crypto();
        using var cipher = new DecoyRegistryCipher(DecoyKey, []);
        using var generator = new DecoyValueGenerator(
            DecoyKey,
            DefaultPolicy()
        );
        object[] values = [crypto, cipher, generator];
        string key = Convert.ToHexString(DecoyKey.AsSpan());

        foreach (object value in values)
        {
            string text = value.ToString()!;
            Assert.DoesNotContain(
                key,
                text,
                StringComparison.OrdinalIgnoreCase
            );
            Assert.DoesNotContain(
                Convert.ToHexString(DetectionKey.AsSpan()),
                text,
                StringComparison.OrdinalIgnoreCase
            );
        }
    }

    // A first-bucket shard sealed with the registry subkey of DecoyKey and
    // the documented associated data, for any shard id.
    private static byte[] SealShardByHand(
        int shardId,
        string keyId,
        long version,
        byte[] json,
        int? length = null
    )
    {
        byte[] shard = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(shard, shardId);
        byte[] number = new byte[8];
        BinaryPrimitives.WriteInt64BigEndian(number, version);
        byte[] aad =
        [
            0,
            0,
            0,
            11,
            .. "fab-decoy/1"u8,
            0,
            0,
            0,
            4,
            .. shard,
            0,
            0,
            0,
            32,
            .. Encoding.ASCII.GetBytes(keyId),
            0,
            0,
            0,
            8,
            .. number,
        ];
        byte[] plaintext = new byte[4096];
        BinaryPrimitives.WriteInt32BigEndian(plaintext, length ?? json.Length);
        json.CopyTo(plaintext, 4);
        byte[] sealedValue = new byte[12 + 4096 + 16];
        RandomNumberGenerator.Fill(sealedValue.AsSpan(0, 12));
        using var aes = new AesGcm(
            Convert.FromHexString(
                "5ce369da65463499673fbe2a3afa7595e12179982c546ef260741031c4931a5f"
            ),
            16
        );
        aes.Encrypt(
            sealedValue.AsSpan(0, 12),
            plaintext,
            sealedValue.AsSpan(12, 4096),
            sealedValue.AsSpan(12 + 4096),
            aad
        );
        return sealedValue;
    }

    private static byte[] TableAad(string table) =>
        [
            0,
            0,
            0,
            (byte)table.Length,
            .. Encoding.ASCII.GetBytes(table),
            0,
            0,
            0,
            16,
            .. SignalId.ToByteArray(bigEndian: true),
        ];

    private static SecuritySignal MaximumSignal() =>
        FullSignal() with
        {
            Rule = new string('r', 64),
            PlacementKey = new string('p', 128),
            SourcePartition = new string('s', 64),
            SubjectKey = new string('k', 128),
            ActorKey = new string('a', 128),
            Detail = new string('d', 400),
        };

    private static byte[][] SubkeyFields(object value) =>
        [
            .. value
                .GetType()
                .GetFields(BindingFlags.NonPublic | BindingFlags.Instance)
                .Select(f => f.GetValue(value))
                .SelectMany<object?, byte[]>(v =>
                    v switch
                    {
                        byte[] bytes => [bytes],
                        Dictionary<string, byte[]> map => map.Values,
                        _ => [],
                    }
                ),
        ];

    private static DetectionCrypto Crypto() =>
        new(DetectionKey, TimeSpan.FromHours(1));

    private static PasswordPolicy DefaultPolicy()
    {
        var options = new PasswordCredentialOptions();
        return new PasswordPolicy(options.MinimumLength, options.MaximumLength)
        {
            MinimumCharacterClasses = options.MinimumCharacterClasses,
        };
    }

    private static SecuritySignal FullSignal() =>
        new(SignalId, "decoy.login.attempt", SecuritySeverity.High, Instant)
        {
            PlacementKey = "tenant-a",
            SourcePartition = "ip:2001:db8:85a3::/64",
            SubjectKey = new string('c', 64),
            ActorKey = "svc:provisioning",
            DecoyEntryId = DecoyId,
            Detail = "password path",
            Drill = true,
            DrillRunId = Guid.Parse("6f1c7d2e-35a4-4b8e-9c0d-1e2f3a4b5c6d"),
        };

    private static SecurityAlert FullAlert() =>
        new(
            Guid.Parse("1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"),
            "decoy.login.verified",
            SecuritySeverity.Critical,
            Instant,
            Instant.AddMinutes(30),
            3
        )
        {
            Update = true,
            PlacementKey = "tenant-a",
            SourceAddress = "192.0.2.1",
            Detail = "password path",
            Drill = true,
            DrillRunId = Guid.Parse("6f1c7d2e-35a4-4b8e-9c0d-1e2f3a4b5c6d"),
        };

    private static ImmutableArray<DecoyEntry> Entries() =>
        [
            new DecoyEntry(DecoyId, DecoyKind.Account, "tenant-a", 1, Instant)
            {
                UserId = TestUserIds.Of("0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"),
                Login = "river.stone42@example.test",
                Label = "plus\"quoted\"+é",
            },
            new DecoyEntry(
                SignalId,
                DecoyKind.Credential,
                "tenant-b",
                2,
                Instant
            )
            {
                CredentialSelector = new string('a', 32),
                PlantedSecret =
                    "fpat_" + new string('a', 32) + "." + new string('b', 43),
                Label = "ci-variables",
                Drill = true,
                Environment = DecoyEnvironmentUse.Both,
                EnvironmentRetired = true,
                RecordKey = "rk",
            },
        ];
}
