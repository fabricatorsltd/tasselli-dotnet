using System.Buffers.Text;
using System.Text;
using System.Text.Json;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;

namespace Tasselli.Integrations.Tests;

// Expected bytes and hashes come from an independent encoder written from
// the format description and cross-checked with shasum; they are never
// produced by the code under test.
public sealed class AuditIntegrityTests
{
    private const string Genesis =
        "50db1eb524621ce4d937fbe4de3065db6974942a3b52321b7d95421732b0f049";
    private const string Entry =
        "d53452e5632822ec5fcb478ae1ad68bda4d3cfde1b873b80c51bdd6e4ed03aeb";
    private const string Link =
        "254463d9d97c0b899c6d210cd759a42efe62bfd8c2ca3ceb7009fe8c04c9e89b";

    private static readonly AuditRecordContent Content = new(
        Guid.Parse("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"),
        "Records:default",
        638000000000000000,
        1,
        2,
        "batch",
        "[\"k\"]",
        "user-1",
        1,
        null,
        null,
        "Zoë",
        "fix",
        null,
        null,
        null,
        Guid.Parse("11111111-2222-3333-4444-555555555555"),
        null,
        1,
        "[]"
    );

    [Fact]
    public void GenesisEncodesThePrefixAndTheLengthPrefixedChainId()
    {
        Assert.Equal(
            "6661622d61756469742f312f67656e657369730000000f5265636f7264733a64656661756c74",
            Convert.ToHexStringLower(
                new AuditCanonicalWriter("genesis")
                    .Text("Records:default")
                    .ToArray()
            )
        );
        Assert.Equal(Genesis, AuditHashes.Genesis("Records:default"));
    }

    [Fact]
    public void EntryContentHashMatchesTheGoldenVector()
    {
        Assert.Equal(Entry, Content.ComputeHash());
        Assert.Equal(
            Entry,
            new AuditRecordContentHasher().Compute(Content.ToJson(Entry))
        );
    }

    [Fact]
    public void LinkAndCheckpointUseRawHashesNotHex()
    {
        Assert.Equal(
            Link,
            AuditHashes.Link(
                "Records:default",
                1,
                Genesis,
                Entry,
                AuditSealStatus.Sealed
            )
        );
        Assert.Equal(
            "6661622d61756469742f312f636865636b706f696e740000000f5265636f7264733a64656661756c740000000000000001254463d9d97c0b899c6d210cd759a42efe62bfd8c2ca3ceb7009fe8c04c9e89b08daa19ea6b30000000000026b31000000054553323536",
            Convert.ToHexStringLower(
                AuditHashes.CheckpointPayload(
                    "Records:default",
                    1,
                    Link,
                    638000000000000000,
                    "k1",
                    "ES256"
                )
            )
        );
    }

    [Fact]
    public void NullsPresenceBytesDoublesAndSupplementaryCharactersEncodeExactly()
    {
        AuditCanonicalWriter writer = new AuditCanonicalWriter("misc")
            .Text(null)
            .Text("")
            .NullableUuid(Guid.Parse("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"))
            .NullableUuid(null)
            .NullableNumber32(-1)
            .NullableNumber64(null)
            .NullableNumber64(-2)
            .Binary64(45.12)
            .Text("\U0001F600");
        Assert.Equal(
            "6661622d61756469742f312f6d697363ffffffff00000000010f1e2d3c4b5a69788796a5b4c3d2e1f00001ffffffff0001fffffffffffffffe40468f5c28f5c28f00000004f09f9880",
            Convert.ToHexStringLower(writer.ToArray())
        );
        Assert.Equal(
            "c32bcd3afaa236ece632836bff2d0403396ab9992fa0792d96634b6574f7c492",
            writer.Sha256()
        );
    }

    [Fact]
    public void NulAndLoneSurrogatesAreRejected()
    {
        // Built in code: attribute data would replace lone surrogates.
        foreach (
            string value in new[]
            {
                "a\0b",
                "\ud800",
                "x\udc00",
                "\udc00\ud800",
            }
        )
        {
            AuditException error = Assert.Throws<AuditException>(() =>
                new AuditCanonicalWriter("entry").Text(value)
            );
            Assert.Equal(AuditErrorCodes.InvalidValue, error.Code);
        }
        Assert.True(AuditCanonicalWriter.IsValid("\ud83d\ude00"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("Tenant")]
    [InlineData("t 1")]
    [InlineData("t1 ")]
    [InlineData("t:1")]
    [InlineData("è")]
    public void PartitionKeysOutsideTheCharsetAreRejected(string partition)
    {
        Assert.False(AuditChains.IsValidPartition(partition));
        Assert.Equal(
            AuditErrorCodes.InvalidPartition,
            Assert
                .Throws<AuditException>(() =>
                    AuditChains.ChainId(AuditStream.Records, partition)
                )
                .Code
        );
    }

    [Fact]
    public void PartitionKeysAtTheLimitAreAccepted()
    {
        Assert.True(AuditChains.IsValidPartition(new string('a', 128)));
        Assert.False(AuditChains.IsValidPartition(new string('a', 129)));
        Assert.Equal(
            "Records:tenant-1.eu_2",
            AuditChains.ChainId(AuditStream.Records, "tenant-1.eu_2")
        );
    }

    [Fact]
    public async Task CheckpointSignaturesVerifyAndTamperingFails()
    {
        using var signer = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", AuditFixture.Pem())],
            }
        );
        byte[] payload = AuditHashes.CheckpointPayload(
            "Records:default",
            1,
            Link,
            42,
            "k1",
            "ES256"
        );
        var checkpoint = new AuditCheckpoint(
            Guid.NewGuid(),
            "Records:default",
            1,
            Link,
            42,
            "k1",
            "ES256",
            Base64Url.EncodeToString(await signer.SignAsync(payload, default))
        );
        Assert.True(
            AuditChainVerifier.SignatureValid(checkpoint, signer.PublicKeys)
        );
        Assert.False(
            AuditChainVerifier.SignatureValid(
                checkpoint with
                {
                    Sequence = 2,
                },
                signer.PublicKeys
            )
        );
        Assert.False(
            AuditChainVerifier.SignatureValid(
                checkpoint with
                {
                    KeyId = "k2",
                },
                signer.PublicKeys
            )
        );
        Assert.False(
            AuditChainVerifier.SignatureValid(
                checkpoint with
                {
                    CreatedUtcTicks = -1,
                },
                signer.PublicKeys
            )
        );
        Assert.False(
            AuditChainVerifier.SignatureValid(
                checkpoint with
                {
                    Signature = "not base64url!",
                },
                signer.PublicKeys
            )
        );
    }

    [Fact]
    public async Task ACheckpointKeyVerifiesFromItsValidFromUntilBeforeItsValidUntilUpToTheLastTick()
    {
        using var signer = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", AuditFixture.Pem())],
            }
        );
        AuditPublicKey key = signer.PublicKeys[0];
        var created = new DateTimeOffset(42, TimeSpan.Zero);
        AuditCheckpoint checkpoint = await SignAsync(created.UtcTicks);
        Assert.True(
            AuditChainVerifier.SignatureValid(
                checkpoint,
                [key with { ValidFrom = created }]
            )
        );
        Assert.True(
            AuditChainVerifier.SignatureValid(
                checkpoint,
                [key with { ValidUntil = created.AddTicks(1) }]
            )
        );
        Assert.False(
            AuditChainVerifier.SignatureValid(
                checkpoint,
                [key with { ValidUntil = created }]
            )
        );

        long last = DateTimeOffset.MaxValue.UtcTicks;
        Assert.True(
            AuditChainVerifier.SignatureValid(
                await SignAsync(last),
                signer.PublicKeys
            )
        );
        Assert.False(
            AuditChainVerifier.SignatureValid(
                await SignAsync(last + 1),
                signer.PublicKeys
            )
        );

        async Task<AuditCheckpoint> SignAsync(long createdUtcTicks) =>
            new(
                Guid.NewGuid(),
                "Records:default",
                1,
                Link,
                createdUtcTicks,
                "k1",
                "ES256",
                Base64Url.EncodeToString(
                    await signer.SignAsync(
                        AuditHashes.CheckpointPayload(
                            "Records:default",
                            1,
                            Link,
                            createdUtcTicks,
                            "k1",
                            "ES256"
                        ),
                        default
                    )
                )
            );
    }

    [Fact]
    public void SigningOptionsRejectNonP256AndDuplicateKeys()
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        using var p384 = System.Security.Cryptography.ECDsa.Create(
            System.Security.Cryptography.ECCurve.NamedCurves.nistP384
        );
        string pem = AuditFixture.Pem();
        Assert.False(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", rsa.ExportRSAPrivateKeyPem())],
            }.IsValid()
        );
        Assert.False(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", p384.ExportECPrivateKeyPem())],
            }.IsValid()
        );
        Assert.False(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", pem), new("k1", pem)],
            }.IsValid()
        );
        Assert.True(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", pem)],
            }.IsValid()
        );
    }

    [Fact]
    public void ScopesNestAndRequireAuthorityForCrossPartitionWork()
    {
        var scope = new AuditScope();
        Assert.Throws<ArgumentException>(() =>
            scope.Begin(crossPartition: true)
        );
        using (scope.Begin(new AuditReason("fix")))
        {
            using (scope.Begin(authority: "audit.cross", crossPartition: true))
            {
                Assert.Equal("fix", scope.CurrentReason!.Code);
                Assert.True(scope.Current!.CrossPartition);
            }
            Assert.False(scope.Current!.CrossPartition);
        }
        Assert.Null(scope.Current);
    }

    [Fact]
    public void ASignerOverInvalidKeysIsRefused()
    {
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            new PemAuditCheckpointSigner(new AuditCheckpointSigningOptions())
        );
        Assert.Equal("options", error.ParamName);
        Assert.StartsWith(
            "Invalid audit checkpoint signing keys.",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void KeysPastTheirLengthLimitOrNotBase64DoNotLoad()
    {
        string pem = AuditFixture.Pem();
        using var signer = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions { Keys = [new("k1", pem)] }
        );
        string key = signer.PublicKeys[0].PublicKey;
        AuditCheckpointSigningOptions Retired(string publicKey) =>
            new()
            {
                Keys = [new("k1", pem)],
                RetiredKeys = [new("k0", "ES256", publicKey)],
            };
        Assert.True(Retired(key).IsValid());
        // Base64 decoding skips whitespace: only the length check refuses a
        // padded key.
        Assert.False(
            Retired(key + new string(' ', 1025 - key.Length)).IsValid()
        );
        Assert.False(Retired("not base64!").IsValid());
        Assert.False(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", new string('\n', 8192) + pem)],
            }.IsValid()
        );
        // A key padded to exactly the limit still loads.
        string padded = key + new string(' ', 1024 - key.Length);
        Assert.True(Retired(padded).IsValid());
        Assert.True(PemAuditCheckpointSigner.SameKey(key, padded));
        Assert.True(PemAuditCheckpointSigner.SameKey(key, " " + key));
        Assert.False(PemAuditCheckpointSigner.SameKey(key, "not base64!"));
        Assert.False(PemAuditCheckpointSigner.SameKey(null, key));
    }

    [Fact]
    public void ASigningKeyIsValidFromItsStartUntilJustBeforeItsEnd()
    {
        var now = new DateTimeOffset(2026, 11, 23, 9, 0, 0, TimeSpan.Zero);
        var key = new AuditSigningKey("k1", "unused");
        Assert.True(
            PemAuditCheckpointSigner.IsValidAt(
                key with
                {
                    ValidFrom = now,
                },
                now
            )
        );
        Assert.False(
            PemAuditCheckpointSigner.IsValidAt(
                key with
                {
                    ValidFrom = now.AddTicks(1),
                },
                now
            )
        );
        Assert.True(
            PemAuditCheckpointSigner.IsValidAt(
                key with
                {
                    ValidUntil = now.AddTicks(1),
                },
                now
            )
        );
        Assert.False(
            PemAuditCheckpointSigner.IsValidAt(
                key with
                {
                    ValidUntil = now,
                },
                now
            )
        );
    }

    [Fact]
    public void ACanonicalStructureNameOutsideAsciiIsRefused()
    {
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            new AuditCanonicalWriter("entr\u00e9e")
        );
        Assert.Equal("structure", error.ParamName);
    }

    [Fact]
    public void ANullChainIdDoesNotParse()
    {
        Assert.False(AuditChains.TryParse(null, out _, out string partition));
        Assert.Equal("", partition);
    }

    [Theory]
    [InlineData(" ", null)]
    [InlineData("fix", 2001)]
    [InlineData(null, null)]
    public void AScopeReasonOutsideItsLimitsIsRefused(string? code, int? text)
    {
        var scope = new AuditScope();
        var reason = new AuditReason(
            code ?? new string('c', AuditReason.MaximumCodeLength + 1),
            text is { } length ? new string('t', length) : null
        );
        Assert.Equal(
            AuditErrorCodes.InvalidValue,
            Assert.Throws<AuditException>(() => scope.Begin(reason)).Code
        );
        Assert.Null(scope.Current);
    }

    [Fact]
    public void AScopeReasonAtItsLimitsIsAccepted()
    {
        var scope = new AuditScope();
        var reason = new AuditReason(
            new string('c', AuditReason.MaximumCodeLength),
            new string('t', AuditReason.MaximumTextLength)
        );
        using (scope.Begin(reason))
        {
            Assert.Same(reason, scope.Current!.Reason);
        }
    }

    [Fact]
    public void AManifestWithAnInvalidChainIdIsRefused()
    {
        using var manifest = JsonDocument.Parse(
            """
            {"type":"manifest","chainId":"Records","fromSequence":1,"toSequence":1,"publicKeys":[]}
            """
        );
        Assert.Equal(
            "Invalid chain id in manifest.",
            Assert
                .Throws<InvalidDataException>(() =>
                    AuditBundleFormat.ReadManifest(manifest.RootElement)
                )
                .Message
        );
    }

    [Fact]
    public async Task BundleLinesSkipBlanksAndRefuseOversizedLines()
    {
        using var lines = new MemoryStream(
            Encoding.UTF8.GetBytes("\n{\"a\":1}\n\n{\"b\":2}\n")
        );
        var read = new List<string>();
        await foreach (
            JsonElement line in AuditBundleFormat.ReadLinesAsync(lines, default)
        )
        {
            read.Add(line.GetRawText());
        }
        Assert.Equal(["{\"a\":1}", "{\"b\":2}"], read);

        const int limit = 4 * 1024 * 1024;
        foreach (int length in new[] { limit, limit + 1 })
        {
            using var line = new MemoryStream(
                Encoding.UTF8.GetBytes(
                    "\"" + new string('a', length - 2) + "\"\n"
                )
            );
            IAsyncEnumerator<JsonElement> reader = AuditBundleFormat
                .ReadLinesAsync(line, default)
                .GetAsyncEnumerator();
            await using (reader)
            {
                if (length == limit)
                {
                    Assert.True(await reader.MoveNextAsync());
                    Assert.Equal(limit - 2, reader.Current.GetString()!.Length);
                }
                else
                {
                    Assert.Equal(
                        "Bundle line too long.",
                        (
                            await Assert.ThrowsAsync<InvalidDataException>(
                                async () =>
                                    await reader.MoveNextAsync()
                            )
                        ).Message
                    );
                }
            }
        }
    }
}
