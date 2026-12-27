using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Tasselli.Kernel.Webhooks;
using Xunit;

namespace Tasselli.Tests;

/// <summary>Standard Webhooks v1 signing and verification against the reference vectors and the refusal rules.</summary>
public sealed class StandardWebhookSignerTests
{
    // The vectors of the Standard Webhooks reference libraries,
    // https://github.com/standard-webhooks/standard-webhooks at
    // d897a9ffdcbb694d8b7fcfbbe18aba43fe0dbddf:
    // libraries/csharp/StandardWebhooks.Tests/WebhookTest.cs and
    // libraries/go/webhook_test.go. The vector secret holds 24 bytes.
    private const string VectorSecret = "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    private const string VectorId = "msg_p5jXN8AQM9LWM0D4loKWxJek";
    private const long VectorTimestamp = 1614265330;
    private const string VectorBody = "{\"test\": 2432232314}";
    private const string VectorSignature =
        "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=";
    private const string Valid = "{valid}";

    private static readonly byte[] VectorKey = Convert.FromBase64String(
        VectorSecret
    );
    private static readonly byte[] Body = Encoding.UTF8.GetBytes(VectorBody);
    private static readonly DateTimeOffset At =
        DateTimeOffset.FromUnixTimeSeconds(VectorTimestamp);

    [Fact]
    public void Sign_matches_the_reference_vector()
    {
        Assert.Equal(
            VectorSignature,
            StandardWebhookSigner.Sign(
                VectorKey,
                VectorId,
                VectorTimestamp,
                Body
            )
        );
        Assert.Equal(
            VectorSignature,
            StandardWebhookSigner.SignatureHeader(
                [VectorKey],
                VectorId,
                VectorTimestamp,
                Body
            )
        );
    }

    // The body is hashed in place, so the MAC is compared with the one over
    // the copied bytes: ids of every width, longer than any buffer, and with a
    // lone surrogate, which is signed as U+FFFD.
    [Fact]
    public void Signatures_equal_the_mac_of_the_joined_content()
    {
        string[] ids =
        [
            "",
            "msg_1",
            "\u00e8\u20ac\ud83d\ude80",
            "a\ud83d",
            new string('\u20ac', 171),
            new string('x', 5000),
        ];
        for (int round = 0; round < 200; round++)
        {
            byte[] key = RandomNumberGenerator.GetBytes(round + 1);
            byte[] body = RandomNumberGenerator.GetBytes(round * 31);
            string id = ids[round % ids.Length];
            long timestamp = round * 20_000_000L - 5;
            byte[] content =
            [
                .. Encoding.UTF8.GetBytes(
                    id + "." + Timestamp(timestamp) + "."
                ),
                .. body,
            ];
            Assert.Equal(
                "v1,"
                    + Convert.ToBase64String(HMACSHA256.HashData(key, content)),
                StandardWebhookSigner.Sign(key, id, timestamp, body)
            );
        }
    }

    // One copy of the body would pass the ceiling.
    [Fact]
    public void The_body_is_never_copied()
    {
        byte[] body = new byte[1_048_576];
        byte[][] keys = [Key(1), Key(2), Key(3)];
        _ = Measure(body, keys);
        Assert.InRange(Measure(body, keys), 0, 16_384);

        static long Measure(byte[] body, byte[][] keys)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            string header = StandardWebhookSigner.SignatureHeader(
                keys,
                VectorId,
                VectorTimestamp,
                body
            );
            Assert.Equal(
                WebhookVerification.Valid,
                Verify(header, keys, body: body)
            );
            return GC.GetAllocatedBytesForCurrentThread() - before;
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void Any_of_three_keys_verifies(int signer)
    {
        byte[][] keys = [Key(1), Key(2), Key(3)];
        string header = StandardWebhookSigner.Sign(
            keys[signer],
            VectorId,
            VectorTimestamp,
            Body
        );
        Assert.Equal(WebhookVerification.Valid, Verify(header, keys));
        Assert.Equal(
            WebhookVerification.Valid,
            Verify(VectorSignature + " " + header, keys)
        );
        Assert.Equal(
            WebhookVerification.NoMatch,
            Verify(header, [.. keys.Where((_, index) => index != signer)])
        );
    }

    // The verification cases of the reference test files, with the header
    // built around the valid signature where they do so.
    [Theory]
    [InlineData(Valid, WebhookVerification.Valid)]
    [InlineData(
        "v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc=",
        WebhookVerification.NoMatch
    )]
    [InlineData(
        "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLawdd",
        WebhookVerification.NoMatch
    )]
    [InlineData("v1,", WebhookVerification.NoMatch)]
    [InlineData(
        "v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc= v2,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc= {valid} v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc=",
        WebhookVerification.Valid
    )]
    [InlineData("v1 {valid}", WebhookVerification.Valid)]
    [InlineData(",,, v1,not,base64  {valid}", WebhookVerification.Valid)]
    [InlineData("v1, v1,,, {valid}", WebhookVerification.Valid)]
    [InlineData(
        "v2,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
        WebhookVerification.NoMatch
    )]
    [InlineData("{valid},extra", WebhookVerification.NoMatch)]
    public void Reference_verification_cases(
        string header,
        WebhookVerification expected
    ) =>
        Assert.Equal(
            expected,
            Verify(
                header.Replace(Valid, VectorSignature, StringComparison.Ordinal)
            )
        );

    [Theory]
    [InlineData(-301, WebhookVerification.OutsideTolerance)]
    [InlineData(-300, WebhookVerification.Valid)]
    [InlineData(300, WebhookVerification.Valid)]
    [InlineData(301, WebhookVerification.OutsideTolerance)]
    public void The_tolerance_is_inclusive_in_both_directions(
        int offset,
        WebhookVerification expected
    ) =>
        Assert.Equal(
            expected,
            StandardWebhookSigner.Verify(
                [VectorKey],
                VectorId,
                Timestamp(VectorTimestamp),
                Body,
                VectorSignature,
                At.AddSeconds(offset),
                StandardWebhookSigner.DefaultTolerance
            )
        );

    [Fact]
    public void A_stale_timestamp_with_a_wrong_signature_is_no_match()
    {
        string wrong = StandardWebhookSigner.Sign(
            Key(9),
            VectorId,
            VectorTimestamp,
            Body
        );
        Assert.Equal(
            WebhookVerification.NoMatch,
            StandardWebhookSigner.Verify(
                [VectorKey],
                VectorId,
                Timestamp(VectorTimestamp),
                Body,
                wrong,
                At.AddHours(2),
                StandardWebhookSigner.DefaultTolerance
            )
        );
    }

    [Fact]
    public void A_timestamp_far_in_the_future_is_outside_the_tolerance()
    {
        long timestamp = long.MaxValue;
        string header = StandardWebhookSigner.Sign(
            VectorKey,
            VectorId,
            timestamp,
            Body
        );
        Assert.Equal(
            WebhookVerification.OutsideTolerance,
            StandardWebhookSigner.Verify(
                [VectorKey],
                VectorId,
                Timestamp(timestamp),
                Body,
                header,
                DateTimeOffset.MinValue,
                StandardWebhookSigner.DefaultTolerance
            )
        );
    }

    [Fact]
    public void A_changed_byte_in_the_id_the_timestamp_or_the_body_is_no_match()
    {
        byte[] body = [.. Body];
        body[^1] ^= 1;
        Assert.Equal(
            WebhookVerification.NoMatch,
            Verify(VectorSignature, id: "msg_p5jXN8AQM9LWM0D4loKWxJel")
        );
        Assert.Equal(
            WebhookVerification.NoMatch,
            Verify(VectorSignature, timestamp: "1614265331", now: At)
        );
        Assert.Equal(
            WebhookVerification.NoMatch,
            Verify(VectorSignature, body: body)
        );
    }

    [Fact]
    public void A_signature_under_a_removed_key_is_no_match()
    {
        string header = StandardWebhookSigner.SignatureHeader(
            [Key(1), Key(2)],
            VectorId,
            VectorTimestamp,
            Body
        );
        Assert.Equal(WebhookVerification.Valid, Verify(header, keys: [Key(2)]));
        Assert.Equal(
            WebhookVerification.NoMatch,
            Verify(header, keys: [Key(3)])
        );
    }

    [Theory]
    [InlineData("v1a,")]
    [InlineData("v2,")]
    [InlineData("V1,")]
    [InlineData(",")]
    public void Entries_of_another_version_only_are_no_match(string version) =>
        Assert.Equal(
            WebhookVerification.NoMatch,
            Verify(version + VectorSignature["v1,".Length..])
        );

    [Fact]
    public void Whitespace_and_empty_entries_are_skipped() =>
        Assert.Equal(
            WebhookVerification.Valid,
            Verify("   " + VectorSignature + "    v1a,AAAA  ")
        );

    [Fact]
    public void Three_keys_verify_with_the_match_on_the_last()
    {
        string header = StandardWebhookSigner.Sign(
            Key(3),
            VectorId,
            VectorTimestamp,
            Body
        );
        Assert.Equal(
            WebhookVerification.Valid,
            Verify(header, keys: [Key(1), Key(2), Key(3)])
        );
    }

    [Fact]
    public void One_to_three_keys_are_accepted()
    {
        byte[][] four = [Key(1), Key(2), Key(3), Key(4)];
        Assert.Equal(
            3,
            StandardWebhookSigner
                .SignatureHeader(four[..3], VectorId, VectorTimestamp, Body)
                .Split(' ')
                .Length
        );
        Assert.Throws<ArgumentException>(() =>
            StandardWebhookSigner.SignatureHeader(
                four,
                VectorId,
                VectorTimestamp,
                Body
            )
        );
        Assert.Throws<ArgumentException>(() =>
            StandardWebhookSigner.SignatureHeader(
                [],
                VectorId,
                VectorTimestamp,
                Body
            )
        );
        Assert.Throws<ArgumentException>(() =>
            Verify(VectorSignature, keys: four)
        );
        Assert.Throws<ArgumentException>(() =>
            Verify(VectorSignature, keys: [])
        );
    }

    // TryParseSecret answers an empty key when it fails; a receiver that
    // ignores the answer must not verify anything.
    [Fact]
    public void An_empty_key_is_refused()
    {
        Assert.Throws<ArgumentException>(() =>
            StandardWebhookSigner.Sign([], VectorId, VectorTimestamp, Body)
        );
        Assert.Throws<ArgumentException>(() =>
            StandardWebhookSigner.SignatureHeader(
                [VectorKey, []],
                VectorId,
                VectorTimestamp,
                Body
            )
        );
        Assert.Throws<ArgumentException>(() =>
            Verify(
                VectorSignature,
                keys:
                [
                    [],
                ]
            )
        );
        Assert.Throws<ArgumentException>(() =>
            Verify(VectorSignature, keys: [VectorKey, []])
        );
        Assert.False(
            StandardWebhookSigner.TryParseSecret(null, out byte[] key)
        );
        Assert.Throws<ArgumentException>(() =>
            Verify(
                StandardWebhookSigner.Sign(
                    VectorKey,
                    VectorId,
                    VectorTimestamp,
                    Body
                ),
                keys: [key]
            )
        );
    }

    [Fact]
    public void Sixteen_entries_are_read_and_seventeen_are_malformed()
    {
        string sixteen = string.Join(
            ' ',
            Enumerable.Repeat("v1a,AAAA", 15).Append(VectorSignature)
        );
        Assert.Equal(WebhookVerification.Valid, Verify(sixteen));
        Assert.Equal(
            WebhookVerification.Malformed,
            Verify("v1a,AAAA " + sixteen)
        );
    }

    [Fact]
    public void The_header_is_at_most_eight_kibibytes()
    {
        string padding = "v1a,";
        string header =
            padding
            + new string(
                'A',
                8192 - padding.Length - 1 - VectorSignature.Length
            )
            + " "
            + VectorSignature;
        Assert.Equal(8192, Encoding.UTF8.GetByteCount(header));
        Assert.Equal(WebhookVerification.Valid, Verify(header));
        Assert.Equal(WebhookVerification.Malformed, Verify("A" + header));
        // UTF-8 bytes count, not characters.
        Assert.Equal(
            WebhookVerification.Malformed,
            Verify("\u00e9" + header[1..])
        );
    }

    [Theory]
    [InlineData("+1614265330")]
    [InlineData(" 1614265330")]
    [InlineData("1614265330 ")]
    [InlineData("1e3")]
    [InlineData("0x10")]
    [InlineData("-1")]
    [InlineData("9223372036854775808")]
    public void A_timestamp_that_is_not_plain_digits_is_malformed(
        string timestamp
    ) =>
        Assert.Equal(
            WebhookVerification.Malformed,
            Verify(VectorSignature, timestamp: timestamp)
        );

    [Theory]
    [InlineData("order.1799999990")]
    [InlineData("order.1799999990.part")]
    [InlineData("order.001799999990")]
    [InlineData(".1000000000")]
    [InlineData("order.9999999999")]
    public void An_id_with_a_time_after_a_dot_is_neither_signed_nor_accepted(
        string id
    )
    {
        Assert.Throws<ArgumentException>(() =>
            StandardWebhookSigner.Sign(VectorKey, id, VectorTimestamp, Body)
        );
        Assert.Throws<ArgumentException>(() =>
            StandardWebhookSigner.SignatureHeader(
                [VectorKey],
                id,
                VectorTimestamp,
                Body
            )
        );
        byte[] signed =
        [
            .. Encoding.UTF8.GetBytes(
                id
                    + "."
                    + VectorTimestamp.ToString(CultureInfo.InvariantCulture)
                    + "."
            ),
            .. Body,
        ];
        byte[] mac = HMACSHA256.HashData(VectorKey, signed);
        Assert.Equal(
            WebhookVerification.Malformed,
            Verify("v1," + Convert.ToBase64String(mac), id: id)
        );
    }

    [Theory]
    [InlineData("order.42")]
    [InlineData("order.999999999")]
    [InlineData("order.10000000000")]
    [InlineData("1799999990")]
    [InlineData("1799999990.order")]
    [InlineData("order.1799999990a")]
    [InlineData("order.")]
    public void Any_other_id_with_dots_or_digits_is_signed_and_accepted(
        string id
    ) =>
        Assert.Equal(
            WebhookVerification.Valid,
            Verify(
                StandardWebhookSigner.Sign(
                    VectorKey,
                    id,
                    VectorTimestamp,
                    Body
                ),
                id: id
            )
        );

    [Fact]
    public void An_id_over_256_characters_is_malformed()
    {
        string longest = new('i', 256);
        string header = StandardWebhookSigner.Sign(
            VectorKey,
            longest,
            VectorTimestamp,
            Body
        );
        Assert.Equal(WebhookVerification.Valid, Verify(header, id: longest));
        Assert.Equal(
            WebhookVerification.Malformed,
            Verify(header, id: longest + "i")
        );
    }

    [Theory]
    [InlineData(null, "1614265330", VectorSignature)]
    [InlineData("", "1614265330", VectorSignature)]
    [InlineData(VectorId, null, VectorSignature)]
    [InlineData(VectorId, "", VectorSignature)]
    [InlineData(VectorId, "1614265330", null)]
    [InlineData(VectorId, "1614265330", "")]
    public void An_absent_or_empty_header_is_missing(
        string? id,
        string? timestamp,
        string? signature
    ) =>
        Assert.Equal(
            WebhookVerification.MissingHeader,
            StandardWebhookSigner.Verify(
                [VectorKey],
                id,
                timestamp,
                Body,
                signature,
                At,
                StandardWebhookSigner.DefaultTolerance
            )
        );

    [Theory]
    [InlineData(999, false)]
    [InlineData(1000, true)]
    [InlineData(3_600_000, true)]
    [InlineData(3_600_001, false)]
    public void The_tolerance_is_one_second_to_one_hour(
        int milliseconds,
        bool accepted
    )
    {
        WebhookVerification Run() =>
            StandardWebhookSigner.Verify(
                [VectorKey],
                VectorId,
                Timestamp(VectorTimestamp),
                Body,
                VectorSignature,
                At,
                TimeSpan.FromMilliseconds(milliseconds)
            );
        if (accepted)
        {
            Assert.Equal(WebhookVerification.Valid, Run());
        }
        else
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => Run());
        }
    }

    [Fact]
    public void Generated_secrets_are_whsec_and_32_bytes()
    {
        string secret = StandardWebhookSigner.GenerateSecret();
        Assert.StartsWith("whsec_", secret, StringComparison.Ordinal);
        Assert.True(
            StandardWebhookSigner.TryParseSecret(secret, out byte[] key)
        );
        Assert.Equal(StandardWebhookSigner.GeneratedSecretBytes, key.Length);
        Assert.Equal(32, key.Length);
        Assert.NotEqual(secret, StandardWebhookSigner.GenerateSecret());
    }

    // The specification: "Random. Between 24 bytes (192 bits) and 64 bytes
    // (512 bits)", spec/standard-webhooks.md at the commit cited above.
    [Theory]
    [InlineData(23, false)]
    [InlineData(24, true)]
    [InlineData(32, true)]
    [InlineData(64, true)]
    [InlineData(65, false)]
    public void Secrets_hold_24_to_64_bytes(int length, bool accepted)
    {
        byte[] bytes = Key(7)[..Math.Min(length, 32)];
        bytes = [.. bytes, .. new byte[length - bytes.Length]];
        Assert.Equal(
            accepted,
            StandardWebhookSigner.TryParseSecret(
                "whsec_" + Convert.ToBase64String(bytes),
                out byte[] key
            )
        );
        Assert.Equal(accepted ? bytes : Array.Empty<byte>(), key);
    }

    [Fact]
    public void The_reference_secret_parses_and_other_shapes_are_refused()
    {
        Assert.True(
            StandardWebhookSigner.TryParseSecret(
                "whsec_" + VectorSecret,
                out byte[] key
            )
        );
        Assert.Equal(VectorKey, key);
        Assert.Equal(
            VectorSignature,
            StandardWebhookSigner.Sign(key, VectorId, VectorTimestamp, Body)
        );

        string secret = StandardWebhookSigner.GenerateSecret();
        Assert.False(
            StandardWebhookSigner.TryParseSecret(null, out byte[] refused)
        );
        Assert.Empty(refused);
        Assert.False(
            StandardWebhookSigner.TryParseSecret(
                secret["whsec_".Length..],
                out _
            )
        );
        Assert.False(StandardWebhookSigner.TryParseSecret(secret + "!", out _));
    }

    // Functional tests cannot see a compare that leaks timing, so the source
    // must use the constant-time compare and no ordinary sequence compare.
    [Fact]
    public void Signatures_are_compared_in_constant_time()
    {
        string source = File.ReadAllText(
            Path.Combine(
                Root(),
                "src",
                "Tasselli.Kernel",
                "Webhooks",
                "StandardWebhookSigner.cs"
            )
        );
        Assert.Contains(
            "CryptographicOperations.FixedTimeEquals(",
            source,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            "SequenceEqual",
            source,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(".Equals(mac", source, StringComparison.Ordinal);
    }

    private static WebhookVerification Verify(
        string header,
        IReadOnlyList<byte[]>? keys = null,
        string id = VectorId,
        string? timestamp = null,
        byte[]? body = null,
        DateTimeOffset? now = null
    ) =>
        StandardWebhookSigner.Verify(
            keys ?? [VectorKey],
            id,
            timestamp ?? Timestamp(VectorTimestamp),
            body ?? Body,
            header,
            now ?? At,
            StandardWebhookSigner.DefaultTolerance
        );

    private static string Timestamp(long value) =>
        value.ToString(CultureInfo.InvariantCulture);

    private static byte[] Key(byte seed) =>
        [.. Enumerable.Range(0, 32).Select(i => (byte)(seed + i))];

    private static string Root()
    {
        for (
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            directory is not null;
            directory = directory.Parent
        )
        {
            if (File.Exists(Path.Combine(directory.FullName, "Tasselli.slnx")))
            {
                return directory.FullName;
            }
        }
        throw new InvalidOperationException("Tasselli checkout required.");
    }
}
