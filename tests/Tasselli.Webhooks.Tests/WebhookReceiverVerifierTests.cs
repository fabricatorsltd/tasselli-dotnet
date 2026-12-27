using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Tasselli.Kernel.Webhooks;
using Tasselli.Webhooks;
using Tasselli.Webhooks.AspNetCore;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookReceiverVerifierTests
{
    private const string HmacSecret = "a provider secret of some length";

    private static readonly DateTimeOffset Now = new(
        2026,
        12,
        20,
        12,
        0,
        0,
        TimeSpan.Zero
    );

    private static readonly byte[] Body = Encoding.UTF8.GetBytes(
        "{\"type\":\"invoice.paid\",\"id\":42}"
    );

    private static readonly TimeSpan Tolerance = TimeSpan.FromMinutes(5);

    private static long Seconds => Now.ToUnixTimeSeconds();

    [Fact]
    public void AValidStandardMessageAnswersItsIdAndTimestamp()
    {
        byte[] key = StandardKey();
        var headers = new Dictionary<string, string>
        {
            ["webhook-id"] = "msg_2KWPBgLlAfxdpx2AI54pPJ85f4W",
            ["webhook-timestamp"] = Seconds.ToString(
                CultureInfo.InvariantCulture
            ),
            ["webhook-signature"] = StandardWebhookSigner.SignatureHeader(
                [key],
                "msg_2KWPBgLlAfxdpx2AI54pPJ85f4W",
                Seconds,
                Body
            ),
        };
        WebhookReceiverCheck check = Verify(
            WebhookScheme.Standard,
            [key],
            headers
        );
        Assert.Equal(WebhookVerification.Valid, check.Verification);
        Assert.Equal("msg_2KWPBgLlAfxdpx2AI54pPJ85f4W", check.Id);
        Assert.Equal(Seconds, check.Timestamp);
    }

    // A refused secret, or one too many, clears the keys decoded before it.
    [Theory]
    [InlineData(false, 1, true)]
    [InlineData(false, 3, false)]
    [InlineData(true, 1, true)]
    [InlineData(true, 3, false)]
    public void RefusedStaticSecretsLeaveNoDecodedKey(
        bool hmac,
        int valid,
        bool invalid
    )
    {
        string[] accepted =
        [
            .. Enumerable
                .Range(0, valid)
                .Select(_ => StandardWebhookSigner.GenerateSecret()),
        ];
        WebhookReceiverOptions Options(params string[] secrets) =>
            new()
            {
                Scheme = hmac
                    ? WebhookScheme.Hmac(settings =>
                        settings.SignatureHeader = "X-Signature"
                    )
                    : WebhookScheme.Standard,
                Secrets = [.. secrets],
            };
        List<byte[]> kept = [];
        Assert.NotNull(Options(accepted).StaticKeys(kept));
        Assert.All(kept, key => Assert.Contains(key, value => value != 0));

        List<byte[]> cleared = [];
        Assert.Null(
            Options([
                    .. accepted,
                    invalid ? "short" : StandardWebhookSigner.GenerateSecret(),
                ])
                .StaticKeys(cleared)
        );
        Assert.Equal(invalid ? valid : valid + 1, cleared.Count);
        Assert.All(cleared.SelectMany(key => key), value =>
            Assert.Equal(0, value)
        );
    }

    [Fact]
    public void AStandardIdOutsidePrintableAsciiIsMalformed()
    {
        byte[] key = StandardKey();
        var headers = new Dictionary<string, string>
        {
            ["webhook-id"] = "msg" + (char)0xE9,
            ["webhook-timestamp"] = Seconds.ToString(
                CultureInfo.InvariantCulture
            ),
            ["webhook-signature"] = StandardWebhookSigner.SignatureHeader(
                [key],
                "msg" + (char)0xE9,
                Seconds,
                Body
            ),
        };
        Assert.Equal(
            WebhookVerification.Malformed,
            Verify(WebhookScheme.Standard, [key], headers).Verification
        );
    }

    // The example of a well-known provider's documentation: the hex
    // HMAC-SHA256 of the body behind "sha256=".
    [Fact]
    public void APublishedSeparateHexVectorVerifies()
    {
        var scheme = WebhookScheme.Hmac(hmac =>
        {
            hmac.SignatureHeader = "X-Signature-256";
            hmac.SignaturePrefix = "sha256=";
        });
        var headers = new Dictionary<string, string>
        {
            ["X-Signature-256"] =
                "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17",
        };
        WebhookReceiverCheck check = WebhookReceiverVerifier.Verify(
            scheme,
            [Encoding.UTF8.GetBytes("It's a Secret to Everybody")],
            name => headers.GetValueOrDefault(name),
            Encoding.UTF8.GetBytes("Hello, World!"),
            Now,
            Tolerance
        );
        Assert.Equal(WebhookVerification.Valid, check.Verification);
        Assert.Null(check.Id);
        Assert.Null(check.Timestamp);
    }

    [Theory]
    [InlineData(HmacEncoding.Hex, HmacAlgorithm.Sha256, null)]
    [InlineData(HmacEncoding.Hex, HmacAlgorithm.Sha512, "sha512=")]
    [InlineData(HmacEncoding.Base64, HmacAlgorithm.Sha256, "sha256=")]
    [InlineData(HmacEncoding.Base64, HmacAlgorithm.Sha512, null)]
    public void SeparateSchemesVerifyEachEncodingAndAlgorithm(
        HmacEncoding encoding,
        HmacAlgorithm algorithm,
        string? prefix
    )
    {
        var scheme = WebhookScheme.Hmac(hmac =>
        {
            hmac.SignatureHeader = "Provider-Signature";
            hmac.SignaturePrefix = prefix;
            hmac.Encoding = encoding;
            hmac.Algorithm = algorithm;
        });
        string signature = Encode(encoding, Mac(algorithm, HmacSecret, Body));
        var headers = new Dictionary<string, string>
        {
            ["Provider-Signature"] = prefix + signature,
        };
        Assert.Equal(
            WebhookVerification.Valid,
            Verify(scheme, [Key(HmacSecret)], headers).Verification
        );
        headers["Provider-Signature"] =
            prefix + Encode(encoding, Mac(algorithm, "another secret", Body));
        Assert.Equal(
            WebhookVerification.NoMatch,
            Verify(scheme, [Key(HmacSecret)], headers).Verification
        );
    }

    [Theory]
    [InlineData(HmacAlgorithm.Sha256, 0)]
    [InlineData(HmacAlgorithm.Sha256, 1)]
    [InlineData(HmacAlgorithm.Sha256, 2)]
    [InlineData(HmacAlgorithm.Sha512, 0)]
    [InlineData(HmacAlgorithm.Sha512, 1)]
    [InlineData(HmacAlgorithm.Sha512, 2)]
    public void AnyOfThreeKeysVerifiesUnderBothAlgorithms(
        HmacAlgorithm algorithm,
        int signer
    )
    {
        string[] secrets = [HmacSecret, HmacSecret + "-2", HmacSecret + "-3"];
        var scheme = WebhookScheme.Hmac(hmac =>
        {
            hmac.SignatureHeader = "Provider-Signature";
            hmac.TimestampHeader = "Provider-Timestamp";
            hmac.Algorithm = algorithm;
            hmac.SignedContent = HmacSignedContent.TimestampDotBody;
        });
        // Signed as received: zeros in front, longer than any buffer.
        string timestamp =
            new string('0', 2000)
            + Seconds.ToString(CultureInfo.InvariantCulture);
        var headers = new Dictionary<string, string>
        {
            ["Provider-Timestamp"] = timestamp,
            ["Provider-Signature"] = Convert.ToHexStringLower(
                Mac(algorithm, secrets[signer], Signed(timestamp + "."))
            ),
        };
        byte[][] keys = [.. secrets.Select(Key)];
        Assert.Equal(
            WebhookVerification.Valid,
            Verify(scheme, keys, headers).Verification
        );
        Assert.Equal(
            WebhookVerification.NoMatch,
            Verify(
                scheme,
                [.. keys.Where((_, index) => index != signer)],
                headers
            ).Verification
        );
    }

    [Fact]
    public void AMissingPrefixIsMalformed()
    {
        var scheme = WebhookScheme.Hmac(hmac =>
        {
            hmac.SignatureHeader = "Provider-Signature";
            hmac.SignaturePrefix = "sha256=";
        });
        var headers = new Dictionary<string, string>
        {
            ["Provider-Signature"] = Convert.ToHexStringLower(
                Mac(HmacAlgorithm.Sha256, HmacSecret, Body)
            ),
        };
        Assert.Equal(
            WebhookVerification.Malformed,
            Verify(scheme, [Key(HmacSecret)], headers).Verification
        );
    }

    [Fact]
    public void SeparateTimestampDotBodyVerifiesTheTimestampHeader()
    {
        var scheme = WebhookScheme.Hmac(hmac =>
        {
            hmac.SignatureHeader = "Provider-Signature";
            hmac.TimestampHeader = "Provider-Timestamp";
            hmac.SignedContent = HmacSignedContent.TimestampDotBody;
        });
        string timestamp = Seconds.ToString(CultureInfo.InvariantCulture);
        var headers = new Dictionary<string, string>
        {
            ["Provider-Timestamp"] = timestamp,
            ["Provider-Signature"] = Convert.ToHexStringLower(
                Mac(HmacAlgorithm.Sha256, HmacSecret, Signed(timestamp + "."))
            ),
        };
        WebhookReceiverCheck check = Verify(scheme, [Key(HmacSecret)], headers);
        Assert.Equal(WebhookVerification.Valid, check.Verification);
        Assert.Equal(Seconds, check.Timestamp);
    }

    [Fact]
    public void IdDotTimestampDotBodySignsTheIdAndAnswersIt()
    {
        var scheme = WebhookScheme.Hmac(hmac =>
        {
            hmac.SignatureHeader = "Provider-Signature";
            hmac.TimestampHeader = "Provider-Timestamp";
            hmac.IdHeader = "Provider-Id";
            hmac.Encoding = HmacEncoding.Base64;
            hmac.SignedContent = HmacSignedContent.IdDotTimestampDotBody;
        });
        string timestamp = Seconds.ToString(CultureInfo.InvariantCulture);
        var headers = new Dictionary<string, string>
        {
            ["Provider-Id"] = "evt_1",
            ["Provider-Timestamp"] = timestamp,
            ["Provider-Signature"] = Convert.ToBase64String(
                Mac(
                    HmacAlgorithm.Sha256,
                    HmacSecret,
                    Signed("evt_1." + timestamp + ".")
                )
            ),
        };
        WebhookReceiverCheck check = Verify(scheme, [Key(HmacSecret)], headers);
        Assert.Equal(WebhookVerification.Valid, check.Verification);
        Assert.Equal("evt_1", check.Id);
        headers["Provider-Id"] = "evt_2";
        Assert.Equal(
            WebhookVerification.NoMatch,
            Verify(scheme, [Key(HmacSecret)], headers).Verification
        );
        // No part of an id after a dot reads as a timestamp.
        headers["Provider-Id"] = "evt." + timestamp;
        headers["Provider-Signature"] = Convert.ToBase64String(
            Mac(
                HmacAlgorithm.Sha256,
                HmacSecret,
                Signed("evt." + timestamp + "." + timestamp + ".")
            )
        );
        Assert.Equal(
            WebhookVerification.Malformed,
            Verify(scheme, [Key(HmacSecret)], headers).Verification
        );
    }

    [Fact]
    public void CombinedWithOneSignatureVerifies()
    {
        string timestamp = Seconds.ToString(CultureInfo.InvariantCulture);
        string signature = Convert.ToHexStringLower(
            Mac(HmacAlgorithm.Sha256, HmacSecret, Signed(timestamp + "."))
        );
        var headers = new Dictionary<string, string>
        {
            ["Provider-Signature"] = "t=" + timestamp + ",v1=" + signature,
        };
        WebhookReceiverCheck check = Verify(
            Combined(),
            [Key(HmacSecret)],
            headers
        );
        Assert.Equal(WebhookVerification.Valid, check.Verification);
        Assert.Equal(Seconds, check.Timestamp);
    }

    [Fact]
    public void CombinedMatchesTheSecondSignatureAndIgnoresUnknownKeys()
    {
        string timestamp = Seconds.ToString(CultureInfo.InvariantCulture);
        string wrong = Convert.ToHexStringLower(
            Mac(HmacAlgorithm.Sha256, "old secret", Signed(timestamp + "."))
        );
        string right = Convert.ToHexStringLower(
            Mac(HmacAlgorithm.Sha256, HmacSecret, Signed(timestamp + "."))
        );
        var headers = new Dictionary<string, string>
        {
            ["Provider-Signature"] =
                "t=" + timestamp + ",v1=" + wrong + ",v0=abc, v1=" + right,
        };
        Assert.Equal(
            WebhookVerification.Valid,
            Verify(Combined(), [Key(HmacSecret)], headers).Verification
        );
    }

    [Fact]
    public void ASecondKeyVerifiesAfterARotation()
    {
        string timestamp = Seconds.ToString(CultureInfo.InvariantCulture);
        var headers = new Dictionary<string, string>
        {
            ["Provider-Signature"] =
                "t="
                + timestamp
                + ",v1="
                + Convert.ToHexStringLower(
                    Mac(
                        HmacAlgorithm.Sha256,
                        HmacSecret,
                        Signed(timestamp + ".")
                    )
                ),
        };
        Assert.Equal(
            WebhookVerification.Valid,
            Verify(
                Combined(),
                [Key("the old secret"), Key(HmacSecret)],
                headers
            ).Verification
        );
    }

    [Fact]
    public void CombinedRefusesMoreThanSixteenPairsAndARepeatedTimestamp()
    {
        string timestamp = Seconds.ToString(CultureInfo.InvariantCulture);
        string right = Convert.ToHexStringLower(
            Mac(HmacAlgorithm.Sha256, HmacSecret, Signed(timestamp + "."))
        );
        var headers = new Dictionary<string, string>
        {
            ["Provider-Signature"] =
                "t="
                + timestamp
                + ",v1="
                + right
                + string.Concat(Enumerable.Repeat(",x=1", 15)),
        };
        Assert.Equal(
            WebhookVerification.Malformed,
            Verify(Combined(), [Key(HmacSecret)], headers).Verification
        );
        headers["Provider-Signature"] =
            "t=" + timestamp + ",t=" + timestamp + ",v1=" + right;
        Assert.Equal(
            WebhookVerification.Malformed,
            Verify(Combined(), [Key(HmacSecret)], headers).Verification
        );
        headers["Provider-Signature"] = "t=" + timestamp + ",v1";
        Assert.Equal(
            WebhookVerification.Malformed,
            Verify(Combined(), [Key(HmacSecret)], headers).Verification
        );
    }

    [Theory]
    [InlineData("+1")]
    [InlineData("1e3")]
    [InlineData(" 1")]
    [InlineData("-1")]
    public void ATimestampThatIsNotPlainDigitsIsMalformed(string timestamp)
    {
        var headers = new Dictionary<string, string>
        {
            ["Provider-Signature"] =
                "t="
                + timestamp
                + ",v1="
                + Convert.ToHexStringLower(
                    Mac(
                        HmacAlgorithm.Sha256,
                        HmacSecret,
                        Signed(timestamp + ".")
                    )
                ),
        };
        Assert.Equal(
            WebhookVerification.Malformed,
            Verify(Combined(), [Key(HmacSecret)], headers).Verification
        );
    }

    [Fact]
    public void AnEmptyTimestampIsMissing()
    {
        var headers = new Dictionary<string, string>
        {
            ["Provider-Signature"] = "t=,v1=00",
        };
        Assert.Equal(
            WebhookVerification.MissingHeader,
            Verify(Combined(), [Key(HmacSecret)], headers).Verification
        );
    }

    [Fact]
    public void MissingHeadersAreMissing()
    {
        Assert.Equal(
            WebhookVerification.MissingHeader,
            Verify(Combined(), [Key(HmacSecret)], []).Verification
        );
        Assert.Equal(
            WebhookVerification.MissingHeader,
            Verify(
                Combined(),
                [Key(HmacSecret)],
                new Dictionary<string, string>
                {
                    ["Provider-Signature"] = "t=1",
                }
            ).Verification
        );
        byte[] key = StandardKey();
        Assert.Equal(
            WebhookVerification.MissingHeader,
            Verify(WebhookScheme.Standard, [key], []).Verification
        );
    }

    [Fact]
    public void AValidSignatureWithAStaleTimestampIsOutsideTolerance()
    {
        string timestamp = (Seconds - 301).ToString(
            CultureInfo.InvariantCulture
        );
        var headers = new Dictionary<string, string>
        {
            ["Provider-Signature"] =
                "t="
                + timestamp
                + ",v1="
                + Convert.ToHexStringLower(
                    Mac(
                        HmacAlgorithm.Sha256,
                        HmacSecret,
                        Signed(timestamp + ".")
                    )
                ),
        };
        Assert.Equal(
            WebhookVerification.OutsideTolerance,
            Verify(Combined(), [Key(HmacSecret)], headers).Verification
        );
        // The same stale timestamp with a wrong signature is no match: the
        // MAC is checked first.
        headers["Provider-Signature"] =
            "t="
            + timestamp
            + ",v1="
            + Convert.ToHexStringLower(
                Mac(HmacAlgorithm.Sha256, "wrong", Signed(timestamp + "."))
            );
        Assert.Equal(
            WebhookVerification.NoMatch,
            Verify(Combined(), [Key(HmacSecret)], headers).Verification
        );
    }

    [Fact]
    public void ABodyOnlyCombinedSchemeIgnoresTheTimestamp()
    {
        var scheme = WebhookScheme.Hmac(hmac =>
        {
            hmac.Layout = HmacLayout.Combined;
            hmac.SignatureHeader = "Provider-Signature";
        });
        var headers = new Dictionary<string, string>
        {
            ["Provider-Signature"] =
                "t=1,v1="
                + Convert.ToHexStringLower(
                    Mac(HmacAlgorithm.Sha256, HmacSecret, Body)
                ),
        };
        WebhookReceiverCheck check = Verify(scheme, [Key(HmacSecret)], headers);
        Assert.Equal(WebhookVerification.Valid, check.Verification);
        Assert.Null(check.Timestamp);
    }

    [Fact]
    public void ASchemeIsCopiedWhenBuilt()
    {
        HmacWebhookScheme? captured = null;
        var scheme = WebhookScheme.Hmac(hmac =>
        {
            hmac.SignatureHeader = "Provider-Signature";
            captured = hmac;
        });
        captured!.SignatureHeader = "Other";
        Assert.Equal(
            "Provider-Signature",
            scheme.HmacSettings!.SignatureHeader
        );
        Assert.Equal("[hmac webhook scheme]", captured.ToString());
        Assert.Equal("Hmac", scheme.ToString());
        Assert.Equal("Standard", WebhookScheme.Standard.ToString());
    }

    [Fact]
    public void ReceiverKeysAreRedacted()
    {
        var keys = new WebhookReceiverKeys(
            "tenant",
            [
                [1, 2, 3],
            ]
        );
        Assert.Equal("[webhook receiver keys]", keys.ToString());
        Assert.Equal(
            "[webhook receiver options]",
            new WebhookReceiverOptions().ToString()
        );
    }

    [Fact]
    public void ValidOptionsPass()
    {
        var options = new WebhookReceiverOptions
        {
            Secrets = [StandardWebhookSigner.GenerateSecret()],
        };
        Assert.True(Validate(options).Succeeded);
        options = new WebhookReceiverOptions
        {
            Scheme = Combined(),
            SecretsAsync = (_, _) =>
                ValueTask.FromResult<WebhookReceiverKeys?>(null),
        };
        Assert.True(Validate(options).Succeeded);
    }

    [Fact]
    public void OptionsWithoutTheirSecretsOrWithBothAreRefused()
    {
        Assert.True(Validate(new WebhookReceiverOptions()).Failed);
        Assert.True(
            Validate(
                new WebhookReceiverOptions
                {
                    Secrets = [StandardWebhookSigner.GenerateSecret()],
                    SecretsAsync = (_, _) =>
                        ValueTask.FromResult<WebhookReceiverKeys?>(null),
                }
            ).Failed
        );
        Assert.True(
            Validate(
                new WebhookReceiverOptions { Secrets = ["not-whsec"] }
            ).Failed
        );
        Assert.True(
            Validate(
                new WebhookReceiverOptions
                {
                    Secrets =
                    [
                        StandardWebhookSigner.GenerateSecret(),
                        StandardWebhookSigner.GenerateSecret(),
                        StandardWebhookSigner.GenerateSecret(),
                        StandardWebhookSigner.GenerateSecret(),
                    ],
                }
            ).Failed
        );
    }

    [Fact]
    public void AWindowUnderTwiceTheToleranceIsRefused()
    {
        var options = new WebhookReceiverOptions
        {
            Secrets = [StandardWebhookSigner.GenerateSecret()],
            Tolerance = TimeSpan.FromMinutes(10),
            ReplayWindow = TimeSpan.FromMinutes(19),
        };
        Assert.True(Validate(options).Failed);
        // Exactly twice the tolerance leaves a gap of up to a second, more
        // with clock skew between nodes: a minute of margin is required.
        options.ReplayWindow = TimeSpan.FromMinutes(20);
        Assert.True(Validate(options).Failed);
        options.ReplayWindow = TimeSpan.FromMinutes(21) - TimeSpan.FromTicks(1);
        Assert.True(Validate(options).Failed);
        options.ReplayWindow = TimeSpan.FromMinutes(21);
        Assert.True(Validate(options).Succeeded);
        options.ReplayWindow = TimeSpan.FromDays(31);
        Assert.True(Validate(options).Failed);
    }

    [Fact]
    public void AStaticHmacSecretUnder24BytesIsRefused()
    {
        var scheme = WebhookScheme.Hmac(hmac =>
            hmac.SignatureHeader = "Provider-Signature"
        );
        foreach (
            string secret in new[]
            {
                "changeme",
                new string('x', 23),
                "\u00e9" + new string('x', 21),
            }
        )
        {
            Assert.True(
                Validate(
                    new WebhookReceiverOptions
                    {
                        Scheme = scheme,
                        Secrets = [secret],
                    }
                ).Failed
            );
        }
        // 24 UTF-8 bytes, two of them one character.
        foreach (
            string secret in new[]
            {
                new string('x', 24),
                "\u00e9" + new string('x', 22),
            }
        )
        {
            Assert.True(
                Validate(
                    new WebhookReceiverOptions
                    {
                        Scheme = scheme,
                        Secrets = [secret],
                    }
                ).Succeeded
            );
        }
    }

    [Fact]
    public void RangesAreChecked()
    {
        var options = new WebhookReceiverOptions
        {
            Secrets = [StandardWebhookSigner.GenerateSecret()],
            ProcessingLease = TimeSpan.FromSeconds(29),
        };
        Assert.True(Validate(options).Failed);
        options.ProcessingLease = TimeSpan.FromMinutes(5);
        options.MaximumBodyBytes = 1023;
        Assert.True(Validate(options).Failed);
        options.MaximumBodyBytes = 4_194_305;
        Assert.True(Validate(options).Failed);
        options.MaximumBodyBytes = 1024;
        options.Tolerance = TimeSpan.FromHours(2);
        Assert.True(Validate(options).Failed);
    }

    [Fact]
    public void ASignedTimestampNeedsASource()
    {
        var options = new WebhookReceiverOptions
        {
            Scheme = WebhookScheme.Hmac(hmac =>
            {
                hmac.SignatureHeader = "Provider-Signature";
                hmac.SignedContent = HmacSignedContent.TimestampDotBody;
            }),
            Secrets = [HmacSecret],
        };
        Assert.True(Validate(options).Failed);
    }

    [Fact]
    public void AnIdSchemeNeedsItsHeaderAndAnUnsignedIdOrTimestampIsRefused()
    {
        Assert.True(
            Validate(
                Hmac(hmac =>
                {
                    hmac.TimestampHeader = "Provider-Timestamp";
                    hmac.SignedContent =
                        HmacSignedContent.IdDotTimestampDotBody;
                })
            ).Failed
        );
        Assert.True(
            Validate(
                Hmac(hmac =>
                {
                    hmac.TimestampHeader = "Provider-Timestamp";
                    hmac.IdHeader = "Provider-Id";
                    hmac.SignedContent = HmacSignedContent.TimestampDotBody;
                })
            ).Failed
        );
        Assert.True(
            Validate(Hmac(hmac => hmac.IdHeader = "Provider-Id")).Failed
        );
        Assert.True(
            Validate(
                Hmac(hmac => hmac.TimestampHeader = "Provider-Timestamp")
            ).Failed
        );
        Assert.True(
            Validate(
                Hmac(hmac =>
                {
                    hmac.TimestampHeader = "Provider-Timestamp";
                    hmac.IdHeader = "Provider-Id";
                    hmac.SignedContent =
                        HmacSignedContent.IdDotTimestampDotBody;
                })
            ).Succeeded
        );
    }

    [Fact]
    public void MalformedSchemeSettingsAreRefused()
    {
        Assert.True(Validate(Hmac(hmac => hmac.SignatureHeader = "")).Failed);
        Assert.True(
            Validate(Hmac(hmac => hmac.SignatureHeader = "Bad Header")).Failed
        );
        Assert.True(
            Validate(Hmac(hmac => hmac.Algorithm = (HmacAlgorithm)7)).Failed
        );
        Assert.True(
            Validate(
                Hmac(hmac =>
                {
                    hmac.Layout = HmacLayout.Combined;
                    hmac.SignatureKey = "t";
                })
            ).Failed
        );
        Assert.True(
            Validate(
                Hmac(hmac =>
                {
                    hmac.Layout = HmacLayout.Combined;
                    hmac.SignaturePrefix = "sha256=";
                })
            ).Failed
        );
        Assert.True(
            Validate(
                Hmac(hmac =>
                {
                    hmac.TimestampHeader = "provider-signature";
                    hmac.SignedContent = HmacSignedContent.TimestampDotBody;
                })
            ).Failed
        );
    }

    private static WebhookReceiverOptions Hmac(
        Action<HmacWebhookScheme> configure
    ) =>
        new()
        {
            Scheme = WebhookScheme.Hmac(hmac =>
            {
                hmac.SignatureHeader = "Provider-Signature";
                configure(hmac);
            }),
            Secrets = [HmacSecret],
        };

    private static Microsoft.Extensions.Options.ValidateOptionsResult Validate(
        WebhookReceiverOptions options
    ) => new WebhookReceiverOptionsValidator().Validate("billing", options);

    private static WebhookScheme Combined() =>
        WebhookScheme.Hmac(hmac =>
        {
            hmac.Layout = HmacLayout.Combined;
            hmac.SignatureHeader = "Provider-Signature";
            hmac.SignedContent = HmacSignedContent.TimestampDotBody;
        });

    private static WebhookReceiverCheck Verify(
        WebhookScheme scheme,
        IReadOnlyList<byte[]> keys,
        Dictionary<string, string> headers
    ) =>
        WebhookReceiverVerifier.Verify(
            scheme,
            keys,
            name =>
                headers
                    .Where(item =>
                        string.Equals(
                            item.Key,
                            name,
                            StringComparison.OrdinalIgnoreCase
                        )
                    )
                    .Select(item => item.Value)
                    .FirstOrDefault(),
            Body,
            Now,
            Tolerance
        );

    private static byte[] StandardKey()
    {
        Assert.True(
            StandardWebhookSigner.TryParseSecret(
                StandardWebhookSigner.GenerateSecret(),
                out byte[] key
            )
        );
        return key;
    }

    private static byte[] Key(string secret) => Encoding.UTF8.GetBytes(secret);

    private static byte[] Signed(string prefix) =>
        [.. Encoding.UTF8.GetBytes(prefix), .. Body];

    private static byte[] Mac(
        HmacAlgorithm algorithm,
        string secret,
        byte[] content
    ) =>
        algorithm == HmacAlgorithm.Sha512
            ? HMACSHA512.HashData(Key(secret), content)
            : HMACSHA256.HashData(Key(secret), content);

    private static string Encode(HmacEncoding encoding, byte[] mac) =>
        encoding == HmacEncoding.Base64
            ? Convert.ToBase64String(mac)
            : Convert.ToHexStringLower(mac);
}
