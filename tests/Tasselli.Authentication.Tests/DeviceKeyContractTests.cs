using System.Buffers.Text;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The contracts of the device key factor (RFC 0006): the signed message, the
// key and signature encodings, the options and their start checks.
public sealed class DeviceKeyContractTests
{
    // The fixed vector of the RFC: a purpose:action message of 310 bytes, the
    // test public key and a 72-byte DER signature whose s is above n / 2.
    private const string VectorBinding =
        "3q2-7wAAAAEaB4kS9zLmQ0Vd1cXyRk5pT0hY2Ew6uJg";
    private const string VectorKeyId =
        "QgYThLcNFDazubfCXnW3g8Id28fdxm-X9QZ5AukPCbQ";
    private const string VectorChallenge =
        "Q2hhbGxlbmdlLWlkLWV4YW1wbGUtMDEyMzQ1Njc4OTA";
    private const string VectorConfirmation = "q3J0Q2xkYm9yZ2l4aWV6Yw";
    private const string VectorPublicKey =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAELH4VE0DyE_Adx6AzVN20K8hiZWg2QiXARl8ShH81yYAs0twGo12qFQVQ6ir3iYceQ2Tm6-juMgkICfRk1U_4Xw";
    private const string VectorSignature =
        "MEYCIQDUWOb8tYffJKHEn38JVW7SNVquAD1arjMYf0AUSzn96gIhAMwcLcYT6O9RX2068RVhFEFf9q7QyRcBbg8v0d83aJxd";

    private static readonly BigInteger Order = BigInteger.Parse(
        "0FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
        System.Globalization.NumberStyles.HexNumber,
        System.Globalization.CultureInfo.InvariantCulture
    );

    private static readonly DateTimeOffset VectorExpiry = new(
        2026,
        12,
        13,
        10,
        5,
        0,
        TimeSpan.Zero
    );

    [Fact]
    public void TheMessageWriterReproducesTheFixedVector()
    {
        byte[] message = VectorMessage();

        Assert.Equal(310, message.Length);
        Assert.Equal(
            "74617373656c6c692d6465766963652d6b65792f310a707572706f73653a6163",
            Convert.ToHexStringLower(message.AsSpan(0, 32))
        );
        Assert.Equal(0x0a, message[^1]);
        Assert.Equal(
            "7041af853d2d9ef2905e9fa0e433d79176131dcfadb6b4555c50b14bb336f206",
            Convert.ToHexStringLower(SHA256.HashData(message))
        );
        Assert.Equal(
            "fad93029fa073c363a538979d4562e90edf3560d061f217ec21572f93897700d",
            DeviceKeyMessage.BindingHash(VectorBinding)
        );
        string text = Encoding.ASCII.GetString(message);
        Assert.DoesNotContain('\r', text);
        Assert.Equal(
            new[]
            {
                "tasselli-device-key/1",
                "purpose:action",
                "client:ios",
                "key:" + VectorKeyId,
                "binding:fad93029fa073c363a538979d4562e90edf3560d061f217ec21572f93897700d",
                "challenge:" + VectorChallenge,
                "expires:2026-12-13T10:05:00Z",
                "action:project.delete",
                "confirmation:" + VectorConfirmation,
                "",
            },
            text.Split('\n')
        );
    }

    [Fact]
    public void TheFixedVectorSignatureVerifiesExactlyAsTheRfcStates()
    {
        Assert.True(
            DeviceKeyEncoding.TryParsePublicKey(
                VectorPublicKey,
                out byte[] spki
            )
        );
        Assert.Equal(91, spki.Length);
        Assert.Equal(VectorKeyId, DeviceKeyEncoding.KeyId(spki));
        Assert.True(
            DeviceKeyEncoding.TryParseSignature(VectorSignature, out byte[] der)
        );
        Assert.Equal(72, der.Length);
        // s is above half the curve order and is accepted all the same.
        Assert.True(Parse(der).S > Order / 2);

        Assert.True(DeviceKeyEncoding.Verify(spki, VectorMessage(), der));
        byte[] changed = VectorMessage();
        changed[^2] ^= 1;
        Assert.False(DeviceKeyEncoding.Verify(spki, changed, der));
    }

    [Fact]
    public void AFreshKeySignsAMessageTheServerVerifies()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        string text = Base64Url.EncodeToString(spki);
        byte[] message = VectorMessage();
        byte[] der = key.SignData(
            message,
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence
        );

        Assert.True(DeviceKeyEncoding.TryParsePublicKey(text, out byte[] read));
        Assert.Equal(spki, read);
        Assert.Equal(
            Base64Url.EncodeToString(SHA256.HashData(spki)),
            DeviceKeyEncoding.KeyId(read)
        );
        Assert.Equal(43, DeviceKeyEncoding.KeyId(read).Length);
        Assert.True(
            DeviceKeyEncoding.TryParseSignature(
                Base64Url.EncodeToString(der),
                out byte[] parsed
            )
        );
        Assert.True(DeviceKeyEncoding.Verify(read, message, parsed));
        // The other signature of the same pair: n - s verifies too.
        Assert.True(DeviceKeyEncoding.Verify(read, message, Flipped(der)));
        // A raw r || s signature is not DER.
        Assert.False(
            DeviceKeyEncoding.TryParseSignature(
                Base64Url.EncodeToString(
                    key.SignData(message, HashAlgorithmName.SHA256)
                ),
                out _
            )
        );
    }

    [Fact]
    public void TheWriterNamesEveryPurposeAndTruncatesTheExpiry()
    {
        string[] enroll = Lines(
            DeviceKeyMessage.Write(
                DeviceKeyMessagePurpose.Enroll,
                "android",
                null,
                VectorBinding,
                VectorChallenge,
                VectorExpiry.AddMilliseconds(999),
                null,
                null
            )
        );
        Assert.Equal("purpose:enroll", enroll[1]);
        Assert.Equal("key:-", enroll[3]);
        Assert.Equal("expires:2026-12-13T10:05:00Z", enroll[6]);
        Assert.Equal("action:-", enroll[7]);
        Assert.Equal("confirmation:-", enroll[8]);

        string[] stepUp = Lines(
            DeviceKeyMessage.Write(
                DeviceKeyMessagePurpose.StepUp,
                "ios",
                VectorKeyId,
                VectorBinding,
                VectorChallenge,
                new DateTimeOffset(
                    2026,
                    12,
                    13,
                    12,
                    5,
                    9,
                    TimeSpan.FromHours(2)
                ),
                null,
                null
            )
        );
        Assert.Equal("purpose:step-up", stepUp[1]);
        Assert.Equal("key:" + VectorKeyId, stepUp[3]);
        Assert.Equal("expires:2026-12-13T10:05:09Z", stepUp[6]);

        string[] login = Lines(
            DeviceKeyMessage.Write(
                DeviceKeyMessagePurpose.Login,
                "ios",
                VectorKeyId,
                VectorBinding,
                VectorChallenge,
                VectorExpiry,
                null,
                null
            )
        );
        Assert.Equal("purpose:login", login[1]);
        Assert.All([enroll, stepUp, login], lines =>
            Assert.Equal(9, lines.Length)
        );
    }

    [Theory]
    [InlineData("")]
    [InlineData("io:s")]
    [InlineData("io s")]
    [InlineData("io\ns")]
    [InlineData("café")]
    public void TheWriterRefusesAClientIdThatCouldMoveALine(string client)
    {
        Assert.False(DeviceKeyMessage.ValidClient(client));
        Assert.Throws<ArgumentException>(() =>
            DeviceKeyMessage.Write(
                DeviceKeyMessagePurpose.StepUp,
                client,
                VectorKeyId,
                VectorBinding,
                VectorChallenge,
                VectorExpiry,
                null,
                null
            )
        );
    }

    [Fact]
    public void TheWriterRefusesValuesThatDoNotFitTheirLine()
    {
        DeviceKeyMessagePurpose action = DeviceKeyMessagePurpose.Action;
        Assert.False(DeviceKeyMessage.ValidClient(new string('a', 129)));
        Assert.True(DeviceKeyMessage.ValidClient(new string('a', 128)));
        Assert.True(DeviceKeyMessage.ValidClient("a.B_c-9"));
        // An enroll message has no key id, every other one has one.
        Assert.Throws<ArgumentException>(() =>
            Write(DeviceKeyMessagePurpose.Enroll, VectorKeyId)
        );
        Assert.Throws<ArgumentException>(() =>
            Write(DeviceKeyMessagePurpose.StepUp, null)
        );
        // A key id, a challenge id or a confirmation of the wrong shape.
        Assert.Throws<ArgumentException>(() =>
            Write(DeviceKeyMessagePurpose.StepUp, "short")
        );
        Assert.Throws<ArgumentException>(() =>
            Write(
                DeviceKeyMessagePurpose.StepUp,
                VectorKeyId,
                challenge: VectorChallenge + "A"
            )
        );
        Assert.Throws<ArgumentException>(() =>
            Write(DeviceKeyMessagePurpose.StepUp, VectorKeyId, binding: "")
        );
        // The action and the confirmation go together and only with Action.
        Assert.Throws<ArgumentException>(() =>
            Write(action, VectorKeyId, "project.delete", null)
        );
        Assert.Throws<ArgumentException>(() =>
            Write(action, VectorKeyId, null, VectorConfirmation)
        );
        Assert.Throws<ArgumentException>(() =>
            Write(
                DeviceKeyMessagePurpose.StepUp,
                VectorKeyId,
                "project.delete",
                VectorConfirmation
            )
        );
        foreach (string bad in new[] { "", "Project.Delete", "a:b", "a\nb" })
        {
            Assert.Throws<ArgumentException>(() =>
                Write(action, VectorKeyId, bad, VectorConfirmation)
            );
        }
        Assert.Throws<ArgumentException>(() =>
            Write(action, VectorKeyId, "project.delete", "short")
        );
        Assert.Throws<ArgumentException>(() =>
            Write(action, VectorKeyId, new string('a', 65), VectorConfirmation)
        );

        static byte[] Write(
            DeviceKeyMessagePurpose purpose,
            string? key,
            string? action = null,
            string? confirmation = null,
            string challenge = VectorChallenge,
            string binding = VectorBinding
        ) =>
            DeviceKeyMessage.Write(
                purpose,
                "ios",
                key,
                binding,
                challenge,
                VectorExpiry,
                action,
                confirmation
            );
    }

    [Theory]
    [InlineData("3006020101020101", true)]
    // The longest form: both integers 33 bytes with a leading zero.
    [InlineData(
        "3046022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
        true
    )]
    // n - 1 as r, 1 as s.
    [InlineData(
        "3026022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550020101",
        true
    )]
    // r = n.
    [InlineData(
        "3026022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551020101",
        false
    )]
    // r = 0 and s = 0.
    [InlineData("3006020100020101", false)]
    [InlineData("3006020101020100", false)]
    // A negative integer: the high bit of the first byte.
    [InlineData("3006020180020101", false)]
    // A padded integer: a leading zero the next byte does not need.
    [InlineData("300702020001020101", false)]
    // Long form sequence length.
    [InlineData("308106020101020101", false)]
    // A byte after the sequence, and one missing from it.
    [InlineData("300602010102010100", false)]
    [InlineData("30060201010201", false)]
    // The wrong tags.
    [InlineData("3106020101020101", false)]
    [InlineData("3006030101020101", false)]
    [InlineData("3006020101030101", false)]
    // An integer of 34 value bytes, and one of 33 that is not a zero pad.
    [InlineData(
        "302702220102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122020101",
        false
    )]
    [InlineData(
        "3026022101ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff020101",
        false
    )]
    // Shorter than 8 bytes.
    [InlineData("30050201010201", false)]
    [InlineData("", false)]
    public void DerParsingIsStrict(string hex, bool accepted)
    {
        byte[] der = Convert.FromHexString(hex);
        string text = der.Length == 0 ? "" : Base64Url.EncodeToString(der);

        Assert.Equal(
            accepted,
            DeviceKeyEncoding.TryParseSignature(text, out byte[] parsed)
        );
        Assert.Equal(accepted ? der : [], parsed);
    }

    [Fact]
    public void ASignatureOfMoreThanSeventyTwoBytesIsRefusedBeforeParsing()
    {
        byte[] der = new byte[73];
        der[0] = 0x30;
        der[1] = 71;
        Assert.False(
            DeviceKeyEncoding.TryParseSignature(
                Base64Url.EncodeToString(der),
                out _
            )
        );
    }

    [Theory]
    [InlineData("=")]
    [InlineData("MEYC+/")]
    [InlineData("MEYC ")]
    [InlineData(null)]
    public void ATextThatIsNotCanonicalBase64UrlIsNotASignature(string? text)
    {
        Assert.False(DeviceKeyEncoding.TryParseSignature(text, out _));
        Assert.False(DeviceKeyEncoding.TryParsePublicKey(text, out _));
    }

    [Fact]
    public void ASignatureWithPaddingOrSpareBitsIsNotTheCanonicalText()
    {
        Assert.True(
            DeviceKeyEncoding.TryParseSignature(VectorSignature, out _)
        );
        Assert.False(
            DeviceKeyEncoding.TryParseSignature(VectorSignature + "=", out _)
        );
        // A 70-byte signature leaves spare bits in the last character, and a
        // set bit there decodes to the same bytes under another text.
        byte[] seventy = Der(Order - 1, BigInteger.One << 240);
        Assert.Equal(70, seventy.Length);
        string canonical = Base64Url.EncodeToString(seventy);
        Assert.True(DeviceKeyEncoding.TryParseSignature(canonical, out _));
        char other = canonical[^1] == 'A' ? 'B' : 'A';
        Assert.False(
            DeviceKeyEncoding.TryParseSignature(canonical[..^1] + other, out _)
        );
    }

    [Fact]
    public void ThePublicKeyIsExactlyTheNinetyOneByteP256Spki()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        Assert.True(Accepts(spki));
        Assert.Equal(91, spki.Length);

        // Compressed: 02 or 03 instead of 04 (and the same length).
        byte[] compressed = (byte[])spki.Clone();
        compressed[26] = 0x02;
        Assert.False(Accepts(compressed));
        // Another curve: the parameters of secp256r1 changed to another OID.
        byte[] otherCurve = (byte[])spki.Clone();
        otherCurve[18] = 0x04;
        Assert.False(Accepts(otherCurve));
        // Another curve with another length: P-384.
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        Assert.False(Accepts(p384.ExportSubjectPublicKeyInfo()));
        // Off the curve: one bit of Y.
        byte[] off = (byte[])spki.Clone();
        off[^1] ^= 1;
        Assert.False(Accepts(off));
        // A coordinate at or above the field prime.
        byte[] big = (byte[])spki.Clone();
        Array.Fill(big, (byte)0xff, 27, 32);
        Assert.False(Accepts(big));
        // Trailing and missing bytes.
        Assert.False(Accepts([.. spki, 0]));
        Assert.False(Accepts(spki[..^1]));
        // A text that is not the canonical one of the same bytes.
        Assert.False(
            DeviceKeyEncoding.TryParsePublicKey(
                Base64Url.EncodeToString(spki) + "=",
                out _
            )
        );

        static bool Accepts(byte[] value) =>
            DeviceKeyEncoding.TryParsePublicKey(
                Base64Url.EncodeToString(value),
                out _
            );
    }

    [Fact]
    public void TheKeyIdIsTheSha256OfTheSpkiAndNothingTheClientSends()
    {
        Assert.True(
            DeviceKeyEncoding.TryParsePublicKey(
                VectorPublicKey,
                out byte[] spki
            )
        );
        string id = DeviceKeyEncoding.KeyId(spki);

        Assert.Equal(VectorKeyId, id);
        Assert.Matches("^[A-Za-z0-9_-]{43}$", id);
        spki[^1] ^= 1;
        Assert.NotEqual(id, DeviceKeyEncoding.KeyId(spki));
    }

    [Fact]
    public void TheMethodAndTheEnumsKeepTheirNumbers()
    {
        Assert.Equal(16, (int)StrongAuthenticationMethods.DeviceKey);
        Assert.Equal(
            "deviceKey",
            System.Text.Json.JsonNamingPolicy.CamelCase.ConvertName(
                StrongAuthenticationMethods.DeviceKey.ToString()
            )
        );
        Assert.Equal(8, (int)FactorResetScope.DeviceKeys);
        Assert.Equal(15, (int)FactorResetScope.All);
        Assert.Equal(4, (int)AuthenticationPurpose.DeviceKeyEnrollment);
    }

    [Fact]
    public void AnAccountWrittenBeforeDeviceKeysReadsAsHavingNone()
    {
        AuthenticationAccount account = AuthenticationRules.Empty(
            new("cloud", TestUserIds.Of("user-1"))
        );
        string json = System.Text.Json.JsonSerializer.Serialize(account);
        string legacy = json.Replace(
            ",\"DeviceKeys\":[]",
            "",
            StringComparison.Ordinal
        );
        Assert.NotEqual(json, legacy);

        AuthenticationAccount read =
            System.Text.Json.JsonSerializer.Deserialize<AuthenticationAccount>(
                legacy
            )!;
        Assert.True(read.DeviceKeys.IsEmpty);
        Assert.False(read.DeviceKeys.IsDefault);

        AuthenticationAccount with = account with
        {
            DeviceKeys = [Key("QgYThLcNFDazubfCXnW3g8Id28fdxm-X9QZ5AukPCbQ")],
        };
        AuthenticationAccount round =
            System.Text.Json.JsonSerializer.Deserialize<AuthenticationAccount>(
                System.Text.Json.JsonSerializer.Serialize(with)
            )!;
        DeviceKeyCredential stored = Assert.Single(round.DeviceKeys);
        Assert.Equal("ios", stored.ClientId);
        Assert.Equal("ES256", stored.Algorithm);
        Assert.Equal("[device key credential]", stored.ToString());
        Assert.Equal("[authentication account]", round.ToString());
    }

    [Fact]
    public void OptionsAcceptEveryExactBoundAndRefuseOneStepPast()
    {
        Action<DeviceKeyOptions>[] accepted =
        [
            options => options.Clients = [new string('a', 128)],
            options =>
                options.Clients = [
                    .. Enumerable.Range(0, 20).Select(i => "client" + i),
                ],
            options => options.MaximumPerSubject = 1,
            options => options.MaximumPerSubject = 20,
            options => options.MaximumAttestationBytes = 1024,
            options => options.MaximumAttestationBytes = 64 * 1024,
            options => options.Attestation = DeviceKeyAttestationMode.Required,
            options => options.AllowLoginSecondFactor = true,
            options =>
                options.EnrollmentLimit = new(TimeSpan.FromMinutes(1), 1),
        ];
        Action<DeviceKeyOptions>[] refused =
        [
            options => options.Clients = [],
            options => options.Clients = default,
            options => options.Clients = [new string('a', 129)],
            options => options.Clients = ["ios", "ios"],
            options => options.Clients = ["io:s"],
            options => options.Clients = [""],
            options =>
                options.Clients = [
                    .. Enumerable.Range(0, 21).Select(i => "client" + i),
                ],
            options => options.MaximumPerSubject = 0,
            options => options.MaximumPerSubject = 21,
            options => options.MaximumAttestationBytes = 1023,
            options => options.MaximumAttestationBytes = 64 * 1024 + 1,
            options => options.Attestation = (DeviceKeyAttestationMode)3,
            options => options.EnrollmentLimit = new(TimeSpan.Zero, 1),
            options => options.EnrollmentLimit = new(TimeSpan.FromHours(1), 0),
        ];

        foreach (Action<DeviceKeyOptions> configure in accepted)
        {
            DeviceKeyOptions options = Valid();
            configure(options);
            Assert.True(options.IsValid());
        }
        foreach (Action<DeviceKeyOptions> configure in refused)
        {
            DeviceKeyOptions options = Valid();
            configure(options);
            Assert.False(options.IsValid());
        }
        Assert.Equal(5, new DeviceKeyOptions().MaximumPerSubject);
        Assert.False(new DeviceKeyOptions().AllowLoginSecondFactor);
        Assert.Equal(
            DeviceKeyAttestationMode.None,
            new DeviceKeyOptions().Attestation
        );
        Assert.Equal(16 * 1024, new DeviceKeyOptions().MaximumAttestationBytes);
        Assert.Equal(
            new AttemptLimit(TimeSpan.FromHours(1), 10),
            new DeviceKeyOptions().EnrollmentLimit
        );
    }

    [Fact]
    public void TheIdentityAndStrongOptionsAdmitTheMethod()
    {
        var strong = new StrongAuthenticationOptions
        {
            Authority = "cloud",
            Issuer = "Test product",
            Methods =
                StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.DeviceKey,
        };
        Assert.True(strong.IsValid());
        strong.Methods |= (StrongAuthenticationMethods)64;
        Assert.False(strong.IsValid());

        var identity = new TasselliIdentityOptions();
        identity.StepUpMethods |= StrongAuthenticationMethods.DeviceKey;
        identity.Mfa.AllowedFactors |= StrongAuthenticationMethods.DeviceKey;
        Assert.True(identity.IsValid());
        identity.Mfa.AllowedFactors = StrongAuthenticationMethods.DeviceKey;
        Assert.True(identity.IsValid());
        identity.Mfa.AllowedFactors = StrongAuthenticationMethods.Recovery;
        Assert.False(identity.IsValid());
        identity.Mfa.AllowedFactors = StrongAuthenticationMethods.None;
        Assert.False(identity.IsValid());
        identity = new();
        identity.StepUpMethods |= (StrongAuthenticationMethods)64;
        Assert.False(identity.IsValid());
    }

    [Theory]
    [InlineData(false, false, false, true)]
    [InlineData(true, false, false, false)]
    [InlineData(true, true, false, false)]
    [InlineData(true, false, true, false)]
    [InlineData(true, true, true, true)]
    public void RequiredMfaWithADeviceKeyAllowedNeedsRecoveryToBePossible(
        bool required,
        bool sessions,
        bool replacement,
        bool valid
    )
    {
        var options = new TasselliIdentityOptions
        {
            AllowRecoverySessions = sessions,
            AllowRecoveryFactorReplacement = replacement,
        };
        options.Mfa.AllowedFactors |= StrongAuthenticationMethods.DeviceKey;
        options.Mfa.Required = required;
        Assert.Equal(valid, options.IsValid());

        // Without the key among the allowed factors nothing is demanded.
        options.Mfa.AllowedFactors = StrongAuthenticationMethods.Totp;
        Assert.True(options.IsValid());
    }

    [Fact]
    public void ARoleRuleWithoutRecoveryRefusesADeviceKeyThatMayBeTheOnlyFactor()
    {
        var options = new TasselliIdentityOptions
        {
            AllowRecoverySessions = true,
            AllowRecoveryFactorReplacement = false,
        };
        options.Mfa.AllowedFactors |= StrongAuthenticationMethods.DeviceKey;
        Assert.True(options.IsValid());
        options.Mfa.RequiredRoles = ["admin"];
        Assert.False(options.IsValid());
        options.AllowRecoveryFactorReplacement = true;
        Assert.True(options.IsValid());
        options.AllowRecoverySessions = false;
        Assert.False(options.IsValid());
    }

    [Fact]
    public void StartRefusesTheMethodWithoutItsRegistrationAndTheReverse()
    {
        Assert.Throws<OptionsValidationException>(() =>
            Resolve(Services(DeviceKeyMethod(), register: false), provider =>
                _ = Strong(provider)
            )
        );
        Assert.Throws<OptionsValidationException>(() =>
            Resolve(
                Services(StrongAuthenticationMethods.Totp, register: true),
                provider => _ = Device(provider)
            )
        );
        Resolve(Services(DeviceKeyMethod(), register: true), provider =>
        {
            _ = Strong(provider);
            _ = Device(provider);
        });
    }

    [Fact]
    public void StartRefusesAClientThatIsNotANativeClient()
    {
        ServiceCollection services = Services(DeviceKeyMethod(), true);
        services.Configure<DeviceKeyOptions>(options =>
            options.Clients = ["ios", "web"]
        );
        Assert.Throws<OptionsValidationException>(() =>
            Resolve(services, provider => _ = Device(provider))
        );
    }

    [Fact]
    public void StartRefusesAnAttestationModeWithoutAVerifier()
    {
        foreach (
            DeviceKeyAttestationMode mode in new[]
            {
                DeviceKeyAttestationMode.Optional,
                DeviceKeyAttestationMode.Required,
            }
        )
        {
            ServiceCollection services = Services(DeviceKeyMethod(), true);
            services.Configure<DeviceKeyOptions>(options =>
                options.Attestation = mode
            );
            Assert.Throws<OptionsValidationException>(() =>
                Resolve(services, provider => _ = Device(provider))
            );
            services.AddSingleton<IDeviceKeyAttestationVerifier, Verifier>();
            Resolve(services, provider => _ = Device(provider));
        }
    }

    [Fact]
    public void StartRefusesAnInvalidValueAndAMissingLimiter()
    {
        ServiceCollection services = Services(DeviceKeyMethod(), true);
        services.Configure<DeviceKeyOptions>(options =>
            options.MaximumPerSubject = 21
        );
        Assert.Throws<OptionsValidationException>(() =>
            Resolve(services, provider => _ = Device(provider))
        );

        ServiceCollection noLimiter = Services(
            DeviceKeyMethod(),
            true,
            limiter: false
        );
        Assert.Throws<OptionsValidationException>(() =>
            Resolve(noLimiter, provider => _ = Device(provider))
        );
    }

    private static StrongAuthenticationMethods DeviceKeyMethod() =>
        StrongAuthenticationMethods.Totp
        | StrongAuthenticationMethods.DeviceKey;

    private static ServiceCollection Services(
        StrongAuthenticationMethods methods,
        bool register,
        bool limiter = true
    )
    {
        var services = new ServiceCollection();
        services.AddStrongAuthentication(options =>
        {
            options.Authority = "cloud";
            options.Issuer = "Test product";
            options.Methods = methods;
        });
        services.Configure<SessionHttpOptions>(options =>
            options.NativeClients = [
                new("ios", NativePlatform.Ios, "com.example.app", [], []),
            ]
        );
        if (limiter)
        {
            services.AddSingleton<IAuthenticationAttemptLimiter, Limiter>();
        }
        if (register)
        {
            services.AddTasselliDeviceKeys(options =>
                options.Clients = ["ios"]
            );
        }
        return services;
    }

    private static StrongAuthenticationOptions Strong(
        IServiceProvider provider
    ) =>
        provider
            .GetRequiredService<IOptions<StrongAuthenticationOptions>>()
            .Value;

    private static DeviceKeyOptions Device(IServiceProvider provider) =>
        provider.GetRequiredService<IOptions<DeviceKeyOptions>>().Value;

    private static void Resolve(
        ServiceCollection services,
        Action<IServiceProvider> read
    )
    {
        using ServiceProvider provider = services.BuildServiceProvider();
        read(provider);
    }

    private static DeviceKeyOptions Valid() => new() { Clients = ["ios"] };

    private static DeviceKeyCredential Key(string id) =>
        new(
            id,
            "iPhone",
            VectorPublicKey,
            "ES256",
            "ios",
            new(2026, 12, 13, 10, 0, 0, TimeSpan.Zero)
        );

    private static byte[] VectorMessage() =>
        DeviceKeyMessage.Write(
            DeviceKeyMessagePurpose.Action,
            "ios",
            VectorKeyId,
            VectorBinding,
            VectorChallenge,
            VectorExpiry,
            "project.delete",
            VectorConfirmation
        );

    private static string[] Lines(byte[] message)
    {
        string text = Encoding.ASCII.GetString(message);
        Assert.EndsWith("\n", text, StringComparison.Ordinal);
        return text[..^1].Split('\n');
    }

    // The signature of the same message with s replaced by n - s.
    private static byte[] Flipped(byte[] der)
    {
        (BigInteger r, BigInteger s) = Parse(der);
        return Der(r, Order - s);
    }

    private static (BigInteger R, BigInteger S) Parse(byte[] der)
    {
        int rLength = der[3];
        BigInteger r = new(der.AsSpan(4, rLength), true, true);
        int sLength = der[5 + rLength];
        BigInteger s = new(der.AsSpan(6 + rLength, sLength), true, true);
        return (r, s);
    }

    private static byte[] Der(BigInteger r, BigInteger s)
    {
        byte[] left = Integer(r);
        byte[] right = Integer(s);
        return [0x30, (byte)(left.Length + right.Length), .. left, .. right];

        static byte[] Integer(BigInteger value)
        {
            byte[] bytes = value.ToByteArray(true, true);
            if ((bytes[0] & 0x80) != 0)
            {
                bytes = [0, .. bytes];
            }
            return [0x02, (byte)bytes.Length, .. bytes];
        }
    }

    private sealed class Verifier : IDeviceKeyAttestationVerifier
    {
        public ValueTask<DeviceKeyAttestationOutcome> VerifyAsync(
            DeviceKeyAttestationRequest request,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(new DeviceKeyAttestationOutcome(true, "ok"));
    }

    private sealed class Limiter : IAuthenticationAttemptLimiter
    {
        public Task<Tasselli.Kernel.Common.Result> TryAcquireAsync(
            IReadOnlyList<Tasselli.Application.Security.ActionLimits.ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.FromResult(Tasselli.Kernel.Common.Result.Success());

        public Task ReleaseAsync(
            IReadOnlyList<Tasselli.Application.Security.ActionLimits.ActionLimitKey> keys,
            DateTimeOffset acquiredAt,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;
    }
}
