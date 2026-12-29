using System.Text;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

public sealed class SignedCallFormatTests
{
    private const string Target = "/orders?state=open&customer=R%26D";

    private const string Input =
        "tasselli=(\"@method\" \"@path\" \"@query\" \"content-digest\" \"x-tasselli-receiver\" \"x-tasselli-user\" \"x-tasselli-account\" \"x-tasselli-context\");created=1798192800;keyid=\"edge/ydQXMtvbsOsZyFir-Y7A8t7fKEM1gbKPvyFkdpu4fvI\";nonce=\"6f1d0c5e9a7b4823b5c4e2d19f8a3076\";tag=\"tasselli-call-v1\"";

    private static readonly Guid User = new(
        "2f1c8d6e-5b7a-4c39-9e40-8a6d3b1f7c25"
    );

    private static readonly DateTimeOffset Now = new(
        2026,
        12,
        25,
        10,
        0,
        0,
        TimeSpan.Zero
    );

    // The example of RFC 0025.
    private static readonly SignedCallHeaders Example = new(
        "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:",
        "orders-eu",
        "2f1c8d6e-5b7a-4c39-9e40-8a6d3b1f7c25",
        "acct-1042",
        ":eyJjaGFubmVsIjoid2ViIn0=:",
        Input,
        "tasselli=:xzylSQN7j/HiB/0UuVRz+yDP43tYZc6uwceUCGUHOezcX9FCLVexkE1FvJR9Xm412wAsq4rfK+DfG/25NN0Igw==:"
    );

    public static TheoryData<string, string> OtherParts =>
        new()
        {
            { "method", "HEAD" },
            { "target", "/orders2?state=open&customer=R%26D" },
            { "target", "/orders?state=open&customer=R%26d" },
            { "target", "/orders" },
            {
                "digest",
                "sha-256=:57DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"
            },
            { "receiver", "orders-us" },
            { "user", "3f1c8d6e-5b7a-4c39-9e40-8a6d3b1f7c25" },
            { "account", "acct-1043" },
            { "context", ":e30=:" },
            { "input", Input.Replace("1798192800", "1798192801") },
            { "input", Input.Replace("6f1d", "7f1d") },
            {
                "signature",
                "tasselli=:yzylSQN7j/HiB/0UuVRz+yDP43tYZc6uwceUCGUHOezcX9FCLVexkE1FvJR9Xm412wAsq4rfK+DfG/25NN0Igw==:"
            },
            {
                "signature",
                "tasselli=:" + Convert.ToBase64String(new byte[64]) + ":"
            },
            {
                "signature",
                "tasselli=:"
                    + Convert.ToBase64String(
                        Enumerable.Repeat((byte)255, 64).ToArray()
                    )
                    + ":"
            },
        };

    public static TheoryData<string, string?> OtherForms
    {
        get
        {
            var data = new TheoryData<string, string?>
            {
                { "method", "" },
                { "method", "get" },
                { "method", "GET\n" },
                { "target", "" },
                { "target", "*" },
                { "target", "https://orders-eu/orders" },
                { "target", "/orders?" },
                { "target", "/orders x" },
                { "target", "/orders\n" },
                { "target", "/ordin\u00e8" },
                { "target", "/" + new string('a', 4096) },
                { "digest", "" },
                {
                    "digest",
                    "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
                },
                // The last character has bits that decode to nothing.
                {
                    "digest",
                    "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFV=:"
                },
                {
                    "digest",
                    "SHA-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"
                },
                { "digest", "sha-256=:e30=:" },
                {
                    "digest",
                    Example.ContentDigest + ", " + Example.ContentDigest
                },
                { "receiver", "" },
                { "receiver", "orders eu" },
                { "receiver", "orders/eu" },
                { "receiver", new string('a', 65) },
                { "user", "" },
                { "user", "2F1C8D6E-5b7a-4c39-9e40-8a6d3b1f7c25" },
                { "user", "2f1c8d6e5b7a4c399e408a6d3b1f7c25" },
                { "user", "{2f1c8d6e-5b7a-4c39-9e40-8a6d3b1f7c25}" },
                { "user", " 2f1c8d6e-5b7a-4c39-9e40-8a6d3b1f7c25" },
                { "user", "0x1c8d6e-5b7a-4c39-9e40-8a6d3b1f7c25" },
                { "user", "00000000-0000-0000-0000-000000000000" },
                { "account", "" },
                { "account", "a@example.com" },
                { "account", new string('a', 129) },
                { "context", "" },
                { "context", ":" },
                { "context", "::" },
                { "context", ":e30:" },
                { "context", ":e31=:" },
                { "context", ":e3 0=:" },
                { "context", ":====:" },
                { "context", ":e===:" },
                { "context", ":e30=e30=:" },
                {
                    "context",
                    ":" + Convert.ToBase64String(new byte[4097]) + ":"
                },
                { "signature", "" },
                { "signature", Example.Signature.Replace("tasselli", "sig1") },
                { "signature", Example.Signature.Replace("gw==", "gx==") },
                { "signature", "tasselli=:e30=:" },
                { "input", null },
                { "input", "" },
                { "input", Input[..^1] },
                { "input", Input + " " },
                { "input", Input + ";alg=\"ecdsa-p256-sha256\"" },
                { "input", Input + ", " + Input },
                { "input", Input.Replace("tasselli=", "sig1=") },
                {
                    "input",
                    Input.Replace(
                        "\"@method\" \"@path\"",
                        "\"@path\" \"@method\""
                    )
                },
                { "input", Input.Replace("\"@query\" ", "") },
                { "input", Input.Replace("\" \"", "\"  \"") },
                { "input", Input.Replace(";keyid", "; keyid") },
                { "input", Input.Replace("call-v1", "call-v2") },
                { "input", Input.Replace("created=", "created=0") },
                { "input", Input.Replace("created=", "created=+") },
                { "input", Input.Replace("created=", "created=-") },
                { "input", Input.Replace("1798192800", "") },
                { "input", Input.Replace("1798192800", "1234567890123") },
                { "input", Input.Replace("1798192800", "1798192800.0") },
                { "input", Input.Replace("6f1d", "6F1d") },
                { "input", Input.Replace("6f1d", "6f1") },
                { "input", Input.Replace("6f1d", "6f1dd") },
                { "input", Input.Replace("edge/", "/") },
                { "input", Input.Replace("edge/", "") },
                { "input", Input.Replace("edge/", "a/edge/") },
                { "input", Input.Replace("fvI", "fv") },
                { "input", Input.Replace("fvI", "fv.") },
                { "input", new string('a', 10_000) },
            };
            // Cut at every place, so that no length is taken for granted.
            for (int length = 0; length < Input.Length; length += 7)
            {
                data.Add("input", Input[..length]);
            }
            return data;
        }
    }

    [Fact]
    public void The_example_of_the_rfc_verifies()
    {
        Assert.True(
            TryRead("GET", Target, Example, out SignedCallMessage? message)
        );
        Assert.True(message.IsSignedBy(SignedCallTestKeys.Public("edge")));
        Assert.Equal(1798192800, message.Parameters.Created);
        Assert.Equal("edge", message.Parameters.Caller);
        Assert.Equal(
            "6f1d0c5e9a7b4823b5c4e2d19f8a3076",
            message.Parameters.RequestId
        );
        Assert.Equal("orders-eu", message.Receiver);
        Assert.Equal(User, message.User);
        Assert.Equal("acct-1042", message.Account);
        Assert.True(message.HasDigestOf([]));
        Assert.Equal(
            "{\"channel\":\"web\"}",
            Encoding.UTF8.GetString(message.DecodeContext())
        );
    }

    [Fact]
    public void The_signature_base_is_the_text_of_the_rfc()
    {
        string expected = string.Join(
            '\n',
            "\"@method\": GET",
            "\"@path\": /orders",
            "\"@query\": ?state=open&customer=R%26D",
            "\"content-digest\": " + Example.ContentDigest,
            "\"x-tasselli-receiver\": orders-eu",
            "\"x-tasselli-user\": 2f1c8d6e-5b7a-4c39-9e40-8a6d3b1f7c25",
            "\"x-tasselli-account\": acct-1042",
            "\"x-tasselli-context\": :eyJjaGFubmVsIjoid2ViIn0=:",
            "\"@signature-params\": " + Input["tasselli=".Length..]
        );

        byte[] text = SignedCallFormat.RentBase(
            "GET",
            Target,
            Example,
            out int length
        );

        Assert.Equal(expected, Encoding.ASCII.GetString(text, 0, length));
    }

    // RFC 9421, 2.2.7: the query is there even when the target has none.
    [Fact]
    public void A_target_without_a_query_signs_a_question_mark()
    {
        byte[] text = SignedCallFormat.RentBase(
            "GET",
            "/orders",
            Example,
            out int length
        );

        Assert.StartsWith(
            "\"@method\": GET\n\"@path\": /orders\n\"@query\": ?\n",
            Encoding.ASCII.GetString(text, 0, length),
            StringComparison.Ordinal
        );
    }

    // RFC 9421, B.2.4: other parts, the same algorithm and key.
    [Fact]
    public void The_vector_of_rfc_9421_verifies()
    {
        byte[] text = Encoding.ASCII.GetBytes(
            "\"@status\": 200\n\"content-type\": application/json\n\"content-digest\": sha-512=:mEWXIS7MaLRuGgxOBdODa3xqM1XdEvxoYhvlCFJ41QJgJc4GTsPp29l5oGX69wWdXymyU0rjJuahq4l5aGgfLQ==:\n\"content-length\": 23\n\"@signature-params\": (\"@status\" \"content-type\" \"content-digest\" \"content-length\");created=1618884473;keyid=\"test-key-ecc-p256\""
        );
        byte[] signature = Convert.FromBase64String(
            "wNmSUAhwb5LxtOtOpNa6W5xj067m5hFrj0XQ4fvpaCLx0NKocgPquLgyahnzDnDAUy5eCdlYUEkLIj+32oiasw=="
        );
        SignedCallPublicKey key = SignedCallTestKeys.Public("edge");

        Assert.True(key.Verify(text, signature));
        text[0]++;
        Assert.False(key.Verify(text, signature));
    }

    [Theory]
    [InlineData("/orders")]
    [InlineData("/orders?state=open")]
    [InlineData("/")]
    [InlineData("/a?b?")]
    [InlineData("/a??")]
    public void A_signed_call_has_the_form_and_verifies(string target)
    {
        SignedCallSigningKey key = SignedCallTestKeys.Private("edge");
        SignedCallHeaders headers = Sign(key, target: target);

        Assert.Equal(Example with { Signature = headers.Signature }, headers);
        Assert.True(
            TryRead("GET", target, headers, out SignedCallMessage? message)
        );
        Assert.True(message.IsSignedBy(SignedCallTestKeys.Public("edge")));
        Assert.False(message.IsSignedBy(SignedCallTestKeys.Public("other")));
    }

    [Fact]
    public void The_largest_values_are_signed_and_read()
    {
        string caller = new('c', 64);
        string target = "/" + new string('~', 4095);
        SignedCallHeaders headers = SignedCallFormat.Sign(
            SignedCallTestKeys.Private(caller),
            "DELETE",
            target,
            new string('r', 64),
            User,
            new string('a', 128),
            new byte[4096],
            [],
            DateTimeOffset.MaxValue,
            SignedCallFormat.NewRequestId()
        );

        Assert.True(
            TryRead("DELETE", target, headers, out SignedCallMessage? message)
        );
        Assert.True(message.IsSignedBy(SignedCallTestKeys.Public(caller)));
        Assert.Equal(new byte[4096], message.DecodeContext());
    }

    [Theory]
    [MemberData(nameof(OtherParts))]
    public void Another_value_in_its_form_is_not_what_was_signed(
        string part,
        string value
    )
    {
        (string method, string target, SignedCallHeaders headers) = With(
            part,
            value
        );

        Assert.True(
            TryRead(method, target, headers, out SignedCallMessage? message)
        );
        Assert.False(message.IsSignedBy(SignedCallTestKeys.Public("edge")));
    }

    [Theory]
    [MemberData(nameof(OtherForms))]
    public void Another_form_is_refused(string part, string? value)
    {
        (string method, string target, SignedCallHeaders headers) = With(
            part,
            value!
        );

        Assert.False(TryRead(method, target, headers, out _));
    }

    [Fact]
    public void The_key_id_can_be_read_when_another_part_is_malformed()
    {
        Assert.True(
            SignedCallParameters.TryParse(
                Input,
                out SignedCallParameters parameters
            )
        );
        Assert.Equal(SignedCallTestKeys.Public("edge").KeyId, parameters.KeyId);
        Assert.Equal(Input, parameters.ToHeader());
    }

    [Fact]
    public void The_age_of_any_created_can_be_computed()
    {
        Assert.True(
            SignedCallParameters.TryParse(
                Input.Replace("1798192800", "999999999999"),
                out SignedCallParameters future
            )
        );
        Assert.True(
            SignedCallParameters.TryParse(
                Input,
                out SignedCallParameters parameters
            )
        );

        Assert.Equal(1798192800 - 999999999999, future.AgeSeconds(Now));
        Assert.Equal(61, parameters.AgeSeconds(Now.AddSeconds(61)));
        Assert.Equal(-10, parameters.AgeSeconds(Now.AddSeconds(-10)));
    }

    [Fact]
    public void A_value_that_no_receiver_accepts_is_not_signed()
    {
        SignedCallSigningKey key = SignedCallTestKeys.Private("edge");

        Refused(() => Sign(key, method: "get"));
        Refused(() => Sign(key, target: "/orders?"));
        Refused(() => Sign(key, receiver: "orders eu"));
        Refused(() => Sign(key, user: Guid.Empty));
        Refused(() => Sign(key, account: "secret@example"));
        Refused(() => Sign(key, context: []));
        Refused(() => Sign(key, context: new byte[4097]));
        Refused(() => Sign(key, now: DateTimeOffset.UnixEpoch.AddDays(-1)));
        Refused(() => Sign(key, requestId: "secret"));

        static void Refused(Action sign) =>
            Assert.DoesNotContain(
                "secret",
                Assert.Throws<InvalidOperationException>(sign).Message,
                StringComparison.Ordinal
            );
    }

    [Fact]
    public void Text_forms_show_no_value()
    {
        SignedCallSigningKey key = SignedCallTestKeys.Private("edge");
        Assert.True(
            TryRead("GET", Target, Example, out SignedCallMessage? message)
        );

        Assert.Equal("[signed call headers]", Example.ToString());
        Assert.Equal("[signed call message]", message.ToString());
        Assert.Equal("[signed call key]", key.ToString());
    }

    [Fact]
    public void A_request_id_is_new_each_time_and_in_its_form()
    {
        string first = SignedCallFormat.NewRequestId();

        Assert.True(SignedCallFormat.IsRequestId(first));
        Assert.NotEqual(first, SignedCallFormat.NewRequestId());
    }

    private static SignedCallHeaders Sign(
        SignedCallSigningKey key,
        string method = "GET",
        string target = Target,
        string receiver = "orders-eu",
        Guid? user = null,
        string account = "acct-1042",
        byte[]? context = null,
        DateTimeOffset? now = null,
        string requestId = "6f1d0c5e9a7b4823b5c4e2d19f8a3076"
    ) =>
        SignedCallFormat.Sign(
            key,
            method,
            target,
            receiver,
            user ?? User,
            account,
            context ?? "{\"channel\":\"web\"}"u8.ToArray(),
            [],
            now ?? Now,
            requestId
        );

    private static (string, string, SignedCallHeaders) With(
        string part,
        string value
    ) =>
        part switch
        {
            "method" => (value, Target, Example),
            "target" => ("GET", value, Example),
            "digest" => ("GET", Target, Example with { ContentDigest = value }),
            "receiver" => ("GET", Target, Example with { Receiver = value }),
            "user" => ("GET", Target, Example with { User = value }),
            "account" => ("GET", Target, Example with { Account = value }),
            "context" => ("GET", Target, Example with { Context = value }),
            "input" => ("GET", Target, Example with { SignatureInput = value }),
            "signature" => ("GET", Target, Example with { Signature = value }),
            _ => throw new ArgumentOutOfRangeException(nameof(part)),
        };

    private static bool TryRead(
        string method,
        string target,
        in SignedCallHeaders headers,
        [System.Diagnostics.CodeAnalysis.NotNullWhen(true)]
            out SignedCallMessage? message
    ) => SignedCallMessage.TryRead(method, target, headers, out message);
}
