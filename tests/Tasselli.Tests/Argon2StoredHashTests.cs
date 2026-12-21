using System.Text;
using Isopoh.Cryptography.Argon2;
using Tasselli.Application.Security;
using Tasselli.Infrastructure.Security;
using Xunit;

namespace Tasselli.Tests;

[Trait("Category", "Libsodium")]
public sealed class Argon2StoredHashTests
{
    private const string Salt = "MDEyMzQ1Njc4OWFiY2RlZg";
    private const string Hash = "r2gwPzMGGO/jjIaR3kBmr/WfjgdcSGCcDfXyV0GeCAk";
    private const string Costs = "$v=19$m=4096,t=1,p=1$";
    private const string Valid = "$argon2id" + Costs + Salt + "$" + Hash;

    [Theory]
    [InlineData(true, Valid)]
    [InlineData(true, "$argon2i" + Costs + Salt + "$" + Hash)]
    [InlineData(true, "$argon2id" + Costs + Salt + "==$" + Hash + "=")]
    [InlineData(true, "$argon2id" + Costs + Salt + "=$" + Hash + "=====")]
    [InlineData(
        true,
        "$argon2id$v=019$m=04096,t=01,p=0001$" + Salt + "$" + Hash
    )]
    [InlineData(true, "$argon2id$v=19$m=77824,t=4,p=4$" + Salt + "$" + Hash)]
    [InlineData(true, "$argon2id" + Costs + "c29tZXNhbHQ$" + Hash)]
    [InlineData(false, "")]
    [InlineData(false, "$")]
    [InlineData(false, "not a hash")]
    [InlineData(false, "$argon2d" + Costs + Salt + "$" + Hash)]
    [InlineData(false, "$argon2" + Costs + Salt + "$" + Hash)]
    [InlineData(false, "$Argon2id" + Costs + Salt + "$" + Hash)]
    [InlineData(false, "$argon2id$m=4096,t=1,p=1$" + Salt + "$" + Hash)]
    [InlineData(false, "$argon2id$v=16$m=4096,t=1,p=1$" + Salt + "$" + Hash)]
    [InlineData(false, "$argon2id$v=19$m=4095,t=1,p=1$" + Salt + "$" + Hash)]
    [InlineData(false, "$argon2id$v=19$m=77825,t=1,p=1$" + Salt + "$" + Hash)]
    [InlineData(false, "$argon2id$v=19$m=4096,t=0,p=1$" + Salt + "$" + Hash)]
    [InlineData(false, "$argon2id$v=19$m=4096,t=5,p=1$" + Salt + "$" + Hash)]
    [InlineData(false, "$argon2id$v=19$m=4096,t=1,p=0$" + Salt + "$" + Hash)]
    [InlineData(false, "$argon2id$v=19$m=4096,t=1,p=5$" + Salt + "$" + Hash)]
    [InlineData(false, "$argon2id$v=19$m=+4096,t=1,p=1$" + Salt + "$" + Hash)]
    [InlineData(false, "$argon2id$v=19$m=-4096,t=1,p=1$" + Salt + "$" + Hash)]
    [InlineData(false, "$argon2id$v=19$m= 4096,t=1,p=1$" + Salt + "$" + Hash)]
    [InlineData(false, "$argon2id$v=19$m=4096 ,t=1,p=1$" + Salt + "$" + Hash)]
    [InlineData(false, "$argon2id$v=19$m=,t=1,p=1$" + Salt + "$" + Hash)]
    [InlineData(false, "$argon2id$v=19$t=1,m=4096,p=1$" + Salt + "$" + Hash)]
    [InlineData(false, "$argon2id$v=19$m=4096,p=1$" + Salt + "$" + Hash)]
    [InlineData(
        false,
        "$argon2id$v=19$m=4096,m=4096,t=1,p=1$" + Salt + "$" + Hash
    )]
    [InlineData(
        false,
        "$argon2id$v=19$m=4096,t=1,p=1,p=1$" + Salt + "$" + Hash
    )]
    [InlineData(
        false,
        "$argon2id$v=19$m=4096,t=1,p=1,keyid=AAAA$" + Salt + "$" + Hash
    )]
    // 2^32 + 4096, 2^64 + 4096: refused, not wrapped to 4096.
    [InlineData(
        false,
        "$argon2id$v=19$m=4294971392,t=1,p=1$" + Salt + "$" + Hash
    )]
    [InlineData(
        false,
        "$argon2id$v=19$m=18446744073709555712,t=1,p=1$" + Salt + "$" + Hash
    )]
    [InlineData(
        false,
        "$argon2id$v=19$m=4096,t=4294967297,p=1$" + Salt + "$" + Hash
    )]
    [InlineData(false, "$argon2id" + Costs)]
    [InlineData(false, "$argon2id" + Costs + Salt)]
    [InlineData(false, "$argon2id" + Costs + Salt + "$")]
    [InlineData(false, "$argon2id" + Costs + "$" + Hash)]
    [InlineData(false, "$argon2id" + Costs + "====$" + Hash)]
    // Seven bytes of salt, then a hash of 15 bytes.
    [InlineData(false, "$argon2id" + Costs + "AAAAAAAAAA$" + Hash)]
    [InlineData(false, "$argon2id" + Costs + Salt + "$AAAAAAAAAAAAAAAAAAAA")]
    // Stray bits in the last character, and one character too many.
    [InlineData(false, "$argon2id" + Costs + "MDEyMzQ1Njc4OWFiY2RlZh$" + Hash)]
    [InlineData(false, "$argon2id" + Costs + "AAAAAAAAAAAAA$" + Hash)]
    [InlineData(false, "$argon2id" + Costs + "MDEy=MzQ1Njc4OWFiY2RlZg$" + Hash)]
    [InlineData(false, "$argon2id" + Costs + "MDEyMzQ1Njc4OWFiY2Rl-_$" + Hash)]
    [InlineData(false, Valid + "\0")]
    [InlineData(false, Valid + "\0trailing")]
    [InlineData(false, Valid + " ")]
    [InlineData(false, Valid + "\n")]
    [InlineData(false, Valid + "$")]
    [InlineData(false, " " + Valid)]
    [InlineData(false, "\0" + Valid)]
    public void The_grammar_is_the_one_of_the_previous_decoder(
        bool supported,
        string value
    )
    {
        Assert.Equal(
            supported,
            new Argon2idPasswordHasher().IsSupportedHash(value)
        );
        Assert.Equal(supported, Argon2TestHashes.SupportedBefore(value));
        if (!supported)
        {
            AssertNotVerified(value);
        }
    }

    [Theory]
    // Associated data, which the old decoder read and Verify ignored.
    [InlineData("$argon2id$v=19$m=4096,t=1,p=1,data=YWQ$" + Salt + "$" + Hash)]
    // A character past U+00FF counted as base64 data.
    [InlineData("$argon2id" + Costs + "MDEyMzQ1Njc4OWFiY2Rl\u0141g$" + Hash)]
    public void Only_these_two_forms_stopped_being_supported(string value)
    {
        Assert.True(Argon2TestHashes.SupportedBefore(value));
        AssertNotVerified(value);
    }

    [Fact]
    public void Digits_of_other_scripts_are_not_numbers()
    {
        // ARABIC-INDIC and FULLWIDTH forms of 4096 and 1.
        AssertNotVerified(
            Valid.Replace(
                "4096",
                "\u0664\u0660\u0669\u0666",
                StringComparison.Ordinal
            )
        );
        AssertNotVerified(
            Valid.Replace("t=1", "t=\uFF11", StringComparison.Ordinal)
        );
    }

    [Fact]
    public void The_whole_string_has_at_most_512_characters()
    {
        string longest = "$argon2id$v=19$m=4096,t=1,p=1$";
        string tail = "$" + Hash;
        string salt = new('A', 512 - longest.Length - tail.Length);
        // A whole number of base64 groups; padding fills the rest.
        string whole = salt[..(salt.Length / 4 * 4)].PadRight(salt.Length, '=');
        Argon2idPasswordHasher hasher = new();

        Assert.True(hasher.IsSupportedHash(longest + whole + tail));
        Assert.False(hasher.IsSupportedHash(longest + whole + "=" + tail));
    }

#pragma warning disable CA5394 // A fixed seed, so a failure repeats.
    [Fact]
    public void Damaged_strings_are_judged_as_the_previous_decoder_judged_them()
    {
        const string Alphabet = "$=,.+/-_ \0\n0123456789mtpvAZaz";
        Random random = new(16);
        Argon2idPasswordHasher hasher = new();
        string[] seeds =
        [
            Valid,
            "$argon2i$v=19$m=77824,t=4,p=4$c29tZXNhbHQ=$" + Hash + "=",
        ];
        int supported = 0;
        for (int round = 0; round < 50_000; round++)
        {
            StringBuilder value = new(seeds[round % seeds.Length]);
            int edits = random.Next(1, 4);
            for (int edit = 0; edit < edits; edit++)
            {
                int at = random.Next(value.Length);
                char next = Alphabet[random.Next(Alphabet.Length)];
                switch (random.Next(3))
                {
                    case 0:
                        value[at] = next;
                        break;
                    case 1:
                        value.Insert(at, next);
                        break;
                    default:
                        value.Remove(at, 1);
                        break;
                }
            }
            string text = value.ToString();
            bool now = hasher.IsSupportedHash(text);
            supported += now ? 1 : 0;
            Assert.True(
                now == Argon2TestHashes.SupportedBefore(text),
                Convert.ToHexString(Encoding.UTF8.GetBytes(text))
            );
        }
        // Both answers occur, or the comparison proves nothing.
        Assert.InRange(supported, 1_000, 49_000);
    }
#pragma warning restore CA5394

    [Fact]
    public void Padding_and_leading_zeros_reach_the_library_in_canonical_form()
    {
        string made = Argon2TestHashes.Make("p", lanes: 2);
        string[] parts = made.Split('$');
        string written =
            $"$argon2id$v=0019$m=0004096,t=01,p=02${parts[4]}==${parts[5]}=";

        Argon2StoredHash stored = Argon2StoredHash.Parse(written)!;

        Assert.Equal(made + "\0", Encoding.ASCII.GetString(stored.Encode()));
        Assert.Equal(
            PasswordVerification.SuccessRehashNeeded,
            new Argon2idPasswordHasher().Verify("p", written)
        );
    }

    [Fact]
    public void A_hash_made_with_associated_data_is_not_supported()
    {
        // Isopoh leaves the parameter out of the string it writes.
        string stored = Argon2TestHashes
            .Make("p", associatedData: "ad"u8.ToArray())
            .Replace(",p=1$", ",p=1,data=YWQ$", StringComparison.Ordinal);

        // Accepted before, and then wrong for every password.
        Assert.True(Argon2TestHashes.SupportedBefore(stored));
        Assert.False(Argon2.Verify(stored, "p"));
        AssertNotVerified(stored);
    }

    // Refused before any native call.
    private static void AssertNotVerified(string value)
    {
        ScriptedArgon2 native = new();
        Argon2idPasswordHasher hasher = new(new Argon2Engine(native));

        Assert.False(hasher.IsSupportedHash(value));
        Assert.Equal(PasswordVerification.Failed, hasher.Verify("p", value));
        Assert.Equal(0, native.Calls);
    }
}
