using System.Collections.Concurrent;
using System.Text;
using Isopoh.Cryptography.Argon2;
using Isopoh.Cryptography.SecureArray;
using Tasselli.Application.Security;
using Tasselli.Infrastructure.Security;
using Xunit;

namespace Tasselli.Tests;

[Trait("Category", "Libsodium")]
public sealed class Argon2idPasswordHasherTests
{
    private static readonly string[] Passwords =
    [
        "pw",
        "",
        "a\0b",
        "p\u00e4ssw\u00f6rd \u65e5\u672c \U0001F511",
        new('x', 1024),
        "\ud800 unpaired \udc00",
    ];

    private static readonly int[] Memories = [4096, 4097, 5000];
    private static readonly int[] SaltLengths = [8, 9, 16, 17, 48];
    private static readonly int[] HashLengths = [16, 20, 32, 64];

    // The vectors of RFC 9106 need a secret and associated data, which
    // libsodium does not take. They prove the second opinion of this suite.
    [Theory]
    [InlineData(
        Argon2Type.HybridAddressing,
        "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
    )]
    [InlineData(
        Argon2Type.DataIndependentAddressing,
        "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8"
    )]
    public void Isopoh_passes_the_vectors_of_rfc_9106(
        Argon2Type type,
        string tag
    )
    {
        using Argon2 argon2 = new(
            new Argon2Config
            {
                Type = type,
                Version = Argon2Version.Nineteen,
                MemoryCost = 32,
                TimeCost = 3,
                Lanes = 4,
                Threads = 1,
                HashLength = 32,
                Password = [.. Enumerable.Repeat((byte)1, 32)],
                Salt = [.. Enumerable.Repeat((byte)2, 16)],
                Secret = [.. Enumerable.Repeat((byte)3, 8)],
                AssociatedData = [.. Enumerable.Repeat((byte)4, 12)],
            }
        );
        using SecureArray<byte> hash = argon2.Hash();

        Assert.Equal(tag, Convert.ToHexStringLower(hash.Buffer));
    }

    // test.c of the Argon2 reference code, version 19, inside the ceilings.
    [Theory]
    [InlineData(
        "password",
        "$argon2i$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$wWKIMhR9lyDFvRz9YTZweHKfbftvj+qf+YFY4NeBbtA"
    )]
    [InlineData(
        "password",
        "$argon2i$v=19$m=65536,t=1,p=1$c29tZXNhbHQ$0WgHXE2YXhPr6uVgz4uUw7XYoWxRkWtvSsLaOsEbvs8"
    )]
    [InlineData(
        "password",
        "$argon2i$v=19$m=65536,t=4,p=1$c29tZXNhbHQ$qqlT1YrzcGzj3xrv1KZKhOMdf1QXUjHxKFJZ+IF0zls"
    )]
    [InlineData(
        "differentpassword",
        "$argon2i$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$FK6NoBr+qHAMI1jc73xTWNkCEoK9iGY6RWL1n7dNIu4"
    )]
    [InlineData(
        "password",
        "$argon2i$v=19$m=65536,t=2,p=1$ZGlmZnNhbHQ$sDV8zPvvkfOGCw26RHsjSMvv7K2vmQq/6cxAcmxSEnE"
    )]
    [InlineData(
        "password",
        "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"
    )]
    [InlineData(
        "password",
        "$argon2id$v=19$m=65536,t=1,p=1$c29tZXNhbHQ$9qWtwbpyPd3vm1rB1GThgPzZ3/ydHL92zKL+15XZypg"
    )]
    [InlineData(
        "password",
        "$argon2id$v=19$m=65536,t=4,p=1$c29tZXNhbHQ$kCXUjmjvc5XMqQedpMTsOv+zyJEf5PhtGiUghW9jFyw"
    )]
    [InlineData(
        "differentpassword",
        "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$C4TWUs9rDEvq7w3+J4umqA32aWKB1+DSiRuBfYxFj94"
    )]
    [InlineData(
        "password",
        "$argon2id$v=19$m=65536,t=2,p=1$ZGlmZnNhbHQ$vfMrBczELrFdWP0ZsfhWsRPaHppYdP3MVEMIVlqoFBw"
    )]
    public void The_reference_vectors_verify(string password, string stored)
    {
        Argon2idPasswordHasher hasher = new();

        Assert.Equal(
            PasswordVerification.SuccessRehashNeeded,
            hasher.Verify(password, stored)
        );
        Assert.Equal(
            PasswordVerification.Failed,
            hasher.Verify(password + "x", stored)
        );
    }

    // m=256 is below the minimum of the hasher, so these run on the binding.
    [Theory]
    [InlineData(
        "$argon2i$v=19$m=256,t=2,p=1$c29tZXNhbHQ$iekCn0Y3spW+sCcFanM2xBT63UP2sghkUoHLIUpWRS8"
    )]
    [InlineData(
        "$argon2i$v=19$m=256,t=2,p=2$c29tZXNhbHQ$T/XOJ2mh1/TIpJHfCdQan76Q5esCFVoT5MAeIM1Oq2E"
    )]
    [InlineData(
        "$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4"
    )]
    [InlineData(
        "$argon2id$v=19$m=256,t=2,p=2$c29tZXNhbHQ$bQk8UB/VmZZF4Oo79iDXuL5/0ttZwg2f/5U52iv1cDc"
    )]
    // The constant of the start check of the first route.
    [InlineData(
        "$argon2id$v=19$m=256,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$r2gwPzMGGO/jjIaR3kBmr/WfjgdcSGCcDfXyV0GeCAk"
    )]
    public void The_small_reference_vectors_verify_on_the_binding(string stored)
    {
        SodiumArgon2 native = new();
        native.Initialize(out _);
        byte[] encoded = Encoding.ASCII.GetBytes(stored + "\0");

        Assert.True(Argon2.Verify(stored, "password"));
        Assert.Equal(0, native.Verify(encoded, "password"u8, 8, out _));
        Assert.Equal(
            -1,
            native.Verify(encoded, "passwore"u8, 8, out int wrong)
        );
        Assert.Equal(22, wrong);
        Assert.Equal(
            -1,
            native.Verify(encoded, "password"u8, 1UL << 32, out int tooLong)
        );
        Assert.Equal(27, tooLong);
    }

    [Theory]
    [InlineData(Argon2Type.HybridAddressing)]
    [InlineData(Argon2Type.DataIndependentAddressing)]
    public void Every_supported_shape_of_isopoh_verifies(Argon2Type type)
    {
        (
            (int Lanes, int Time, int Salt, int Length) Shape,
            int Index
        )[] shapes =
        [
            .. (
                from lanes in Enumerable.Range(1, 4)
                from time in Enumerable.Range(1, 4)
                from salt in SaltLengths
                from length in HashLengths
                select (Lanes: lanes, Time: time, Salt: salt, Length: length)
            ).Select((shape, index) => (Shape: shape, Index: index)),
        ];
        Argon2idPasswordHasher hasher = new();
        SodiumArgon2 native = new();
        native.Initialize(out _);
        ConcurrentQueue<string> wrong = new();
        int direct = 0;

        Parallel.ForEach(
            shapes,
            new ParallelOptions { MaxDegreeOfParallelism = 4 },
            item =>
            {
                ((int lanes, int time, int salt, int length), int index) = item;
                string password = Passwords[index % Passwords.Length];
                string stored = Argon2TestHashes.Make(
                    password,
                    type,
                    Memories[index % Memories.Length],
                    time,
                    lanes,
                    salt,
                    length
                );
                Argon2StoredHash parsed = Argon2StoredHash.Parse(stored)!;
                bool right =
                    hasher.IsSupportedHash(stored)
                    && hasher.Verify(password, stored)
                        == PasswordVerification.SuccessRehashNeeded
                    && hasher.Verify(password + "x", stored)
                        == PasswordVerification.Failed;
                if (parsed.IsDirect)
                {
                    // Where both routes apply they agree.
                    Interlocked.Increment(ref direct);
                    byte[] bytes = Encoding.UTF8.GetBytes(password);
                    byte[] other = [.. bytes, (byte)'x'];
                    right &=
                        native.Verify(
                            parsed.Encode(),
                            bytes,
                            (ulong)bytes.Length,
                            out _
                        ) == 0
                        && native.Verify(
                            parsed.Encode(),
                            other,
                            (ulong)other.Length,
                            out int errno
                        ) == -1
                        && errno == 22;
                }
                if (!right)
                {
                    wrong.Enqueue(stored);
                }
            }
        );

        Assert.Equal(320, shapes.Length);
        Assert.Equal(type == Argon2Type.HybridAddressing ? 16 : 8, direct);
        Assert.Empty(wrong);
    }

    [Theory]
    [InlineData(77824, 4, 4, 16)]
    [InlineData(77824, 4, 1, 16)]
    [InlineData(77824, 1, 1, 16)]
    [InlineData(4097, 1, 3, 16)]
    [InlineData(4097, 1, 1, 16)]
    // 512 characters, the longest accepted string.
    [InlineData(4096, 1, 1, 296)]
    public void Shapes_at_the_ceilings_verify(
        int memory,
        int time,
        int lanes,
        int saltLength
    )
    {
        string stored = Argon2TestHashes.Make(
            "p",
            memory: memory,
            time: time,
            lanes: lanes,
            saltLength: saltLength,
            hashLength: 64
        );
        Argon2idPasswordHasher hasher = new();

        if (saltLength > 16)
        {
            Assert.InRange(stored.Length, 509, 512);
        }
        Assert.NotEqual(
            PasswordVerification.Failed,
            hasher.Verify("p", stored)
        );
        Assert.Equal(PasswordVerification.Failed, hasher.Verify("q", stored));
    }

    [Fact]
    public void New_hashes_verify_with_the_previous_hasher()
    {
        Argon2idPasswordHasher hasher = new();
        foreach (string password in Passwords)
        {
            string stored = hasher.Hash(password);

            Assert.StartsWith(
                "$argon2id$v=19$m=19456,t=2,p=1$",
                stored,
                StringComparison.Ordinal
            );
            Argon2StoredHash parsed = Argon2StoredHash.Parse(stored)!;
            Assert.Equal(16, parsed.Salt.Length);
            Assert.Equal(32, parsed.Hash.Length);
            // The canonical form is what the library wrote.
            Assert.Equal(
                stored + "\0",
                Encoding.ASCII.GetString(parsed.Encode())
            );
            Assert.True(Argon2TestHashes.SupportedBefore(stored));
            Assert.True(Argon2.Verify(stored, password));
            Assert.False(Argon2.Verify(stored, password + "x"));
            Assert.Equal(
                PasswordVerification.Success,
                hasher.Verify(password, stored)
            );
        }
    }

    [Fact]
    public void A_nul_does_not_end_the_password()
    {
        Argon2idPasswordHasher hasher = new();
        // One per route.
        foreach (int salt in new[] { 16, 8 })
        {
            string stored = Argon2TestHashes.Make("a\0b", saltLength: salt);

            foreach (string other in new[] { "a", "a\0", "a\0c", "a\0b\0" })
            {
                Assert.Equal(
                    PasswordVerification.Failed,
                    hasher.Verify(other, stored)
                );
            }
        }
    }

    [Theory]
    [InlineData(PasswordVerification.Success, true, 19456, 2, 16, 32)]
    [InlineData(PasswordVerification.Success, true, 19457, 3, 17, 33)]
    [InlineData(
        PasswordVerification.SuccessRehashNeeded,
        false,
        19456,
        3,
        16,
        32
    )]
    [InlineData(
        PasswordVerification.SuccessRehashNeeded,
        true,
        19455,
        2,
        16,
        32
    )]
    [InlineData(
        PasswordVerification.SuccessRehashNeeded,
        true,
        19456,
        1,
        16,
        32
    )]
    [InlineData(
        PasswordVerification.SuccessRehashNeeded,
        true,
        19456,
        2,
        15,
        32
    )]
    [InlineData(
        PasswordVerification.SuccessRehashNeeded,
        true,
        19456,
        2,
        16,
        31
    )]
    public void Only_a_weaker_value_or_another_type_asks_for_a_rehash(
        PasswordVerification expected,
        bool argon2id,
        int memory,
        int time,
        int saltLength,
        int hashLength
    )
    {
        string stored = Argon2TestHashes.Make(
            "p",
            argon2id
                ? Argon2Type.HybridAddressing
                : Argon2Type.DataIndependentAddressing,
            memory,
            time,
            saltLength: saltLength,
            hashLength: hashLength
        );

        Assert.Equal(
            expected,
            new Argon2idPasswordHasher().Verify("p", stored)
        );
    }

    [Theory]
    [InlineData(1024, 1, Argon2Type.HybridAddressing)]
    [InlineData(80000, 1, Argon2Type.HybridAddressing)]
    [InlineData(4096, 5, Argon2Type.HybridAddressing)]
    [InlineData(4096, 1, Argon2Type.DataDependentAddressing)]
    public void The_right_password_fails_for_a_shape_outside_the_ceilings(
        int memory,
        int time,
        Argon2Type type
    )
    {
        string stored = Argon2TestHashes.Make("p", type, memory, time);

        Assert.True(Argon2.Verify(stored, "p"));
        Assert.Equal(
            PasswordVerification.Failed,
            new Argon2idPasswordHasher().Verify("p", stored)
        );
    }
}
