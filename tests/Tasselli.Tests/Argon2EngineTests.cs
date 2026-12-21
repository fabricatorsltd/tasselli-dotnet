using System.Text;
using Tasselli.Application.Security;
using Tasselli.Infrastructure.Security;
using Xunit;

namespace Tasselli.Tests;

[Trait("Category", "Libsodium")]
public sealed class Argon2EngineTests
{
    // sodium_init, two calls of crypto_pwhash and three of
    // crypto_pwhash_str_verify for each of the two strings.
    private const int CheckCalls = 9;

    // One value per route: p=1 with a 16-byte salt, and an 8-byte salt.
    public static TheoryData<int> SaltLengths => [16, 8];

    [Fact]
    public void The_checks_run_once_and_not_before_the_first_use()
    {
        ScriptedArgon2 native = new();
        Argon2idPasswordHasher hasher = new(new Argon2Engine(native));
        string stored = Argon2TestHashes.Make("p");
        Assert.True(hasher.IsSupportedHash(stored));
        Assert.Equal(0, native.Calls);

        Parallel.For(0, 16, _ =>
            Assert.Equal(
                PasswordVerification.Failed,
                hasher.Verify("wrong", stored)
            )
        );

        Assert.Equal(1, native.Initializations);
        Assert.Equal(CheckCalls + 16, native.Calls);
    }

    [Fact]
    public void The_pinned_library_is_the_oldest_accepted_one()
    {
        // Raising the pin without the constant fails here.
        SodiumArgon2 native = new();
        native.Initialize(out _);

        Assert.Equal(SodiumArgon2.MinimumVersion.ToString(), native.Version());
    }

    [Theory]
    [InlineData(typeof(DllNotFoundException))]
    [InlineData(typeof(EntryPointNotFoundException))]
    [InlineData(typeof(BadImageFormatException))]
    public void A_library_that_does_not_load_stays_failed(Type type)
    {
        var cause = (Exception)Activator.CreateInstance(type)!;
        ScriptedArgon2 native = new() { LoadFailure = cause };
        Argon2idPasswordHasher hasher = new(new Argon2Engine(native));

        for (int use = 0; use < 2; use++)
        {
            InvalidOperationException error =
                Assert.Throws<InvalidOperationException>(() =>
                    hasher.Hash("p")
                );
            Assert.StartsWith(
                "Argon2idPasswordHasher could not load the native library libsodium on ",
                error.Message,
                StringComparison.Ordinal
            );
            Assert.Contains(
                "register your own IPasswordHasher instead of Argon2idPasswordHasher.",
                error.Message,
                StringComparison.Ordinal
            );
            Assert.Same(cause, error.InnerException);
            native.LoadFailure = null;
        }
        Assert.Equal(1, native.Calls);
    }

    [Theory]
    [InlineData("1.0.21")]
    [InlineData("1.0")]
    [InlineData("0.7.1")]
    [InlineData("unknown")]
    [InlineData("")]
    [InlineData(null)]
    public void A_library_that_is_too_old_stays_failed(string? version)
    {
        ScriptedArgon2 native = new() { Reported = _ => version };
        Argon2idPasswordHasher hasher = new(new Argon2Engine(native));

        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() => hasher.Hash("p"));

        Assert.Contains(
            "needs libsodium 1.0.22 or later",
            error.Message,
            StringComparison.Ordinal
        );
        native.Reported = found => found;
        Assert.Throws<InvalidOperationException>(() => hasher.Hash("p"));
        Assert.Equal(1, native.Initializations);
    }

    [Theory]
    [InlineData("1.0.22")]
    [InlineData("1.0.22.1")]
    [InlineData("1.0.23-stable")]
    [InlineData("1.1.0")]
    public void A_newer_library_is_accepted(string version)
    {
        ScriptedArgon2 native = new() { Reported = _ => version };
        Argon2idPasswordHasher hasher = new(new Argon2Engine(native));

        Assert.StartsWith(
            "$argon2id$",
            hasher.Hash("p"),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void A_library_that_accepts_a_wrong_password_stays_failed()
    {
        ScriptedArgon2 native = new() { AcceptsAll = true };
        Argon2idPasswordHasher hasher = new(new Argon2Engine(native));

        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() => hasher.Hash("p"));

        Assert.Contains(
            "gave a wrong answer",
            error.Message,
            StringComparison.Ordinal
        );
        native.AcceptsAll = false;
        Assert.Throws<InvalidOperationException>(() => hasher.Hash("p"));
        Assert.Equal(1, native.Initializations);
    }

    [Fact]
    public void A_library_that_refuses_the_right_password_stays_failed()
    {
        // The fourth call verifies the first string with its password.
        ScriptedArgon2 native = new()
        {
            Fault = call => call == 4 ? ScriptedArgon2.WrongPassword : null,
        };
        Argon2idPasswordHasher hasher = new(new Argon2Engine(native));

        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() => hasher.Hash("p"));

        Assert.Contains(
            "gave a wrong answer",
            error.Message,
            StringComparison.Ordinal
        );
        Assert.Throws<InvalidOperationException>(() => hasher.Hash("p"));
        Assert.Equal(4, native.Calls);
    }

    [Fact]
    public void A_fault_in_any_check_throws_and_the_next_use_checks_again()
    {
        for (int failing = 1; failing <= CheckCalls; failing++)
        {
            foreach (int errno in new[] { ScriptedArgon2.OutOfMemory, 11, 0 })
            {
                int at = failing;
                ScriptedArgon2 native = new()
                {
                    Fault = call => call == at ? errno : null,
                };
                Argon2idPasswordHasher hasher = new(new Argon2Engine(native));

                AssertFault(errno, () => hasher.Hash("p"));

                Assert.StartsWith(
                    "$argon2id$",
                    hasher.Hash("p"),
                    StringComparison.Ordinal
                );
                Assert.Equal(2, native.Initializations);
            }
        }
    }

    [Theory]
    [InlineData(6)]
    [InlineData(9)]
    public void An_errno_that_cannot_be_told_from_a_wrong_password_stops_the_start(
        int lengthCheck
    )
    {
        // The length of 2^32 must give EFBIG, never EINVAL.
        ScriptedArgon2 native = new()
        {
            Fault = call =>
                call == lengthCheck ? ScriptedArgon2.WrongPassword : null,
        };

        AssertFault(ScriptedArgon2.WrongPassword, () =>
            new Argon2idPasswordHasher(new Argon2Engine(native)).Hash("p")
        );
    }

    [Theory]
    [MemberData(nameof(SaltLengths))]
    public void A_fault_is_never_a_wrong_password(int saltLength)
    {
        string stored = Argon2TestHashes.Make("p", saltLength: saltLength);
        foreach (int errno in new[] { ScriptedArgon2.OutOfMemory, 11, 0, -1 })
        {
            ScriptedArgon2 native = new()
            {
                Fault = call => call > CheckCalls ? errno : null,
            };
            Argon2idPasswordHasher hasher = new(new Argon2Engine(native));

            foreach (string password in new[] { "p", "wrong" })
            {
                AssertFault(errno, () => hasher.Verify(password, stored));
            }
            AssertFault(errno, () => hasher.Hash("p"));
        }
    }

    [Fact]
    public void Invalid_argument_is_a_fault_on_the_route_that_cannot_be_ambiguous()
    {
        string stored = Argon2TestHashes.Make("p");
        ScriptedArgon2 native = new()
        {
            Fault = call =>
                call > CheckCalls ? ScriptedArgon2.WrongPassword : null,
        };
        Argon2idPasswordHasher hasher = new(new Argon2Engine(native));

        AssertFault(ScriptedArgon2.WrongPassword, () =>
            hasher.Verify("p", stored)
        );
        AssertFault(ScriptedArgon2.WrongPassword, () => hasher.Hash("p"));
    }

    [Theory]
    [MemberData(nameof(SaltLengths))]
    public void The_password_and_the_computed_hash_are_cleared(int saltLength)
    {
        const string Password = "p\u00e4ss\0word";
        string stored = Argon2TestHashes.Make(Password, saltLength: saltLength);
        ScriptedArgon2 native = new();
        List<(byte[] Password, byte[] Hash)> seen = [];
        Argon2idPasswordHasher hasher = new(
            new Argon2Engine(native)
            {
                Cleared = (password, hash) => seen.Add((password, hash)),
            }
        );

        hasher.Verify(Password, stored);
        hasher.Verify("p\u00e4ss\0wore", stored);
        hasher.Hash(Password);
        native.Fault = _ => ScriptedArgon2.OutOfMemory;
        Assert.Throws<OutOfMemoryException>(() =>
            hasher.Verify(Password, stored)
        );
        Assert.Throws<OutOfMemoryException>(() => hasher.Hash(Password));

        Assert.Equal(5, seen.Count);
        Assert.All(seen, buffers =>
        {
            Assert.Equal(
                Encoding.UTF8.GetByteCount(Password),
                buffers.Password.Length
            );
            Assert.All(buffers.Password, value => Assert.Equal(0, value));
            Assert.All(buffers.Hash, value => Assert.Equal(0, value));
        });
        // The second route compares inside libsodium.
        Assert.Equal(saltLength == 16 ? 32 : 0, seen[0].Hash.Length);
    }

    private static void AssertFault(int errno, Action use)
    {
        Exception? error = Record.Exception(use);

        if (errno == ScriptedArgon2.OutOfMemory)
        {
            Assert.IsType<OutOfMemoryException>(error);
        }
        else
        {
            Assert.IsType<InvalidOperationException>(error);
            Assert.Contains(
                $"errno {errno}",
                error.Message,
                StringComparison.Ordinal
            );
        }
        Assert.DoesNotContain(
            "$argon2",
            error.ToString(),
            StringComparison.Ordinal
        );
    }
}
