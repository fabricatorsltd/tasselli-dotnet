using Tasselli.Infrastructure.Security;

namespace Tasselli.Tests;

// libsodium with the chosen calls replaced.
internal sealed class ScriptedArgon2 : IArgon2Native
{
    public const int OutOfMemory = 12;
    public const int WrongPassword = 22;

    private readonly SodiumArgon2 _sodium = new();
    private int _calls;

    public int Calls => Volatile.Read(ref _calls);

    public int Initializations { get; private set; }

    /// <summary>Throws from the first call, as a library that does not load.</summary>
    public Exception? LoadFailure { get; set; }

    /// <summary>The errno of the nth call, 1 for the first; null runs libsodium.</summary>
    public Func<int, int?> Fault { get; set; } = _ => null;

    public Func<string?, string?> Reported { get; set; } = version => version;

    /// <summary>Makes Verify answer that every password is right.</summary>
    public bool AcceptsAll { get; set; }

    public int Initialize(out int error)
    {
        Initializations++;
        return Failing(out error) ? -1 : _sodium.Initialize(out error);
    }

    public string? Version() => Reported(_sodium.Version());

    public int Encode(
        Span<byte> encoded,
        ReadOnlySpan<byte> password,
        int time,
        int memory,
        out int error
    ) =>
        Failing(out error)
            ? -1
            : _sodium.Encode(encoded, password, time, memory, out error);

    public int Derive(
        Span<byte> hash,
        ReadOnlySpan<byte> password,
        ReadOnlySpan<byte> salt,
        bool argon2id,
        int time,
        int memory,
        out int error
    )
    {
        if (Failing(out error))
        {
            // As libsodium, which leaves random bytes in the output.
            System.Security.Cryptography.RandomNumberGenerator.Fill(hash);
            return -1;
        }
        return _sodium.Derive(
            hash,
            password,
            salt,
            argon2id,
            time,
            memory,
            out error
        );
    }

    public int Verify(
        ReadOnlySpan<byte> encoded,
        ReadOnlySpan<byte> password,
        ulong passwordLength,
        out int error
    ) =>
        Failing(out error) ? -1
        : AcceptsAll ? 0
        : _sodium.Verify(encoded, password, passwordLength, out error);

    private bool Failing(out int error)
    {
        int call = Interlocked.Increment(ref _calls);
        if (LoadFailure is not null)
        {
            throw LoadFailure;
        }
        error = Fault(call) ?? 0;
        return Fault(call) is not null;
    }
}
