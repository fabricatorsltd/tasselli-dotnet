using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Tasselli.Infrastructure.Security;

/// <summary>The binding to libsodium (RFC 0016). Loaded by the first call.</summary>
internal sealed unsafe partial class SodiumArgon2 : IArgon2Native
{
    public const int EncodedLength = 128;
    public const int DirectSaltLength = 16;

    private const string Library = "libsodium";
    private const string WindowsRuntime = "ucrtbase.dll";
    private const int Argon2i = 1;
    private const int Argon2id = 2;

    /// <summary>
    /// What the library of the package that Directory.Packages.props pins
    /// reports: three numbers, also when the package version has four.
    /// </summary>
    public static readonly Version MinimumVersion = new(1, 0, 23);

    public int Initialize(out int error)
    {
        ClearError();
        int result = sodium_init();
        error = LastError();
        return result;
    }

    public string? Version() =>
        Marshal.PtrToStringUTF8((nint)sodium_version_string());

    public int Encode(
        Span<byte> encoded,
        ReadOnlySpan<byte> password,
        int time,
        int memory,
        out int error
    )
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(
            encoded.Length,
            EncodedLength
        );
        fixed (byte* output = encoded)
        fixed (byte* input = &MemoryMarshal.GetReference(password))
        {
            ClearError();
            int result = crypto_pwhash_str_alg(
                output,
                input,
                (ulong)password.Length,
                (ulong)time,
                (nuint)memory * 1024,
                Argon2id
            );
            error = LastError();
            return result;
        }
    }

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
        ArgumentOutOfRangeException.ThrowIfNotEqual(
            salt.Length,
            DirectSaltLength
        );
        fixed (byte* output = hash)
        fixed (byte* input = &MemoryMarshal.GetReference(password))
        fixed (byte* saltInput = salt)
        {
            ClearError();
            int result = crypto_pwhash(
                output,
                (ulong)hash.Length,
                input,
                (ulong)password.Length,
                saltInput,
                (ulong)time,
                (nuint)memory * 1024,
                argon2id ? Argon2id : Argon2i
            );
            error = LastError();
            return result;
        }
    }

    public int Verify(
        ReadOnlySpan<byte> encoded,
        ReadOnlySpan<byte> password,
        ulong passwordLength,
        out int error
    )
    {
        // C reads up to the NUL.
        ArgumentOutOfRangeException.ThrowIfNotEqual(encoded[^1], (byte)0);
        fixed (byte* stored = encoded)
        fixed (byte* input = &MemoryMarshal.GetReference(password))
        {
            ClearError();
            int result = crypto_pwhash_str_verify(
                stored,
                input,
                passwordLength
            );
            error = LastError();
            return result;
        }
    }

    // On Linux and macOS SetLastError clears errno before the call and stores it
    // after it. On Windows that is GetLastError, another value, so errno comes
    // from the C runtime libsodium shares. Read before any other .NET code runs:
    // formatting a number is enough to overwrite it.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ClearError()
    {
        if (OperatingSystem.IsWindows())
        {
            _ = _set_errno(0);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int LastError()
    {
        if (!OperatingSystem.IsWindows())
        {
            return Marshal.GetLastPInvokeError();
        }
        int error;
        return _get_errno(&error) == 0 ? error : -1;
    }

    // Cdecl, or win-x86 would call them as stdcall. AssemblyDirectory alone
    // keeps the system folders out of the search; CA5393 warns about planted
    // files, and who can write there can already replace our assemblies.
#pragma warning disable CA5393
    [LibraryImport(Library, SetLastError = true)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]
    private static partial int sodium_init();

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]
    private static partial byte* sodium_version_string();

    [LibraryImport(Library, SetLastError = true)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]
    private static partial int crypto_pwhash_str_alg(
        byte* encoded,
        byte* password,
        ulong passwordLength,
        ulong operations,
        nuint memory,
        int algorithm
    );

    [LibraryImport(Library, SetLastError = true)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]
    private static partial int crypto_pwhash(
        byte* hash,
        ulong hashLength,
        byte* password,
        ulong passwordLength,
        byte* salt,
        ulong operations,
        nuint memory,
        int algorithm
    );

    [LibraryImport(Library, SetLastError = true)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]
    private static partial int crypto_pwhash_str_verify(
        byte* encoded,
        byte* password,
        ulong passwordLength
    );
#pragma warning restore CA5393

    [LibraryImport(WindowsRuntime)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int _set_errno(int value);

    [LibraryImport(WindowsRuntime)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int _get_errno(int* value);
}
