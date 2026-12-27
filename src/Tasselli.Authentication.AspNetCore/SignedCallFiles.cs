using System.Buffers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;

namespace Tasselli.Authentication.AspNetCore;

// Why a file cannot be used. It never has the content.
internal sealed record SignedCallFileFault(string Reason, int Line = 0);

internal enum SignedCallFileState
{
    // The content in use, or a new one that is now in use.
    Unchanged,
    Replaced,

    // Two reads did not agree: the next minute looks again.
    Undecided,

    // Fault says why. What was in use stays in use.
    Faulted,
}

// A file that is read at start and again while the service runs. One thread
// reads; the values of the kinds below can be read from any thread.
internal abstract class SignedCallFile(string path, int maximumBytes)
{
    private const UnixFileMode WritableByOthers =
        UnixFileMode.GroupWrite | UnixFileMode.OtherWrite;

    // The SHA-256 of the content in use and of the first read of a change;
    // the second is null when that read had a fault.
    private byte[]? _inUse;
    private byte[]? _first;

    public string Path => path;

    // The last fault, with the path; null when the last read was good.
    public string? Fault { get; private set; }

    // Mode bits of the last read; never set on Windows.
    public bool ReadableByOthers { get; private set; }

    // A signal is raised for a key file only.
    public virtual bool HoldsKeys => true;

    // A private key that others can read is worth a warning.
    public virtual bool IsSecret => false;

    // What the log says about the content in use: ids, never a key.
    public abstract string Describe();

    // The one read at start.
    public void Load()
    {
        if (Read(static _ => true, out _) is { } fault)
        {
            throw new InvalidOperationException(Message(fault));
        }
    }

    // True when the file is not what is in use, or has a fault: Confirm then
    // decides, after a while.
    public bool HasChanged()
    {
        SignedCallFileFault? fault = Read(
            static _ => false,
            out byte[]? digest
        );
        _first = digest;
        if (fault is null && IsInUse(digest))
        {
            Fault = null;
            return false;
        }
        return true;
    }

    // Reads again, and takes a content only when it is the one that HasChanged
    // saw.
    public SignedCallFileState Confirm()
    {
        byte[]? before = _inUse;
        SignedCallFileFault? fault = Read(
            found => Same(found, _first) && !IsInUse(found),
            out byte[]? digest
        );
        if (fault is null && IsInUse(digest))
        {
            Fault = null;
            return Same(before, digest)
                ? SignedCallFileState.Unchanged
                : SignedCallFileState.Replaced;
        }
        if (fault is null || !Same(_first, digest))
        {
            return SignedCallFileState.Undecided;
        }
        Fault = Message(fault);
        return SignedCallFileState.Faulted;
    }

    // Takes the content as a whole or returns a fault and changes nothing.
    protected abstract SignedCallFileFault? Use(ReadOnlySpan<byte> content);

    private static bool Same(byte[]? left, byte[]? right) =>
        left.AsSpan().SequenceEqual(right);

    private bool IsInUse(byte[]? digest) =>
        digest is not null && Same(digest, _inUse);

    private string Message(SignedCallFileFault fault) =>
        fault.Line == 0
            ? $"The file '{Path}' has a fault: {fault.Reason}."
            : $"The file '{Path}' has a fault at line {fault.Line}: {fault.Reason}.";

    // take says whether a content with this SHA-256 comes into use. digest is
    // null when the content could not be read at all.
    private SignedCallFileFault? Read(
        Func<byte[], bool> take,
        out byte[]? digest
    )
    {
        digest = null;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(maximumBytes + 1);
        try
        {
            SignedCallFileFault? fault = ReadContent(
                buffer.AsSpan(0, maximumBytes + 1),
                out int length
            );
            if (fault is not null)
            {
                return fault;
            }
            ReadOnlySpan<byte> content = buffer.AsSpan(0, length);
            digest = SHA256.HashData(content);
            if (!take(digest))
            {
                return null;
            }
            fault = Use(content);
            if (fault is null)
            {
                _inUse = digest;
            }
            return fault;
        }
#pragma warning disable CA1031 // Whatever goes wrong with a file is a fault of it: it must not end the service that reads it again.
        catch (Exception error)
#pragma warning restore CA1031
        {
            return new(
                error is FileNotFoundException or DirectoryNotFoundException
                    ? "it is missing"
                    : $"it cannot be read ({error.GetType().Name})"
            );
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    private SignedCallFileFault? ReadContent(Span<byte> buffer, out int length)
    {
        length = 0;
        // Shared, so that whoever replaces the file is not in the way.
        using SafeFileHandle handle = File.OpenHandle(
            Path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete
        );
        // The mode of the open file: the path may name another one by now.
        if (!OperatingSystem.IsWindows())
        {
            UnixFileMode mode = File.GetUnixFileMode(handle);
            ReadableByOthers = (mode & UnixFileMode.OtherRead) != 0;
            if ((mode & WritableByOthers) != 0)
            {
                return new("its group or others can write to it");
            }
        }
        while (length < buffer.Length)
        {
            int read = RandomAccess.Read(handle, buffer[length..], length);
            if (read == 0)
            {
                break;
            }
            length += read;
        }
        return length == 0 ? new("it is empty")
            : length == buffer.Length
                ? new($"it has more than {maximumBytes} bytes")
            : null;
    }
}

// The private key of a caller.
internal sealed class SignedCallPrivateKeyFile(string caller, string path)
    : SignedCallFile(path, MaximumBytes)
{
    // Of a file with keys of either kind.
    internal const int MaximumBytes = 4096;

    private volatile SignedCallSigningKey? _key;

    // The key in use. Read it once for each call.
    public SignedCallSigningKey Key =>
        _key
        ?? throw new InvalidOperationException(
            "The private key for signed calls was not read yet."
        );

    public override bool IsSecret => true;

    public override string Describe() => Key.KeyId;

    protected override SignedCallFileFault? Use(ReadOnlySpan<byte> content)
    {
        SignedCallFileFault? fault = SignedCallPem.ReadPrivateKey(
            content,
            caller,
            out SignedCallSigningKey? key
        );
        if (fault is null)
        {
            _key = key;
        }
        return fault;
    }
}

// The public keys of one caller; empty when the file says none.
internal sealed class SignedCallPublicKeyFile(
    string caller,
    string path,
    SignedCallPublicKeys all
) : SignedCallFile(path, SignedCallPrivateKeyFile.MaximumBytes)
{
    private volatile SignedCallPublicKey[] _keys = [];

    public string Caller => caller;

    public SignedCallPublicKey[] Keys => _keys;

    public override string Describe() =>
        _keys.Length == 0
            ? caller + ": none"
            : string.Join(", ", _keys.Select(key => key.KeyId));

    protected override SignedCallFileFault? Use(ReadOnlySpan<byte> content)
    {
        SignedCallFileFault? fault = SignedCallPem.ReadPublicKeys(
            content,
            caller,
            thumbprint => all.IsUsedByAnother(this, thumbprint),
            out SignedCallPublicKey[] keys
        );
        if (fault is null)
        {
            _keys = keys;
        }
        return fault;
    }
}

// The public keys of all callers of a receiver.
internal sealed class SignedCallPublicKeys
{
    private readonly SignedCallPublicKeyFile[] _files;

    public IReadOnlyList<SignedCallFile> Files => _files;

    // The names of the callers, each with the path of its file.
    public SignedCallPublicKeys(
        IEnumerable<KeyValuePair<string, string>> callers
    ) =>
        _files = [
            .. callers.Select(caller => new SignedCallPublicKeyFile(
                caller.Key,
                caller.Value,
                this
            )),
        ];

    // The key id has the name of the caller, so a key is found only among
    // those of that caller.
    public SignedCallPublicKey? Find(string keyId)
    {
        foreach (SignedCallPublicKeyFile file in _files)
        {
            foreach (SignedCallPublicKey key in file.Keys)
            {
                if (key.KeyId == keyId)
                {
                    return key;
                }
            }
        }
        return null;
    }

    internal bool IsUsedByAnother(
        SignedCallPublicKeyFile file,
        string thumbprint
    ) =>
        _files.Any(other =>
            other != file && other.Keys.Any(key => key.Thumbprint == thumbprint)
        );
}

// The root certificates that a client trusts in place of those of the system.
internal sealed class SignedCallRootsFile(string client, string path)
    : SignedCallFile(path, MaximumBytes)
{
    internal const int MaximumBytes = 262_144;

    private volatile X509Certificate2[]? _roots;

    // The certificates in use, never disposed: a handshake may still use them.
    public X509Certificate2[] Roots =>
        _roots
        ?? throw new InvalidOperationException(
            "The root certificates for signed calls were not read yet."
        );

    public override bool HoldsKeys => false;

    public override string Describe() =>
        client
        + " roots: "
        + string.Join(
            ", ",
            Roots.Select(root =>
                root.GetCertHashString(HashAlgorithmName.SHA256)
            )
        );

    protected override SignedCallFileFault? Use(ReadOnlySpan<byte> content)
    {
        SignedCallFileFault? fault = SignedCallPem.ReadRoots(
            content,
            out X509Certificate2[] roots
        );
        if (fault is null)
        {
            _roots = roots;
        }
        return fault;
    }
}
