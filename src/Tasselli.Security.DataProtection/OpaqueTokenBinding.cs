using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Tasselli.Security.DataProtection;

/// <summary>
/// Who and what a token belongs to. A token reads only with the binding it was issued for, so take the parts from the
/// current request and never from the token.
/// </summary>
public sealed class OpaqueTokenBinding
{
    /// <summary>No binding: whoever holds the token may use it, as with a public link.</summary>
    public static OpaqueTokenBinding None { get; } = new("none");

    // The last Data Protection purpose, so a wrong binding fails the
    // authentication of the token itself.
    internal string Segment { get; }

    private OpaqueTokenBinding(string segment) => Segment = segment;

    /// <summary>
    /// Binds to an owner, such as the tenant or the subject, and to further parts, such as the client, each filter, the
    /// order and a permission revision. Their order and number count, and null differs from an empty text. The owner
    /// must not be blank.
    /// </summary>
    public static OpaqueTokenBinding To(
        string owner,
        params ReadOnlySpan<string?> parts
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(owner);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Append(hash, owner);
        foreach (string? part in parts)
        {
            Append(hash, part);
        }
        return new(
            "sha256:" + Convert.ToHexStringLower(hash.GetHashAndReset())
        );
    }

    public override string ToString() => "[opaque token binding]";

    // The length first, so that moving a character between parts changes the
    // hash. UTF-16 code units, because an encoder would throw on a lone
    // surrogate or replace it, and a filter can hold one.
    private static void Append(IncrementalHash hash, string? part)
    {
        Span<byte> length = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(length, part?.Length ?? -1);
        hash.AppendData(length);
        hash.AppendData(MemoryMarshal.AsBytes(part.AsSpan()));
    }
}
