using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Fabricators.Application.Security.Credentials;
using Fabricators.Application.Security.Detection;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;

namespace Fabricators.Detection.Crypto;

// Decoy values. Seeds come from the "fab-decoy/1/values" subkey of the
// decoy key (HKDF-SHA256, empty salt):
//   Seed = HMAC(values, CryptoFields(placement, kind, int32 generation,
//          int32 index))
// so a decoy's values are reproducible from the key and stable across
// nodes. Random passwords and planted credentials are drawn from the
// system RNG, never derived. A crackable password is a dictionary word
// (two or more when the policy needs the length) with the capitalization,
// digit and symbol rules dictionary attacks apply, drawn from
// HMAC(seed, CryptoFields(label, int32 attempt, int32 block)) and redrawn
// until the host password policy accepts it. Dispose zeroes the subkey.
internal sealed class DecoyValueGenerator : IDecoyValueGenerator, IDisposable
{
    // Frozen pre-rename format label: never change it.
    public const string ValuesLabel = "fab-decoy/1/values";
    public const int RandomPasswordLength = 24;

    // Frozen pre-rename format label: never change it.
    private const string CrackableLabel = "fab-decoy/1/crackable";
    private const int MaximumAttempts = 64;
    private const string Lower = "abcdefghijklmnopqrstuvwxyz";
    private const string Upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private const string Digits = "0123456789";
    private const string Symbols = "!#$%&*+-.:=?@^_~";
    private const string Alphabet = Lower + Upper + Digits + Symbols;
    private const string CrackableSymbols = "!@#$%&*?.";

    private static readonly SearchValues<char> LowerValues =
        SearchValues.Create(Lower);
    private static readonly SearchValues<char> UpperValues =
        SearchValues.Create(Upper);
    private static readonly SearchValues<char> DigitValues =
        SearchValues.Create(Digits);
    private static readonly SearchValues<char> SymbolValues =
        SearchValues.Create(Symbols);

    private readonly byte[] _values;
    private readonly PasswordPolicy _policy;
    private readonly KeyLease _lease = new();

    public DecoyValueGenerator(ImmutableArray<byte> key, PasswordPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (key.IsDefault || key.Length < DecoyOptions.MinimumKeyBytes)
        {
            throw new InvalidOperationException(DetectionErrors.KeyMissing);
        }
        _values = CryptoFields.Subkey(key.AsSpan(), ValuesLabel);
        _policy = policy;
    }

    /// <summary>
    /// The 32-byte seed of one decoy value. It is key material: the caller
    /// zeroes the returned array (CryptographicOperations.ZeroMemory) once
    /// the value is derived.
    /// </summary>
    public byte[] Seed(
        string placementKey,
        string kind,
        int generation,
        int index
    )
    {
        ArgumentNullException.ThrowIfNull(placementKey);
        ArgumentNullException.ThrowIfNull(kind);
        _lease.Enter(this);
        try
        {
            var fields = new CryptoFields();
            fields.Add(placementKey).Add(kind).Add(generation).Add(index);
            return HMACSHA256.HashData(_values, fields.Written);
        }
        finally
        {
            _lease.Exit();
        }
    }

    // At least 24 characters, more when the policy minimum is higher, at
    // most the policy maximum; uniform over the passwords of the alphabet
    // that hold all four classes and pass the policy.
    public string RandomPassword()
    {
        int length = Math.Min(
            Math.Max(RandomPasswordLength, _policy.MinimumLength),
            _policy.MaximumLength
        );
        if (length < 4)
        {
            throw PolicyUnsatisfiable();
        }
        for (int attempt = 0; attempt < MaximumAttempts; attempt++)
        {
            string password = RandomNumberGenerator.GetString(Alphabet, length);
            if (
                password.AsSpan().ContainsAny(LowerValues)
                && password.AsSpan().ContainsAny(UpperValues)
                && password.AsSpan().ContainsAny(DigitValues)
                && password.AsSpan().ContainsAny(SymbolValues)
                && PasswordPolicyChecker.Measure(password, _policy)
                    == PasswordPolicyResult.Accepted
            )
            {
                return password;
            }
        }
        throw PolicyUnsatisfiable();
    }

    public string CrackablePassword(ReadOnlySpan<byte> seed)
    {
        if (seed.Length < 16)
        {
            throw new ArgumentException("The seed is too short.");
        }
        byte[] key = seed.ToArray();
        try
        {
            for (int attempt = 0; attempt < MaximumAttempts; attempt++)
            {
                string candidate = Crackable(
                    new Choices(key, attempt),
                    _policy.MinimumLength
                );
                if (
                    PasswordPolicyChecker.Measure(candidate, _policy)
                    == PasswordPolicyResult.Accepted
                )
                {
                    return candidate;
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
        throw new InvalidOperationException(
            DetectionErrors.CrackableUnavailable
        );
    }

    public void Dispose()
    {
        if (!_lease.Close())
        {
            return;
        }
        CryptographicOperations.ZeroMemory(_values);
    }

    // The fpat_ and fmcs_ formats CredentialService issues: the selector is
    // Guid.NewGuid() as 32 hex digits, the secret the whole presented value,
    // prefix + selector + "." + 43 base64url characters.
    public (string Selector, string Secret) Credential(CredentialKind kind)
    {
        string prefix = kind switch
        {
            CredentialKind.PersonalAccessToken => "fpat_",
            CredentialKind.MachineClientSecret => "fmcs_",
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };
        string selector = Guid.NewGuid().ToString("N");
        return (
            selector,
            prefix + selector + "." + AuthenticationRules.Token()
        );
    }

    private static string Crackable(Choices choices, int minimumLength)
    {
        ImmutableArray<string> words = Wordlist.Words;
        int casing = choices.Next(5);
        string digits = choices.Next(4) switch
        {
            0 => choices.Next(10).ToString(CultureInfo.InvariantCulture),
            1 => choices.Next(100).ToString("00", CultureInfo.InvariantCulture),
            2 => choices
                .Next(1000)
                .ToString("000", CultureInfo.InvariantCulture),
            _ => (1960 + choices.Next(70)).ToString(
                CultureInfo.InvariantCulture
            ),
        };
        int placement = choices.Next(4);
        string symbol =
            placement == 3
                ? ""
                : CrackableSymbols[choices.Next(CrackableSymbols.Length)]
                    .ToString();
        var builder = new StringBuilder();
        do
        {
            string word = words[choices.Next(words.Length)];
            builder.Append(
                casing switch
                {
                    0 => builder.Length == 0 ? Capitalize(word) : word,
                    1 => Capitalize(word),
                    2 => word,
                    3 => word.ToUpperInvariant(),
                    _ => builder.Length == 0
                        ? char.ToLowerInvariant(word[0])
                            + word[1..].ToUpperInvariant()
                        : word.ToUpperInvariant(),
                }
            );
        } while (
            builder.Length + digits.Length + symbol.Length < minimumLength
        );
        return placement switch
        {
            0 => builder + digits + symbol,
            1 => builder + symbol + digits,
            2 => symbol + builder + digits,
            _ => builder + digits,
        };
    }

    // The message starts with the error code, as every detection error.
    private static InvalidOperationException PolicyUnsatisfiable() =>
        new(
            DetectionErrors.CrackableUnavailable
                + ": the password policy admits no random decoy password;"
                + " check MinimumLength, MaximumLength and"
                + " MinimumCharacterClasses."
        );

    private static string Capitalize(string word) =>
        char.ToUpperInvariant(word[0]) + word[1..];

    // Uniform choices from an HMAC stream; the modulo bias of a 32-bit draw
    // over a list of about a thousand words is below 2^-21.
    private sealed class Choices(byte[] seed, int attempt)
    {
        private byte[] _block = [];
        private int _blockIndex;
        private int _offset;

        public int Next(int count)
        {
            if (_offset + 4 > _block.Length)
            {
                var fields = new CryptoFields();
                fields.Add(CrackableLabel).Add(attempt).Add(_blockIndex++);
                _block = HMACSHA256.HashData(seed, fields.Written);
                _offset = 0;
            }
            uint value = BinaryPrimitives.ReadUInt32BigEndian(
                _block.AsSpan(_offset)
            );
            _offset += 4;
            return (int)(value % (uint)count);
        }
    }
}
