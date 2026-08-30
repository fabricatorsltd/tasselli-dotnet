using System.Security.Cryptography;
using Fabricators.Application.Security;

namespace Fabricators.Infrastructure.Security;

public sealed class ApiKeyGenerator : IApiKeyGenerator
{
    private const int SecretSize = 32;
    private const int MaximumConsumerPrefixLength = 16;
    private const int KeyIdentifierLength = 8;

    public GeneratedApiKey Generate(string consumerPrefix)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(consumerPrefix);

        string normalized = new(
            consumerPrefix.Trim()
                .Select(static value => value is >= 'A' and <= 'Z' ? (char)(value + ('a' - 'A')) : value)
                .Where(static value => char.IsAsciiLetterOrDigit(value) || value == '-')
                .Take(MaximumConsumerPrefixLength)
                .ToArray());
        if (normalized.Length == 0)
        {
            throw new ArgumentException("Consumer prefix must contain an ASCII letter or digit.", nameof(consumerPrefix));
        }

        string consumerPart = $"fab_{normalized}";
        string secret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(SecretSize))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
        string plaintext = $"{consumerPart}_{secret}";
        string prefix = $"{consumerPart}_{secret[..KeyIdentifierLength]}";
        return new GeneratedApiKey(plaintext, prefix);
    }
}
