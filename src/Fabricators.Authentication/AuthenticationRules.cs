using System.Security.Cryptography;
using System.Text;
using Fabricators.Application.Security.StrongAuthentication;

namespace Fabricators.Authentication;

public static class AuthenticationRules
{
    public static string Token() =>
        Convert
            .ToBase64String(RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

    public static string Hash(string value) =>
        Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(value))
        );

    public static string SubjectKey(AuthenticationSubject subject) =>
        Hash(Text(subject.Authority, 128) + "\0" + Text(subject.UserId, 256));

    public static string Text(string value, int maximum)
    {
        if (
            string.IsNullOrWhiteSpace(value)
            || value.Length > maximum
            || value.Any(char.IsControl)
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
        return value;
    }

    public static bool Meets(
        AuthenticationAssurance actual,
        AuthenticationAssurance required
    ) =>
        required switch
        {
            AuthenticationAssurance.None => true,
            AuthenticationAssurance.Primary => actual
                is AuthenticationAssurance.Primary
                    or AuthenticationAssurance.MultiFactor
                    or AuthenticationAssurance.PhishingResistant,
            AuthenticationAssurance.Recovery => actual
                is AuthenticationAssurance.Recovery
                    or AuthenticationAssurance.MultiFactor
                    or AuthenticationAssurance.PhishingResistant,
            AuthenticationAssurance.MultiFactor => actual
                is AuthenticationAssurance.MultiFactor
                    or AuthenticationAssurance.PhishingResistant,
            AuthenticationAssurance.PhishingResistant => actual
                == AuthenticationAssurance.PhishingResistant,
            _ => false,
        };

    public static AuthenticationAccount Empty(AuthenticationSubject subject) =>
        new(subject, -1, 0, [], null, [], []);
}
