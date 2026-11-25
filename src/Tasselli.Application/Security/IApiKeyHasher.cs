namespace Tasselli.Application.Security;

public interface IApiKeyHasher
{
    string Hash(string plaintext);

    bool Verify(string plaintext, string expectedHash);
}
