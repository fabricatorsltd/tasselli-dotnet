namespace Tasselli.Application.Security;

public interface IApiKeyGenerator
{
    GeneratedApiKey Generate(string consumerPrefix);
}
