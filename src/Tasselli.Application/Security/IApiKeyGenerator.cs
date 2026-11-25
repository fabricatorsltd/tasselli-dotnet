namespace Fabricators.Application.Security;

public interface IApiKeyGenerator
{
    GeneratedApiKey Generate(string consumerPrefix);
}
