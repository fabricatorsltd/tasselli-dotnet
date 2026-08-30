namespace Fabricators.Application.Security;

/// <summary>Non-blocking request-path sink for API-key last-used observations.</summary>
public interface IApiKeyUsageSink
{
    bool TryRecord(string keyId, DateTimeOffset usedUtc);
}
