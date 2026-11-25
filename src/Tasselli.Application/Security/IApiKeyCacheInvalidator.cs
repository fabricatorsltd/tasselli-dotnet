namespace Tasselli.Application.Security;

public interface IApiKeyCacheInvalidator
{
    Task InvalidateAsync(CancellationToken cancellationToken = default);
}
