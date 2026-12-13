namespace Tasselli.Kernel.AspNetCore;

/// <summary>
/// Marks the <c>IStartupFilter</c> that installs request correlation, so packages that cannot reference
/// Tasselli.Observability.AspNetCore can check where it sits among the registered startup filters.
/// </summary>
public interface IRequestCorrelationStartupFilter;
