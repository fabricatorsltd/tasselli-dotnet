using System.Diagnostics.Metrics;
using Fabricators.Application.Security.Detection;
using Fabricators.Application.Security.StrongAuthentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Fabricators.Authentication;

// The optional decoy hooks of the login paths. Without a catalog every call
// is a constant false and allocates nothing; with one, the lookups are the
// catalog's in-memory reads. Nothing here awaits or throws into a login
// path: a catalog or observer exception is counted and a failed lookup is
// treated as no decoy, which option A makes safe (a decoy's random password
// never verifies, and the path answers as for any account).
internal sealed class DecoyGate
{
    internal static readonly DecoyGate Disabled = new(null, []);

    // The Authentication package has no logging dependency; operators read
    // these through the "Fabricators.Authentication" meter.
    private static readonly Meter Telemetry = new("Fabricators.Authentication");

    private static readonly Counter<long> ObserverFailures =
        Telemetry.CreateCounter<long>(
            "fabricators.authentication.attempt_observer_failures",
            description: "Authentication attempt observers and decoy catalog lookups that threw; the request was answered as without them."
        );

    private readonly IDecoyCatalog? _catalog;
    private readonly IAuthenticationAttemptObserver[] _observers;

    public bool Enabled => _catalog is not null;

    private DecoyGate(
        IDecoyCatalog? catalog,
        IAuthenticationAttemptObserver[] observers
    )
    {
        _catalog = catalog;
        _observers = observers;
    }

    public static DecoyGate Create(
        IDecoyCatalog? catalog,
        IEnumerable<IAuthenticationAttemptObserver>? observers
    ) => catalog is null ? Disabled : new(catalog, [.. observers ?? []]);

    // Every registration that builds a gated service calls it; static
    // callers (FoundationOidcLogin) resolve the gate from request services.
    public static void AddTo(IServiceCollection services) =>
        services.TryAddSingleton(provider =>
            Create(
                provider.GetService<IDecoyCatalog>(),
                provider.GetServices<IAuthenticationAttemptObserver>()
            )
        );

    public bool TryMatchSubject(
        AuthenticationSubject? subject,
        out Guid entryId
    )
    {
        entryId = Guid.Empty;
        if (subject is null || _catalog is null)
        {
            return false;
        }
        try
        {
            return _catalog.TryFindAccount(subject, out entryId);
        }
        catch (Exception)
        {
            ObserverFailures.Add(1);
            entryId = Guid.Empty;
            return false;
        }
    }

    public bool TryMatchLogin(string? login, out Guid entryId)
    {
        entryId = Guid.Empty;
        if (login is null || _catalog is null)
        {
            return false;
        }
        try
        {
            return _catalog.TryFindLogin(login, out entryId);
        }
        catch (Exception)
        {
            ObserverFailures.Add(1);
            entryId = Guid.Empty;
            return false;
        }
    }

    public DecoyEntry? MatchCredential(string selector)
    {
        if (_catalog is null)
        {
            return null;
        }
        try
        {
            return _catalog.FindCredential(selector);
        }
        catch (Exception)
        {
            ObserverFailures.Add(1);
            return null;
        }
    }

    public void Report(AuthenticationAttempt attempt)
    {
        foreach (IAuthenticationAttemptObserver observer in _observers)
        {
            try
            {
                observer.OnAttempt(attempt);
            }
            catch (Exception)
            {
                ObserverFailures.Add(1);
            }
        }
    }
}
