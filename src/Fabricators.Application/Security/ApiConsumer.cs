namespace Fabricators.Application.Security;

/// <summary>A machine consumer and the scopes it may receive through its keys.</summary>
public sealed class ApiConsumer
{
    private ApiConsumer()
    {
    }

    public ApiConsumer(string id, string name, IReadOnlyList<string> scopes, bool enabled = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(scopes);
        if (id.Length > 128)
        {
            throw new ArgumentException("Consumer id cannot exceed 128 characters.", nameof(id));
        }

        if (name.Length > 200)
        {
            throw new ArgumentException("Consumer name cannot exceed 200 characters.", nameof(name));
        }

        if (scopes.Any(static scope => string.IsNullOrWhiteSpace(scope) || scope.Length > 256))
        {
            throw new ArgumentException("Scopes must be non-empty and at most 256 characters.", nameof(scopes));
        }

        if (scopes.Sum(static scope => scope.Length + 3) > 2048)
        {
            throw new ArgumentException("Serialized scopes cannot exceed 2048 characters.", nameof(scopes));
        }

        Id = id;
        Name = name;
        Scopes = scopes.Distinct(StringComparer.Ordinal).ToArray();
        Enabled = enabled;
    }

    public string Id { get; private set; } = string.Empty;

    public string Name { get; private set; } = string.Empty;

    public IReadOnlyList<string> Scopes { get; private set; } = [];

    public bool Enabled { get; private set; }
}
