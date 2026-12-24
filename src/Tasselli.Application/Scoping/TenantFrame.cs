namespace Tasselli.Application.Scoping;

/// <summary>
/// One entry into a tenant, or into the work across tenants, on the async
/// flow (RFC 0017). An AsyncLocal value also flows into work that outlives
/// the entry, so the frame is closed at its end and a closed frame counts as
/// none. RunAsync and RunAcrossAsync are the only ways to open one: there is
/// no Begin that a caller could forget to end. They are the door of the
/// Tasselli packages that open a frame around their own work, such as a pass
/// over a tenant database.
/// </summary>
internal sealed class TenantFrame
{
    private static readonly AsyncLocal<TenantFrame?> Ambient = new();

    private volatile bool _closed;

    /// <summary>The open frame of this flow; null outside one and once it ended.</summary>
    internal static TenantFrame? Current =>
        Ambient.Value is { _closed: false } frame ? frame : null;

    /// <summary>The tenant; null for work across tenants, which names none.</summary>
    internal string? TenantId { get; }

    private TenantFrame(string? tenantId) => TenantId = tenantId;

    /// <summary>Runs work inside a tenant, without asking anyone whether it exists or may be used.</summary>
    internal static Task RunAsync(
        string tenantId,
        Func<CancellationToken, Task> work,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(tenantId);
        if (!TenantIds.IsValid(tenantId))
        {
            throw new ArgumentException(
                "A tenant id has 1 to 128 characters, is not blank and has no control characters.",
                nameof(tenantId)
            );
        }
        return EnterAsync(tenantId, work, cancellationToken);
    }

    /// <summary>Runs work that belongs to no single tenant: Current is null inside, no tenant can be entered from it and it cannot start inside one.</summary>
    internal static Task RunAcrossAsync(
        Func<CancellationToken, Task> work,
        CancellationToken cancellationToken
    ) => EnterAsync(null, work, cancellationToken);

    /// <summary>Throws when the open frame of this flow does not allow entering tenantId, null for the work across tenants.</summary>
    internal static void RequireEnterable(string? tenantId)
    {
        if (
            Current is { } open
            && !string.Equals(open.TenantId, tenantId, StringComparison.Ordinal)
        )
        {
            throw new InvalidOperationException(
                open.TenantId is null
                    ? "A tenant cannot be entered from inside the work across tenants."
                : tenantId is null
                    ? "Work across tenants cannot start inside a tenant."
                : "Another tenant cannot be entered from inside a tenant. End the first one before entering the next."
            );
        }
        // Without a captured context a continuation runs on whatever its
        // thread carries, which can be the tenant of somebody else.
        if (ExecutionContext.IsFlowSuppressed())
        {
            throw new InvalidOperationException(
                "A tenant cannot be entered while the flow of the execution context is suppressed: the work would lose it."
            );
        }
    }

    /// <summary>Ends the frame before its work does, as at the end of a request that did not await it.</summary>
    internal void Close() => _closed = true;

    // The value set here is seen by the work and never by the caller: an
    // async method restores the context of its caller when it returns.
    private static async Task EnterAsync(
        string? tenantId,
        Func<CancellationToken, Task> work,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(work);
        RequireEnterable(tenantId);
        cancellationToken.ThrowIfCancellationRequested();
        var frame = new TenantFrame(tenantId);
        Ambient.Value = frame;
        try
        {
            await work(cancellationToken);
        }
        finally
        {
            frame.Close();
        }
    }
}
