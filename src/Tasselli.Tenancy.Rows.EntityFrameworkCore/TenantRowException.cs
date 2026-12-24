namespace Tasselli.Tenancy.Rows;

/// <summary>
/// A save would write a row of another tenant, or a context that served one
/// tenant is used for another. A mistake in the code: nothing was saved, and
/// the message never names a tenant.
/// </summary>
public sealed class TenantRowException : InvalidOperationException
{
    internal TenantRowException(string message)
        : base(message) { }
}
