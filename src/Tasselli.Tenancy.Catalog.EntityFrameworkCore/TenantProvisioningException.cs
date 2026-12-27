namespace Tasselli.Tenancy.Catalog;

/// <summary>
/// An operation of ITenantProvisioning without a result was refused or stopped.
/// The message names the reason and never a tenant, a connection or the message
/// of a provider, and there is no inner exception.
/// </summary>
public sealed class TenantProvisioningException : InvalidOperationException
{
    internal const string Busy = "Busy";
    internal const string LeaseLost = "LeaseLost";
    internal const string Retired = "Retired";
    internal const string OtherOrigin = "OtherOrigin";
    internal const string IdInUse = "IdInUse";
    internal const string IndexInUse = "IndexInUse";
    internal const string NoIndexLeft = "NoIndexLeft";
    internal const string OtherConnections = "OtherConnections";
    internal const string ConnectionMissing = "ConnectionMissing";
    internal const string NotEmpty = "NotEmpty";
    internal const string IdentityMissing = "IdentityMissing";
    internal const string NotReady = "NotReady";
    internal const string NotSuspended = "NotSuspended";
    internal const string ResealIncomplete = "ResealIncomplete";

    /// <summary>
    /// The same words as ErrorType of TenantProvisioningResult, and three that
    /// only an exception has: NotReady, the creation of the tenant has not
    /// ended; NotSuspended, an active tenant is not retired; ResealIncomplete,
    /// some connections were not protected again.
    /// </summary>
    public string Reason { get; }

    internal TenantProvisioningException(string reason, string? detail = null)
        : base(
            "The tenant operation stopped: "
                + reason
                + "."
                + (detail is null ? "" : " " + detail)
        ) => Reason = reason;
}
