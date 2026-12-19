namespace Tasselli.Kernel.AspNetCore;

/// <summary>
/// Set by RFC 0001 action confirmation while the handler of a confirmed action runs, so a route of a Tasselli
/// package spends the ticket without referencing the authentication packages. Absent on an endpoint without an
/// action to confirm.
/// </summary>
public interface ITasselliActionTicketFeature
{
    /// <summary>Spends the ticket as ConsumeTasselliActionTicketAsync does, with the same refusals.</summary>
    Task ConsumeAsync(CancellationToken cancellationToken = default);
}
