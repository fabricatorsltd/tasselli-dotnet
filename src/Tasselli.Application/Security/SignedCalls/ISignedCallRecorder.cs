namespace Tasselli.Application.Security.SignedCalls;

/// <summary>
/// Remembers the calls that RefuseRepeatedSignedCall has let through. Without one of the product, the receiver
/// uses the store of AddTasselliIdempotencyStore. Register it as a singleton; all nodes of a receiver share what
/// it writes.
/// </summary>
public interface ISignedCallRecorder
{
    /// <summary>
    /// Records a call and answers true, or answers false when the same caller and request id are recorded
    /// already. Of two calls at the same moment, on any node, one gets true. An exception answers the request
    /// with a 503, and the endpoint does not run.
    /// </summary>
    /// <param name="caller">The name of the caller, compared exactly.</param>
    /// <param name="requestId">The request id, 32 lowercase hexadecimal digits.</param>
    /// <param name="until">The record can be deleted after this time, when the signature is too old to work again.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <returns>True when the call was not recorded before.</returns>
    Task<bool> TryRecordAsync(
        string caller,
        string requestId,
        DateTimeOffset until,
        CancellationToken cancellationToken
    );
}
