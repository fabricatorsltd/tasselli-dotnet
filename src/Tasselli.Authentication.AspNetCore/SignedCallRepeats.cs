using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Idempotency;
using Tasselli.Application.Security.SignedCalls;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>Refuses the second copy of a signed call.</summary>
public static class SignedCallRepeats
{
    internal const string Code = "SignedCalls.Repeated";
    internal const string UnavailableCode = "SignedCalls.Unavailable";

    // The endpoint metadata of RefuseRepeatedSignedCall.
    private static readonly RepeatsMetadata Marker = new();

    /// <summary>
    /// Runs each signed request once. A second copy with the same request id answers 409 SignedCalls.Repeated,
    /// also when the first one failed: what the first one did is not known here. The id is recorded after the
    /// authorization and before the endpoint, in the ISignedCallRecorder of the product or else in the store of
    /// AddTasselliIdempotencyStore; when that fails, the answer is a 503 SignedCalls.Unavailable and the
    /// endpoint does not run. A retry of the caller has a new id and runs the endpoint again. Use it once for an
    /// endpoint that has RequireSignedCall, on it or on its group; the endpoint fails to build otherwise, or
    /// without a store.
    /// </summary>
    /// <typeparam name="TBuilder">The endpoint convention builder type.</typeparam>
    /// <param name="builder">The endpoint or group.</param>
    /// <returns>The builder.</returns>
    public static TBuilder RefuseRepeatedSignedCall<TBuilder>(
        this TBuilder builder
    )
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Add(endpoint => endpoint.Metadata.Add(Marker));
        builder.Finally(endpoint =>
        {
            RequestDelegate next = Validate(endpoint);
            endpoint.RequestDelegate = context => InvokeAsync(context, next);
        });
        return builder;
    }

    private static RequestDelegate Validate(EndpointBuilder endpoint)
    {
        if (endpoint.Metadata.OfType<RepeatsMetadata>().Count() != 1)
        {
            throw new InvalidOperationException(
                $"RefuseRepeatedSignedCall applies more than once to {endpoint.DisplayName}: use it on the endpoint or on its group."
            );
        }
        if (!endpoint.Metadata.OfType<SignedCallEndpoint>().Any())
        {
            throw new InvalidOperationException(
                $"RefuseRepeatedSignedCall needs RequireSignedCall: {endpoint.DisplayName}."
            );
        }
        IServiceProviderIsService known =
            endpoint.ApplicationServices.GetRequiredService<IServiceProviderIsService>();
        if (
            !known.IsService(typeof(ISignedCallRecorder))
            && !known.IsService(typeof(IIdempotencyStore))
        )
        {
            throw new InvalidOperationException(
                "RefuseRepeatedSignedCall needs AddTasselliIdempotencyStore or an ISignedCallRecorder."
            );
        }
        return endpoint.RequestDelegate
            ?? throw new InvalidOperationException(
                $"RefuseRepeatedSignedCall needs an endpoint with a handler: {endpoint.DisplayName}."
            );
    }

    private static async Task InvokeAsync(
        HttpContext context,
        RequestDelegate next
    )
    {
        SignedCall call = context.GetSignedCall();
        IServiceProvider services = context.RequestServices;
        SignedCallReports reports =
            services.GetRequiredService<SignedCallReports>();
        bool isNew;
        try
        {
            TimeProvider time = services.GetRequiredService<TimeProvider>();
            ISignedCallRecorder recorder =
                services.GetService<ISignedCallRecorder>()
                ?? new IdempotencySignedCallRecorder(
                    services.GetRequiredService<IIdempotencyStore>(),
                    time
                );
            isNew = await recorder.TryRecordAsync(
                call.Caller,
                call.RequestId,
                time.GetUtcNow() + IdempotencySignedCallRecorder.Kept,
                context.RequestAborted
            );
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !context.RequestAborted.IsCancellationRequested
            )
        {
            reports.Unrecorded(call, error);
            await TasselliDenials.WriteAsync(
                context,
                Error.Failure(
                    UnavailableCode,
                    "The signed call could not be recorded and was not run."
                ),
                StatusCodes.Status503ServiceUnavailable
            );
            return;
        }
        if (isNew)
        {
            await next(context);
            return;
        }
        reports.Repeated(call);
        await TasselliDenials.WriteAsync(
            context,
            Error.Conflict(
                Code,
                "A copy of this signed call arrived before. What it did is not known here."
            ),
            StatusCodes.Status409Conflict
        );
    }

    private sealed class RepeatsMetadata;
}

// The calls in the table of the Idempotency-Key store, in the account
// database. The claim is never completed or released, so a copy is refused
// also after a failure, and the purge of that store deletes the row.
internal sealed class IdempotencySignedCallRecorder(
    IIdempotencyStore store,
    TimeProvider time
) : ISignedCallRecorder
{
    // Far longer than a signature works: 5 minutes and a clock lead of one, at
    // most, with the clocks of the nodes apart.
    internal static readonly TimeSpan Kept = TimeSpan.FromHours(1);

    private const string Operation = "tasselli.signed-call";

    public async Task<bool> TryRecordAsync(
        string caller,
        string requestId,
        DateTimeOffset until,
        CancellationToken cancellationToken
    )
    {
        // No caller name has a line feed. No subject key: an erasure would
        // delete the row while a copy still works.
        string hash = Convert.ToHexStringLower(
            SHA256.HashData(
                Encoding.UTF8.GetBytes(
                    $"tasselli.signed-call.v1\n{caller}\n{requestId}"
                )
            )
        );
        IdempotencyClaim claim = await store.ClaimAsync(
            new(hash, hash, Operation),
            until - time.GetUtcNow(),
            cancellationToken
        );
        return claim.Outcome == IdempotencyOutcome.Claimed;
    }
}
