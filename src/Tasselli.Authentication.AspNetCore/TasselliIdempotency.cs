using System.Reflection;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Idempotency;
using Tasselli.Authentication.ActionConfirmation;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>The Idempotency-Key header on write endpoints.</summary>
public static class TasselliIdempotency
{
    /// <summary>
    /// Registers the options of AcceptTasselliIdempotencyKey and checks them at
    /// start. The endpoints also need a store: AddTasselliIdempotencyStore. A
    /// host that marks no endpoint sees no change.
    /// </summary>
    public static IServiceCollection AddTasselliIdempotency(
        this IServiceCollection services,
        Action<TasselliIdempotencyOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<TasselliIdempotencyOptions>()
            .Configure(configure ?? (_ => { }))
            .Validate(
                options => options.IsValid(),
                "Invalid Tasselli idempotency configuration."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IdempotencyMarker>();
        return services;
    }

    /// <summary>
    /// Runs a request with an Idempotency-Key once. A repeat of the same caller
    /// within Window gets the recorded response with Idempotency-Replayed:
    /// true; a repeat with another method, path, query, content type, If-Match
    /// or body answers 422 Idempotency.KeyReused; a repeat while the first runs
    /// answers 409 Idempotency.InProgress. Only a 2xx or a 3xx is recorded:
    /// after any other status or an exception the same key runs the operation
    /// again. A response to which the endpoint adds a cookie or Cache-Control:
    /// no-store is not recorded; one that already had no-store before the
    /// endpoint is, as with the no-store of a Tasselli session, so set RecordResponse to false for a secret. When the process dies between your change and the record, a repeat runs
    /// the operation again once Lease has ended: save IIdempotencyFeature.Id
    /// with the change to exclude it. The caller is the person of the Tasselli
    /// session, with the staff member who impersonates it, or the API key
    /// consumer; an anonymous request answers 401. The operation is 1 to 64 of
    /// [a-z0-9.-], one for each endpoint and stable: renaming it forgets the
    /// recorded requests. It is an endpoint filter: the authorization of the
    /// endpoint and the filters added before it, also those of its groups, run
    /// on every repeat, and those added after it and the checks inside the
    /// handler do not. The endpoint must be a
    /// minimal API that maps only POST, PUT, PATCH or DELETE; it fails to build
    /// otherwise.
    /// </summary>
    public static TBuilder AcceptTasselliIdempotencyKey<TBuilder>(
        this TBuilder builder,
        string operation,
        Action<TasselliIdempotencyPolicy>? configure = null
    )
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        if (!ActionRules.IsKind(operation))
        {
            throw new ArgumentException(
                "An operation is 1 to 64 characters of [a-z0-9.-].",
                nameof(operation)
            );
        }
        var policy = new TasselliIdempotencyPolicy();
        configure?.Invoke(policy);
        var metadata = new IdempotencyMetadata(
            operation,
            policy.Required,
            policy.RecordResponse
        );
        builder.Add(endpoint =>
        {
            // Set when the endpoint's factory builds the filter chain; a data
            // source that never does would run the endpoint without the key.
            var built = new FilterBuilt();
            endpoint.Metadata.Add(built);
            endpoint.Metadata.Add(metadata);
            endpoint.FilterFactories.Add(
                (_, next) =>
                {
                    built.Value = true;
                    return invocation =>
                        IdempotencyFilter.InvokeAsync(
                            invocation,
                            next,
                            metadata
                        );
                }
            );
        });
        builder.Finally(endpoint =>
        {
            if (Validate(endpoint, metadata))
            {
                RequestDelegate next = endpoint.RequestDelegate!;
                endpoint.RequestDelegate = http =>
                    IdempotencyRecorder.InvokeAsync(http, next, metadata);
            }
        });
        return builder;
    }

    // What the state tells a client: marked endpoints of this host honour keys.
    internal static bool IsRegistered(IServiceProvider services) =>
        services.GetService<IServiceProviderIsService>() is { } known
        && known.IsService(typeof(IdempotencyMarker))
        && known.IsService(typeof(IIdempotencyStore));

    // False on an endpoint that lost the metadata: nothing to wrap.
    private static bool Validate(
        EndpointBuilder endpoint,
        IdempotencyMetadata metadata
    )
    {
        if (!endpoint.Metadata.Contains(metadata))
        {
            return false;
        }
        if (endpoint.Metadata.OfType<IdempotencyMetadata>().Count() > 1)
        {
            throw new InvalidOperationException(
                $"More than one AcceptTasselliIdempotencyKey applies to {endpoint.DisplayName}; declare one."
            );
        }
        if (
            !endpoint.Metadata.OfType<MethodInfo>().Any()
            || endpoint.Metadata.OfType<ActionDescriptor>().Any()
            || endpoint.Metadata.OfType<FilterBuilt>().Any(item => !item.Value)
            || endpoint.RequestDelegate is null
        )
        {
            throw new InvalidOperationException(
                $"AcceptTasselliIdempotencyKey needs a minimal API endpoint with filters: {endpoint.DisplayName}. A handler that takes only the HttpContext and returns no value has none; let it return an IResult."
            );
        }
        if (
            endpoint.Metadata.OfType<IHttpMethodMetadata>().LastOrDefault()
                is not { HttpMethods.Count: > 0 } methods
            || methods.HttpMethods.Any(method =>
                !HttpMethods.IsPost(method)
                && !HttpMethods.IsPut(method)
                && !HttpMethods.IsPatch(method)
                && !HttpMethods.IsDelete(method)
            )
        )
        {
            throw new InvalidOperationException(
                $"AcceptTasselliIdempotencyKey is for endpoints that map only POST, PUT, PATCH or DELETE: {endpoint.DisplayName}."
            );
        }
        IServiceProviderIsService known =
            endpoint.ApplicationServices.GetRequiredService<IServiceProviderIsService>();
        if (
            !known.IsService(typeof(IdempotencyMarker))
            || !known.IsService(typeof(IIdempotencyStore))
        )
        {
            throw new InvalidOperationException(
                "AcceptTasselliIdempotencyKey needs AddTasselliIdempotency and AddTasselliIdempotencyStore."
            );
        }
        return true;
    }

    private sealed class FilterBuilt
    {
        public bool Value { get; set; }
    }

    // The private marker of AddTasselliIdempotency.
    private sealed class IdempotencyMarker;
}

// Endpoint metadata of AcceptTasselliIdempotencyKey.
internal sealed record IdempotencyMetadata(
    string Operation,
    bool Required,
    bool RecordResponse
);
