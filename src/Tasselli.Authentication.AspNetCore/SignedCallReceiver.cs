using System.Buffers;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.SignedCalls;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>Registers a service that takes signed calls of other services and gives its endpoints the verified call. A host that does not call it sees no change.</summary>
public static class SignedCallReceiverExtensions
{
    /// <summary>
    /// Closes the whole host: a request without a valid signature of a configured caller gets the same 401
    /// before routing, for a known path or not. Only a GET or HEAD of an entry of OpenPaths passes without one.
    /// A signed request must be a GET or HEAD too, unless MaximumCommandBytes opens the other methods. The context of a call is not read. The start stops for
    /// options outside their range, for a file of public keys with a fault, and for an endpoint that neither
    /// has RequireSignedCall nor is an open path. Call it once, after the registration of request
    /// correlation: a second call throws InvalidOperationException.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Sets the options.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliSignedCallReceiver(
        this IServiceCollection services,
        Action<SignedCallReceiverOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        if (
            services.Any(item =>
                item.ServiceType == typeof(SignedCallPublicKeys)
            )
        )
        {
            throw new InvalidOperationException(
                "AddTasselliSignedCallReceiver is called once: a host is one receiver."
            );
        }
        services
            .AddOptions<SignedCallReceiverOptions>()
            .Configure(configure)
            .ValidateOnStart();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IValidateOptions<SignedCallReceiverOptions>,
                SignedCallReceiverOptionsValidator
            >()
        );
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton(provider => new SignedCallPublicKeys(
            provider
                .GetRequiredService<IOptions<SignedCallReceiverOptions>>()
                .Value.Callers.Select(caller =>
                    KeyValuePair.Create(caller.Key, caller.Value.PublicKeysFile)
                )
        ));
        services.AddSingleton<IHostedService>(provider =>
            SignedCallFileWatch.From(
                provider,
                provider.GetRequiredService<SignedCallPublicKeys>().Files
            )
        );
        services.AddSingleton<SignedCallReports>();
        services.AddSingleton<IStartupFilter, SignedCallStartupFilter>();
        services
            .AddAuthentication()
            .AddScheme<AuthenticationSchemeOptions, SignedCallHandler>(
                SignedCallDefaults.Scheme,
                null
            );
        services.AddAuthorization();
        return services;
    }

    /// <summary>
    /// The same, and reads the context of each call as TContext, which GetSignedCallContext returns. A member
    /// that the type does not have is ignored; a call with a repeated member, a wrong type or without a required
    /// member is refused. Throws ArgumentException unless the options of typeInfo are those of
    /// JsonSerializerDefaults.Strict with UnmappedMemberHandling set to Skip, and each member is required or
    /// nullable and is a string, a boolean, an integer, a Guid or a DateTimeOffset.
    /// </summary>
    /// <typeparam name="TContext">The context type of the product.</typeparam>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Sets the options.</param>
    /// <param name="typeInfo">The source-generated JSON contract of the type.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliSignedCallReceiver<TContext>(
        this IServiceCollection services,
        Action<SignedCallReceiverOptions> configure,
        JsonTypeInfo<TContext> typeInfo
    )
    {
        var reader = SignedCallContextReader.Create(typeInfo);
        services.AddTasselliSignedCallReceiver(configure);
        return services.AddSingleton(reader);
    }

    /// <summary>
    /// Admits only signed calls of the named callers, as Callers of the options writes them; another verified
    /// caller gets a 403. Name at least one, or it throws ArgumentException. Use it once for an endpoint, on it or on
    /// its group. In a host without AddTasselliSignedCallReceiver the endpoints fail to build.
    /// </summary>
    /// <typeparam name="TBuilder">The endpoint convention builder type.</typeparam>
    /// <param name="builder">The endpoint or group.</param>
    /// <param name="callers">The names of the callers.</param>
    /// <returns>The builder.</returns>
    public static TBuilder RequireSignedCall<TBuilder>(
        this TBuilder builder,
        params string[] callers
    )
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(callers);
        // Without a value the claim requirement below would admit every one.
        if (callers.Length == 0)
        {
            throw new ArgumentException(
                "RequireSignedCall names at least one caller.",
                nameof(callers)
            );
        }
        var marker = new SignedCallEndpoint([.. callers]);
        builder.RequireAuthorization(
            new AuthorizationPolicyBuilder(SignedCallDefaults.Scheme)
                .RequireClaim(SignedCallDefaults.CallerClaim, marker.Callers)
                .Build()
        );
        builder.Add(endpoint =>
        {
            if (
                endpoint.ApplicationServices.GetService<SignedCallPublicKeys>()
                is null
            )
            {
                throw new InvalidOperationException(
                    "RequireSignedCall needs AddTasselliSignedCallReceiver."
                );
            }
            endpoint.Metadata.Add(marker);
        });
        return builder;
    }

    /// <summary>The verified call of the request, also before authentication ran. Throws InvalidOperationException without one, as on an open path.</summary>
    /// <param name="context">The request.</param>
    /// <returns>The call.</returns>
    public static SignedCall GetSignedCall(this HttpContext context) =>
        Feature(context).Call;

    /// <summary>The context of the verified call. Throws InvalidOperationException without a call, and for a type that AddTasselliSignedCallReceiver was not given.</summary>
    /// <typeparam name="TContext">The context type of the product.</typeparam>
    /// <param name="context">The request.</param>
    /// <returns>The context.</returns>
    public static TContext GetSignedCallContext<TContext>(
        this HttpContext context
    ) =>
        Feature(context).Context is TContext value
            ? value
            : throw new InvalidOperationException(
                $"Signed calls are not read with the context type {typeof(TContext).Name}: give it to AddTasselliSignedCallReceiver."
            );

    private static SignedCallFeature Feature(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.Features.Get<SignedCallFeature>()
            ?? throw new InvalidOperationException(
                "The request is not a signed call."
            );
    }
}

// The verified call of a request, with its context when a type was given.
internal sealed class SignedCallFeature(SignedCall call, object? context)
{
    public SignedCall Call => call;

    public object? Context => context;
}

// Puts the check in front of everything in Program.cs, and reads all endpoints
// once the rest of the pipeline is built, before the server listens.
internal sealed class SignedCallStartupFilter(
    IOptions<SignedCallReceiverOptions> options
) : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(
        Action<IApplicationBuilder> next
    ) =>
        app =>
        {
            EnsureAfterCorrelation(app.ApplicationServices);
            app.UseMiddleware<SignedCallMiddleware>();
            next(app);
            SignedCallEndpointCheck.Run(app.ApplicationServices, options.Value);
        };

    private void EnsureAfterCorrelation(IServiceProvider services)
    {
        if (
            services
                .GetServices<IStartupFilter>()
                .SkipWhile(filter => !ReferenceEquals(filter, this))
                .Any(filter => filter is IRequestCorrelationStartupFilter)
        )
        {
            throw new InvalidOperationException(
                "Request correlation is registered after AddTasselliSignedCallReceiver, so a refused request would have no trace id. Call the correlation registration before AddTasselliSignedCallReceiver."
            );
        }
    }
}

// The check of each request. The first failure ends it, and only the log and
// the counter say which one it was.
internal sealed class SignedCallMiddleware(
    RequestDelegate next,
    IOptions<SignedCallReceiverOptions> options,
    SignedCallPublicKeys keys,
    SignedCallReports reports,
    TimeProvider time,
    IServiceProvider services
)
{
    private const string MethodOverrideHeader = "X-HTTP-Method-Override";

    private readonly SignedCallReceiverOptions _options = options.Value;

    private readonly HashSet<string> _openPaths = new(
        options.Value.OpenPaths,
        StringComparer.Ordinal
    );

    private readonly SignedCallContextReader? _contexts =
        services.GetService<SignedCallContextReader>();

    private readonly IAuditScope? _audit =
        services.GetService<SignedCallAuditActorSource>() is null
            ? null
            : services.GetService<IAuditScope>();

    public async Task InvokeAsync(HttpContext context)
    {
        if (IsLate(context))
        {
            RefuseLate(context);
            return;
        }
        if (IsOpen(context))
        {
            RemoveHeaders(context.Request.Headers);
            await next(context);
            return;
        }
        if (await VerifyAsync(context) is not { } call)
        {
            await SignedCallAnswer.RefuseAsync(context);
            return;
        }
        context.Features.Set(call);
        RemoveHeaders(context.Request.Headers);
        using IDisposable? scope = _audit?.Begin(
            correlationId: call.Call.RequestId
        );
        await next(context);
    }

    // The authentication middleware sets its feature for every request, also for
    // one that it does not authenticate.
    private static bool IsLate(HttpContext context) =>
        context.GetEndpoint() is not null
        || context.Features.Get<IAuthenticationFeature>() is not null
        || context.Response.HasStarted;

    private void RefuseLate(HttpContext context)
    {
        reports.Late();
        if (
            services.GetService<IHostEnvironment>() is { } environment
            && environment.IsDevelopment()
        )
        {
            throw new InvalidOperationException(
                "The check of signed calls ran after routing, authentication or a started response. Call AddTasselliSignedCallReceiver before the registration of the startup filter that adds them."
            );
        }
        if (context.Response.HasStarted)
        {
            context.Abort();
            return;
        }
        context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        context.Response.Headers.CacheControl = "no-store";
    }

    private bool IsOpen(HttpContext context) =>
        SignedCallFormat.IsRead(context.Request.Method)
        && !HasMethodOverride(context.Request)
        && !ChangesProtocol(context)
        && _openPaths.Contains(TargetOf(context));

    private async Task<SignedCallFeature?> VerifyAsync(HttpContext context)
    {
        SignedCallParameters? sent = SignedCallParameters.TryParse(
            One(context.Request.Headers, SignedCallFormat.InputHeader),
            out SignedCallParameters parameters
        )
            ? parameters
            : null;
        SignedCallMessage? message = Check(context, out string reason);
        SignedCallFeature? call = null;
        if (message is not null)
        {
            // Read only now, so that nobody without a key makes this host wait
            // for a body or keep one.
            byte[]? body;
            try
            {
                body = SignedCallFormat.IsRead(context.Request.Method)
                    ? []
                    : await ReadBodyAsync(context.Request);
            }
            catch (Exception error)
                when (error is IOException or OperationCanceledException)
            {
                // Cut, too slow or over a limit of the server, which answers.
                reports.Refused(context, SignedCallRefusal.Body, sent);
                throw;
            }
            call = Accept(message, body, out reason);
        }
        if (call is null)
        {
            reports.Refused(context, reason, sent);
        }
        else
        {
            reports.Verified(context, parameters);
        }
        return call;
    }

    // All but the body and the context. Null with the reason of the first
    // failure.
    private SignedCallMessage? Check(HttpContext context, out string reason)
    {
        HttpRequest request = context.Request;
        if (!request.IsHttps)
        {
            reason = SignedCallRefusal.Https;
            return null;
        }
        if (
            !IsAccepted(request.Method)
            || HasMethodOverride(request)
            || ChangesProtocol(context)
        )
        {
            reason = SignedCallRefusal.Method;
            return null;
        }
        if (
            SignedCallFormat.IsRead(request.Method)
                ? CanHaveBody(context)
                : !IsAcceptedBody(request)
        )
        {
            reason = SignedCallRefusal.Body;
            return null;
        }
        if (
            !request.Headers.ContainsKey(SignedCallFormat.InputHeader)
            && !request.Headers.ContainsKey(SignedCallFormat.SignatureHeader)
        )
        {
            reason = SignedCallRefusal.Unsigned;
            return null;
        }
        if (
            !TryReadHeaders(request.Headers, out SignedCallHeaders headers)
            || !SignedCallMessage.TryRead(
                request.Method,
                TargetOf(context),
                headers,
                out SignedCallMessage? message
            )
        )
        {
            reason = SignedCallRefusal.Malformed;
            return null;
        }
        if (keys.Find(message.Parameters.KeyId) is not { } key)
        {
            reason = SignedCallRefusal.UnknownKey;
            return null;
        }
        if (!message.IsSignedBy(key))
        {
            reason = SignedCallRefusal.Signature;
            return null;
        }
        // From here on the values come from the caller.
        string caller = message.Parameters.Caller;
        long age = message.Parameters.AgeSeconds(time.GetUtcNow());
        SignedCallMetrics.Age(age, caller);
        if (message.Receiver != _options.Name)
        {
            reason = SignedCallRefusal.Receiver;
            return null;
        }
        if (!IsCurrent(age))
        {
            reason = SignedCallRefusal.Age;
            return null;
        }
        reason = "";
        return message;
    }

    // The rest, with the body that arrived; null for one that is refused.
    private SignedCallFeature? Accept(
        SignedCallMessage message,
        byte[]? body,
        out string reason
    )
    {
        if (body is null || !message.HasDigestOf(body))
        {
            reason = SignedCallRefusal.Body;
            return null;
        }
        // Again: a body can take its time.
        if (!IsCurrent(message.Parameters.AgeSeconds(time.GetUtcNow())))
        {
            reason = SignedCallRefusal.Age;
            return null;
        }
        string caller = message.Parameters.Caller;
        object? value = null;
        if (
            _contexts is not null
            && !_contexts.TryRead(message.DecodeContext(), out value)
        )
        {
            reason = SignedCallRefusal.Context;
            return null;
        }
        reason = "";
        return new(
            new SignedCall(
                caller,
                message.Parameters.RequestId,
                new AuthenticationSubject(
                    _options.Callers[caller].Authority,
                    message.User
                ),
                message.Account
            ),
            value
        );
    }

    private bool IsAccepted(string method) =>
        _options.MaximumCommandBytes > 0 && SignedCallFormat.IsCommand(method)
        || SignedCallFormat.IsRead(method);

    private bool IsCurrent(long age) =>
        age <= _options.MaximumAge.TotalSeconds
        && age >= -_options.ClockLead.TotalSeconds;

    private static bool CanHaveBody(HttpContext context) =>
        context.Features.Get<IHttpRequestBodyDetectionFeature>()
            is not { CanHaveBody: false };

    // What the headers of a command say about its body. An encoding would let
    // a later middleware read other bytes than the signed ones.
    private bool IsAcceptedBody(HttpRequest request) =>
        !request.Headers.ContainsKey("Content-Encoding")
        && !(request.ContentLength > _options.MaximumCommandBytes);

    // The whole body, which the endpoint then reads from memory; null when it
    // is larger than the option or is not JSON.
    private async Task<byte[]?> ReadBodyAsync(HttpRequest request)
    {
        // One byte more shows a body without a length that goes on.
        byte[] buffer = new byte[
            (request.ContentLength ?? _options.MaximumCommandBytes) + 1
        ];
        int length = await request.Body.ReadAtLeastAsync(
            buffer,
            buffer.Length,
            throwOnEndOfStream: false,
            request.HttpContext.RequestAborted
        );
        // The type counts only now: over HTTP/2 a request without a body can
        // look as if it had one until its end arrives.
        if (
            length > _options.MaximumCommandBytes
            || length > 0 && !SignedCallFormat.IsJson(request.ContentType)
        )
        {
            return null;
        }
        byte[] body = buffer[..length];
        request.Body = new MemoryStream(body, writable: false);
        return body;
    }

    private static bool HasMethodOverride(HttpRequest request) =>
        request.Headers.ContainsKey(MethodOverrideHeader);

    // No signature covers what follows an upgrade.
    private static bool ChangesProtocol(HttpContext context) =>
        context.Features.Get<IHttpUpgradeFeature>()?.IsUpgradableRequest == true
        || context
            .Features.Get<IHttpExtendedConnectFeature>()
            ?.IsExtendedConnect == true
        || context
            .Request.Headers.GetCommaSeparatedValues("Connection")
            .Contains("upgrade", StringComparer.OrdinalIgnoreCase);

    // As sent: the path of the request is already decoded.
    private static string TargetOf(HttpContext context) =>
        context.Features.GetRequiredFeature<IHttpRequestFeature>().RawTarget;

    private static bool TryReadHeaders(
        IHeaderDictionary values,
        out SignedCallHeaders headers
    )
    {
        headers = default;
        if (
            One(values, SignedCallFormat.DigestHeader) is not { } digest
            || One(values, SignedCallFormat.ReceiverHeader) is not { } receiver
            || One(values, SignedCallFormat.UserHeader) is not { } user
            || One(values, SignedCallFormat.AccountHeader) is not { } account
            || One(values, SignedCallFormat.ContextHeader) is not { } context
            || One(values, SignedCallFormat.InputHeader) is not { } input
            || One(values, SignedCallFormat.SignatureHeader)
                is not { } signature
        )
        {
            return false;
        }
        headers = new(
            digest,
            receiver,
            user,
            account,
            context,
            input,
            signature
        );
        return true;
    }

    // Null for a header that is missing or there twice.
    private static string? One(IHeaderDictionary headers, string name) =>
        headers.TryGetValue(name, out StringValues values) && values.Count == 1
            ? values[0]
            : null;

    // So that no later code can read them raw or log them.
    private static void RemoveHeaders(IHeaderDictionary headers)
    {
        foreach (string name in SignedCallFormat.Headers)
        {
            headers.Remove(name);
        }
    }
}

// The one answer for a request without a valid call.
internal static class SignedCallAnswer
{
    private const string Code = "SignedCalls.Unauthorized";
    private const string Description =
        "The request is not a valid signed call.";

    // Written by hand, so that nothing here needs reflection.
    public static async Task RefuseAsync(HttpContext context)
    {
        HttpResponse response = context.Response;
        var buffer = new ArrayBufferWriter<byte>(256);
        await using (var json = new Utf8JsonWriter(buffer))
        {
            json.WriteStartObject();
            json.WriteBoolean("isSuccess", false);
            json.WriteNull("value");
            json.WriteStartObject("error");
            json.WriteString("code", Code);
            json.WriteString("description", Description);
            json.WriteNumber("type", (int)ErrorType.Unauthorized);
            json.WriteEndObject();
            json.WriteString(
                TasselliTraceId.FieldName,
                TasselliTraceId.Get(context)
            );
            json.WriteEndObject();
        }
        response.StatusCode = StatusCodes.Status401Unauthorized;
        response.Headers.WWWAuthenticate = SignedCallDefaults.Scheme;
        response.Headers.CacheControl = "no-store";
        response.ContentType = "application/json; charset=utf-8";
        response.ContentLength = buffer.WrittenCount;
        await response.Body.WriteAsync(
            buffer.WrittenMemory,
            context.RequestAborted
        );
    }
}

// Gives the principal of the call that the check stored. It reads nothing from
// the request.
internal sealed class SignedCallHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder
) : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (Context.Features.Get<SignedCallFeature>()?.Call is not { } call)
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }
        // No name identifier: other routes read that claim from any scheme.
        Claim[] claims =
        [
            new(SignedCallDefaults.CallerClaim, call.Caller),
            new(SignedCallDefaults.RequestIdClaim, call.RequestId),
            new(SignedCallDefaults.AuthorityClaim, call.Subject.Authority),
            new(
                SignedCallDefaults.UserClaim,
                AuthenticationRules.UserId(call.Subject.UserId)
            ),
            new(SignedCallDefaults.AccountClaim, call.AccountId),
        ];
        return Task.FromResult(
            AuthenticateResult.Success(
                new Microsoft.AspNetCore.Authentication.AuthenticationTicket(
                    new ClaimsPrincipal(
                        new ClaimsIdentity(claims, Scheme.Name)
                    ),
                    Scheme.Name
                )
            )
        );
    }

    protected override Task HandleChallengeAsync(
        AuthenticationProperties properties
    ) => SignedCallAnswer.RefuseAsync(Context);

    protected override Task HandleForbiddenAsync(
        AuthenticationProperties properties
    )
    {
        Response.StatusCode = StatusCodes.Status403Forbidden;
        Response.Headers.CacheControl = "no-store";
        return Task.CompletedTask;
    }
}
