using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tasselli.Application.Security.SignedCalls;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>
/// A receiver did not accept a signed call (401), for example because of a key
/// or a clock, or answered with a redirect, which is never followed. Do not
/// pass the 401 on: a browser would read it as the end of its session. It is
/// no HttpRequestException, which retry handlers usually repeat.
/// </summary>
public sealed class SignedCallException : Exception
{
    /// <summary>The status that the receiver answered.</summary>
    public HttpStatusCode StatusCode { get; }

    internal SignedCallException(string receiver, HttpStatusCode statusCode)
        : base(
            statusCode == HttpStatusCode.Unauthorized
                ? $"The receiver '{receiver}' did not accept a signed call (401). Its log has the reason."
                : $"The receiver '{receiver}' answered a signed call with a redirect ({(int)statusCode})."
        ) => StatusCode = statusCode;
}

// Signs each attempt. It is the primary handler of the client, so nothing of
// the host runs between it and the connection.
internal sealed class SignedCallClientHandler(
    SignedCallSigner signer,
    SignedCallClientOptions options,
    HttpMessageHandler transport
) : DelegatingHandler(transport)
{
    private readonly string _receiver = options.Receiver;
    private readonly Uri _address = options.BaseAddress!;

    // It would go out without a signature.
    protected override HttpResponseMessage Send(
        HttpRequestMessage request,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException("Use SendAsync.");

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken
    )
    {
        Check(request);
        byte[] body = request.Content is { } content
            ? await ReadAsync(content, cancellationToken)
            : [];
        SignedCallHeaders headers = Sign(request, body);
        Remove(request);
        // On a kept connection that was closed, .NET sends a request without a
        // content again by itself, and a command could then run twice.
        bool isBare =
            request.Content is null
            && SignedCallFormat.IsCommand(request.Method.Method);
        if (isBare)
        {
            request.Content = new ByteArrayContent([]);
        }
        HttpResponseMessage response;
        try
        {
            Add(request, SignedCallFormat.DigestHeader, headers.ContentDigest);
            Add(request, SignedCallFormat.ReceiverHeader, headers.Receiver);
            Add(request, SignedCallFormat.UserHeader, headers.User);
            Add(request, SignedCallFormat.AccountHeader, headers.Account);
            Add(request, SignedCallFormat.ContextHeader, headers.Context);
            Add(request, SignedCallFormat.InputHeader, headers.SignatureInput);
            Add(request, SignedCallFormat.SignatureHeader, headers.Signature);
            response = await base.SendAsync(request, cancellationToken);
        }
        finally
        {
            Remove(request);
            if (isBare)
            {
                request.Content = null;
            }
        }
        HttpStatusCode status = response.StatusCode;
        if ((int)status is 401 or >= 300 and <= 303 or 307 or 308)
        {
            response.Dispose();
            throw new SignedCallException(_receiver, status);
        }
        return response;
    }

    private static void Add(
        HttpRequestMessage request,
        string name,
        string value
    ) => request.Headers.TryAddWithoutValidation(name, value);

    private static void Remove(HttpRequestMessage request)
    {
        foreach (string name in SignedCallFormat.Headers)
        {
            request.Headers.Remove(name);
            request.Content?.Headers.Remove(name);
        }
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }

    // Contains, not the typed properties: it also sees a value that was added
    // without validation.
    private void Check(HttpRequestMessage request)
    {
        Require(
            request.RequestUri is { IsAbsoluteUri: true } target
                && target.Scheme == _address.Scheme
                && target.Port == _address.Port
                && target.IdnHost.Equals(
                    _address.IdnHost,
                    StringComparison.OrdinalIgnoreCase
                ),
            "A signed call goes only to the scheme, host and port of the BaseAddress of its client."
        );
        // HttpMethod itself compares without case, and the text is signed.
        Require(
            SignedCallFormat.IsRead(request.Method.Method)
                || SignedCallFormat.IsCommand(request.Method.Method),
            "A signed call is a GET, HEAD, POST, PUT, PATCH or DELETE, in uppercase."
        );
        Require(
            request.Content is null
                || !SignedCallFormat.IsRead(request.Method.Method),
            "A signed GET or HEAD has no body."
        );
        Require(
            request.Content is null || IsJson(request.Content),
            "The body of a signed call is application/json in UTF-8, without an encoding."
        );
        // With it, .NET may send the command twice by itself.
        Require(
            request.Headers.ExpectContinue != true
                || SignedCallFormat.IsRead(request.Method.Method),
            "A signed command has no Expect header."
        );
        Require(
            !request.Headers.Contains("Host")
                && !request.Headers.Contains("Authorization")
                && !request.Headers.Contains("Cookie"),
            "A signed call has no Host, Authorization or Cookie header of its own."
        );
    }

    // As sent, also when a value was added without validation.
    private static bool IsJson(HttpContent content) =>
        !content.Headers.NonValidated.Contains("Content-Encoding")
        && content.Headers.NonValidated.TryGetValues(
            "Content-Type",
            out HeaderStringValues type
        )
        && SignedCallFormat.IsJson(type.ToString());

    // Kept in the content, so that what is sent is what was signed, also when
    // a handler of the host sends the request again.
    private static async Task<byte[]> ReadAsync(
        HttpContent content,
        CancellationToken cancellationToken
    )
    {
        const string tooLarge =
            "The body of a signed call has 65536 bytes at most.";
        try
        {
            await content.LoadIntoBufferAsync(
                SignedCallFormat.MaximumBodyBytes,
                cancellationToken
            );
        }
        catch (HttpRequestException error)
            when (error.HttpRequestError
                == HttpRequestError.ConfigurationLimitExceeded
            )
        {
            throw new InvalidOperationException(tooLarge);
        }
        byte[] body = await content.ReadAsByteArrayAsync(cancellationToken);
        // A content that was kept before was not measured.
        Require(body.Length <= SignedCallFormat.MaximumBodyBytes, tooLarge);
        return body;
    }

    private SignedCallHeaders Sign(HttpRequestMessage request, byte[] body)
    {
        SignedCallOrder order = request.GetSignedCallOrder()
            ?? throw new InvalidOperationException(
                "A signed call needs a person: call SignFor on the request."
            );
        return signer.Sign(
            request.Method.Method,
            // What the connection writes as the request target.
            request.RequestUri!.PathAndQuery,
            _receiver,
            order,
            body
        );
    }
}

// The private key of the service, and what it signs with it.
internal sealed class SignedCallSigner(
    SignedCallSignerOptions options,
    TimeProvider time
)
{
    private readonly string _authority = options.Authority;

    public SignedCallPrivateKeyFile File { get; } =
        new(options.Name, options.KeyFile);

    // With a new request id each time.
    public SignedCallHeaders Sign(
        string method,
        string target,
        string receiver,
        SignedCallOrder order,
        ReadOnlySpan<byte> body
    )
    {
        SignedCallPerson person = order.Person;
        if (
            person.Subject is not { } subject
            || subject.Authority != _authority
        )
        {
            throw new InvalidOperationException(
                "The person of a signed call is not of the authority of AddTasselliSignedCallSigner."
            );
        }
        return SignedCallFormat.Sign(
            File.Key,
            method,
            target,
            receiver,
            subject.UserId,
            person.AccountId,
            order.Context,
            body,
            time.GetUtcNow(),
            SignedCallFormat.NewRequestId()
        );
    }
}

// The connections of a client. New root certificates get new connections, and
// those made under the earlier ones take no further request.
internal sealed class SignedCallTransport(SignedCallRootsFile? roots)
    : HttpMessageHandler
{
    private static readonly TimeSpan ConnectionLifetime = TimeSpan.FromMinutes(
        2
    );

    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";

    private readonly Lock _gate = new();
    private X509Certificate2[]? _trusted;
    private HttpMessageInvoker? _connections;

    // No redirects, cookies or proxy, and no trace headers: the values that a
    // receiver may use are signed. Without them there is no client span.
    internal static SocketsHttpHandler CreateHandler(
        X509Certificate2[]? trusted
    )
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            PooledConnectionLifetime = ConnectionLifetime,
            ActivityHeadersPropagator = null,
        };
        if (trusted is not null)
        {
            // As for ExclusiveTrustedRoots: nothing is downloaded, and the
            // roots of the system do not count.
            var policy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                RevocationMode = X509RevocationMode.NoCheck,
                DisableCertificateDownloads = true,
            };
            policy.ApplicationPolicy.Add(new Oid(ServerAuthentication));
            policy.CustomTrustStore.AddRange(trusted);
            handler.SslOptions.CertificateChainPolicy = policy;
        }
        return handler;
    }

    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken
    ) => Connections().SendAsync(request, cancellationToken);

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            lock (_gate)
            {
                _connections?.Dispose();
            }
        }
        base.Dispose(disposing);
    }

    // The earlier connections are not disposed, because a request may still be
    // about to use them. They close when they are idle or too old.
    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The invoker owns and disposes the handler."
    )]
    private HttpMessageInvoker Connections()
    {
        X509Certificate2[]? current = roots?.Roots;
        lock (_gate)
        {
            if (_connections is null || !ReferenceEquals(_trusted, current))
            {
                _connections = new(CreateHandler(current));
                _trusted = current;
            }
            return _connections;
        }
    }
}
