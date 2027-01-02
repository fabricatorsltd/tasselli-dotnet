using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Http.Timeouts;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;
using Tasselli.Application.Idempotency;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

// The request of an endpoint with a key, around its filters and the writing of
// its response: a filter alone sees neither the bytes of the body, which are
// bound before it, nor those of the response, which are written after it. The
// record is completed before the response is sent, so a client that has an
// answer can repeat the request and get the same one.
internal sealed class IdempotencyRecorder
{
    private IIdempotencyStore? _store;
    private IdempotencyRequest? _request;
    private Guid _leaseToken;

    internal byte[] BodyHash { get; }

    // The handler came back with its result: what fails now is the writing.
    internal bool Returned { get; set; }

    // The handler asked that a repeat runs the operation again.
    internal bool Forgotten { get; set; }

    private IdempotencyRecorder(byte[] bodyHash) => BodyHash = bodyHash;

    internal async Task<IdempotencyClaim> ClaimAsync(
        IIdempotencyStore store,
        IdempotencyRequest request,
        TimeSpan lease,
        CancellationToken cancellationToken
    )
    {
        IdempotencyClaim claim = await store.ClaimAsync(
            request,
            lease,
            cancellationToken
        );
        if (claim.Outcome == IdempotencyOutcome.Claimed)
        {
            (_store, _request, _leaseToken) = (
                store,
                request,
                claim.LeaseToken
            );
        }
        return claim;
    }

    internal static async Task InvokeAsync(
        HttpContext http,
        RequestDelegate next,
        IdempotencyMetadata metadata
    )
    {
        // Without a key nothing changes; the filter refuses an invalid one.
        if (
            !IdempotencyFilter.IsKey(
                http.Request.Headers[IdempotencyFilter.Header]
            )
        )
        {
            await next(http);
            return;
        }
        // A form that failed the check of its token cannot be read, and no
        // handler runs on it: the filter answers without a recorder.
        if (
            http.Features.Get<IAntiforgeryValidationFeature>() is
            { IsValid: false }
        )
        {
            await next(http);
            return;
        }
        IServiceProvider services = http.RequestServices;
        TasselliIdempotencyOptions options = services
            .GetRequiredService<IOptions<TasselliIdempotencyOptions>>()
            .Value;
        TimeProvider clock = services.GetRequiredService<TimeProvider>();
        if (
            await ReadAsync(http.Request, options.MaximumBodyBytes)
            is not { } bodyHash
        )
        {
            await new IdempotencyDenial(
                Error.Failure(
                    IdempotencyErrors.BodyTooLarge,
                    "The body is too large for a request with an Idempotency-Key."
                ),
                StatusCodes.Status413PayloadTooLarge,
                metadata.Operation
            ).ExecuteAsync(http);
            return;
        }

        // A client that goes away is the reason why a key exists: the
        // operation goes on without it and records its response. It still ends
        // with the request timeout of the endpoint, and before its lease does.
        CancellationToken client = http.RequestAborted;
        using var lease = new CancellationTokenSource(options.Lease, clock);
        using var ends = CancellationTokenSource.CreateLinkedTokenSource(
            lease.Token,
            http.Features.Get<IHttpRequestTimeoutFeature>()?.RequestTimeoutToken
                ?? CancellationToken.None
        );
        IHttpResponseBodyFeature original =
            http.Features.GetRequiredFeature<IHttpResponseBodyFeature>();
        await using var stream = new RecordedStream(
            original.Stream,
            options.MaximumResponseBytes
        );
        var captured = new StreamResponseBodyFeature(stream);
        StringValues cookies = http.Response.Headers.SetCookie;
        // Copies, so that the same text written by the endpoint is another
        // string.
        string?[] cacheControl =
        [
            .. http.Response.Headers.CacheControl.Select(value =>
                value is null
                || ReferenceEquals(value, SessionHttpTransport.NoStore)
                    ? value
                    : new string(value.AsSpan())
            ),
        ];
        if (cacheControl.Length > 0)
        {
            http.Response.Headers.CacheControl = cacheControl;
        }
        var recorder = new IdempotencyRecorder(bodyHash);
        http.RequestAborted = ends.Token;
        http.Features.Set(recorder);
        http.Features.Set<IHttpResponseBodyFeature>(captured);
        try
        {
            await next(http);
            await captured.CompleteAsync();
        }
        catch
        {
            // A success that was on its way to the client is done. After the
            // end of its token nobody knows whether the operation saved its
            // change: the row stays until the lease ends.
            if (
                !recorder.Forgotten
                && IsDone(http.Response)
                && (
                    stream.Passed
                    || recorder.Returned && ends.IsCancellationRequested
                )
            )
            {
                await recorder.CompleteAsync(
                    http,
                    metadata,
                    null,
                    clock.GetUtcNow() + options.Window
                );
            }
            else if (recorder.Forgotten || !ends.IsCancellationRequested)
            {
                await recorder.ReleaseAsync(http, metadata);
            }
            throw;
        }
        finally
        {
            http.Features.Set(original);
            http.Features.Set<IdempotencyRecorder>(null);
            http.Features.Set<IIdempotencyFeature>(null);
            http.RequestAborted = client;
        }
        // Whoever writes a response to an ended token stops without an error,
        // so this one may be cut: it is neither recorded nor sent.
        bool cut =
            ends.IsCancellationRequested && recorder._request is not null;
        if (recorder.Forgotten)
        {
            await recorder.ReleaseAsync(http, metadata);
        }
        else if (IsDone(http.Response))
        {
            bool record =
                metadata.RecordResponse
                && !cut
                && !stream.Passed
                && http.Response.Headers.SetCookie == cookies
                && !IsNoStore(http.Response, cacheControl);
            await recorder.CompleteAsync(
                http,
                metadata,
                record
                    ? IdempotencyResponse.Write(
                        http.Response,
                        options.ResponseHeaders,
                        stream.ToArray()
                    )
                    : null,
                clock.GetUtcNow() + options.Window
            );
        }
        else if (!cut)
        {
            await recorder.ReleaseAsync(http, metadata);
        }
        if (cut && stream.Passed)
        {
            // The client must not take the part it has for the whole.
            http.Abort();
            return;
        }
        if (cut && IsDone(http.Response))
        {
            IdempotencyResponse.Clear(http.Response);
            // A forgotten key runs again, so its repeat is the way on.
            await (
                recorder.Forgotten
                    ? IdempotencyFilter.InProgress(metadata)
                    : IdempotencyFilter.NotRecorded(metadata)
            ).ExecuteAsync(http);
            return;
        }
        try
        {
            await stream.SendAsync(client);
        }
        catch (Exception) when (client.IsCancellationRequested)
        {
            // Nobody is there to read it.
        }
    }

    // A redirect after a write is a success too.
    private static bool IsDone(HttpResponse response) =>
        response.StatusCode is >= 200 and < 400;

    // The hash of the body, which the endpoint can read afterwards; null when
    // it is over the limit. A form that somebody read before, such as the
    // check of an antiforgery token, is hashed as it was parsed: its bytes are
    // gone.
    private static async Task<byte[]?> ReadAsync(
        HttpRequest request,
        int maximum
    )
    {
        if (request.ContentLength > maximum)
        {
            return null;
        }
        CancellationToken cancellationToken = request
            .HttpContext
            .RequestAborted;
        if (request.HttpContext.Features.Get<IFormFeature>()?.Form is { } form)
        {
            return await ReadAsync(form, maximum, cancellationToken);
        }
        if (request.Body.CanSeek)
        {
            request.Body.Position = 0;
        }
        using var body = new MemoryStream();
        byte[] buffer = new byte[16 * 1024];
        int read;
        while (
            (read = await request.Body.ReadAsync(buffer, cancellationToken)) > 0
        )
        {
            if (body.Length + read > maximum)
            {
                return null;
            }
            await body.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
        }
        if (
            body.Length == 0
            && (
                request.ContentLength > 0
                || request.ContentLength is null
                    && request
                        .HttpContext.Features.Get<IHttpRequestBodyDetectionFeature>()
                        ?.CanHaveBody == true
            )
        )
        {
            // Taken for an empty one, any other body would be a repeat.
            throw new InvalidOperationException(
                "The body of a request with an Idempotency-Key was read before the endpoint. Call EnableBuffering before the middleware that reads it."
            );
        }
        byte[] bytes = body.ToArray();
        request.Body = new MemoryStream(bytes, writable: false);
        return SHA256.HashData(bytes);
    }

    private static async Task<byte[]?> ReadAsync(
        IFormCollection form,
        int maximum,
        CancellationToken cancellationToken
    )
    {
        long size =
            form.Sum(field =>
                (long)Encoding.UTF8.GetByteCount(field.Key)
                + field.Value.Sum(value =>
                    (long)Encoding.UTF8.GetByteCount(value ?? "")
                )
            ) + form.Files.Sum(file => file.Length);
        if (size > maximum)
        {
            return null;
        }
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        IdempotencyFilter.Append(hash, "form");
        foreach (
            (string key, StringValues values) in form.OrderBy(
                field => field.Key,
                StringComparer.Ordinal
            )
        )
        {
            IdempotencyFilter.Append(hash, key);
            foreach (string? value in values)
            {
                IdempotencyFilter.Append(hash, value);
            }
            IdempotencyFilter.Append(hash, null);
        }
        foreach (IFormFile file in form.Files)
        {
            IdempotencyFilter.Append(hash, file.Name);
            IdempotencyFilter.Append(hash, file.FileName);
            IdempotencyFilter.Append(hash, file.ContentType);
            await using Stream content = file.OpenReadStream();
            hash.AppendData(
                await SHA256.HashDataAsync(content, cancellationToken)
            );
        }
        return hash.GetHashAndReset();
    }

    // Whether the endpoint asks not to store its response. The session puts
    // no-store on every response, and a middleware may do it before: neither
    // says anything about this one.
    private static bool IsNoStore(HttpResponse response, string?[] before) =>
        response.Headers.CacheControl.Any(value =>
            value?.Contains(
                CacheControlHeaderValue.NoStoreString,
                StringComparison.OrdinalIgnoreCase
            ) == true
            && !ReferenceEquals(value, SessionHttpTransport.NoStore)
            && !before.Any(item => ReferenceEquals(item, value))
        );

    private async Task CompleteAsync(
        HttpContext http,
        IdempotencyMetadata metadata,
        byte[]? response,
        DateTimeOffset expires
    )
    {
        if (_store is not { } store)
        {
            return;
        }
        try
        {
            await store.CompleteAsync(
                _request!,
                _leaseToken,
                response,
                expires,
                CancellationToken.None
            );
        }
        catch (Exception error)
        {
            // The operation is done and its answer goes out; a repeat after
            // the lease runs it again.
            Log(http, metadata, "completed", error);
        }
    }

    private async Task ReleaseAsync(
        HttpContext http,
        IdempotencyMetadata metadata
    )
    {
        if (_store is not { } store)
        {
            return;
        }
        try
        {
            await store.ReleaseAsync(
                _request!,
                _leaseToken,
                CancellationToken.None
            );
        }
        catch (Exception error)
        {
            // A repeat answers 409 until the lease ends.
            Log(http, metadata, "released", error);
        }
    }

    private static void Log(
        HttpContext http,
        IdempotencyMetadata metadata,
        string step,
        Exception error
    ) =>
        http
            .RequestServices.GetRequiredService<ILoggerFactory>()
            .CreateLogger(IdempotencyFilter.LoggerName)
            .LogError(
                "The Idempotency-Key of operation {Operation} could not be {Step}: {ErrorType}.",
                metadata.Operation,
                step,
                error.GetType().Name
            );
}

// Keeps the response until the record is written. Over the limit it passes
// everything on as it comes, so a large response is never held in memory.
internal sealed class RecordedStream(Stream target, int maximum) : Stream
{
    private readonly MemoryStream _kept = new();

    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    // Whether the response went out before it ended.
    internal bool Passed { get; private set; }

    public override async ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer,
        CancellationToken cancellationToken = default
    )
    {
        if (!Passed && _kept.Length + buffer.Length <= maximum)
        {
            _kept.Write(buffer.Span);
            return;
        }
        if (!Passed)
        {
            Passed = true;
            await SendKeptAsync(cancellationToken);
        }
        await target.WriteAsync(buffer, cancellationToken);
    }

    public override Task WriteAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken
    ) => WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override void Write(byte[] buffer, int offset, int count)
    {
        if (!Passed && _kept.Length + count <= maximum)
        {
            _kept.Write(buffer, offset, count);
            return;
        }
        if (!Passed)
        {
            Passed = true;
            target.Write(_kept.GetBuffer(), 0, (int)_kept.Length);
            _kept.SetLength(0);
        }
        target.Write(buffer, offset, count);
    }

    public override Task FlushAsync(CancellationToken cancellationToken) =>
        Passed ? target.FlushAsync(cancellationToken) : Task.CompletedTask;

    public override void Flush()
    {
        if (Passed)
        {
            target.Flush();
        }
    }

    public override int Read(byte[] buffer, int offset, int count) =>
        throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) =>
        throw new NotSupportedException();

    public override void SetLength(long value) =>
        throw new NotSupportedException();

    internal byte[] ToArray() => _kept.ToArray();

    // The end of a response that was kept; nothing when it went out already.
    internal Task SendAsync(CancellationToken cancellationToken) =>
        Passed ? Task.CompletedTask : SendKeptAsync(cancellationToken);

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _kept.Dispose();
        }
        base.Dispose(disposing);
    }

    private async Task SendKeptAsync(CancellationToken cancellationToken)
    {
        if (_kept.Length > 0)
        {
            await target.WriteAsync(
                _kept.GetBuffer().AsMemory(0, (int)_kept.Length),
                cancellationToken
            );
            _kept.SetLength(0);
        }
    }
}
