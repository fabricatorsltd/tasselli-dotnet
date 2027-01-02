using Microsoft.AspNetCore.Http;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>Trusted host configuration of the Idempotency-Key header.</summary>
public sealed class TasselliIdempotencyOptions
{
    /// <summary>How long a repeat gets the recorded response; 1 minute to 30 days, default 24 hours. Afterwards the same key runs the operation again.</summary>
    public TimeSpan Window { get; set; } = TimeSpan.FromHours(24);

    /// <summary>How long a running request holds its key; 30 seconds to 1 hour, default 5 minutes. RequestAborted ends within it for the handler. When a process dies, a repeat runs the operation again after this time.</summary>
    public TimeSpan Lease { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Largest request body with a key; 1 KiB to 16 MiB, default 1 MiB. It is held in memory. A larger one answers 413.</summary>
    public int MaximumBodyBytes { get; set; } = 1024 * 1024;

    /// <summary>Largest response body that is recorded; 0 to 1 MiB, default 64 KiB. A larger one is sent as it is, and a repeat answers 409 Idempotency.ResponseNotRecorded.</summary>
    public int MaximumResponseBytes { get; set; } = 64 * 1024;

    /// <summary>Response headers that a repeat gets too, next to Content-Type, Content-Encoding, Content-Language, Content-Disposition, ETag, Last-Modified, Link and Location; at most 16 names. Set-Cookie is refused.</summary>
    public IList<string> ResponseHeaders { get; } = [];

    /// <summary>Names the caller of a request that has neither a Tasselli session nor the identity of an API key consumer, for example issuer and subject of a token of another issuer. Two callers must never get one name: a caller gets the recorded responses of its name. Null or an empty text refuses the request.</summary>
    public Func<HttpContext, string?>? Caller { get; set; }

    /// <summary>What else separates requests of one caller, such as the tenant of a host that takes it from a header or the host name and does not run the endpoint in a Tasselli tenant. A repeat with another value is another request.</summary>
    public Func<HttpContext, string?>? Partition { get; set; }

    public override string ToString() => "[idempotency options]";

    internal bool IsValid() =>
        Window >= TimeSpan.FromMinutes(1)
        && Window <= TimeSpan.FromDays(30)
        && Lease >= TimeSpan.FromSeconds(30)
        && Lease <= TimeSpan.FromHours(1)
        && MaximumBodyBytes is >= 1024 and <= 16 * 1024 * 1024
        && MaximumResponseBytes is >= 0 and <= 1024 * 1024
        && ResponseHeaders.Count <= 16
        && ResponseHeaders.All(name =>
            !string.IsNullOrWhiteSpace(name)
            && name.All(item => char.IsAsciiLetterOrDigit(item) || item == '-')
            && !IdempotencyResponse.IsRefused(name)
        );
}

/// <summary>The rules of one endpoint of AcceptTasselliIdempotencyKey.</summary>
public sealed class TasselliIdempotencyPolicy
{
    /// <summary>Refuses a request without the header with 400 Idempotency.KeyRequired; off by default, and such a request then runs as if the endpoint had no policy.</summary>
    public bool Required { get; set; }

    /// <summary>On by default. Turn it off when the response carries a secret: the request still runs once, and a repeat answers 409 Idempotency.ResponseNotRecorded.</summary>
    public bool RecordResponse { get; set; } = true;
}

/// <summary>Error codes of the Idempotency-Key header.</summary>
public static class IdempotencyErrors
{
    /// <summary>400: the endpoint requires the header. Nothing ran.</summary>
    public const string KeyRequired = "Idempotency.KeyRequired";

    /// <summary>400: more than one header, or not 16 to 128 characters from A-Z, a-z, 0-9, '_' and '-'. Nothing ran.</summary>
    public const string InvalidKey = "Idempotency.InvalidKey";

    /// <summary>413: the body is larger than MaximumBodyBytes. Nothing ran.</summary>
    public const string BodyTooLarge = "Idempotency.BodyTooLarge";

    /// <summary>422: the caller used the key for another request. This one did not run; send it with a new key.</summary>
    public const string KeyReused = "Idempotency.KeyReused";

    /// <summary>409 with Retry-After: the first request still runs, or its process died. Its outcome is not known yet; repeat with the same key.</summary>
    public const string InProgress = "Idempotency.InProgress";

    /// <summary>409: the request with this key succeeded and its response was not recorded, or its lease ended before the response was written. Do not send it again; read the resource.</summary>
    public const string ResponseNotRecorded = "Idempotency.ResponseNotRecorded";

    /// <summary>503 with Retry-After: the store did not answer. This request did not run; repeat with the same key.</summary>
    public const string Unavailable = "Idempotency.Unavailable";
}

/// <summary>The keyed request a handler runs for; null in HttpContext.Features when the request carries no key. A new member comes with a default body.</summary>
public interface IIdempotencyFeature
{
    /// <summary>The operation name of the endpoint.</summary>
    string Operation { get; }

    /// <summary>64 lowercase hex characters that name the tenant, the caller, the operation and the key together. Save it with your change under a unique index: a repeat after a crash then finds the change instead of making it twice.</summary>
    string Id { get; }

    /// <summary>Forgets the key when this request ends, whatever its status: a repeat runs the operation again instead of getting this response. For a success that is not the final answer, such as a 202 for work that waits on something else. The handler must then find by itself what the first request did, for example by Id.</summary>
    void Forget() => throw new NotSupportedException();
}
