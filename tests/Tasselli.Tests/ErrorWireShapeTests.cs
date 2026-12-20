using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;
using Xunit;

namespace Tasselli.Tests;

/// <summary>
/// The kernel's generic error subtypes serialize their members without any runtime registration, and their JSON is
/// the wire contract clients read (golden strings), under the ASP.NET web defaults and under plain camel case. The
/// options here never call AddErrorPolymorphism, so only the attributes on Error are in play. The class shares the
/// ErrorHttpStatus collection, so the static status override never changes under it.
/// </summary>
[Collection(nameof(ErrorHttpStatus))]
public sealed class ErrorWireShapeTests
{
    private static readonly JsonSerializerOptions Web = new(
        JsonSerializerDefaults.Web
    );
    private static readonly JsonSerializerOptions Camel = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    public static TheoryData<Error, string> Golden =>
        new()
        {
            {
                new FieldValidationError(
                    "Billing.TooLong",
                    "Too long.",
                    "vatNumber",
                    28
                ),
                """{"field":"vatNumber","max":28,"code":"Billing.TooLong","description":"Too long.","type":1}"""
            },
            {
                new FieldValidationError(
                    "Billing.Required",
                    "Required.",
                    "postalCode"
                ),
                """{"field":"postalCode","max":null,"code":"Billing.Required","description":"Required.","type":1}"""
            },
            {
                new ValidationError([new FieldValidationError("a", "b", "c")]),
                """{"errors":[{"field":"c","max":null,"code":"a","description":"b","type":1}],"code":"Validation.General","description":"One or more validation errors occurred","type":1}"""
            },
            {
                new RetryAfterError(
                    "Integrations.RateLimited",
                    "Slow down.",
                    0
                ),
                """{"retryAfterSeconds":1,"code":"Integrations.RateLimited","description":"Slow down.","type":0}"""
            },
            {
                new LimitExceededError("members", 5, 5),
                """{"limitKey":"members","max":5,"used":5,"code":"Licensing.LimitExceeded","description":"Plan limit reached for \u0027members\u0027 (5 of 5).","type":4}"""
            },
            {
                new ImpersonationRefusedError("OAuthConnect", true),
                """{"action":"OAuthConnect","subjectAllowed":true,"code":"Impersonation.ActorRefused","description":"Not available while impersonating: the user has to do this from their own account.","type":4}"""
            },
            {
                new ImpersonationRefusedError("Consent", null),
                """{"action":"Consent","subjectAllowed":null,"code":"Impersonation.ActorRefused","description":"Not available while impersonating: the user has to do this from their own account.","type":4}"""
            },
            {
                new ActionConfirmationRequiredError(
                    "q3J0Q2xkYm9yZ2l4aWV6Yw",
                    "project.delete",
                    "required",
                    new ActionConfirmationResource("project", "Billing API"),
                    1,
                    new ActionConfirmationPhrase("Billing API", false),
                    new ActionConfirmationAssurance("multiFactor", 300),
                    ["passkey", "totp"],
                    5,
                    new DateTimeOffset(2026, 12, 4, 10, 5, 0, TimeSpan.Zero)
                ),
                """{"challengeId":"q3J0Q2xkYm9yZ2l4aWV6Yw","action":"project.delete","reason":"required","resource":{"kind":"project","displayName":"Billing API"},"count":1,"phrase":{"text":"Billing API","caseSensitive":false},"assurance":{"level":"multiFactor","maximumAgeSeconds":300},"methods":["passkey","totp"],"attemptsLeft":5,"expiresAt":"2026-12-04T10:05:00+00:00","code":"Authentication.ActionConfirmationRequired","description":"This action needs confirmation.","type":5}"""
            },
            {
                new ActionConfirmationRequiredError(
                    "q3J0Q2xkYm9yZ2l4aWV6Yw",
                    "project.archive",
                    "changed",
                    new ActionConfirmationResource("project", "Billing API"),
                    3,
                    null,
                    null,
                    [],
                    5,
                    new DateTimeOffset(2026, 12, 4, 10, 5, 0, TimeSpan.Zero)
                ),
                """{"challengeId":"q3J0Q2xkYm9yZ2l4aWV6Yw","action":"project.archive","reason":"changed","resource":{"kind":"project","displayName":"Billing API"},"count":3,"phrase":null,"assurance":null,"methods":[],"attemptsLeft":5,"expiresAt":"2026-12-04T10:05:00+00:00","code":"Authentication.ActionConfirmationRequired","description":"This action needs confirmation.","type":5}"""
            },
            {
                new ActionPhraseMismatchError(4),
                """{"attemptsLeft":4,"code":"Authentication.ActionPhraseMismatch","description":"The phrase does not match.","type":0}"""
            },
            {
                new ActionAlreadyCompletedError(
                    "q3J0Q2xkYm9yZ2l4aWV6Yw",
                    new DateTimeOffset(2026, 12, 4, 10, 6, 0, TimeSpan.Zero)
                ),
                """{"confirmationId":"q3J0Q2xkYm9yZ2l4aWV6Yw","consumedAt":"2026-12-04T10:06:00+00:00","code":"Authentication.ActionAlreadyCompleted","description":"This action was already completed.","type":4}"""
            },
            {
                new AccessPolicyUnavailableError(),
                """{"code":"Authentication.AccessPolicyUnavailable","description":"The access policy is unavailable; try again later.","type":0}"""
            },
            {
                new MfaSetupRequiredError(true),
                """{"factorElsewhere":true,"code":"Authentication.MfaSetupRequired","description":"A second factor must be set up.","type":9}"""
            },
            {
                new PresenceUnavailableError(),
                """{"code":"Presence.Unavailable","description":"Presence is unavailable; try again later.","type":0}"""
            },
            {
                new SearchUnavailableError(),
                """{"code":"Search.Unavailable","description":"Search is unavailable; try again later.","type":0}"""
            },
            {
                new UsageUnavailableError(),
                """{"code":"Usage.Unavailable","description":"Usage memory is unavailable; try again later.","type":0}"""
            },
            {
                new PreconditionRequiredError(),
                """{"code":"Precondition.Required","description":"This write needs an If-Match header.","type":0}"""
            },
            {
                new PreconditionFailedError(),
                """{"code":"Precondition.Failed","description":"The resource has changed; read it again before writing.","type":0}"""
            },
        };

    [Theory]
    [MemberData(nameof(Golden))]
    public void Kernel_subtypes_serialize_without_registration(
        Error error,
        string expected
    )
    {
        Assert.Equal(expected, JsonSerializer.Serialize(error, Web));
        Assert.Equal(expected, JsonSerializer.Serialize(error, Camel));
    }

    [Fact]
    public void Retry_after_seconds_is_at_least_one()
    {
        Assert.Equal(1, new RetryAfterError("x", "y", -5).RetryAfterSeconds);
        Assert.Equal(30, new RetryAfterError("x", "y", 30).RetryAfterSeconds);
    }

    [Fact]
    public void Generic_subtypes_map_to_their_status()
    {
        Assert.Equal(
            422,
            ErrorHttpStatus.Resolve(new FieldValidationError("x", "y", "f"))
        );
        Assert.Equal(
            409,
            ErrorHttpStatus.Resolve(new LimitExceededError("k", 1, 1))
        );
        Assert.Equal(
            409,
            ErrorHttpStatus.Resolve(new ImpersonationRefusedError("a", null))
        );
        Assert.Equal(
            403,
            ErrorHttpStatus.Resolve(new MfaSetupRequiredError(true))
        );
        Assert.Equal(
            429,
            ErrorHttpStatus.Resolve(new RetryAfterError("x", "y", 5))
        );
        Assert.Equal(
            403,
            ErrorHttpStatus.Resolve(
                new ActionConfirmationRequiredError(
                    "c",
                    "a",
                    "required",
                    new ActionConfirmationResource("k", "n"),
                    1,
                    null,
                    null,
                    [],
                    5,
                    DateTimeOffset.UnixEpoch
                )
            )
        );
        Assert.Equal(
            400,
            ErrorHttpStatus.Resolve(new ActionPhraseMismatchError(2))
        );
        Assert.Equal(
            409,
            ErrorHttpStatus.Resolve(
                new ActionAlreadyCompletedError("c", DateTimeOffset.UnixEpoch)
            )
        );
        Assert.Equal(
            503,
            ErrorHttpStatus.Resolve(new AccessPolicyUnavailableError())
        );
        Assert.Equal(
            503,
            ErrorHttpStatus.Resolve(new PresenceUnavailableError())
        );
        Assert.Equal(
            503,
            ErrorHttpStatus.Resolve(new SearchUnavailableError())
        );
        Assert.Equal(
            503,
            ErrorHttpStatus.Resolve(new UsageUnavailableError())
        );
        Assert.Equal(
            428,
            ErrorHttpStatus.Resolve(new PreconditionRequiredError())
        );
        Assert.Equal(
            412,
            ErrorHttpStatus.Resolve(new PreconditionFailedError())
        );
    }

    [Fact]
    public async Task Retry_after_error_answers_429_with_the_header()
    {
        DefaultHttpContext context = new()
        {
            RequestServices = new ServiceCollection()
                .AddLogging()
                .BuildServiceProvider(),
        };
        context.Response.Body = new MemoryStream();

        IResult result = Result
            .Failure(
                new RetryAfterError("Provider.RateLimited", "Slow down.", 42)
            )
            .ToApiResult();
        await result.ExecuteAsync(context);

        Assert.Equal(429, context.Response.StatusCode);
        Assert.Equal(
            429,
            Assert.IsAssignableFrom<IStatusCodeHttpResult>(result).StatusCode
        );
        Assert.Equal("42", context.Response.Headers.RetryAfter.ToString());
        context.Response.Body.Position = 0;
        using JsonDocument body = await JsonDocument.ParseAsync(
            context.Response.Body
        );
        Assert.Equal(
            42,
            body.RootElement.GetProperty("error")
                .GetProperty("retryAfterSeconds")
                .GetInt32()
        );
    }

    [Fact]
    public async Task Other_errors_carry_no_retry_after_header()
    {
        DefaultHttpContext context = new()
        {
            RequestServices = new ServiceCollection()
                .AddLogging()
                .BuildServiceProvider(),
        };
        context.Response.Body = new MemoryStream();

        await Result
            .Failure(new LimitExceededError("k", 1, 1))
            .ToApiResult()
            .ExecuteAsync(context);

        Assert.Equal(409, context.Response.StatusCode);
        Assert.False(context.Response.Headers.ContainsKey("Retry-After"));
    }

    [Fact]
    public async Task Retry_after_header_follows_the_resolved_status()
    {
        ErrorHttpStatus.Configure(error =>
            error is RetryAfterError ? 400 : null
        );
        try
        {
            DefaultHttpContext context = new()
            {
                RequestServices = new ServiceCollection()
                    .AddLogging()
                    .BuildServiceProvider(),
            };
            context.Response.Body = new MemoryStream();

            IResult result = Result
                .Failure(new RetryAfterError("x", "y", 5))
                .ToApiResult();
            await result.ExecuteAsync(context);

            Assert.Equal(400, context.Response.StatusCode);
            Assert.False(context.Response.Headers.ContainsKey("Retry-After"));
        }
        finally
        {
            ErrorHttpStatus.Reset();
        }
    }

    [Fact]
    public void Retry_after_result_keeps_the_envelope_reachable()
    {
        IResult result = Result
            .Failure(new RetryAfterError("x", "y", 5))
            .ToApiResult();

        ResultEnvelope<object> envelope = Assert.IsType<ResultEnvelope<object>>(
            Assert.IsAssignableFrom<IValueHttpResult>(result).Value
        );
        Assert.IsType<RetryAfterError>(envelope.Error);
    }
}
