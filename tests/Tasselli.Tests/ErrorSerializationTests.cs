using System.Text.Json;
using Tasselli.Application.Security.Passwords;
using Tasselli.Kernel.Common;
using Xunit;

namespace Tasselli.Tests;

// A product-defined error subtype registered at runtime through
// ErrorPolymorphism.Register (NOT declared with a JsonDerivedType attribute on
// Error). This is the case Tasselli's extensibility must support.
public sealed record RateLimitedError()
    : Error("Test.RateLimited", "Too many requests.", ErrorType.Forbidden)
{
    public int RetryAfterSeconds { get; init; } = 30;
}

public sealed class ErrorSerializationTests : IDisposable
{
    private readonly JsonSerializerOptions _options;

    public ErrorSerializationTests()
    {
        ErrorPolymorphism.Register(
            typeof(RateLimitedError),
            typeof(AccountBlockedError)
        );
        _options = new JsonSerializerOptions().AddErrorPolymorphism();
    }

    public void Dispose() => ErrorPolymorphism.Reset();

    [Fact]
    public void Kernel_subtype_serializes_its_derived_members()
    {
        Error error = new ValidationError([
            Error.Failure("field.required", "Required."),
        ]);

        string json = JsonSerializer.Serialize(error, _options);

        Assert.Contains("Errors", json, StringComparison.Ordinal);
        Assert.Contains("field.required", json, StringComparison.Ordinal);
    }

    [Fact]
    public void Validation_error_is_still_read_back()
    {
        string json = JsonSerializer.Serialize(
            new ValidationError([Error.Failure("a", "b")])
        );

        ValidationError read = JsonSerializer.Deserialize<ValidationError>(
            json
        )!;

        Assert.Equal("Validation.General", read.Code);
        Assert.Equal("a", Assert.Single(read.Errors).Code);
    }

    [Fact]
    public void Product_subtype_serializes_its_derived_members_via_modifier()
    {
        Error error = new RateLimitedError { RetryAfterSeconds = 42 };

        string json = JsonSerializer.Serialize(error, _options);

        Assert.Contains("RetryAfterSeconds", json, StringComparison.Ordinal);
        Assert.Contains("42", json, StringComparison.Ordinal);
    }

    [Fact]
    public void Account_blocked_error_serializes_its_reason_and_code()
    {
        string json = JsonSerializer.Serialize<Error>(
            new AccountBlockedError("suspended"),
            _options
        );

        Assert.Equal(
            """{"Reason":"suspended","Code":"Authentication.AccountBlocked","Description":"The account cannot sign in.","Type":9}""",
            json
        );
    }

    [Fact]
    public void Attribute_and_modifier_subtypes_coexist_on_the_same_base()
    {
        Error validation = new ValidationError([Error.Failure("a", "b")]);
        Error rateLimited = new RateLimitedError();

        string validationJson = JsonSerializer.Serialize(validation, _options);
        string rateLimitedJson = JsonSerializer.Serialize(
            rateLimited,
            _options
        );

        Assert.Contains("Errors", validationJson, StringComparison.Ordinal);
        Assert.Contains(
            "RetryAfterSeconds",
            rateLimitedJson,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void Register_rejects_a_non_error_type()
    {
        Assert.Throws<ArgumentException>(() =>
            ErrorPolymorphism.Register(typeof(string))
        );
    }

    [Fact]
    public void Reset_removes_runtime_registrations()
    {
        ErrorPolymorphism.Reset();
        JsonSerializerOptions options =
            new JsonSerializerOptions().AddErrorPolymorphism();

        Assert.Throws<NotSupportedException>(() =>
            JsonSerializer.Serialize<Error>(new RateLimitedError(), options)
        );
    }

    [Fact]
    public void Validation_error_keeps_a_code_of_its_own_when_read_back()
    {
        var error = new ValidationError(
            "Workflows.Invalid",
            "The workflow has problems.",
            [Error.Failure("a", "b")]
        );

        ValidationError read = JsonSerializer.Deserialize<ValidationError>(
            JsonSerializer.Serialize(error)
        )!;

        Assert.Equal("Workflows.Invalid", read.Code);
        Assert.Equal("The workflow has problems.", read.Description);
        Assert.Equal("a", Assert.Single(read.Errors).Code);
    }
}
