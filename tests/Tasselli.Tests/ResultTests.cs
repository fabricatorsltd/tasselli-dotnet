using Tasselli.Kernel.Common;
using Xunit;

namespace Tasselli.Tests;

public sealed class ResultTests
{
    [Fact]
    public void Success_preserves_the_value_and_failure_does_not_expose_it()
    {
        Result<string> success = Result.Success("value");
        Result<string> failure = Result.Failure<string>(
            Error.Failure("test.failure", "Expected failure.")
        );

        Assert.Equal("value", success.Value);
        Assert.Throws<InvalidOperationException>(() => failure.Value);
    }

    [Fact]
    public void Success_carries_the_empty_none_error()
    {
        Result success = Result.Success();

        Assert.Same(Error.None, success.Error);
        Assert.Equal(string.Empty, Error.None.Code);
        Assert.Equal(string.Empty, Error.None.Description);
        Assert.Equal(ErrorType.Failure, Error.None.Type);
    }

    [Fact]
    public void Null_implicit_conversion_retains_its_failure_contract()
    {
        Result<string> result = (string?)null;

        Assert.True(result.IsFailure);
        Assert.Equal(Error.NullValue, result.Error);
        Assert.Throws<InvalidOperationException>(() => result.Value);
    }
}
