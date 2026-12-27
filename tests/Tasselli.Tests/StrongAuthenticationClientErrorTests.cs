using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.Common;
using Xunit;

namespace Tasselli.Tests;

// The client error of each listed strong authentication code: code, type
// and the description the client reads.
public sealed class StrongAuthenticationClientErrorTests
{
    [Theory]
    [InlineData(
        "Authentication.Conflict",
        ErrorType.Conflict,
        "The request conflicts with the current state."
    )]
    [InlineData(
        "Authentication.AccountNotLinked",
        ErrorType.Forbidden,
        "The external account is not linked."
    )]
    [InlineData(
        "Authentication.LastLoginMethod",
        ErrorType.Conflict,
        "The last sign-in method cannot be removed."
    )]
    [InlineData(
        "Authentication.MethodUnavailable",
        ErrorType.Forbidden,
        "The request is not allowed."
    )]
    [InlineData(
        "Authentication.ClientRejected",
        ErrorType.Forbidden,
        "The request is not allowed."
    )]
    [InlineData(
        "Authentication.CsrfRejected",
        ErrorType.Forbidden,
        "The request is not allowed."
    )]
    public void A_listed_code_keeps_its_type_and_description(
        string code,
        ErrorType type,
        string description
    )
    {
        Error error = Assert.IsType<Error>(
            new StrongAuthenticationException(code).ClientError
        );

        Assert.Equal(code, error.Code);
        Assert.Equal(type, error.Type);
        Assert.Equal(description, error.Description);
    }

    [Fact]
    public void An_account_block_and_an_unavailable_policy_keep_their_subtypes()
    {
        Assert.IsType<AccountBlockedError>(
            new StrongAuthenticationException(
                "Authentication.AccountBlocked"
            ).ClientError
        );
        Assert.IsType<AccessPolicyUnavailableError>(
            new StrongAuthenticationException(
                AccessPolicyUnavailableError.DefaultCode
            ).ClientError
        );
        Assert.Null(new StrongAuthenticationException("").ClientError);
    }
}
