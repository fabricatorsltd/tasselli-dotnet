using Microsoft.AspNetCore.Http;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;
using Xunit;

namespace Tasselli.Tests;

public sealed class ConditionalRequestsTests
{
    [Fact]
    public void IfMatchComparesTheQuotedTagStrongly()
    {
        DefaultHttpContext context = new();
        context.Request.Headers.IfMatch = "\"v-7\"";
        Assert.True(context.Request.CheckIfMatch("v-7").IsSuccess);
        Assert.IsType<PreconditionFailedError>(
            context.Request.CheckIfMatch("V-7").Error
        );
        context.Request.Headers.IfMatch = "W/\"v-7\"";
        Assert.IsType<PreconditionFailedError>(
            context.Request.CheckIfMatch("v-7").Error
        );
        context.Request.Headers.IfMatch = "\"\"";
        Assert.True(context.Request.CheckIfMatch("").IsSuccess);
        context.Request.Headers.IfMatch = "";
        Assert.IsType<PreconditionFailedError>(
            context.Request.CheckIfMatch("v-7").Error
        );
        context.Request.Headers.Remove("If-Match");
        Assert.IsType<PreconditionRequiredError>(
            context.Request.CheckIfMatch("v-7").Error
        );
        Assert.True(context.Request.CheckIfMatch(null, false).IsSuccess);
    }

    [Theory]
    [InlineData("a b")]
    [InlineData("a\"b")]
    [InlineData("caf\u00e9")]
    [InlineData("a\tb")]
    public void TagsOutsideTheEntityTagGrammarThrow(string tag)
    {
        DefaultHttpContext context = new();
        context.Request.Headers.IfMatch = "*";
        Assert.Throws<ArgumentException>(() =>
            context.Request.CheckIfMatch(tag)
        );
        Assert.Throws<ArgumentException>(() =>
            context.Response.SetEntityTag(tag)
        );
    }

    [Fact]
    public void SetEntityTagQuotesTheTag()
    {
        DefaultHttpContext context = new();
        context.Response.SetEntityTag("42");
        Assert.Equal("\"42\"", context.Response.Headers.ETag.ToString());
        Assert.Throws<ArgumentNullException>(() =>
            context.Response.SetEntityTag(null!)
        );
    }
}
