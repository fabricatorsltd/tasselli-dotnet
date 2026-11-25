using Fabricators.Kernel.AspNetCore;
using Fabricators.Kernel.Common;
using Xunit;

namespace Fabricators.Foundation.Tests;

[Collection(nameof(ErrorHttpStatus))]
public sealed class ErrorHttpStatusTests : IDisposable
{
    public void Dispose() => ErrorHttpStatus.Reset();

    [Fact]
    public void Default_table_maps_the_base_categories()
    {
        Assert.Equal(404, ErrorHttpStatus.Resolve(Error.NotFound("x", "y")));
        Assert.Equal(409, ErrorHttpStatus.Resolve(Error.Conflict("x", "y")));
        Assert.Equal(
            401,
            ErrorHttpStatus.Resolve(Error.Unauthorized("x", "y"))
        );
        Assert.Equal(403, ErrorHttpStatus.Resolve(Error.Forbidden("x", "y")));
        Assert.Equal(422, ErrorHttpStatus.Resolve(new ValidationError([])));
        Assert.Equal(400, ErrorHttpStatus.Resolve(Error.Problem("x", "y")));
    }

    [Fact]
    public void Override_shadows_the_default_and_falls_through_on_null()
    {
        ErrorHttpStatus.Configure(error =>
            error.Code == "Test.RateLimited" ? 429 : null
        );

        Assert.Equal(
            429,
            ErrorHttpStatus.Resolve(
                new Error("Test.RateLimited", "", ErrorType.Forbidden)
            )
        );
        Assert.Equal(404, ErrorHttpStatus.Resolve(Error.NotFound("x", "y")));
    }
}
