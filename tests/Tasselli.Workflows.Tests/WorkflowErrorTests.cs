using System.Reflection;
using System.Text.Json;
using Tasselli.Kernel.Common;

namespace Tasselli.Workflows.Tests;

public sealed class WorkflowErrorTests
{
    [Theory]
    [InlineData(WorkflowErrors.NotAllowed, ErrorType.Forbidden)]
    [InlineData(WorkflowErrors.OtherState, ErrorType.Conflict)]
    [InlineData(WorkflowErrors.ConditionNotMet, ErrorType.Conflict)]
    [InlineData(WorkflowErrors.ReasonTooLong, ErrorType.Validation)]
    [InlineData(WorkflowErrors.Changed, ErrorType.Conflict)]
    [InlineData(WorkflowErrors.Broken, ErrorType.Conflict)]
    [InlineData(WorkflowErrors.NotConfigured, ErrorType.Conflict)]
    [InlineData(WorkflowErrors.DraftChanged, ErrorType.Conflict)]
    [InlineData(WorkflowErrors.Invalid, ErrorType.Validation)]
    [InlineData(WorkflowErrors.InvalidRequest, ErrorType.Failure)]
    [InlineData(WorkflowErrors.LimitReached, ErrorType.Conflict)]
    [InlineData(WorkflowErrors.NotFound, ErrorType.NotFound)]
    [InlineData(WorkflowErrors.WrongStore, null)]
    public void EveryCodeHasItsError(string code, ErrorType? type)
    {
        Error? error = new WorkflowException(code).ClientError;

        Assert.Equal(type, error?.Type);
        Assert.Equal(type is null ? null : code, error?.Code);
    }

    [Fact]
    public void NoCodeIsForgotten() =>
        Assert.Equal(
            typeof(WorkflowErrors).GetFields().Length,
            typeof(WorkflowErrorTests)
                .GetMethod(nameof(EveryCodeHasItsError))!
                .GetCustomAttributes<InlineDataAttribute>()
                .Count()
        );

    // Without a registration of its own: the kernel already knows how to write it.
    [Fact]
    public void TheProblemsReachTheCaller()
    {
        var exception = new WorkflowException([
            new WorkflowProblem(WorkflowProblems.TooMany, "$.states", "Many")
            {
                Max = 64,
            },
        ]);

        using var json = JsonDocument.Parse(
            JsonSerializer.Serialize(
                exception.ClientError,
                new JsonSerializerOptions(
                    JsonSerializerDefaults.Web
                ).AddErrorPolymorphism()
            )
        );

        Assert.Equal(
            WorkflowErrors.Invalid,
            json.RootElement.GetProperty("code").GetString()
        );
        JsonElement problem = json.RootElement.GetProperty("errors")[0];
        Assert.Equal(
            WorkflowProblems.TooMany,
            problem.GetProperty("code").GetString()
        );
        Assert.Equal("$.states", problem.GetProperty("field").GetString());
        Assert.Equal(64, problem.GetProperty("max").GetInt32());
    }
}
