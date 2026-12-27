using Tasselli.Application.Mailing;

namespace Tasselli.Workflows.EntityFrameworkCore;

/// <summary>What a host accepts in a workflow.</summary>
public sealed class WorkflowOptions
{
    /// <summary>The languages a workflow may have, such as "en" or "pt-BR". Empty, the default, accepts every one.</summary>
    public IList<string> Languages { get; } = [];

    /// <summary>The most workflows of one kind in one scope, from 1 to 512. 64 by default.</summary>
    public int MaximumWorkflows { get; set; } = WorkflowLimits.DefaultWorkflows;

    internal bool IsValid() =>
        MaximumWorkflows is > 0 and <= WorkflowLimits.MaximumWorkflows
        && Languages.All(MailTemplateLocales.IsLocale);
}
