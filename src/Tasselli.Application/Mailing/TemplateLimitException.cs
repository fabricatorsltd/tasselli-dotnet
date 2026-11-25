namespace Fabricators.Application.Mailing;

public enum TemplateLimit
{
    Source,
    Model,
    Output,
}

/// <summary>Identifies a budget failure without echoing template or model data.</summary>
public sealed class TemplateLimitException(TemplateLimit limit)
    : ArgumentException("Template exceeds its " + limit + " budget.")
{
    public TemplateLimit Limit { get; } = limit;
}
