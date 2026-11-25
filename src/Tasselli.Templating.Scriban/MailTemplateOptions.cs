namespace Fabricators.Templating.Scriban;

/// <summary>Trusted host configuration; never bind it from a request.</summary>
public sealed class MailTemplateOptions
{
    public IList<string> Locales { get; } = [];
    public string DefaultLocale { get; set; } = "";
}
