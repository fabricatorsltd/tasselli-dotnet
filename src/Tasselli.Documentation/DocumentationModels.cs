namespace Fabricators.Documentation;

public sealed record DocumentationManifest(
    int SchemaVersion,
    string Product,
    string Title,
    string Version,
    string Channel,
    string Locale,
    DocumentationPage[] Pages,
    DocumentationPackage[] Packages,
    DocumentationExample[] Examples
);

public sealed record DocumentationExample(
    string Id,
    string Title,
    string Language,
    string Source,
    string Verification
);

public sealed record DocumentationExampleContent(
    DocumentationExample Metadata,
    string Code,
    string Sha256
);

public sealed record DocumentationPage(
    string Id,
    string Title,
    string Summary,
    string Group,
    string Kind,
    string Status,
    string Source,
    string[] Keywords
);

public sealed record DocumentationPackage(string Id, string Project);

public sealed record ApiParameter(string Name, string Type, string Description);

public sealed record ApiSymbol(
    string Id,
    string Kind,
    string Name,
    string Signature,
    string Summary,
    ApiParameter[] Parameters,
    string Returns
);

public sealed record ApiReference(
    string Package,
    ApiSymbol[] Symbols,
    string AssemblySha256 = ""
);

public sealed record DocumentationHeading(string Id, string Title, int Level);

public sealed record DocumentationNavigation(string Title, string[] Pages);

public sealed record DocumentationCatalog(
    int SchemaVersion,
    string Product,
    string Title,
    string Version,
    string Channel,
    string Locale,
    DocumentationEntry[] Pages,
    DocumentationNavigation[] Navigation,
    string Api,
    string Search,
    string Examples,
    int MissingApiSummaries
);

public sealed record DocumentationEntry(
    string Id,
    string Title,
    string Summary,
    string Group,
    string Kind,
    string Status,
    string Route,
    string Content,
    string Source,
    string Sha256,
    DocumentationHeading[] Headings,
    string[] Keywords
);

public sealed record DocumentationSearchEntry(
    string Id,
    string Route,
    string Title,
    string Summary,
    string Text,
    string[] Keywords
);

public sealed record DocumentationBundle(
    DocumentationManifest Manifest,
    DocumentationEntry[] Entries,
    DocumentationSearchEntry[] Search,
    ApiReference[] Api,
    IReadOnlyDictionary<string, string> Assets
);
