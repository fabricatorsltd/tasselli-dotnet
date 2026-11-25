using System.Collections.Frozen;
using System.Reflection;
using System.Text.Json;
using Fabricators.Application.Mailing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.FileProviders;

namespace Fabricators.Infrastructure.Mailing;

/// <summary>
/// Validated mail templates shipped with the application as JSON files, one
/// file per app and locale. Loading reads and checks every file, so invalid
/// content fails when the host registers it. Rows carry the computed revision
/// and UpdatedAt set to the Unix epoch.
/// </summary>
public sealed class PackagedMailTemplates
{
    public const int Format = 1;
    public const int MaximumFiles = MailTemplateLocales.MaximumLocales;
    public const int MaximumFileBytes = 4 * 1024 * 1024;
    public const int MaximumTemplatesPerFile = 256;

    private static readonly JsonDocumentOptions DocumentOptions = new()
    {
        MaxDepth = 8,
        AllowDuplicateProperties = false,
    };

    private static readonly byte[] Utf8Bom = [0xEF, 0xBB, 0xBF];

    public IReadOnlyList<MailTemplate> Templates { get; }

    private PackagedMailTemplates(IReadOnlyList<MailTemplate> templates) =>
        Templates = templates;

    /// <summary>
    /// Loads the embedded resources whose names start with the prefix and end
    /// with .json, such as "MyApp.MailTemplates." for MailTemplates/it.json.
    /// </summary>
    public static PackagedMailTemplates FromAssembly(
        Assembly assembly,
        string resourcePrefix
    )
    {
        ArgumentNullException.ThrowIfNull(assembly);
        ArgumentException.ThrowIfNullOrEmpty(resourcePrefix);
        string[] names =
        [
            .. assembly
                .GetManifestResourceNames()
                .Where(name =>
                    name.StartsWith(resourcePrefix, StringComparison.Ordinal)
                    && name.EndsWith(".json", StringComparison.Ordinal)
                )
                .Order(StringComparer.Ordinal),
        ];
        return Load(
            names.Select(name =>
                (
                    name,
                    (Func<Stream>)(
                        () =>
                            assembly.GetManifestResourceStream(name)
                            ?? throw new InvalidDataException(
                                $"Packaged mail template '{name}' cannot be read."
                            )
                    )
                )
            )
        );
    }

    /// <summary>Loads the .json files directly inside the directory.</summary>
    public static PackagedMailTemplates FromFileProvider(
        IFileProvider provider,
        string directory
    )
    {
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(directory);
        IDirectoryContents contents = provider.GetDirectoryContents(directory);
        if (!contents.Exists)
        {
            throw new InvalidDataException(
                $"Packaged mail template directory '{directory}' does not exist."
            );
        }
        IFileInfo[] files =
        [
            .. contents
                .Where(file =>
                    !file.IsDirectory
                    && file.Name.EndsWith(".json", StringComparison.Ordinal)
                )
                .OrderBy(file => file.Name, StringComparer.Ordinal),
        ];
        return Load(
            files.Select(file =>
                (file.Name, (Func<Stream>)file.CreateReadStream)
            )
        );
    }

    /// <summary>
    /// Combines packages loaded from several assemblies or directories, such
    /// as one per module. The same (app, key, locale) may appear in only one
    /// package; locales are compared without case.
    /// </summary>
    public static PackagedMailTemplates Combine(
        params PackagedMailTemplates[] packages
    )
    {
        ArgumentNullException.ThrowIfNull(packages);
        if (packages.Length == 0)
        {
            throw new ArgumentException(
                "Combine at least one package.",
                nameof(packages)
            );
        }
        var templates = new List<MailTemplate>();
        var identities = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (PackagedMailTemplates package in packages)
        {
            ArgumentNullException.ThrowIfNull(package, nameof(packages));
            foreach (MailTemplate template in package.Templates)
            {
                if (templates.Count == MaximumFiles * MaximumTemplatesPerFile)
                {
                    throw new InvalidDataException(
                        $"At most {MaximumFiles * MaximumTemplatesPerFile} packaged mail templates are allowed in total."
                    );
                }
                AddUnique(identities, templates, template);
            }
        }
        return new([.. templates]);
    }

    private static PackagedMailTemplates Load(
        IEnumerable<(string Name, Func<Stream> Open)> files
    )
    {
        var templates = new List<MailTemplate>();
        var identities = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int count = 0;
        foreach ((string name, Func<Stream> open) in files)
        {
            if (++count > MaximumFiles)
            {
                throw new InvalidDataException(
                    $"At most {MaximumFiles} packaged mail template files are allowed."
                );
            }
            byte[] bytes;
            using (Stream stream = open())
            {
                bytes = ReadBounded(stream, name);
            }
            foreach (MailTemplate template in Parse(bytes, name))
            {
                AddUnique(identities, templates, template);
            }
        }
        if (count == 0)
        {
            throw new InvalidDataException(
                "No packaged mail template files were found."
            );
        }
        return new([.. templates]);
    }

    private static void AddUnique(
        HashSet<string> identities,
        List<MailTemplate> templates,
        MailTemplate template
    )
    {
        if (
            !identities.Add(
                template.AppId + "\n" + template.Key + "\n" + template.Locale
            )
        )
        {
            throw new InvalidDataException(
                $"Packaged mail template '{template.Key}' for app '{template.AppId}' and locale '{template.Locale}' is defined more than once."
            );
        }
        templates.Add(template);
    }

    private static byte[] ReadBounded(Stream stream, string name)
    {
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[81_920];
        int read;
        while ((read = stream.Read(chunk, 0, chunk.Length)) > 0)
        {
            if (buffer.Length + read > MaximumFileBytes)
            {
                throw new InvalidDataException(
                    $"Packaged mail template file '{name}' exceeds {MaximumFileBytes} bytes."
                );
            }
            buffer.Write(chunk, 0, read);
        }
        return buffer.ToArray();
    }

    private static List<MailTemplate> Parse(byte[] bytes, string name)
    {
        try
        {
            // Editors often save JSON with a UTF-8 byte order mark.
            ReadOnlyMemory<byte> json = bytes.AsSpan().StartsWith(Utf8Bom)
                ? bytes.AsMemory(Utf8Bom.Length)
                : bytes;
            using var document = JsonDocument.Parse(json, DocumentOptions);
            JsonElement root = document.RootElement;
            RequireObject(root, ["format", "appId", "locale", "templates"]);
            if (
                root.GetProperty("format").ValueKind is not JsonValueKind.Number
                || !root.GetProperty("format").TryGetInt32(out int format)
                || format != Format
            )
            {
                throw new InvalidDataException("Unsupported format.");
            }
            string appId = RequiredString(root, "appId");
            string locale = RequiredString(root, "locale");
            if (
                !LocalizedMailTemplates.IsIdentifier(appId)
                || !MailTemplateLocales.IsLocale(locale)
            )
            {
                throw new InvalidDataException("Invalid app ID or locale.");
            }
            JsonElement items = root.GetProperty("templates");
            if (
                items.ValueKind is not JsonValueKind.Array
                || items.GetArrayLength() is 0 or > MaximumTemplatesPerFile
            )
            {
                throw new InvalidDataException(
                    $"Templates must be an array of 1 to {MaximumTemplatesPerFile} entries."
                );
            }
            var templates = new List<MailTemplate>();
            foreach (JsonElement item in items.EnumerateArray())
            {
                RequireObject(
                    item,
                    ["key", "subject"],
                    ["text", "html", "htmlKind", "layout"]
                );
                string key = RequiredString(item, "key");
                if (!LocalizedMailTemplates.IsIdentifier(key))
                {
                    throw new InvalidDataException("Invalid template key.");
                }
                var content = new MailTemplateContent(
                    RequiredString(item, "subject"),
                    item.TryGetProperty("text", out JsonElement text)
                        ? StringValue(text, "text")
                        : null,
                    item.TryGetProperty("html", out JsonElement html)
                        ? StringValue(html, "html")
                        : null
                )
                {
                    LayoutKey = item.TryGetProperty(
                        "layout",
                        out JsonElement layout
                    )
                        ? StringValue(layout, "layout")
                        : null,
                    HtmlKind = item.TryGetProperty(
                        "htmlKind",
                        out JsonElement kind
                    )
                        ? StringValue(kind, "htmlKind") switch
                        {
                            "Html" => TemplateOutputKind.Html,
                            "HtmlExplicitEscaping" =>
                                TemplateOutputKind.HtmlExplicitEscaping,
                            _ => throw new InvalidDataException(
                                "htmlKind must be Html or HtmlExplicitEscaping."
                            ),
                        }
                        : TemplateOutputKind.Html,
                };
                try
                {
                    content.Validate();
                }
                catch (ArgumentException)
                {
                    throw new InvalidDataException(
                        $"Template '{key}' exceeds the mail template bounds, has an empty subject, has neither text nor html, or names an invalid layout."
                    );
                }
                templates.Add(
                    new(
                        appId,
                        key,
                        locale,
                        content,
                        content.ComputeRevision(),
                        DateTimeOffset.UnixEpoch
                    )
                );
            }
            return templates;
        }
        catch (Exception error)
            when (error is JsonException or InvalidDataException)
        {
            throw new InvalidDataException(
                $"Invalid packaged mail template file '{name}': {error.Message}",
                error
            );
        }
    }

    private static void RequireObject(
        JsonElement element,
        string[] required,
        string[]? optional = null
    )
    {
        if (element.ValueKind is not JsonValueKind.Object)
        {
            throw new InvalidDataException("Expected a JSON object.");
        }
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (
                !required.Contains(property.Name, StringComparer.Ordinal)
                && optional?.Contains(property.Name, StringComparer.Ordinal)
                    is not true
            )
            {
                throw new InvalidDataException(
                    $"Unknown property '{property.Name}'."
                );
            }
        }
        foreach (string name in required)
        {
            if (!element.TryGetProperty(name, out _))
            {
                throw new InvalidDataException($"Missing property '{name}'.");
            }
        }
    }

    private static string RequiredString(JsonElement element, string name) =>
        StringValue(element.GetProperty(name), name);

    private static string StringValue(JsonElement value, string name) =>
        value.ValueKind is JsonValueKind.String
            ? value.GetString()!
            : throw new InvalidDataException($"'{name}' must be a string.");
}

/// <summary>
/// A read-only IMailTemplateStore over packaged templates. Reads follow the
/// EF store; SaveAsync and DeleteAsync throw NotSupportedException.
/// </summary>
public sealed class PackagedMailTemplateStore : IMailTemplateStore
{
    private readonly FrozenDictionary<string, MailTemplate[]> _templates;

    public PackagedMailTemplateStore(PackagedMailTemplates templates)
    {
        ArgumentNullException.ThrowIfNull(templates);
        _templates = templates
            .Templates.GroupBy(
                template => Identity(template.AppId, template.Key),
                StringComparer.Ordinal
            )
            .ToFrozenDictionary(
                group => group.Key,
                group => group.ToArray(),
                StringComparer.Ordinal
            );
    }

    public Task<IReadOnlyList<MailTemplate>> ReadAsync(
        string appId,
        string key,
        IReadOnlyList<string> locales,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(locales);
        if (locales.Count is 0 or > 16)
        {
            throw new ArgumentException(
                "Read between 1 and 16 locales.",
                nameof(locales)
            );
        }
        cancellationToken.ThrowIfCancellationRequested();
        IReadOnlyList<MailTemplate> rows = _templates.TryGetValue(
            Identity(appId, key),
            out MailTemplate[]? candidates
        )
            ?
            [
                .. candidates.Where(template =>
                    locales.Contains(template.Locale, StringComparer.Ordinal)
                ),
            ]
            : [];
        return Task.FromResult(rows);
    }

    public Task<MailTemplate?> SaveAsync(
        string appId,
        string key,
        string locale,
        MailTemplateContent content,
        string? expectedRevision,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "Packaged mail templates are read-only."
        );

    public Task<bool> DeleteAsync(
        string appId,
        string key,
        string locale,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "Packaged mail templates are read-only."
        );

    private static string Identity(string appId, string key) =>
        appId + "\n" + key;
}

public static class PackagedMailTemplateStoreRegistration
{
    /// <summary>
    /// Registers the packaged templates and a read-only IMailTemplateStore over
    /// them. Fails when an IMailTemplateStore is already registered.
    /// </summary>
    public static IServiceCollection AddFoundationPackagedMailTemplateStore(
        this IServiceCollection services,
        PackagedMailTemplates templates
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(templates);
        if (
            services.Any(service =>
                service.ServiceType == typeof(IMailTemplateStore)
                && !service.IsKeyedService
            )
        )
        {
            throw new InvalidOperationException(
                "An IMailTemplateStore is already registered. Register one of AddFoundationMailTemplateStore or AddFoundationPackagedMailTemplateStore."
            );
        }
        services.TryAddSingleton(templates);
        services.AddSingleton<IMailTemplateStore>(
            new PackagedMailTemplateStore(templates)
        );
        return services;
    }
}
