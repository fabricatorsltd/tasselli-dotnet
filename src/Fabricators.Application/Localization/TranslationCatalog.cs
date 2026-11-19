using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;

namespace Fabricators.Application.Localization;

/// <summary>Resolved by the host after authorization, never by locale/tenant headers.</summary>
public sealed record TranslationCatalogScope(
    string Authority,
    string AppId,
    string? TenantId
);

public sealed record TranslationCatalogSnapshot(
    TranslationCatalogScope Scope,
    string Locale,
    string Revision,
    IReadOnlyDictionary<string, string> Messages
);

public interface ITranslationCatalogSource
{
    /// <summary>
    /// Read an exact authorized scope/locale at runtime. App catalogs use a null
    /// tenant. Products own publication authorization, audit, durable revisions,
    /// fallback selection and cache invalidation. No global mutable catalog.
    /// </summary>
    Task<TranslationCatalogSnapshot?> ReadAsync(
        TranslationCatalogScope scope,
        string locale,
        CancellationToken cancellationToken
    );
}

public static class TranslationCatalogComposer
{
    /// <summary>
    /// Apply one tenant's overrides to one app's exact-locale catalog. The host
    /// supplies the admitted scope. Copies messages and returns a scope/revision
    /// bound cache key; this does not grant publication or tenant access.
    /// </summary>
    public static TranslationCatalogSnapshot Compose(
        TranslationCatalogScope scope,
        TranslationCatalogSnapshot app,
        TranslationCatalogSnapshot? tenant = null
    ) => Compose(scope, app, tenant, new TranslationCatalogOptions());

    /// <summary>Compose with host-configured bounds.</summary>
    public static TranslationCatalogSnapshot Compose(
        TranslationCatalogScope scope,
        TranslationCatalogSnapshot app,
        TranslationCatalogSnapshot? tenant,
        TranslationCatalogOptions options
    )
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(options);
        if (!options.IsValid())
        {
            throw new ArgumentException(
                "Invalid translation catalog bounds.",
                nameof(options)
            );
        }
        if (
            !Text(scope.Authority, 128)
            || !Text(scope.AppId, 128)
            || scope.TenantId is not null && !Text(scope.TenantId, 128)
            || app.Scope != scope with { TenantId = null }
            || tenant is not null
                && (
                    scope.TenantId is null
                    || tenant.Scope != scope
                    || tenant.Locale != app.Locale
                )
        )
        {
            throw new ArgumentException("Translation catalog scope mismatch.");
        }
        var messages = new Dictionary<string, string>(StringComparer.Ordinal);
        Copy(app, messages, options);
        if (tenant is not null)
        {
            Copy(tenant, messages, options);
        }
        string key = string.Join(
            '\0',
            scope.Authority,
            scope.AppId,
            scope.TenantId ?? "",
            app.Locale,
            app.Revision,
            tenant?.Revision ?? ""
        );
        return new(
            scope,
            app.Locale,
            Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(key))
            ),
            new ReadOnlyDictionary<string, string>(messages)
        );
    }

    private static void Copy(
        TranslationCatalogSnapshot catalog,
        Dictionary<string, string> result,
        TranslationCatalogOptions options
    )
    {
        if (
            !Text(catalog.Locale, 64)
            || !Text(catalog.Revision, 128)
            || catalog.Messages is null
            || catalog.Messages.Count > options.MaximumMessages
        )
        {
            throw new ArgumentException("Invalid translation catalog.");
        }
        long size = 0;
        foreach (KeyValuePair<string, string> pair in catalog.Messages)
        {
            if (
                !Text(pair.Key, options.MaximumKeyLength)
                || pair.Value is null
                || pair.Value.Length > options.MaximumMessageLength
            )
            {
                throw new ArgumentException("Invalid translation message.");
            }
            size += pair.Key.Length + pair.Value.Length;
            if (size > options.MaximumCatalogLength)
            {
                throw new ArgumentException(
                    "Translation catalog exceeds bounds."
                );
            }
            result[pair.Key] = pair.Value;
        }
        if (result.Count > options.MaximumComposedMessages)
        {
            throw new ArgumentException("Translation catalog exceeds bounds.");
        }
    }

    private static bool Text(string? value, int maximum) =>
        value is { Length: > 0 }
        && value.Length <= maximum
        && !value.Any(char.IsControl);
}
