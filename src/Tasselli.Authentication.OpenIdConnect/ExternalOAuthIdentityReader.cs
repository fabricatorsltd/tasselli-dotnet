using System.Net.Http.Headers;
using System.Text.Json;
using Fabricators.Application.Security.OpenIdConnect;

namespace Fabricators.Authentication.OpenIdConnect;

public interface IExternalOAuthIdentityReader
{
    /// <summary>Trusted host adapter. Read a stable API user ID; email verification requires explicit provider evidence.</summary>
    Task<ExternalLoginIdentity> ReadAsync(
        ExternalOAuthIdentityContext context,
        CancellationToken cancellationToken
    );
}

/// <summary>Server-only capability to read approved provider APIs; never expose it to client JSON or logs.</summary>
public sealed class ExternalOAuthIdentityContext
{
    private readonly HttpClient _client;
    private readonly string _accessToken;
    public ExternalProviderDefinition Provider { get; }

    internal ExternalOAuthIdentityContext(
        ExternalProviderDefinition provider,
        HttpClient client,
        string accessToken
    )
    {
        Provider = provider;
        _client = client;
        _accessToken = accessToken;
    }

    public async Task<JsonDocument> GetAsync(
        Uri address,
        CancellationToken cancellationToken
    )
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, address);
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            _accessToken
        );
        using HttpResponseMessage response = await _client.SendAsync(
            request,
            cancellationToken
        );
        response.EnsureSuccessStatusCode();
        return JsonDocument.Parse(
            await response.Content.ReadAsStringAsync(cancellationToken)
        );
    }

    public override string ToString() => "[external OAuth identity context]";
}

/// <summary>Simple JSON profile adapter. Provider-specific extra requests belong in a consumer adapter.</summary>
public sealed class JsonOAuthIdentityReader(
    string subjectProperty = "id",
    string? emailProperty = "email",
    string? verifiedEmailProperty = null,
    string? nameProperty = "name",
    string? pictureProperty = null
) : IExternalOAuthIdentityReader
{
    public async Task<ExternalLoginIdentity> ReadAsync(
        ExternalOAuthIdentityContext context,
        CancellationToken cancellationToken
    )
    {
        using JsonDocument document = await context.GetAsync(
            context.Provider.UserInfoEndpoint!,
            cancellationToken
        );
        JsonElement root = document.RootElement;
        string? Read(string? property, bool numericSubject = false)
        {
            if (property is null)
            {
                return null;
            }

            JsonElement[] values =
            [
                .. root.EnumerateObject()
                    .Where(p => p.Name == property)
                    .Select(p => p.Value),
            ];
            if (values.Length > 1)
            {
                throw ExternalLoginRules.Rejected();
            }

            if (values.Length == 0 || values[0].ValueKind == JsonValueKind.Null)
            {
                return null;
            }

            if (
                numericSubject
                && values[0].ValueKind == JsonValueKind.Number
                && values[0].TryGetUInt64(out ulong number)
            )
            {
                return number.ToString(
                    System.Globalization.CultureInfo.InvariantCulture
                );
            }
            return values[0].ValueKind == JsonValueKind.String
                ? values[0].GetString()
                : throw ExternalLoginRules.Rejected();
        }
        bool verified = false;
        if (verifiedEmailProperty is not null)
        {
            JsonElement[] values =
            [
                .. root.EnumerateObject()
                    .Where(p => p.Name == verifiedEmailProperty)
                    .Select(p => p.Value),
            ];
            if (
                values.Length > 1
                || values.Length == 1
                    && values[0].ValueKind
                        is not (JsonValueKind.True or JsonValueKind.False)
            )
            {
                throw ExternalLoginRules.Rejected();
            }

            verified = values.Length == 1 && values[0].GetBoolean();
        }
        string? picture = Read(pictureProperty);
        return new(
            ExternalLoginProtocol.OAuth2,
            context.Provider.Issuer.OriginalString,
            Read(subjectProperty, numericSubject: true)
                ?? throw ExternalLoginRules.Rejected(),
            Read(emailProperty),
            verified,
            Read(nameProperty),
            picture is null ? null : new Uri(picture)
        );
    }
}
