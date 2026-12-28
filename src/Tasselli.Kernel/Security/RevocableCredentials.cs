namespace Tasselli.Kernel.Security;

// What a handler of API keys leaves in HttpContext.Items after it accepted a
// key, so a connection that outlives its request can be checked again: the
// hubs read it when a connection opens. IdentityTypes are the authentication
// types of the identities it made, since another scheme can have authorized
// the endpoint. Features are those the handler, or the check of the host in it,
// reads beside the request; ExpiresAt is the end of the key.
internal sealed record RevocableCredential(
    string Scheme,
    IReadOnlyList<string> IdentityTypes,
    IReadOnlyList<KeyValuePair<Type, object>> Features,
    DateTimeOffset? ExpiresAt
);

internal static class RevocableCredentials
{
    private static readonly object Key = new();

    internal static void Add(
        IDictionary<object, object?> items,
        RevocableCredential credential
    )
    {
        RevocableCredential[] others =
        [
            .. Of(items).Where(value => value.Scheme != credential.Scheme),
        ];
        items[Key] = (RevocableCredential[])[.. others, credential];
    }

    internal static IReadOnlyList<RevocableCredential> Of(
        IDictionary<object, object?> items
    ) =>
        items.TryGetValue(Key, out object? value)
        && value is RevocableCredential[] credentials
            ? credentials
            : [];
}
