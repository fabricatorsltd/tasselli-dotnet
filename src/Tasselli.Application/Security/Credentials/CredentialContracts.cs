using System.Collections.Immutable;
using System.Text.Json.Serialization;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Security.Credentials;

public enum CredentialKind
{
    PersonalAccessToken,
    MachineClientSecret,
}

public enum CredentialOwnerKind
{
    User,
    Workload,
}

public enum CredentialNetworkMode
{
    Unrestricted,
    AllowList,
}

public sealed record CredentialOwner(
    CredentialOwnerKind Kind,
    string Authority,
    string SubjectId
);

public sealed record CredentialNetworkPolicy(
    CredentialNetworkMode Mode,
    ImmutableArray<string> Networks
);

/// <summary>Trusted product actor, resolved from a current management session.</summary>
public sealed record CredentialActor(
    string Authority,
    string SubjectId,
    Guid SessionId
)
{
    /// <summary>The staff member when the management session is an impersonation: SessionState.Actor. CredentialService then refuses to issue a credential with 409 Impersonation.ActorRefused, since it would outlive the impersonation. Set it wherever the product allows impersonation.</summary>
    public SessionActor? Impersonator { get; init; }
}

public sealed record CredentialIssueRequest(
    CredentialKind Kind,
    CredentialOwner Owner,
    string Name,
    string Audience,
    ImmutableArray<string> Scopes,
    DateTimeOffset ExpiresAt,
    CredentialNetworkPolicy Network
);

public sealed record CredentialRecord(
    string Id,
    CredentialKind Kind,
    CredentialOwner Owner,
    long OwnerVersion,
    string Name,
    string Audience,
    ImmutableArray<string> Scopes,
    CredentialNetworkPolicy Network,
    [property: JsonIgnore] string SecretHash,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? RevokedAt
)
{
    public override string ToString() => "[credential record]";
}

public sealed record CredentialAdmission(
    long Version,
    ImmutableArray<string> Scopes
);

public sealed record IssuedCredential(
    string Id,
    string Secret,
    DateTimeOffset ExpiresAt
)
{
    public override string ToString() => "[issued credential]";
}

public sealed record MachineAccessRecord(
    [property: JsonIgnore] string TokenHash,
    string CredentialId,
    ImmutableArray<string> Scopes,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt
)
{
    public override string ToString() => "[machine access record]";
}

public sealed record MachineAccessGrant(
    string AccessToken,
    DateTimeOffset ExpiresAt,
    ImmutableArray<string> Scopes
)
{
    public override string ToString() => "[machine access grant]";
}

public sealed record CredentialIdentity(
    string CredentialId,
    CredentialOwner Owner,
    string Audience,
    ImmutableArray<string> Scopes
)
{
    /// <summary>When the presented token ends; null when it was not read from a store.</summary>
    public DateTimeOffset? ExpiresAt { get; init; }
}

/// <summary>Live product admission; no snapshot or allow-all production fallback.</summary>
public interface ICredentialAuthority
{
    Task<CredentialAdmission?> AuthorizeCreationAsync(
        CredentialActor actor,
        CredentialIssueRequest request,
        CancellationToken cancellationToken
    );
    Task<CredentialAdmission?> ResolveAsync(
        CredentialOwner owner,
        string audience,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// Product-owned durable transactions. Creation rechecks actor authority, owner
/// version, scope grants and credential limit atomically with insertion and audit.
/// Access insertion rechecks the parent's current enabled/version/expiry state.
/// Revocation checks actor authority and commits the revocation and audit together.
/// Store methods must not return success until their transaction commits.
/// </summary>
public interface ICredentialStore
{
    Task<bool> TryCreateAsync(
        CredentialActor actor,
        CredentialRecord record,
        int maximumActive,
        CancellationToken cancellationToken
    );
    Task<CredentialRecord?> FindAsync(
        string id,
        CancellationToken cancellationToken
    );
    Task<bool> TryAddAccessAsync(
        MachineAccessRecord access,
        long ownerVersion,
        CancellationToken cancellationToken
    );
    Task<MachineAccessRecord?> FindAccessAsync(
        string hash,
        CancellationToken cancellationToken
    );
    Task<bool> RevokeAsync(
        CredentialActor actor,
        string id,
        DateTimeOffset now,
        CancellationToken cancellationToken
    );
}

public sealed class CredentialException(string code) : Exception(code)
{
    public string Code { get; } = code;
}
