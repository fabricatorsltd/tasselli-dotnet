using System.Collections.Immutable;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Credentials;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication;

public sealed class CredentialOptions
{
    public TimeSpan MaximumLifetime { get; set; } = TimeSpan.FromDays(366);
    public TimeSpan AccessLifetime { get; set; } = TimeSpan.FromMinutes(5);
    public int MaximumActivePerOwner { get; set; } = 20;
}

public sealed class CredentialService(
    ICredentialAuthority authority,
    ICredentialStore store,
    TimeProvider time,
    IOptions<CredentialOptions> options
)
{
    /// <summary>True when this instance checks personal access token networks against the host access rules.</summary>
    public bool HasAccessCoverage => _coverage is not null;

    // The decoy hooks this instance received.
    internal DecoyGate Decoys { get; } = DecoyGate.Disabled;

    private readonly IAccessCoverage? _coverage;
    private readonly IAuthenticationFactsSource? _facts;
    private readonly InteractiveSessionOptions? _sessions;

    // Never equal to a lower-case hex SHA-256, and as long as one.
    private static readonly string NoSecretHash = new('x', 64);

    // Never a valid credential, and as long as one, so it takes the
    // full-value compare a planted value takes.
    private static readonly string NoPlantedSecret = new('x', 81);

    /// <summary>Also receives the optional decoy catalog and attempt observers of intrusion detection; the container uses it when an IDecoyCatalog is registered.</summary>
    public CredentialService(
        ICredentialAuthority authority,
        ICredentialStore store,
        TimeProvider time,
        IOptions<CredentialOptions> options,
        IDecoyCatalog? decoys,
        IEnumerable<IAuthenticationAttemptObserver>? attempts
    )
        : this(authority, store, time, options)
    {
        Decoys = DecoyGate.Create(decoys, attempts);
    }

    /// <summary>
    /// Also receives the host access coverage of AddTasselliAccess, the facts
    /// source that reads the owner's roles and the interactive session options
    /// that name the owner authority and application. AddTasselliAccess
    /// registers this constructor through a factory. With a coverage, issuing a
    /// personal access token for an owner a host Deny rule covers needs an
    /// AllowList inside the zones the rule admits; a null coverage skips the check.
    /// </summary>
    public CredentialService(
        ICredentialAuthority authority,
        ICredentialStore store,
        TimeProvider time,
        IOptions<CredentialOptions> options,
        IDecoyCatalog? decoys,
        IEnumerable<IAuthenticationAttemptObserver>? attempts,
        IAccessCoverage? coverage,
        IAuthenticationFactsSource? facts,
        IOptions<InteractiveSessionOptions>? sessions
    )
        : this(authority, store, time, options, decoys, attempts)
    {
        _coverage = coverage;
        _facts = facts;
        _sessions = sessions?.Value;
    }

    public async Task<IssuedCredential> IssueAsync(
        CredentialActor actor,
        CredentialIssueRequest request,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (actor.Impersonator is not null)
        {
            throw StrongAuthenticationException.ImpersonationRefused(
                ImpersonationActions.CredentialIssue
            );
        }
        DateTimeOffset now = time.GetUtcNow();
        ValidateRequest(request, now);
        await CheckAccessCoverageAsync(request, cancellationToken);
        CredentialAdmission admission = await authority.AuthorizeCreationAsync(
            actor,
            request,
            cancellationToken
        ) ?? throw Denied();
        if (!request.Scopes.All(admission.Scopes.Contains))
        {
            throw Denied();
        }
        string id = Guid.NewGuid().ToString("N");
        string secret =
            (
                request.Kind == CredentialKind.PersonalAccessToken
                    ? "fpat_"
                    : "fmcs_"
            )
            + id
            + "."
            + AuthenticationRules.Token();
        var record = new CredentialRecord(
            id,
            request.Kind,
            request.Owner,
            admission.Version,
            request.Name,
            request.Audience,
            request.Scopes,
            request.Network,
            AuthenticationRules.Hash(secret),
            now,
            request.ExpiresAt,
            null
        );
        if (
            !await store.TryCreateAsync(
                actor,
                record,
                options.Value.MaximumActivePerOwner,
                cancellationToken
            )
        )
        {
            throw Denied();
        }
        return new IssuedCredential(id, secret, request.ExpiresAt);
    }

    public async Task<MachineAccessGrant> ExchangeAsync(
        string clientId,
        string clientSecret,
        string audience,
        ImmutableArray<string> scopes,
        IPAddress? address,
        CancellationToken cancellationToken = default
    )
    {
        CredentialRecord record = await SecretAsync(
            clientSecret,
            CredentialKind.MachineClientSecret,
            audience,
            address,
            cancellationToken
        );
        if (
            record.Id != clientId
            || scopes.IsDefault
            || scopes.Length == 0
            || !scopes.All(record.Scopes.Contains)
            || scopes.Distinct(StringComparer.Ordinal).Count() != scopes.Length
        )
        {
            throw Denied();
        }
        CredentialAdmission admission = await AdmitAsync(
            record,
            cancellationToken
        );
        if (!scopes.All(admission.Scopes.Contains))
        {
            throw Denied();
        }
        DateTimeOffset now = time.GetUtcNow();
        DateTimeOffset expiry = now + options.Value.AccessLifetime;
        expiry = expiry < record.ExpiresAt ? expiry : record.ExpiresAt;
        string token = "fmat_" + AuthenticationRules.Token();
        var access = new MachineAccessRecord(
            AuthenticationRules.Hash(token),
            record.Id,
            scopes,
            now,
            expiry
        );
        if (
            !await store.TryAddAccessAsync(
                access,
                record.OwnerVersion,
                cancellationToken
            )
        )
        {
            throw Denied();
        }
        return new MachineAccessGrant(token, expiry, scopes);
    }

    public async Task<CredentialIdentity> AuthenticateAsync(
        string token,
        string audience,
        IPAddress? address,
        CancellationToken cancellationToken = default
    )
    {
        if (token is not { Length: > 0 and <= 256 })
        {
            throw Denied();
        }
        CredentialRecord record;
        ImmutableArray<string> scopes;
        DateTimeOffset expiry;
        if (token.StartsWith("fpat_", StringComparison.Ordinal))
        {
            record = await SecretAsync(
                token,
                CredentialKind.PersonalAccessToken,
                audience,
                address,
                cancellationToken
            );
            scopes = record.Scopes;
            expiry = record.ExpiresAt;
        }
        else if (token.StartsWith("fmat_", StringComparison.Ordinal))
        {
            MachineAccessRecord access = await store.FindAccessAsync(
                AuthenticationRules.Hash(token),
                cancellationToken
            ) ?? throw Denied();
            DateTimeOffset now = time.GetUtcNow();
            if (access.CreatedAt > now || access.ExpiresAt <= now)
            {
                throw Denied();
            }
            record = await store.FindAsync(
                access.CredentialId,
                cancellationToken
            ) ?? throw Denied();
            if (record.Kind != CredentialKind.MachineClientSecret)
            {
                throw Denied();
            }
            ValidateRecord(record, audience, address);
            scopes = access.Scopes;
            expiry =
                access.ExpiresAt < record.ExpiresAt
                    ? access.ExpiresAt
                    : record.ExpiresAt;
        }
        else
        {
            throw Denied();
        }
        CredentialAdmission admission = await AdmitAsync(
            record,
            cancellationToken
        );
        return new CredentialIdentity(
            record.Id,
            record.Owner,
            audience,
            [
                .. scopes.Where(scope =>
                    record.Scopes.Contains(scope)
                    && admission.Scopes.Contains(scope)
                ),
            ]
        )
        {
            ExpiresAt = expiry,
        };
    }

    public async Task RevokeAsync(
        CredentialActor actor,
        string id,
        CancellationToken cancellationToken = default
    )
    {
        if (
            !await store.RevokeAsync(
                actor,
                id,
                time.GetUtcNow(),
                cancellationToken
            )
        )
        {
            throw Denied();
        }
    }

    private async Task<CredentialRecord> SecretAsync(
        string secret,
        CredentialKind kind,
        string audience,
        IPAddress? address,
        CancellationToken cancellationToken
    )
    {
        string prefix =
            kind == CredentialKind.PersonalAccessToken ? "fpat_" : "fmcs_";
        if (
            secret is not { Length: 81 }
            || !secret.StartsWith(prefix, StringComparison.Ordinal)
            || secret[37] != '.'
            || !Guid.TryParseExact(
                secret.AsSpan(5, 32),
                "N",
                out Guid parsedSelector
            )
        )
        {
            throw Denied();
        }
        string selector = secret.Substring(5, 32);
        CredentialRecord? found = await store.FindAsync(
            selector,
            cancellationToken
        );
        DecoyEntry? decoy = Decoys.MatchCredential(
            parsedSelector.ToString("N")
        );
        // Every path does the same work, a known selector, a decoy or
        // neither: one hash compared with the stored hash and one plain
        // compare with the planted value, each against a stand-in of the
        // same length when there is nothing to compare with. An unknown, a
        // wrong and a planted secret are denied after the same work.
        bool secretMatches = CryptographicOperations.FixedTimeEquals(
            System.Text.Encoding.ASCII.GetBytes(
                AuthenticationRules.Hash(secret)
            ),
            System.Text.Encoding.ASCII.GetBytes(
                found is { SecretHash.Length: 64 }
                    ? found.SecretHash
                    : NoSecretHash
            )
        );
        bool plantedMatches = PlantedMatches(
            decoy?.PlantedSecret is { Length: > 0 } planted
                ? planted
                : NoPlantedSecret,
            prefix,
            secret
        );
        // After the lookup, whatever it returned, and before any validity
        // check, so an expired or revoked decoy still fires. A decoy never
        // authenticates, even with a product row and the planted secret.
        if (decoy is not null)
        {
            Decoys.Report(
                new(
                    AuthenticationAttemptMethod.ApiCredential,
                    plantedMatches
                        ? AuthenticationAttemptOutcome.ProofVerified
                        : AuthenticationAttemptOutcome.Rejected,
                    time.GetUtcNow()
                )
                {
                    Decoy = true,
                    DecoyEntryId = decoy.Id,
                    NetworkPartition = address is null
                        ? null
                        : AccessAddressWatch.Partition(address),
                    SecretMatched = plantedMatches,
                }
            );
            throw Denied();
        }
        if (found is null || found.Kind != kind || !secretMatches)
        {
            throw Denied();
        }
        ValidateRecord(found, audience, address);
        return found;
    }

    // The registry holds either the presented value or its secret part. A
    // plain fixed-time compare: hashing the planted value would be a second
    // hash. In the short form the selector already matched, so the secret
    // part decides.
    private static bool PlantedMatches(
        string planted,
        string prefix,
        string presented
    )
    {
        ReadOnlySpan<char> actual =
            planted.Length == presented.Length
            || planted.StartsWith(prefix, StringComparison.Ordinal)
                ? presented
                : presented.AsSpan(38);
        return CryptographicOperations.FixedTimeEquals(
            MemoryMarshal.AsBytes(planted.AsSpan()),
            MemoryMarshal.AsBytes(actual)
        );
    }

    private void ValidateRecord(
        CredentialRecord record,
        string audience,
        IPAddress? address
    )
    {
        DateTimeOffset now = time.GetUtcNow();
        if (
            record.RevokedAt is not null
            || record.CreatedAt > now
            || record.ExpiresAt <= now
            || record.Audience != audience
            || !CredentialNetworks.Allows(record.Network, address)
        )
        {
            throw Denied();
        }
    }

    private async Task<CredentialAdmission> AdmitAsync(
        CredentialRecord record,
        CancellationToken cancellationToken
    )
    {
        CredentialAdmission admission = await authority.ResolveAsync(
            record.Owner,
            record.Audience,
            cancellationToken
        ) ?? throw Denied();
        if (
            admission.Version != record.OwnerVersion
            || admission.Scopes.IsDefault
        )
        {
            throw Denied();
        }
        return admission;
    }

    private void ValidateRequest(
        CredentialIssueRequest request,
        DateTimeOffset now
    )
    {
        if (
            !Enum.IsDefined(request.Kind)
            || !Enum.IsDefined(request.Owner.Kind)
            || request.Kind == CredentialKind.PersonalAccessToken
                != (request.Owner.Kind == CredentialOwnerKind.User)
            || request.ExpiresAt <= now
            || request.ExpiresAt > now + options.Value.MaximumLifetime
            || request.Scopes.IsDefault
            || request.Scopes.Length is < 1 or > 64
            || request.Scopes.Any(scope =>
                !ValidText(scope, 128) || scope.Contains(' ')
            )
            || request.Scopes.Distinct(StringComparer.Ordinal).Count()
                != request.Scopes.Length
            || !ValidText(request.Audience, 128)
            || !ValidText(request.Name, 128)
            || !ValidText(request.Owner.Authority, 128)
            || !ValidText(request.Owner.SubjectId, 256)
        )
        {
            throw new CredentialException("Credentials.InvalidInput");
        }
        CredentialNetworks.Validate(request.Network);
    }

    // A personal access token's AllowList is its network control, so for an
    // owner a zone-based host Deny rule keeps in the office it must stay inside
    // the zones that rule admits. Tokens are never checked at use.
    private async Task CheckAccessCoverageAsync(
        CredentialIssueRequest request,
        CancellationToken cancellationToken
    )
    {
        if (
            _coverage is null
            || request.Kind != CredentialKind.PersonalAccessToken
            || !_coverage.AnyCoverage
        )
        {
            return;
        }
        // Fail closed: an owner the check cannot identify is refused the
        // same way as one it covers.
        if (
            _facts is null
            || _sessions is null
            || string.IsNullOrEmpty(_sessions.Authority)
            || request.Owner.Authority != _sessions.Authority
            || !Guid.TryParse(request.Owner.SubjectId, out Guid userId)
        )
        {
            throw InvalidNetworkPolicy();
        }
        AuthenticationPrincipalFacts principal = await _facts.GetPrincipalAsync(
            new AuthenticationSubject(request.Owner.Authority, userId),
            _sessions.ApplicationId,
            cancellationToken
        ) ?? throw InvalidNetworkPolicy();
        ImmutableArray<NetworkZone>? admitted = _coverage.CoveringZones(
            principal.Roles
        );
        if (admitted is null)
        {
            return;
        }
        if (request.Network.Mode != CredentialNetworkMode.AllowList)
        {
            throw InvalidNetworkPolicy();
        }
        IPNetwork[] zones =
        [
            .. admitted
                .Value.SelectMany(zone => zone.Networks)
                .Select(value =>
                    CredentialNetworks.TryParse(value, out IPNetwork network)
                        ? (IPNetwork?)network
                        : null
                )
                .OfType<IPNetwork>(),
        ];
        foreach (string value in request.Network.Networks)
        {
            if (
                !CredentialNetworks.TryParse(value, out IPNetwork entry)
                || !zones.Any(zone => Within(entry, zone))
            )
            {
                throw InvalidNetworkPolicy();
            }
        }
    }

    private static bool Within(IPNetwork entry, IPNetwork zone) =>
        entry.BaseAddress.AddressFamily == zone.BaseAddress.AddressFamily
        && entry.PrefixLength >= zone.PrefixLength
        && zone.Contains(entry.BaseAddress);

    private static CredentialException InvalidNetworkPolicy() =>
        new("Credentials.InvalidNetworkPolicy");

    private static bool ValidText(string? value, int maximum) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= maximum
        && !value.Any(char.IsControl);

    private static CredentialException Denied() =>
        new("Credentials.InvalidCredential");
}

public static class CredentialServiceCollectionExtensions
{
    public static IServiceCollection AddTasselliCredentials(
        this IServiceCollection services,
        Action<CredentialOptions>? configure = null
    )
    {
        services.TryAddSingleton(TimeProvider.System);
        services
            .AddOptions<CredentialOptions>()
            .Validate(
                value =>
                    value.MaximumActivePerOwner is > 0 and <= 1000
                    && value.MaximumLifetime > TimeSpan.Zero
                    && value.MaximumLifetime <= TimeSpan.FromDays(3660)
                    && value.AccessLifetime > TimeSpan.Zero
                    && value.AccessLifetime <= TimeSpan.FromMinutes(15),
                "Invalid credential lifetime or capacity."
            )
            .ValidateOnStart();
        if (configure is not null)
        {
            services.Configure(configure);
        }
        services.AddScoped<CredentialService>();
        DecoyGate.AddTo(services);
        return services;
    }
}
