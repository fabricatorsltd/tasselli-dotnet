using System.Collections.Immutable;
using System.Security.Cryptography;
using Fabricators.Application.Security.Credentials;
using Fabricators.Application.Security.Detection;
using Fabricators.Application.Security.Passwords;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Detection.Crypto;
using Fabricators.Detection.Registry;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Fabricators.Detection.Decoys;

// The drill's own decoys (design 9): one account and two planted
// credentials in the placement "drill", flagged Drill, reused on every run
// and created on the first. They go through the same registry write path as
// every other decoy (fresh shard read, rollback and key checks, CAS, catalog
// refresh), but are Created at once: the entry is written first, so the
// catalog knows the decoy before its product rows and password exist, then
// the rows and the password follow. The account's password is a random one
// held in the entry (PlantedSecret), never a crackable one, and is set once;
// a later run reads it back. A drill account that never got its password, or
// is left retiring, is retired and made again. The placement and the persona
// are the ports' to handle: the product must treat "drill" as a throwaway
// placement that is not a real tenant.
internal sealed partial class DecoyProvisioner
{
    internal const string DrillPlacement = "drill";
    internal const string DrillBearerLabel = "drill:bearer";
    internal const string DrillExchangeLabel = "drill:exchange";

    private readonly SemaphoreSlim _drill = new(1, 1);

    internal async Task<DrillDecoySet> EnsureDrillDecoysAsync(
        CancellationToken cancellationToken
    )
    {
        await _drill.WaitAsync(cancellationToken);
        try
        {
            await _catalog.RefreshAsync(cancellationToken);
            DecoyEntry? account = await UsableDrillAccountAsync(
                cancellationToken
            );
            account ??= await CreateDrillAccountAsync(cancellationToken);
            DecoyEntry bearer = DrillCredential(DrillBearerLabel)
                ?? await AddDrillCredentialAsync(
                    CredentialKind.PersonalAccessToken,
                    DrillBearerLabel,
                    cancellationToken
                );
            DecoyEntry exchange = DrillCredential(DrillExchangeLabel)
                ?? await AddDrillCredentialAsync(
                    CredentialKind.MachineClientSecret,
                    DrillExchangeLabel,
                    cancellationToken
                );
            return new DrillDecoySet(
                account,
                account.PlantedSecret!,
                bearer,
                exchange
            );
        }
        finally
        {
            _drill.Release();
        }
    }

    private DecoyEntry? DrillCredential(string label) =>
        _catalog
            .Snapshot.EntriesOf(DrillPlacement)
            .FirstOrDefault(entry =>
                entry
                    is {
                        Kind: DecoyKind.Credential,
                        Drill: true,
                        CredentialSelector: not null,
                        PlantedSecret: not null,
                    }
                && entry.Label == label
            );

    // The drill account to use, or null after retiring any broken one.
    private async Task<DecoyEntry?> UsableDrillAccountAsync(
        CancellationToken cancellationToken
    )
    {
        DecoyEntry? usable = null;
        foreach (
            DecoyEntry entry in _catalog
                .Snapshot.EntriesOf(DrillPlacement)
                .Where(entry =>
                    entry is { Kind: DecoyKind.Account, Drill: true }
                )
        )
        {
            if (
                usable is null
                && entry
                    is {
                        Generation: DecoyGeneration.Created,
                        PlantedSecret: not null,
                        UserId: not null,
                        Login: not null,
                    }
            )
            {
                usable = entry;
            }
            else if (entry.Generation != DecoyGeneration.Retiring)
            {
                await RetireAsync(entry, CancellationToken.None);
            }
        }
        return usable;
    }

    private async Task<DecoyEntry> CreateDrillAccountAsync(
        CancellationToken cancellationToken
    )
    {
        DecoyOptions options = _options.Value;
        await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
        IServiceProvider services = scope.ServiceProvider;
        IDecoyPersonaSource persona =
            services.GetRequiredService<IDecoyPersonaSource>();
        IDecoyAccountWriter writer =
            services.GetRequiredService<IDecoyAccountWriter>();
        PasswordCredentialService passwords =
            services.GetRequiredService<PasswordCredentialService>();
        PasswordPolicyChecker policy =
            services.GetRequiredService<PasswordPolicyChecker>();
        var id = Guid.NewGuid();
        DateTimeOffset now = _clock.GetUtcNow();
        byte[] seed = Seed(DrillPlacement, AccountSeed, id);
        try
        {
            string userId = writer.FormatUserId(seed, now);
            DecoyPersona person = persona.Create(seed, DrillPlacement);
            string domain = DecoyOptionsValidation.Domain(
                persona.Domain(
                    seed,
                    DrillPlacement,
                    DecoyDomainMode.OperatorDomains
                )
            )
                ?? throw new InvalidOperationException(
                    DetectionErrors.DomainRefused
                );
            string? login = PasswordCredentialService.Login(
                person.LoginLocalPart + "@" + domain
            );
            if (
                login is null
                || string.IsNullOrWhiteSpace(userId)
                || _catalog.TryFindLogin(login, out _)
                || _catalog.TryFindAccount(Subject(userId), out _)
            )
            {
                throw new InvalidOperationException(
                    "The drill decoy collided with an existing account; run the drill again."
                );
            }
            AuthenticationSubject subject = Subject(userId);
            using var values = new DecoyValueGenerator(
                options.Key,
                await policy.PolicyAsync(subject, cancellationToken)
            );
            string password = values.RandomPassword();
            DecoyEntry entry = new(
                id,
                DecoyKind.Account,
                DrillPlacement,
                DecoyGeneration.Created,
                now
            )
            {
                UserId = userId,
                Login = login,
                PlantedSecret = password,
                Label = "drill",
                Drill = true,
            };
            await _writes.WaitAsync(cancellationToken);
            try
            {
                await UpdateShardAsync(
                    _cipher.ShardOf(DrillPlacement),
                    entries => entries.Add(entry),
                    cancellationToken
                );
            }
            finally
            {
                _writes.Release();
            }
            try
            {
                await writer.CreateAsync(
                    Spec(entry, persona),
                    cancellationToken
                );
                for (int attempt = 1; ; attempt++)
                {
                    try
                    {
                        await passwords.SetPasswordAsync(
                            subject,
                            password,
                            options.ProvisioningActorKey,
                            cancellationToken: cancellationToken
                        );
                        break;
                    }
                    catch (PasswordPolicyException)
                        when (attempt < PasswordAttempts)
                    {
                        password = values.RandomPassword();
                        entry = await ReplaceDrillSecretAsync(
                            entry,
                            password,
                            cancellationToken
                        );
                    }
                }
            }
            catch (Exception)
            {
                await RetireAsync(entry, CancellationToken.None);
                throw;
            }
            _confirmed.TryAdd(entry.Id, true);
            return entry;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    private async Task<DecoyEntry> ReplaceDrillSecretAsync(
        DecoyEntry entry,
        string secret,
        CancellationToken cancellationToken
    )
    {
        DecoyEntry next = entry with { PlantedSecret = secret };
        await _writes.WaitAsync(cancellationToken);
        try
        {
            await UpdateShardAsync(
                _cipher.ShardOf(DrillPlacement),
                entries =>
                    IndexOf(entries, entry.Id, null) is var index && index >= 0
                        ? entries.SetItem(index, next)
                        : null,
                cancellationToken
            );
        }
        finally
        {
            _writes.Release();
        }
        return next;
    }

    private async Task<DecoyEntry> AddDrillCredentialAsync(
        CredentialKind kind,
        string label,
        CancellationToken cancellationToken
    )
    {
        (string selector, string secret) = _values.Credential(kind);
        var entry = new DecoyEntry(
            Guid.NewGuid(),
            DecoyKind.Credential,
            DrillPlacement,
            DecoyGeneration.Detached,
            _clock.GetUtcNow()
        )
        {
            CredentialSelector = selector,
            PlantedSecret = secret,
            Label = label,
            Drill = true,
        };
        await _writes.WaitAsync(cancellationToken);
        try
        {
            await UpdateShardAsync(
                _cipher.ShardOf(DrillPlacement),
                entries => entries.Add(entry),
                cancellationToken
            );
        }
        finally
        {
            _writes.Release();
        }
        return entry;
    }
}

// The drill's decoys. PlantedSecret of Bearer and Exchange is the planted
// credential; Password is the account's.
internal sealed record DrillDecoySet(
    DecoyEntry Account,
    string Password,
    DecoyEntry Bearer,
    DecoyEntry Exchange
)
{
    public override string ToString() => "[drill decoy set]";
}
