using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication;

public sealed class PasswordCredentialOptions
{
    /// <summary>Fixed input ceiling for verification; longer input fails after a dummy verify.</summary>
    public const int VerifyMaximumLength = 1024;

    private const int MaximumDummyLength = 2048;

    // Null until the host sets it, so the default follows DummyHash.
    private int? _maximumConcurrentVerifications;

    // The default as last read.
    private int? _computedVerifications;

    /// <summary>Applied on set and reset only, in Unicode scalar values; the default policy for subjects without an allowed second factor.</summary>
    public int MinimumLength { get; set; } = 12;

    /// <summary>Applied on set and reset only, in Unicode scalar values.</summary>
    public int MaximumLength { get; set; } = 128;

    /// <summary>Minimum length for subjects with an allowed second factor, 8 to 64; the effective value is at most MinimumLength.</summary>
    public int MinimumLengthWithSecondFactor { get; set; } = 8;

    /// <summary>Distinct character classes a new password needs, 0 to 4; 0 (the default) imposes none, as NIST SP 800-63B-4 asks.</summary>
    public int MinimumCharacterClasses { get; set; }

    public PasswordPolicyEnforcement Enforcement { get; set; }

    /// <summary>Lifetime cap of a PasswordChangeRequired session, 1 minute to 1 day.</summary>
    public TimeSpan ChangeSessionLifetime { get; set; } = TimeSpan.FromHours(1);

    /// <summary>Key: the session subject.</summary>
    public ImmutableArray<AttemptLimit> ReauthSubjectLimits { get; set; } =
    [new(TimeSpan.FromMinutes(1), 10), new(TimeSpan.FromDays(1), 200)];

    /// <summary>Key: login plus network. A third party at another address cannot fill it.</summary>
    public AttemptLimit LoginPairLimit { get; set; } =
        new(TimeSpan.FromMinutes(15), 10);

    /// <summary>Keys: login only, from any network, and the account the login resolves to, so every login of one account shares the second. The online-guessing ceiling per login and per account; a correct password gives its attempts back. A full login key answers Throttled, a full account key as a wrong password.</summary>
    public ImmutableArray<AttemptLimit> LoginNameLimits { get; set; } =
    [new(TimeSpan.FromHours(1), 100), new(TimeSpan.FromDays(1), 500)];

    /// <summary>Key: network only.</summary>
    public AttemptLimit NetworkLimit { get; set; } =
        new(TimeSpan.FromMinutes(15), 300);

    /// <summary>
    /// A stored hash of a random value, verified for unknown logins, missing
    /// passwords and unsupported hashes. Null makes one at start with the
    /// hasher's current parameters. A wrong password costs what the dummy
    /// costs only when the stored hash has the dummy's parameters, so while
    /// imported hashes keep other parameters, set it to a hash at those.
    /// Must pass IPasswordHasher.IsSupportedHash.
    /// </summary>
    public string? DummyHash { get; set; }

    /// <summary>
    /// Process-wide cap on concurrent hash computations, 1 to 64; a caller
    /// waits at most 5 seconds. The default is the smaller of the processor
    /// count and what fits in an eighth of the memory .NET reports, at 19 MiB
    /// per computation or the memory of DummyHash when that is larger, and at
    /// least 1. A value that does not fit is kept, with a warning at start.
    /// </summary>
    public int MaximumConcurrentVerifications
    {
        get =>
            _maximumConcurrentVerifications
            ?? (
                _computedVerifications = PasswordGate.Default(
                    Environment.ProcessorCount,
                    PasswordGate.Budget(),
                    PasswordGate.Slot(DummyHash)
                )
            ).Value;
        set
        {
            // The configuration binder reads every property and writes the
            // same value back, also without a configured one: still not set.
            if (
                _maximumConcurrentVerifications is not null
                || value != _computedVerifications
            )
            {
                _maximumConcurrentVerifications = value;
            }
            _computedVerifications = null;
        }
    }

    /// <summary>Enables PasswordResetService; it then needs its dependencies at start.</summary>
    public bool ResetEnabled { get; set; }

    /// <summary>
    /// Sends no reset link to an account without a password, such as one that
    /// signs in only through a company's provider or with a passkey: the
    /// request ends silently, like an unknown login. False (default) lets a
    /// reset set the first password. Staff-issued links are not affected.
    /// </summary>
    public bool ResetRequiresPassword { get; set; }

    /// <summary>Reset link lifetime, 5 minutes to 24 hours.</summary>
    public TimeSpan ResetLifetime { get; set; } = TimeSpan.FromMinutes(30);

    /// <summary>Key: login plus network. A full key ends the request silently.</summary>
    public AttemptLimit ResetPairLimit { get; set; } =
        new(TimeSpan.FromHours(1), 3);

    /// <summary>Key: login only, from any network; caps mail sent to one account. A full key ends the request silently.</summary>
    public ImmutableArray<AttemptLimit> ResetLoginLimits { get; set; } =
    [new(TimeSpan.FromHours(1), 10), new(TimeSpan.FromDays(1), 30)];

    /// <summary>
    /// Key: the account the login resolves to, so every login of one account
    /// shares it; 10 per hour and 30 per day by default, as the login limits,
    /// and empty disables it. A full key ends the request silently, like an
    /// unknown login: no link, no mail. At most 4 limits with distinct
    /// windows.
    /// </summary>
    public ImmutableArray<AttemptLimit> ResetAccountLimits { get; set; } =
    [new(TimeSpan.FromHours(1), 10), new(TimeSpan.FromDays(1), 30)];

    /// <summary>Key: network only. A full key answers Authentication.AttemptsExceeded.</summary>
    public AttemptLimit ResetNetworkLimit { get; set; } =
        new(TimeSpan.FromHours(1), 20);

    /// <summary>Every reset request takes at least this long, 0 to 2 seconds, so known and unknown logins answer alike.</summary>
    public TimeSpan ResetMinimumDuration { get; set; } =
        TimeSpan.FromMilliseconds(400);

    public FactorChangeSessionEffect ResetSessionEffect { get; set; } =
        FactorChangeSessionEffect.RevokeAll;

    public bool IsValid() =>
        MinimumLength is >= 8 and <= 64
        && MaximumLength >= MinimumLength
        && MaximumLength <= 256
        && MinimumLengthWithSecondFactor is >= 8 and <= 64
        && MinimumCharacterClasses is >= 0 and <= 4
        && Enum.IsDefined(Enforcement)
        && ChangeSessionLifetime >= TimeSpan.FromMinutes(1)
        && ChangeSessionLifetime <= TimeSpan.FromDays(1)
        && ValidLimits(ReauthSubjectLimits)
        && ValidLimit(LoginPairLimit)
        && ValidLimits(LoginNameLimits)
        && ValidLimit(NetworkLimit)
        && MaximumConcurrentVerifications
            is >= 1
                and <= PasswordGate.MaximumSlots
        && DummyHash is null or { Length: > 0 and <= MaximumDummyLength }
        && ResetLifetime >= TimeSpan.FromMinutes(5)
        && ResetLifetime <= TimeSpan.FromHours(24)
        && ValidLimit(ResetPairLimit)
        && ValidLimits(ResetLoginLimits)
        && ValidOptionalLimits(ResetAccountLimits)
        && ValidLimit(ResetNetworkLimit)
        && ResetMinimumDuration >= TimeSpan.Zero
        && ResetMinimumDuration <= TimeSpan.FromSeconds(2)
        && Enum.IsDefined(ResetSessionEffect)
        && ResetSessionEffect != FactorChangeSessionEffect.RevokeOthers;

    // The settings made here that the replacement would undo: set to something
    // other than the default, and different there.
    internal IReadOnlyList<string> LostTo(PasswordCredentialOptions replacement)
    {
        var unset = new PasswordCredentialOptions();
        List<string> lost = [];
        Check(
            nameof(MinimumLength),
            MinimumLength,
            unset.MinimumLength,
            replacement.MinimumLength
        );
        Check(
            nameof(MaximumLength),
            MaximumLength,
            unset.MaximumLength,
            replacement.MaximumLength
        );
        Check(
            nameof(MinimumLengthWithSecondFactor),
            MinimumLengthWithSecondFactor,
            unset.MinimumLengthWithSecondFactor,
            replacement.MinimumLengthWithSecondFactor
        );
        Check(
            nameof(MinimumCharacterClasses),
            MinimumCharacterClasses,
            unset.MinimumCharacterClasses,
            replacement.MinimumCharacterClasses
        );
        Check(
            nameof(Enforcement),
            Enforcement,
            unset.Enforcement,
            replacement.Enforcement
        );
        Check(
            nameof(ChangeSessionLifetime),
            ChangeSessionLifetime,
            unset.ChangeSessionLifetime,
            replacement.ChangeSessionLifetime
        );
        Check(
            nameof(LoginPairLimit),
            LoginPairLimit,
            unset.LoginPairLimit,
            replacement.LoginPairLimit
        );
        Check(
            nameof(NetworkLimit),
            NetworkLimit,
            unset.NetworkLimit,
            replacement.NetworkLimit
        );
        Check(
            nameof(DummyHash),
            DummyHash,
            unset.DummyHash,
            replacement.DummyHash
        );
        Check(
            nameof(ResetEnabled),
            ResetEnabled,
            unset.ResetEnabled,
            replacement.ResetEnabled
        );
        Check(
            nameof(ResetRequiresPassword),
            ResetRequiresPassword,
            unset.ResetRequiresPassword,
            replacement.ResetRequiresPassword
        );
        Check(
            nameof(ResetLifetime),
            ResetLifetime,
            unset.ResetLifetime,
            replacement.ResetLifetime
        );
        Check(
            nameof(ResetPairLimit),
            ResetPairLimit,
            unset.ResetPairLimit,
            replacement.ResetPairLimit
        );
        Check(
            nameof(ResetNetworkLimit),
            ResetNetworkLimit,
            unset.ResetNetworkLimit,
            replacement.ResetNetworkLimit
        );
        Check(
            nameof(ResetMinimumDuration),
            ResetMinimumDuration,
            unset.ResetMinimumDuration,
            replacement.ResetMinimumDuration
        );
        Check(
            nameof(ResetSessionEffect),
            ResetSessionEffect,
            unset.ResetSessionEffect,
            replacement.ResetSessionEffect
        );
        CheckLimits(
            nameof(ReauthSubjectLimits),
            ReauthSubjectLimits,
            unset.ReauthSubjectLimits,
            replacement.ReauthSubjectLimits
        );
        CheckLimits(
            nameof(LoginNameLimits),
            LoginNameLimits,
            unset.LoginNameLimits,
            replacement.LoginNameLimits
        );
        CheckLimits(
            nameof(ResetLoginLimits),
            ResetLoginLimits,
            unset.ResetLoginLimits,
            replacement.ResetLoginLimits
        );
        CheckLimits(
            nameof(ResetAccountLimits),
            ResetAccountLimits,
            unset.ResetAccountLimits,
            replacement.ResetAccountLimits
        );
        if (
            _maximumConcurrentVerifications is { } maximum
            && maximum != replacement._maximumConcurrentVerifications
        )
        {
            lost.Add(nameof(MaximumConcurrentVerifications));
        }
        return lost;

        void Check<T>(string name, T own, T initial, T other)
        {
            if (
                !EqualityComparer<T>.Default.Equals(own, initial)
                && !EqualityComparer<T>.Default.Equals(own, other)
            )
            {
                lost.Add(name);
            }
        }

        void CheckLimits(
            string name,
            ImmutableArray<AttemptLimit> own,
            ImmutableArray<AttemptLimit> initial,
            ImmutableArray<AttemptLimit> other
        )
        {
            if (!Same(own, initial) && !Same(own, other))
            {
                lost.Add(name);
            }
        }

        static bool Same(
            ImmutableArray<AttemptLimit> left,
            ImmutableArray<AttemptLimit> right
        ) =>
            left.IsDefault || right.IsDefault
                ? left.IsDefault == right.IsDefault
                : left.AsSpan().SequenceEqual(right.AsSpan());
    }

    internal void CopyTo(PasswordCredentialOptions target)
    {
        target.MinimumLength = MinimumLength;
        target.MaximumLength = MaximumLength;
        target.MinimumLengthWithSecondFactor = MinimumLengthWithSecondFactor;
        target.MinimumCharacterClasses = MinimumCharacterClasses;
        target.Enforcement = Enforcement;
        target.ChangeSessionLifetime = ChangeSessionLifetime;
        target.ReauthSubjectLimits = ReauthSubjectLimits;
        target.LoginPairLimit = LoginPairLimit;
        target.LoginNameLimits = LoginNameLimits;
        target.NetworkLimit = NetworkLimit;
        target._maximumConcurrentVerifications =
            _maximumConcurrentVerifications;
        target.DummyHash = DummyHash;
        target.ResetEnabled = ResetEnabled;
        target.ResetRequiresPassword = ResetRequiresPassword;
        target.ResetLifetime = ResetLifetime;
        target.ResetPairLimit = ResetPairLimit;
        target.ResetLoginLimits = ResetLoginLimits;
        target.ResetAccountLimits = ResetAccountLimits;
        target.ResetNetworkLimit = ResetNetworkLimit;
        target.ResetMinimumDuration = ResetMinimumDuration;
        target.ResetSessionEffect = ResetSessionEffect;
    }

    internal static bool ValidLimit(AttemptLimit? limit) =>
        limit is not null
        && limit.Window >= ActionLimits.MinimumWindow
        && limit.Window <= ActionLimits.MaximumWindow
        && limit.Max is >= 1 and <= ActionLimits.MaximumPerWindow;

    internal static bool ValidLimits(ImmutableArray<AttemptLimit> limits) =>
        !limits.IsDefault && limits.Length >= 1 && ValidOptionalLimits(limits);

    // As ValidLimits, and empty applies no limit.
    internal static bool ValidOptionalLimits(
        ImmutableArray<AttemptLimit> limits
    ) =>
        !limits.IsDefault
        && limits.Length <= 4
        && limits.All(ValidLimit)
        && limits.Select(limit => limit.Window).Distinct().Count()
            == limits.Length;
}

public static class PasswordCredentialRegistration
{
    /// <summary>
    /// Registers PasswordCredentialService, the importer,
    /// PasswordPolicyChecker, IIdentityPolicyProvider over these options unless
    /// the host registered its own, and PasswordResetService, which resolves
    /// only with ResetEnabled. Requires
    /// AddStrongAuthentication with Primary in its methods, an
    /// IPasswordHasher that implements IsSupportedHash (probed at start), an
    /// IPasswordCredentialStore, an IAuthenticationAttemptLimiter and, for
    /// login, an IAuthenticationAccountResolver. ResetEnabled also requires
    /// the resolver, AddTasselliOneTimeIntents with an IOneTimeIntentStore,
    /// an IPasswordResetMailer and AddInteractiveSessions with its
    /// ISessionPrincipalSource, checked at start. With AddTasselliIdentity,
    /// TasselliIdentityOptions.Password replaces the settings made before it,
    /// and the start fails when that would undo one, and the
    /// identity login and reauthentication methods apply.
    /// </summary>
    public static IServiceCollection AddTasselliPasswords(
        this IServiceCollection services,
        Action<PasswordCredentialOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ErrorPolymorphism.Register(typeof(AccountBlockedError));
        services
            .AddOptions<PasswordCredentialOptions>()
            .Configure(configure ?? (_ => { }))
            .Validate(
                options => options.IsValid(),
                "Invalid password configuration."
            )
            .Validate<IPasswordHasher>(
                (_, hasher) => Probe(hasher),
                "The password hasher must accept its own hashes in IsSupportedHash."
            )
            .Validate<IPasswordHasher>(
                (options, hasher) => DummySupported(options, hasher),
                "PasswordCredentialOptions.DummyHash must pass IsSupportedHash."
            )
            .Validate<IServiceProviderIsService>(
                (options, registered) =>
                    !options.ResetEnabled || ResetReady(registered),
                "Password reset needs an IAuthenticationAccountResolver, AddTasselliOneTimeIntents with an IOneTimeIntentStore, an IPasswordResetMailer and AddInteractiveSessions with an ISessionPrincipalSource."
            )
            .Validate(
                _ => AccountResolverCheck.Registered(services),
                AccountResolverCheck.StartMessage
            )
            .Validate<IServiceProvider>(PasswordGate.Report)
            .ValidateOnStart();
        services.TryAddSingleton(_ => new PasswordGateNotice(
            PasswordGate.Budget
        ));
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddScoped(AccountChangeRegistration.Scope);
        services.TryAddSingleton(provider => new PasswordVerifier(
            provider.GetRequiredService<IPasswordHasher>(),
            provider
                .GetRequiredService<IOptions<PasswordCredentialOptions>>()
                .Value
        ));
        services.TryAddScoped(provider => new PasswordCredentialService(
            provider.GetRequiredService<PasswordVerifier>(),
            provider.GetRequiredService<IPasswordCredentialStore>(),
            provider.GetRequiredService<IAuthenticationAttemptLimiter>(),
            provider.GetService<IAuthenticationAccountResolver>(),
            provider.GetRequiredService<IStrongAuthenticationStore>(),
            provider.GetRequiredService<IStrongAuthenticationAuthority>(),
            provider.GetRequiredService<
                IOptions<StrongAuthenticationOptions>
            >(),
            provider.GetRequiredService<IOptions<PasswordCredentialOptions>>(),
            provider.GetRequiredService<AuthenticationActorScope>(),
            provider.GetRequiredService<TimeProvider>(),
            provider.GetRequiredService<PasswordPolicyChecker>(),
            provider.GetService<AuthenticationPolicyEvaluator>(),
            provider.GetServices<ISecurityEventObserver>(),
            provider.GetService<IDecoyCatalog>(),
            provider.GetServices<IAuthenticationAttemptObserver>(),
            provider.GetServices<ISessionEndChannel>()
        )
        {
            Access = provider.GetRequiredService<LoginAccess>(),
            DeviceKeyClients = DeviceKeySupport.ListedClients(provider),
            AccountChanges = AccountChangeSupport.From(provider),
            ProofDeviceKeys = DeviceKeySupport.From(provider),
        });
        DecoyGate.AddTo(services);
        IdentityPolicyRegistration.Add(services);
        services.TryAddScoped(provider => new PasswordPolicyChecker(
            provider.GetRequiredService<IIdentityPolicyProvider>(),
            provider.GetRequiredService<IStrongAuthenticationStore>(),
            provider.GetServices<IPasswordCandidateCheck>(),
            provider
                .GetRequiredService<IOptions<InteractiveSessionOptions>>()
                .Value.ApplicationId,
            provider.GetService<AuthenticationPolicyEvaluator>()
        ));
        services.TryAddScoped<IPasswordCredentialImporter>(provider =>
            provider.GetRequiredService<PasswordCredentialService>()
        );
        services.TryAddScoped(provider =>
        {
            PasswordCredentialOptions options = provider
                .GetRequiredService<IOptions<PasswordCredentialOptions>>()
                .Value;
            if (!options.ResetEnabled)
            {
                throw new InvalidOperationException(
                    "Password reset is disabled; set PasswordCredentialOptions.ResetEnabled."
                );
            }
            return new PasswordResetService(
                provider.GetRequiredService<PasswordVerifier>(),
                provider.GetRequiredService<IPasswordCredentialStore>(),
                provider.GetRequiredService<IAuthenticationAttemptLimiter>(),
                provider.GetRequiredService<IAuthenticationAccountResolver>(),
                provider.GetRequiredService<IStrongAuthenticationStore>(),
                provider.GetRequiredService<OneTimeIntentService>(),
                provider.GetRequiredService<IPasswordResetMailer>(),
                provider.GetRequiredService<ISessionPrincipalSource>(),
                provider.GetRequiredService<
                    IOptions<InteractiveSessionOptions>
                >(),
                provider.GetRequiredService<
                    IOptions<StrongAuthenticationOptions>
                >(),
                options,
                provider.GetRequiredService<TimeProvider>(),
                provider.GetRequiredService<PasswordPolicyChecker>(),
                provider.GetService<IInteractiveSessionStore>(),
                provider.GetServices<ISecurityEventObserver>(),
                provider.GetService<IDecoyCatalog>(),
                provider.GetServices<IAuthenticationAttemptObserver>(),
                provider.GetServices<ISessionEndChannel>()
            );
        });
        return services;
    }

    internal static bool DummySupported(
        PasswordCredentialOptions options,
        IPasswordHasher hasher
    )
    {
        try
        {
            return options.DummyHash is not { } dummy
                || hasher.IsSupportedHash(dummy);
        }
        catch (Exception)
        {
            // Any hasher failure on the configured value fails start with
            // the DummyHash message.
            return false;
        }
    }

    private static bool ResetReady(IServiceProviderIsService registered) =>
        registered.IsService(typeof(IAuthenticationAccountResolver))
        && registered.IsService(typeof(OneTimeIntentService))
        && registered.IsService(typeof(IOneTimeIntentStore))
        && registered.IsService(typeof(IPasswordResetMailer))
        && registered.IsService(typeof(InteractiveSessionService))
        && registered.IsService(typeof(ISessionPrincipalSource));

    private static bool Probe(IPasswordHasher hasher)
    {
        try
        {
            return hasher.IsSupportedHash(
                hasher.Hash(
                    Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
                )
            );
        }
        catch (NotSupportedException)
        {
            return false;
        }
    }
}

/// <summary>
/// Process-wide gate around every hash computation, with a dummy hash
/// (DummyHash, or one made once at the current parameters) so a missing or
/// unreadable hash costs one real verification at the dummy's parameters.
/// </summary>
internal sealed class PasswordVerifier(
    IPasswordHasher hasher,
    PasswordCredentialOptions options
) : IDisposable
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(5);

    // A diagnostic failure the caller must not see; the host collects it
    // through the "Tasselli.Authentication" meter. No tag names the account.
    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> UnsupportedHashes =
        Telemetry.CreateCounter<long>(
            "tasselli.password_login.unsupported_hashes",
            description: "Verifications of an account whose stored hash the hasher does not support; each answered as a wrong password."
        );

    private readonly SemaphoreSlim _gate = Gate(
        options.MaximumConcurrentVerifications
    );

    private readonly string _dummy =
        options.DummyHash is null ? hasher.Hash(AuthenticationRules.Token())
        : PasswordCredentialRegistration.DummySupported(options, hasher)
            ? options.DummyHash
        : throw new OptionsValidationException(
            nameof(PasswordCredentialOptions),
            typeof(PasswordCredentialOptions),
            ["PasswordCredentialOptions.DummyHash must pass IsSupportedHash."]
        );

    public IPasswordHasher Hasher => hasher;

    public void Dispose() => _gate.Dispose();

    /// <summary>Exactly one Verify; null when the gate stayed full for the whole wait.</summary>
    public async Task<PasswordVerification?> VerifyAsync(
        string password,
        string? storedHash,
        CancellationToken cancellationToken
    )
    {
        if (!await _gate.WaitAsync(Wait, cancellationToken))
        {
            return null;
        }
        try
        {
            // One IsSupportedHash and one Verify on every path, so a missing
            // hash costs what a stored one at the dummy's parameters does.
            bool supported = hasher.IsSupportedHash(storedHash ?? _dummy);
            if (storedHash is not null && !supported)
            {
                UnsupportedHashes.Add(1);
            }
            if (password.Length > PasswordCredentialOptions.VerifyMaximumLength)
            {
                hasher.Verify(
                    password[..PasswordCredentialOptions.VerifyMaximumLength],
                    _dummy
                );
                return PasswordVerification.Failed;
            }
            if (storedHash is null || !supported)
            {
                hasher.Verify(password, _dummy);
                return PasswordVerification.Failed;
            }
            return hasher.Verify(password, storedHash);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Null when the gate stayed full for the whole wait.</summary>
    public async Task<string?> HashAsync(
        string password,
        CancellationToken cancellationToken
    )
    {
        if (!await _gate.WaitAsync(Wait, cancellationToken))
        {
            return null;
        }
        try
        {
            return hasher.Hash(password);
        }
        finally
        {
            _gate.Release();
        }
    }

    // One read: the default can change between two.
    private static SemaphoreSlim Gate(int slots) => new(slots, slots);
}
