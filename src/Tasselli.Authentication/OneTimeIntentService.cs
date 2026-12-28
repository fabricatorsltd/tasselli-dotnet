using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

public enum OneTimeIntentStatus
{
    Redeemed,
    Invalid,
    Expired,
    AlreadyUsed,
    CredentialChanged,
}

/// <summary>The token is returned once, for the link; it is never stored.</summary>
public sealed record IssuedOneTimeIntent(
    Guid Id,
    string Token,
    DateTimeOffset ExpiresAt
)
{
    public override string ToString() => "[issued one-time intent]";
}

/// <summary>
/// Intent is set only when Status is Redeemed. Expired, AlreadyUsed and
/// CredentialChanged are reported only after the token secret matched.
/// </summary>
public sealed record OneTimeIntentRedemption(
    OneTimeIntentStatus Status,
    OneTimeIntent? Intent
);

/// <summary>
/// Issues and redeems single-use emailed links such as recovery, magic login
/// and security reset. Tokens are a random selector and a 256-bit secret.
/// </summary>
public sealed partial class OneTimeIntentService(
    IOneTimeIntentStore store,
    TimeProvider clock
)
{
    public const int TokenLength = 66;
    public static readonly TimeSpan MinimumLifetime = TimeSpan.FromMinutes(1);
    public static readonly TimeSpan MaximumLifetime = TimeSpan.FromDays(30);

    public Task<IssuedOneTimeIntent> IssueAsync(
        string purpose,
        AuthenticationSubject subject,
        long credentialVersion,
        TimeSpan lifetime,
        CancellationToken cancellationToken = default
    ) =>
        IssueAsync(
            purpose,
            subject,
            credentialVersion,
            lifetime,
            null,
            cancellationToken
        );

    public Task<OneTimeIntentRedemption> ConsumeAsync(
        string token,
        string purpose,
        long credentialVersion,
        CancellationToken cancellationToken = default
    ) =>
        ConsumeAsync(
            token,
            purpose,
            (_, _) => ValueTask.FromResult(credentialVersion),
            cancellationToken
        );

    /// <summary>
    /// For links that carry the only subject reference: currentVersion reads the
    /// subject's current credential version after the secret and purpose matched.
    /// </summary>
    public async Task<OneTimeIntentRedemption> ConsumeAsync(
        string token,
        string purpose,
        Func<
            AuthenticationSubject,
            CancellationToken,
            ValueTask<long>
        > currentVersion,
        CancellationToken cancellationToken = default
    )
    {
        RequirePurpose(purpose);
        ArgumentNullException.ThrowIfNull(currentVersion);
        var invalid = new OneTimeIntentRedemption(
            OneTimeIntentStatus.Invalid,
            null
        );
        if (!TryParse(token, out Guid id, out string secret))
        {
            return invalid;
        }
        string hash = Hash(secret);
        OneTimeIntent? intent = await store.FindAsync(id, cancellationToken);
        if (
            intent is null
            || !CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(intent.TokenHash),
                Encoding.ASCII.GetBytes(hash)
            )
            || intent.Purpose != purpose
        )
        {
            return invalid;
        }
        return await ConsumeAsync(intent, currentVersion, cancellationToken);
    }

    /// <summary>Marks a redeemed intent's follow-up as done; false if not consumed or already finished.</summary>
    public Task<bool> FinishAsync(
        Guid intentId,
        CancellationToken cancellationToken = default
    ) => store.TryFinishAsync(intentId, clock.GetUtcNow(), cancellationToken);

    /// <summary>
    /// Revokes the subject's outstanding links so they never redeem: every
    /// unconsumed intent of purpose and of the purposes that start with it
    /// and a dot, or of every purpose when purpose is null. Returns how many.
    /// Consumed intents and their follow-up are untouched. Needs a store that
    /// implements IOneTimeIntentStore.RevokeForSubjectAsync; the EF store
    /// does.
    /// </summary>
    public Task<int> RevokeForSubjectAsync(
        AuthenticationSubject subject,
        string? purpose = null,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        if (purpose is not null)
        {
            RequirePurpose(purpose);
        }
        return store.RevokeForSubjectAsync(subject, purpose, cancellationToken);
    }

    /// <summary>
    /// Revokes one link so it never redeems; false when it is unknown or
    /// already consumed. Needs a store that implements
    /// IOneTimeIntentStore.TryRevokeAsync; the EF store does.
    /// </summary>
    public Task<bool> RevokeAsync(
        Guid intentId,
        CancellationToken cancellationToken = default
    ) => store.TryRevokeAsync(intentId, cancellationToken);

    public static bool IsWellFormed(string? token) =>
        TryParse(token, out _, out _);

    // login: what the link was requested for, stored until consumption.
    internal Task<IssuedOneTimeIntent> IssueAsync(
        string purpose,
        AuthenticationSubject subject,
        long credentialVersion,
        TimeSpan lifetime,
        string? login,
        CancellationToken cancellationToken
    ) =>
        IssueAsync(
            purpose,
            subject,
            credentialVersion,
            lifetime,
            login,
            null,
            cancellationToken
        );

    // With replacing, the subject's outstanding intents of that purpose and
    // its family are revoked in the same store transaction as the insert.
    internal async Task<IssuedOneTimeIntent> IssueAsync(
        string purpose,
        AuthenticationSubject subject,
        long credentialVersion,
        TimeSpan lifetime,
        string? login,
        string? replacing,
        CancellationToken cancellationToken
    )
    {
        RequirePurpose(purpose);
        ArgumentNullException.ThrowIfNull(subject);
        AuthenticationRules.Text(subject.Authority, 128);
        AuthenticationRules.UserId(subject.UserId);
        ArgumentOutOfRangeException.ThrowIfNegative(credentialVersion);
        if (lifetime < MinimumLifetime || lifetime > MaximumLifetime)
        {
            throw new ArgumentOutOfRangeException(nameof(lifetime));
        }
        var id = Guid.NewGuid();
        string secret = AuthenticationRules.Token();
        DateTimeOffset now = clock.GetUtcNow();
        DateTimeOffset expires = now + lifetime;
        var intent = new OneTimeIntent(
            id,
            purpose,
            subject,
            credentialVersion,
            Hash(secret),
            now,
            expires
        )
        {
            Login = login is null ? null : AuthenticationRules.Text(login, 256),
        };
        await (
            replacing is null
                ? store.AddAsync(intent, cancellationToken)
                : store.ReplaceForSubjectAsync(
                    intent,
                    replacing,
                    cancellationToken
                )
        );
        return new(
            id,
            Base64Url.EncodeToString(id.ToByteArray()) + "." + secret,
            expires
        );
    }

    /// <summary>
    /// Reads without writing: Redeemed carries the intent while the secret and
    /// purpose match and it is unconsumed and unexpired, so a caller can check
    /// a per-subject rule before ConsumeAsync spends it. With subject, an
    /// intent of another subject answers Invalid whatever its state. The
    /// credential version is checked only by ConsumeAsync.
    /// </summary>
    internal Task<OneTimeIntentRedemption> FindRedeemableAsync(
        string token,
        string purpose,
        CancellationToken cancellationToken
    ) => FindRedeemableAsync(token, purpose, null, cancellationToken);

    internal Task<OneTimeIntentRedemption> FindRedeemableAsync(
        string token,
        string purpose,
        AuthenticationSubject? subject,
        CancellationToken cancellationToken
    )
    {
        RequirePurpose(purpose);
        return FindRedeemableAsync(
            token,
            value => value == purpose,
            subject,
            cancellationToken
        );
    }

    // As above for a family of purposes; the caller consumes with the stored
    // Intent.Purpose.
    internal Task<OneTimeIntentRedemption> FindRedeemableAsync(
        string token,
        Func<string, bool> purposeAccepted,
        CancellationToken cancellationToken
    ) => FindRedeemableAsync(token, purposeAccepted, null, cancellationToken);

    internal async Task<OneTimeIntentRedemption> FindRedeemableAsync(
        string token,
        Func<string, bool> purposeAccepted,
        AuthenticationSubject? subject,
        CancellationToken cancellationToken
    )
    {
        if (!TryParse(token, out Guid id, out string secret))
        {
            return new(OneTimeIntentStatus.Invalid, null);
        }
        OneTimeIntent? intent = await store.FindAsync(id, cancellationToken);
        if (
            intent is null
            || !CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(intent.TokenHash),
                Encoding.ASCII.GetBytes(Hash(secret))
            )
            || !purposeAccepted(intent.Purpose)
            || subject is not null && intent.Subject != subject
        )
        {
            return new(OneTimeIntentStatus.Invalid, null);
        }
        DateTimeOffset now = clock.GetUtcNow();
        return intent.ConsumedAt is not null
                ? new(OneTimeIntentStatus.AlreadyUsed, null)
            : intent.ExpiresAt <= now ? new(OneTimeIntentStatus.Expired, null)
            : new(OneTimeIntentStatus.Redeemed, intent);
    }

    // Spends an intent FindRedeemableAsync returned for the caller's token,
    // so its secret and purpose matched. The conditional write alone decides:
    // one consumed, revoked or expired since that read is refused by it.
    internal async Task<OneTimeIntentRedemption> ConsumeAsync(
        OneTimeIntent intent,
        Func<
            AuthenticationSubject,
            CancellationToken,
            ValueTask<long>
        > currentVersion,
        CancellationToken cancellationToken
    )
    {
        long credentialVersion = await currentVersion(
            intent.Subject,
            cancellationToken
        );
        DateTimeOffset now = clock.GetUtcNow();
        if (
            await store.TryConsumeAsync(
                intent.Id,
                intent.TokenHash,
                intent.Purpose,
                credentialVersion,
                now,
                cancellationToken
            )
        )
        {
            return new(
                OneTimeIntentStatus.Redeemed,
                intent with
                {
                    ConsumedAt = now,
                }
            );
        }
        OneTimeIntent? current = await store.FindAsync(
            intent.Id,
            cancellationToken
        );
        OneTimeIntentStatus status =
            current is null ? OneTimeIntentStatus.Invalid
            : current.ConsumedAt is not null ? OneTimeIntentStatus.AlreadyUsed
            : current.ExpiresAt <= now ? OneTimeIntentStatus.Expired
            : current.CredentialVersion != credentialVersion
                ? OneTimeIntentStatus.CredentialChanged
            : OneTimeIntentStatus.Invalid;
        return new(status, null);
    }

    // Shared with LoginFlowService, whose tokens have the same format.
    internal static bool TryParse(string? token, out Guid id, out string secret)
    {
        id = Guid.Empty;
        secret = "";
        if (
            token is null
            || token.Length != TokenLength
            || !TokenFormat().IsMatch(token)
        )
        {
            return false;
        }
        // The OperationStatus overload: TryDecodeFromChars throws on a last
        // character with unused bits set.
        Span<byte> selector = stackalloc byte[16];
        Span<byte> value = stackalloc byte[32];
        if (
            Base64Url.DecodeFromChars(
                token.AsSpan(0, 22),
                selector,
                out _,
                out int selectorLength
            ) != OperationStatus.Done
            || selectorLength != 16
            || Base64Url.EncodeToString(selector) != token[..22]
            || Base64Url.DecodeFromChars(
                token.AsSpan(23),
                value,
                out _,
                out int valueLength
            ) != OperationStatus.Done
            || valueLength != 32
            || Base64Url.EncodeToString(value) != token[23..]
        )
        {
            return false;
        }
        id = new Guid(selector);
        secret = token[23..];
        return id != Guid.Empty;
    }

    private static string Hash(string secret) =>
        AuthenticationRules.Hash("one-time-intent:" + secret);

    private static void RequirePurpose(string purpose)
    {
        if (purpose is null || !PurposeFormat().IsMatch(purpose))
        {
            throw new ArgumentException(
                "Intent purposes are lower-case identifiers of at most 64 characters.",
                nameof(purpose)
            );
        }
    }

    [GeneratedRegex("^[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}\\z")]
    private static partial Regex TokenFormat();

    [GeneratedRegex("^[a-z0-9][a-z0-9._-]{0,63}\\z")]
    private static partial Regex PurposeFormat();
}

public static class OneTimeIntentRegistration
{
    /// <summary>Registers the service; the host registers an IOneTimeIntentStore.</summary>
    public static IServiceCollection AddTasselliOneTimeIntents(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddScoped<OneTimeIntentService>();
        return services;
    }
}
