using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.EntityFrameworkCore;

/// <summary>
/// A password write as a participant sees it, after the password and account
/// rows changed and before they are saved. It never carries the hash.
/// </summary>
public sealed record PasswordWriteNotice(
    AuthenticationSubject Subject,
    PasswordWriteKind Kind,
    DateTimeOffset Now
)
{
    /// <summary>The actor key of the write; null for a self-service write without one.</summary>
    public string? ActorKey { get; init; }

    /// <summary>The account's credential version once the write commits.</summary>
    public long CredentialVersion { get; init; }

    /// <summary>
    /// False only for an import that fills an empty password slot: the
    /// credential version does not move, and outstanding links and proofs
    /// stay valid.
    /// </summary>
    public bool ChangesCredential { get; init; }

    public override string ToString() => "[password write notice]";
}

/// <summary>
/// Product work that commits or rolls back with a password write of the EF
/// store: Set, Reset and Import writes that store a hash, never Rehash, nor a
/// write that ends Unchanged, Present or Conflict. It runs inside the store's
/// transaction, under the account lock, on the context that holds the
/// password row; change product entities mapped in TContext through it, and
/// the store's SaveChanges saves them with the password. Use only that
/// context and its connection, never a second one, and leave Tasselli
/// entities and the transaction alone. A throwing participant, or a row it
/// added or changed that fails at that SaveChanges, rolls the whole write
/// back: the caller gets StrongAuthenticationException
/// Authentication.PasswordWriteRefused (409) with that exception as
/// InnerException, and a reset link is spent. The execution strategy may run the write again on a new context
/// after a transient failure, so the work must be correct when repeated.
/// Register with AddTasselliPasswordWriteParticipant.
/// </summary>
public interface IPasswordWriteParticipant<TContext>
    where TContext : DbContext
{
    /// <summary>Called once per write attempt, before SaveChanges; keep it short, the account stays locked.</summary>
    Task OnWritingAsync(
        TContext context,
        PasswordWriteNotice write,
        CancellationToken cancellationToken
    );
}

public static class PasswordWriteParticipantRegistration
{
    /// <summary>
    /// Adds TParticipant (scoped) to the participants of every password
    /// write of the EF store on TContext; registering one type twice adds it
    /// once. Atomicity covers only what the participant writes through the
    /// context it is given (or a context the product enlists in that
    /// transaction on the same connection).
    /// </summary>
    public static IServiceCollection AddTasselliPasswordWriteParticipant<
        TContext,
        TParticipant
    >(this IServiceCollection services)
        where TContext : DbContext
        where TParticipant : class, IPasswordWriteParticipant<TContext>
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<
                IPasswordWriteParticipant<TContext>,
                TParticipant
            >()
        );
        return services;
    }
}
