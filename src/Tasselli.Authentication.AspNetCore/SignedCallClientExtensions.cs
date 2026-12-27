using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Microsoft.AspNetCore.Http;
using Tasselli.Application.Security.SignedCalls;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>Says for whom the request of a signed call client is made.</summary>
public static class SignedCallClientExtensions
{
    // The action that an impersonation refuses, as ImpersonationActions has
    // them for the other operations.
    internal const string ImpersonationAction = "tasselli.signed-call";

    private static readonly HttpRequestOptionsKey<SignedCallOrder> OrderKey =
        new("Tasselli.SignedCall");

    /// <summary>
    /// The person of the current Tasselli session and an account id of the
    /// product, which the caller has checked. Throws
    /// StrongAuthenticationException without a session
    /// (Authentication.InvalidSession), in a restricted session
    /// (Authentication.SessionRestricted) and in an impersonation
    /// (Impersonation.ActorRefused): a signed call has no place for the staff
    /// member.
    /// </summary>
    public static SignedCallPerson GetSignedCallPerson(
        this HttpContext context,
        string accountId
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(accountId);
        SessionIdentity identity = context
            .Features.Get<SessionHttpIdentityFeature>()
            ?.Identity
            ?? throw new StrongAuthenticationException(
                "Authentication.InvalidSession"
            );
        identity.RequireUnrestricted();
        if (identity.Session.Actor is not null)
        {
            throw StrongAuthenticationException.ImpersonationRefused(
                ImpersonationAction
            );
        }
        return new(identity.Session.Authentication.Subject, accountId);
    }

    /// <summary>Makes the request for this person, without a context. A client of AddTasselliSignedCallClient sends nothing without this call.</summary>
    public static void SignFor(
        this HttpRequestMessage request,
        SignedCallPerson person
    ) => Order(request, person, SignedCallFormat.NoContext.ToArray());

    /// <summary>Makes the request for this person, with a context of the product: a small, flat record, 4,096 bytes as JSON at most. It is written now, so a later change of the object has no effect.</summary>
    public static void SignFor<TContext>(
        this HttpRequestMessage request,
        SignedCallPerson person,
        TContext context,
        JsonTypeInfo<TContext> typeInfo
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(typeInfo);
        Order(
            request,
            person,
            JsonSerializer.SerializeToUtf8Bytes(context, typeInfo)
        );
    }

    internal static SignedCallOrder? GetSignedCallOrder(
        this HttpRequestMessage request
    ) =>
        request.Options.TryGetValue(OrderKey, out SignedCallOrder? order)
            ? order
            : null;

    private static void Order(
        HttpRequestMessage request,
        SignedCallPerson person,
        byte[] context
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(person);
        request.Options.Set(OrderKey, new(person, context));
    }
}

// What SignFor leaves on a request for the handler that signs each attempt.
internal sealed class SignedCallOrder(SignedCallPerson person, byte[] context)
{
    public SignedCallPerson Person => person;

    // UTF-8 JSON.
    public byte[] Context => context;
}
