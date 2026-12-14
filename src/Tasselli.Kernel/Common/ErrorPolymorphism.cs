using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace Tasselli.Kernel.Common;

/// <summary>
/// Runtime registration of product-defined <see cref="Error"/> subtypes for
/// serialization. The kernel's own subtypes (<see cref="ValidationError"/>,
/// <see cref="RequireAuthConfirmationError"/>, <see cref="FieldValidationError"/>,
/// <see cref="RetryAfterError"/>, <see cref="LimitExceededError"/>,
/// <see cref="ImpersonationRefusedError"/>, <see cref="ActionConfirmationRequiredError"/>,
/// <see cref="ActionPhraseMismatchError"/>, <see cref="ActionAlreadyCompletedError"/>, <see cref="AccessPolicyUnavailableError"/>, <see cref="MfaSetupRequiredError"/>) are declared with
/// <see cref="JsonDerivedTypeAttribute"/> on <see cref="Error"/> and need no
/// registration; a consuming
/// product registers its own subtypes here so their extra members reach the
/// wire without editing this package (ADR-003).
///
/// STJ defaults to <see cref="JsonUnknownDerivedTypeHandling.FailSerialization"/>,
/// so an unregistered <see cref="Error"/> subtype throws at serialize time.
/// Registration is therefore mandatory for every product error subtype.
/// Serialization is one-way (server to client): no type discriminator is
/// emitted, so <see cref="Error"/> is not deserialized polymorphically.
/// </summary>
public static class ErrorPolymorphism
{
    private static readonly List<Type> Registered = [];
    private static readonly Lock Gate = new();

    /// <summary>
    /// Register one or more <see cref="Error"/> subtypes. Idempotent; a
    /// non-<see cref="Error"/> type is rejected. Call at startup, before the
    /// first serialization.
    /// </summary>
    public static void Register(params Type[] errorSubtypes)
    {
        ArgumentNullException.ThrowIfNull(errorSubtypes);
        lock (Gate)
        {
            foreach (Type type in errorSubtypes)
            {
                if (!typeof(Error).IsAssignableFrom(type))
                {
                    throw new ArgumentException(
                        $"{type} is not an {nameof(Error)} subtype.", nameof(errorSubtypes));
                }

                if (!Registered.Contains(type))
                {
                    Registered.Add(type);
                }
            }
        }
    }

    /// <summary>Clear runtime registrations. Intended for test isolation.</summary>
    public static void Reset()
    {
        lock (Gate)
        {
            Registered.Clear();
        }
    }

    /// <summary>
    /// <see cref="IJsonTypeInfoResolver"/> modifier that appends the registered
    /// subtypes to <see cref="Error"/>'s polymorphism options. Installed via
    /// <see cref="AddErrorPolymorphism"/>.
    /// </summary>
    public static void Modifier(JsonTypeInfo typeInfo)
    {
        ArgumentNullException.ThrowIfNull(typeInfo);
        if (typeInfo.Type != typeof(Error))
        {
            return;
        }

        typeInfo.PolymorphismOptions ??= new JsonPolymorphismOptions();
        lock (Gate)
        {
            foreach (Type type in Registered)
            {
                bool alreadyListed = typeInfo.PolymorphismOptions.DerivedTypes
                    .Any(derived => derived.DerivedType == type);
                if (!alreadyListed)
                {
                    typeInfo.PolymorphismOptions.DerivedTypes.Add(new JsonDerivedType(type));
                }
            }
        }
    }

    /// <summary>
    /// Install the <see cref="Modifier"/> on the given options so registered
    /// product error subtypes serialize their derived members. Idempotent to
    /// call, but every product must call it once during JSON setup.
    /// </summary>
    public static JsonSerializerOptions AddErrorPolymorphism(this JsonSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.TypeInfoResolver = (options.TypeInfoResolver ?? new DefaultJsonTypeInfoResolver())
            .WithAddedModifier(Modifier);
        return options;
    }
}
