using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace Tasselli.Authentication.AspNetCore;

// Reads the context of a call as the type that the receiver registered.
internal abstract class SignedCallContextReader
{
    // False when the context is not valid for the type.
    public abstract bool TryRead(ReadOnlySpan<byte> json, out object? context);

    public static SignedCallContextReader Create<TContext>(
        JsonTypeInfo<TContext> typeInfo
    )
    {
        ArgumentNullException.ThrowIfNull(typeInfo);
        typeInfo.MakeReadOnly();
        return FaultOf(typeInfo) is { } fault
            ? throw new ArgumentException(
                $"The context type {typeof(TContext).Name} of signed calls cannot be used: {fault}",
                nameof(typeInfo)
            )
            : new Reader<TContext>(typeInfo);
    }

    private static string? FaultOf(JsonTypeInfo type)
    {
        JsonSerializerOptions options = type.Options;
        if (
            options.AllowDuplicateProperties
            || options.PropertyNameCaseInsensitive
            || !options.RespectNullableAnnotations
            || !options.RespectRequiredConstructorParameters
            || options.UnmappedMemberHandling != JsonUnmappedMemberHandling.Skip
            || options.NumberHandling != JsonNumberHandling.Strict
            || options.ReadCommentHandling != JsonCommentHandling.Disallow
            || options.AllowTrailingCommas
            || options.ReferenceHandler is not null
            || options.Converters.Count > 0
        )
        {
            return "its options must be those of JsonSerializerDefaults.Strict with UnmappedMemberHandling set to Skip.";
        }
        if (
            type.Kind != JsonTypeInfoKind.Object
            || type.PolymorphismOptions is not null
            || type.UnmappedMemberHandling is { } unmapped
                && unmapped != JsonUnmappedMemberHandling.Skip
            || type.NumberHandling is { } numbers
                && numbers != JsonNumberHandling.Strict
        )
        {
            return "it must be a plain record or class that changes no JSON option.";
        }
        foreach (JsonPropertyInfo member in type.Properties)
        {
            if (
                !IsAllowed(member.PropertyType)
                || member.CustomConverter is not null
                || member.IsExtensionData
                || member.NumberHandling is { } handling
                    && handling != JsonNumberHandling.Strict
            )
            {
                return $"the member {member.Name} must be a string, a boolean, an integer, a Guid or a DateTimeOffset, without a converter.";
            }
            if (!IsRequired(member) && !IsOptional(member))
            {
                return $"the member {member.Name} must be required or nullable, and a nullable parameter needs the default value null.";
            }
        }
        return null;
    }

    private static bool IsAllowed(Type type)
    {
        Type value = Nullable.GetUnderlyingType(type) ?? type;
        return value == typeof(string)
            || value == typeof(Guid)
            || value == typeof(DateTimeOffset)
            || !value.IsEnum
                && Type.GetTypeCode(value)
                    is TypeCode.Boolean
                        or TypeCode.SByte
                        or TypeCode.Byte
                        or TypeCode.Int16
                        or TypeCode.UInt16
                        or TypeCode.Int32
                        or TypeCode.UInt32
                        or TypeCode.Int64
                        or TypeCode.UInt64;
    }

    // A nullable parameter without a default is required too, which its type
    // does not show: it has to say which of the two it means.
    private static bool IsRequired(JsonPropertyInfo member) =>
        Parameter(member) is { } parameter
            ? !parameter.HasDefaultValue && !IsNullable(member)
            : member.IsRequired;

    private static bool IsOptional(JsonPropertyInfo member) =>
        IsNullable(member)
        && (
            Parameter(member) is not { } parameter
            || parameter is { HasDefaultValue: true, DefaultValue: null }
        );

    // Of a constructor; a member that an initializer sets is no parameter.
    private static JsonParameterInfo? Parameter(JsonPropertyInfo member) =>
        member.AssociatedParameter is { IsMemberInitializer: false } parameter
            ? parameter
            : null;

    private static bool IsNullable(JsonPropertyInfo member) =>
        member.PropertyType.IsValueType
            ? Nullable.GetUnderlyingType(member.PropertyType) is not null
            : member.IsSetNullable;

    private sealed class Reader<TContext>(JsonTypeInfo<TContext> typeInfo)
        : SignedCallContextReader
    {
        public override bool TryRead(
            ReadOnlySpan<byte> json,
            out object? context
        )
        {
            try
            {
                context = JsonSerializer.Deserialize(json, typeInfo);
            }
#pragma warning disable CA1031 // The type of the product may throw for a value that it does not take.
            catch (Exception)
#pragma warning restore CA1031
            {
                context = null;
            }
            return context is not null;
        }
    }
}
