using System.Reflection;
using FluentValidation;
using FluentValidation.Results;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Kernel.Common;

namespace Tasselli.Validation;

/// <summary>Options of <c>AddTasselliValidation</c>, for every request it validates.</summary>
public sealed class RequestValidationOptions
{
    /// <summary>
    /// Returns each failure that has a property name as a
    /// <see cref="FieldValidationError"/>, with the property path in camel case, such as
    /// <c>lines[0].postalCode</c>. Off by default, because the answer gains a member.
    /// </summary>
    public bool NameFields { get; set; }
}

public sealed class RequestValidation<T>(IEnumerable<IValidator<T>> validators)
{
    private readonly bool _nameFields;

    /// <summary>Validates with the registered options.</summary>
    public RequestValidation(
        IEnumerable<IValidator<T>> validators,
        RequestValidationOptions options
    )
        : this(validators)
    {
        ArgumentNullException.ThrowIfNull(options);
        _nameFields = options.NameFields;
    }

    public async Task<Result> ValidateAsync(
        T request,
        CancellationToken cancellationToken = default
    )
    {
        var errors = new List<Error>();
        foreach (IValidator<T> validator in validators)
        {
            ValidationResult validation = await validator.ValidateAsync(
                request,
                cancellationToken
            );
            errors.AddRange(validation.Errors.Select(ToError));
        }
        return errors.Count == 0
            ? Result.Success()
            : Result.Failure(new ValidationError([.. errors]));
    }

    private Error ToError(ValidationFailure failure)
    {
        string code = string.IsNullOrEmpty(failure.ErrorCode)
            ? "Validation.Field"
            : failure.ErrorCode;
        return _nameFields && !string.IsNullOrEmpty(failure.PropertyName)
            ? new FieldValidationError(
                code,
                failure.ErrorMessage,
                FieldPath.CamelCase(failure.PropertyName)
            )
            : Error.Validation(code, failure.ErrorMessage);
    }
}

public static class ValidationRegistration
{
    public static IServiceCollection AddTasselliValidation(
        this IServiceCollection services,
        params Assembly[] approvedAssemblies
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(approvedAssemblies);
        if (
            approvedAssemblies.Length == 0
            || approvedAssemblies.Any(x => x is null)
        )
        {
            throw new ArgumentException(
                "Select approved validator assemblies."
            );
        }
        services.Scan(scan =>
            scan.FromAssemblies(approvedAssemblies)
                .AddClasses(classes =>
                    classes.AssignableTo(typeof(IValidator<>))
                )
                .AsImplementedInterfaces()
                .WithScopedLifetime()
        );
        services.AddScoped(typeof(RequestValidation<>));
        return services;
    }

    /// <summary>
    /// Registers the validators of the approved assemblies and sets the options. The options
    /// are those of the application: they also apply to validators that another call
    /// registered.
    /// </summary>
    public static IServiceCollection AddTasselliValidation(
        this IServiceCollection services,
        Action<RequestValidationOptions> configure,
        params Assembly[] approvedAssemblies
    )
    {
        ArgumentNullException.ThrowIfNull(configure);
        services.AddTasselliValidation(approvedAssemblies);
        RequestValidationOptions? options = services
            .Select(descriptor => descriptor.ImplementationInstance)
            .OfType<RequestValidationOptions>()
            .FirstOrDefault();
        if (options is null)
        {
            options = new RequestValidationOptions();
            services.AddSingleton(options);
        }
        configure(options);
        return services;
    }
}
