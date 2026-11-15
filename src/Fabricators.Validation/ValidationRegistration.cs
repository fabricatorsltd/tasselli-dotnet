using System.Reflection;
using Fabricators.Kernel.Common;
using FluentValidation;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Validation;

public sealed class RequestValidation<T>(IEnumerable<IValidator<T>> validators)
{
    public async Task<Result> ValidateAsync(
        T request,
        CancellationToken cancellationToken = default
    )
    {
        var errors = new List<Error>();
        foreach (IValidator<T> validator in validators)
        {
            FluentValidation.Results.ValidationResult validation =
                await validator.ValidateAsync(request, cancellationToken);
            errors.AddRange(
                validation.Errors.Select(x =>
                    Error.Validation(
                        string.IsNullOrEmpty(x.ErrorCode)
                            ? "Validation.Field"
                            : x.ErrorCode,
                        x.ErrorMessage
                    )
                )
            );
        }
        return errors.Count == 0
            ? Result.Success()
            : Result.Failure(new ValidationError([.. errors]));
    }
}

public static class ValidationRegistration
{
    public static IServiceCollection AddFabricatorsValidation(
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
}
