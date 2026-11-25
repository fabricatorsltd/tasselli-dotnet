using Fabricators.Application.Messaging;
using Fabricators.Kernel.Common;

namespace Fabricators.Validation;

internal sealed class ValidatingCommandHandler<TCommand>(
    ICommandHandler<TCommand> inner,
    RequestValidation<TCommand> validation
) : ICommandHandler<TCommand>
    where TCommand : ICommand
{
    public async Task<Result> Handle(
        TCommand command,
        CancellationToken cancellationToken
    )
    {
        Result valid = await validation.ValidateAsync(
            command,
            cancellationToken
        );
        return valid.IsFailure
            ? valid
            : await inner.Handle(command, cancellationToken);
    }
}

internal sealed class ValidatingCommandHandler<TCommand, TResponse>(
    ICommandHandler<TCommand, TResponse> inner,
    RequestValidation<TCommand> validation
) : ICommandHandler<TCommand, TResponse>
    where TCommand : ICommand<TResponse>
{
    public async Task<Result<TResponse>> Handle(
        TCommand command,
        CancellationToken cancellationToken
    )
    {
        Result valid = await validation.ValidateAsync(
            command,
            cancellationToken
        );
        return valid.IsFailure
            ? Result.Failure<TResponse>(valid.Error)
            : await inner.Handle(command, cancellationToken);
    }
}

internal sealed class ValidatingQueryHandler<TQuery, TResponse>(
    IQueryHandler<TQuery, TResponse> inner,
    RequestValidation<TQuery> validation
) : IQueryHandler<TQuery, TResponse>
    where TQuery : IQuery<TResponse>
{
    public async Task<Result<TResponse>> Handle(
        TQuery query,
        CancellationToken cancellationToken
    )
    {
        Result valid = await validation.ValidateAsync(query, cancellationToken);
        return valid.IsFailure
            ? Result.Failure<TResponse>(valid.Error)
            : await inner.Handle(query, cancellationToken);
    }
}
