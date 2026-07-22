namespace Fabricators.Kernel.Common;

/// <summary>
/// Wire format for all WebAPI responses. The client unwraps this envelope, then
/// reads <c>Value</c> on success or <c>Error</c> on failure.
/// </summary>
public sealed record ResultEnvelope<T>(bool IsSuccess, T? Value, Error? Error);
