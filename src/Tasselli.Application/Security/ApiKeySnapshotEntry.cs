namespace Fabricators.Application.Security;

/// <summary>A consumer/key pair used to hydrate an authentication snapshot.</summary>
public sealed record ApiKeySnapshotEntry(ApiConsumer Consumer, ApiKeyRecord Key);
