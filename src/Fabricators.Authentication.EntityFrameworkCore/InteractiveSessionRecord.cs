namespace Fabricators.Authentication.EntityFrameworkCore;

public sealed class InteractiveSessionRecord
{
    public Guid Id { get; set; }
    public string AccountKey { get; set; } = "";
    public string ApplicationId { get; set; } = "";
    public int Profile { get; set; }
    public string ClientId { get; set; } = "";
    public string BindingHash { get; set; } = "";
    public long SecurityVersion { get; set; }
    public long SessionVersion { get; set; }
    public long CreatedUtcTicks { get; set; }
    public long AbsoluteExpiresUtcTicks { get; set; }
    public long RefreshExpiresUtcTicks { get; set; }
    public long? RevokedUtcTicks { get; set; }
    public string ProtectedAuthentication { get; set; } = "";
    public string? ProtectedLoginInformation { get; set; }

    // Null on rows written by 0.25 code.
    public string? ContextKey { get; set; }
    public bool? Persistent { get; set; }
    public string? ActorAccountKey { get; set; }
    public Guid? ActorSessionId { get; set; }
    public long? ActorSecurityVersion { get; set; }
    public long? ActorSessionVersion { get; set; }
}

public sealed class InteractiveSessionTokenRecord
{
    public string Hash { get; set; } = "";
    public Guid SessionId { get; set; }
    public int Kind { get; set; }
    public long CreatedUtcTicks { get; set; }
    public long ExpiresUtcTicks { get; set; }
    public long? UsedUtcTicks { get; set; }
    public string? RequestHash { get; set; }
    public string? LoginBindingHash { get; set; }
    public string? SuccessorHash { get; set; }
    public long? RetryUntilUtcTicks { get; set; }
    public string? ProtectedResponse { get; set; }
}
