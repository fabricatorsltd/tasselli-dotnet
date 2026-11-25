using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Tasselli.Security.DataProtection.EntityFrameworkCore;

public static class KeyRingRegistration
{
    /// <summary>Uses the host's stable key-ring context; never creates tables or runs DDL.</summary>
    public static IDataProtectionBuilder AddTasselliDataProtectionEf<TContext>(
        this IServiceCollection services,
        IHostEnvironment environment,
        Action<SecretProtectionOptions> configure
    )
        where TContext : DbContext, IDataProtectionKeyContext =>
        services
            .AddTasselliDataProtection(environment, configure)
            .PersistKeysToDbContext<TContext>();
}
