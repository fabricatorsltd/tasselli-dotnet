namespace Tasselli.Integrations.Tests;

internal sealed class PostgresFactAttribute : FactAttribute
{
    public PostgresFactAttribute()
    {
        if (!TestServer.Configured)
        {
            Skip =
                "Run scripts/verify.sh postgres or sqlserver with a disposable server.";
        }
    }
}
