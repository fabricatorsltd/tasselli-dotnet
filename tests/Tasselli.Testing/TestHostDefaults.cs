using System.Runtime.CompilerServices;

namespace Tasselli.Integrations.Tests;

internal static class TestHostDefaults
{
    // Every default host builder watches appsettings.json for changes, which no
    // test makes. On macOS each watcher also flushes the disks when it starts,
    // and that took more than half of the OpenID Connect suite.
    [ModuleInitializer]
    internal static void DisableConfigurationReload() =>
        Environment.SetEnvironmentVariable(
            "DOTNET_hostBuilder__reloadConfigOnChange",
            "false"
        );
}
