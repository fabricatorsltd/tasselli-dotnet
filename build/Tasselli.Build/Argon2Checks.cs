using System.Runtime.InteropServices;
using System.Xml.Linq;

namespace Tasselli.Build;

// The platforms of RFC 0016 that the build matrix does not have.
internal static class Argon2Checks
{
    // Process isolation needs the Windows version of the runner in ci.yaml.
    private const string WindowsImage =
        "mcr.microsoft.com/dotnet/runtime:10.0-nanoserver-ltsc2025";

    // The hasher on this platform: the tests with the Libsodium trait.
    public static async Task VerifyAsync()
    {
        LibsodiumChecks.Pin();
        string[] projects = TestProjects.With(TestProjects.Libsodium);
        if (projects.Length == 0)
        {
            throw new InvalidOperationException(
                "No test carries [Trait(\"Category\", \"Libsodium\")]."
            );
        }
        await Console.Out.WriteLineAsync(
            "Testing the hasher on " + RuntimeInformation.RuntimeIdentifier
        );
        foreach (string project in projects)
        {
            await Program.RunAsync(
                Program.Dotnet,
                ["restore", project, "--locked-mode"]
            );
            await Program.RunAsync(
                Program.Dotnet,
                [
                    "test",
                    project,
                    "-c",
                    "Release",
                    "--no-restore",
                    // The build job runs the analyzers.
                    "-p:RunAnalyzers=false",
                    "--filter",
                    "Category=Libsodium",
                    "--",
                    "RunConfiguration.TreatNoTestsAsError=true",
                ]
            );
        }
    }

    // One program runs on the runner, which has the Visual C++
    // Redistributable, and in an image without it. The first run shows that
    // only the missing redistributable makes the second one fail.
    public static async Task VerifyMissingRuntimeAsync()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new InvalidOperationException(
                "The check without the Visual C++ Redistributable needs Windows containers."
            );
        }
        LibsodiumChecks.Pin();
        string temporary = Path.Combine(
            Path.GetTempPath(),
            "tasselli-argon2-" + Guid.NewGuid().ToString("N")
        );
        Directory.CreateDirectory(temporary);
        try
        {
            string output = await PublishAsync(temporary);
            await Program.RunAsync(
                Program.Dotnet,
                [Path.Combine(output, "Consumer.dll")],
                requiredText: "VCRUNTIME140.dll: True, libsodium.dll: True"
            );
            string refusal = await Program.RunAsync(
                "docker",
                [
                    "run",
                    "--rm",
                    "--user",
                    "ContainerAdministrator",
                    "--volume",
                    output + @":C:\app:ro",
                    WindowsImage,
                    "dotnet",
                    @"C:\app\Consumer.dll",
                ],
                expectedCode: 3,
                requiredText: "install the Microsoft Visual C++ Redistributable"
            );
            if (
                !refusal.Contains(
                    "VCRUNTIME140.dll: False, libsodium.dll: True",
                    StringComparison.Ordinal
                )
            )
            {
                throw new InvalidOperationException(
                    "The image must lack only the redistributable:"
                        + Environment.NewLine
                        + refusal
                );
            }
        }
        finally
        {
            Directory.Delete(temporary, recursive: true);
        }
    }

    private static async Task<string> PublishAsync(string temporary)
    {
        File.Copy(
            Path.Combine(Program.Root, "global.json"),
            Path.Combine(temporary, "global.json")
        );
        File.Copy(
            Path.Combine(
                Program.Root,
                "build",
                "Tasselli.Build",
                "Fixtures",
                "PasswordHash.cs.txt"
            ),
            Path.Combine(temporary, "Program.cs")
        );
        // The runtime identifier is set here and not on the command line,
        // where it would reach the source projects and their lock files.
        new XDocument(
            new XElement(
                "Project",
                new XAttribute("Sdk", "Microsoft.NET.Sdk"),
                new XElement(
                    "PropertyGroup",
                    new XElement("TargetFramework", "net10.0"),
                    new XElement("Nullable", "enable"),
                    new XElement("ImplicitUsings", "enable"),
                    new XElement("OutputType", "Exe"),
                    new XElement("RuntimeIdentifier", "win-x64"),
                    new XElement("SelfContained", "false")
                ),
                new XElement(
                    "ItemGroup",
                    new XElement(
                        "ProjectReference",
                        new XAttribute(
                            "Include",
                            Path.Combine(
                                Program.Root,
                                "src",
                                "Tasselli.Infrastructure",
                                "Tasselli.Infrastructure.csproj"
                            )
                        )
                    )
                )
            )
        ).Save(Path.Combine(temporary, "Consumer.csproj"));
        string output = Path.Combine(temporary, "app");
        await Program.RunAsync(
            Program.Dotnet,
            ["publish", "-c", "Release", "-p:RunAnalyzers=false", "-o", output],
            temporary
        );
        return output;
    }
}
