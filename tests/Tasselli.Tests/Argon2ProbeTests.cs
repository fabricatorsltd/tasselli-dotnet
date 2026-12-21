using System.Diagnostics;
using System.Text;
using Xunit;

namespace Tasselli.Tests;

// Each test starts Tasselli.Argon2Probe, because a process loads libsodium
// once and never again.
[Trait("Category", "Libsodium")]
public sealed class Argon2ProbeTests : IDisposable
{
    private const string LoadMessage =
        "InvalidOperationException: Argon2idPasswordHasher could not load the native library libsodium on ";

    private readonly string _folder = Directory
        .CreateTempSubdirectory("tasselli-argon2-")
        .FullName;

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    [Fact]
    public async Task The_first_use_of_a_process_can_be_a_wrong_password()
    {
        Assert.Equal(
            ["Failed", "SuccessRehashNeeded"],
            await RunAsync(ProbeFolder(), "imported")
        );
        Assert.Equal(["Failed"], await RunAsync(ProbeFolder(), "parallel"));
        Assert.Equal(
            ["started"],
            await RunAsync(ProbeFolder(), "password-host")
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_missing_or_broken_library_stops_a_password_host_only(
        bool broken
    )
    {
        string probe = CopyProbe();
        foreach (string file in Libraries(probe))
        {
            if (broken)
            {
                await File.WriteAllTextAsync(file, "not a library");
            }
            else
            {
                File.Delete(file);
            }
        }

        string host = Assert.Single(await RunAsync(probe, "password-host"));

        Assert.StartsWith(LoadMessage, host, StringComparison.Ordinal);
        Assert.Contains(
            "Microsoft Visual C++ Redistributable",
            host,
            StringComparison.Ordinal
        );
        // Reading stored values does not need it.
        Assert.Equal(["not loaded"], await RunAsync(probe, "unused"));
    }

    [Fact]
    public async Task A_library_outside_the_application_is_not_used()
    {
        string probe = CopyProbe();
        string elsewhere = Path.Combine(_folder, "elsewhere");
        Directory.CreateDirectory(elsewhere);
        foreach (string file in Libraries(ProbeFolder()))
        {
            // The one for this process, or none of the names would load.
            if (file.Contains(Rid(), StringComparison.Ordinal))
            {
                File.Copy(
                    file,
                    Path.Combine(elsewhere, Path.GetFileName(file))
                );
            }
        }
        Assert.Single(Directory.GetFiles(elsewhere));
        Array.ForEach(Libraries(probe), File.Delete);

        // Where the loader looks for a plain name, which is never tried.
        // DYLD_LIBRARY_PATH would replace even a full path, whatever .NET asks.
        string line = Assert.Single(
            await RunAsync(
                probe,
                "hash",
                environment: new()
                {
                    ["LD_LIBRARY_PATH"] = elsewhere,
                    ["DYLD_FALLBACK_LIBRARY_PATH"] = elsewhere,
                    ["PATH"] =
                        elsewhere
                        + Path.PathSeparator
                        + Environment.GetEnvironmentVariable("PATH"),
                }
            )
        );

        Assert.StartsWith(LoadMessage, line, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_default_gate_follows_the_heap_limit()
    {
        // 384 MiB, the budget of a 512 MiB container: 48 MiB for hashing.
        string line = Assert.Single(
            await RunAsync(
                ProbeFolder(),
                "gate",
                environment: new()
                {
                    ["DOTNET_GCHeapHardLimit"] = "18000000",
                    ["DOTNET_PROCESSOR_COUNT"] = "8",
                }
            )
        );

        Assert.Equal("2", line);
    }

    [AllocationFaultFact]
    public async Task A_failed_allocation_throws_on_both_routes_and_heals()
    {
        const string OutOfMemory =
            "OutOfMemoryException: libsodium could not allocate the work memory of Argon2.";
        string shim = Path.Combine(_folder, "allocation-faults.so");
        await CompileAsync(shim);

        string[] lines = await RunAsync(
            ProbeFolder(),
            "faults",
            shim,
            new()
            {
                [
                    OperatingSystem.IsMacOS()
                        ? "DYLD_INSERT_LIBRARIES"
                        : "LD_PRELOAD"
                ] = shim,
            }
        );

        Assert.Equal(
            [
                // The matrix, at the first load, then with memory back.
                OutOfMemory,
                "$argon2id",
                // The matrix for a new hash, the first and the second route.
                OutOfMemory,
                OutOfMemory,
                OutOfMemory,
                // The seven small allocations of the second route, then none.
                .. Enumerable.Repeat("allocation " + OutOfMemory, 7),
                "Failed",
            ],
            lines
        );
    }

    private static string ProbeFolder()
    {
        for (
            DirectoryInfo? directory = new(AppContext.BaseDirectory);
            directory is not null;
            directory = directory.Parent
        )
        {
            if (File.Exists(Path.Combine(directory.FullName, "Tasselli.slnx")))
            {
                string configuration = new DirectoryInfo(
                    AppContext.BaseDirectory
                )
                    .Parent!
                    .Name;
                return Path.Combine(
                    directory.FullName,
                    "tests",
                    "Tasselli.Argon2Probe",
                    "bin",
                    configuration,
                    "net10.0"
                );
            }
        }
        throw new InvalidOperationException("Repository root not found.");
    }

    // The folder name of the native files for this process.
    private static string Rid() =>
        Path.DirectorySeparatorChar
        + System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier
        + Path.DirectorySeparatorChar;

    private static string[] Libraries(string folder) =>
        Directory.GetFiles(folder, "libsodium.*", SearchOption.AllDirectories);

    private string CopyProbe()
    {
        string source = ProbeFolder();
        string target = Path.Combine(_folder, "probe");
        foreach (
            string file in Directory.GetFiles(
                source,
                "*",
                SearchOption.AllDirectories
            )
        )
        {
            string copy = Path.Combine(
                target,
                Path.GetRelativePath(source, file)
            );
            Directory.CreateDirectory(Path.GetDirectoryName(copy)!);
            File.Copy(file, copy);
        }
        return target;
    }

    private static Task<string> CompileAsync(string shim) =>
        StartAsync(
            AllocationFaultFactAttribute.Compiler!,
            [
                "-shared",
                "-fPIC",
                "-Wall",
                "-Werror",
                "-o",
                shim,
                Path.Combine(
                    AppContext.BaseDirectory,
                    "Native",
                    "allocation-faults.c"
                ),
                .. OperatingSystem.IsLinux() ? (string[])["-ldl"] : [],
            ],
            []
        );

    private static async Task<string[]> RunAsync(
        string folder,
        string command,
        string? argument = null,
        Dictionary<string, string>? environment = null
    )
    {
        string text = await StartAsync(
            Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet",
            [
                Path.Combine(folder, "Tasselli.Argon2Probe.dll"),
                command,
                .. argument is null ? (string[])[] : [argument],
            ],
            environment ?? []
        );
        return text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
    }

    private static async Task<string> StartAsync(
        string file,
        string[] arguments,
        Dictionary<string, string> environment
    )
    {
        ProcessStartInfo start = new(file, arguments)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach ((string name, string value) in environment)
        {
            start.Environment[name] = value;
        }
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(60));
        using Process process = Process.Start(start)!;
        Task<string> output = process.StandardOutput.ReadToEndAsync(
            timeout.Token
        );
        Task<string> error = process.StandardError.ReadToEndAsync(
            timeout.Token
        );
        await process.WaitForExitAsync(timeout.Token);
        Assert.True(process.ExitCode == 0, await error);
        return await output;
    }

    // A preloaded library exists on Linux and macOS only, and needs a C
    // compiler. CI must have one, so there a missing compiler fails the test.
    private sealed class AllocationFaultFactAttribute : FactAttribute
    {
        public static string? Compiler { get; } =
            (Environment.GetEnvironmentVariable("PATH") ?? "")
                .Split(Path.PathSeparator)
                .Select(folder => Path.Combine(folder, "cc"))
                .FirstOrDefault(File.Exists);

        public AllocationFaultFactAttribute()
        {
            if (OperatingSystem.IsWindows())
            {
                Skip = "Windows cannot preload a library.";
            }
            else if (
                Compiler is null
                && Environment.GetEnvironmentVariable("CI") is null
            )
            {
                Skip = "Install a C compiler (cc) to run this test.";
            }
        }
    }
}
