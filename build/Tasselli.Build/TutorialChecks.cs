using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace Fabricators.Build;

internal static class TutorialChecks
{
    public static async Task VerifyFirstApiAsync(string directory)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        string origin = $"http://127.0.0.1:{port}";
        var start = new ProcessStartInfo(Program.Dotnet)
        {
            WorkingDirectory = directory,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (
            string argument in new[]
            {
                Path.Combine(
                    directory,
                    "bin",
                    "Release",
                    "net10.0",
                    "Consumer.dll"
                ),
                "--urls",
                origin,
                "--environment",
                "Development",
            }
        )
        {
            start.ArgumentList.Add(argument);
        }
        using Process process = Process.Start(start)
            ?? throw new InvalidOperationException(
                "Could not start the tutorial API."
            );
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> errors = process.StandardError.ReadToEndAsync();
        try
        {
            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(30)
            );
            using var client = new HttpClient { BaseAddress = new Uri(origin) };
            while (true)
            {
                if (process.HasExited)
                {
                    throw new InvalidOperationException(
                        "Tutorial API exited before readiness."
                    );
                }
                try
                {
                    using HttpResponseMessage response = await client.GetAsync(
                        "/hello",
                        timeout.Token
                    );
                    response.EnsureSuccessStatusCode();
                    using var body = JsonDocument.Parse(
                        await response.Content.ReadAsStringAsync(timeout.Token)
                    );
                    if (
                        body.RootElement.GetProperty("service").GetString()
                            != "first-api"
                        || body.RootElement.GetProperty("amount").GetDecimal()
                            != 1234.56m
                        || body.RootElement.GetProperty("timestamp")
                            .GetDateTimeOffset()
                            .Offset != TimeSpan.Zero
                    )
                    {
                        throw new InvalidOperationException(
                            "Tutorial JSON contract is incorrect."
                        );
                    }
                    break;
                }
                catch (HttpRequestException error)
                    when (!process.HasExited && error.StatusCode is null)
                {
                    await Task.Delay(100, timeout.Token);
                }
            }
            using HttpResponseMessage schema = await client.GetAsync(
                "/openapi/v1.json",
                timeout.Token
            );
            schema.EnsureSuccessStatusCode();
            using var openApi = JsonDocument.Parse(
                await schema.Content.ReadAsStringAsync(timeout.Token)
            );
            if (
                !openApi
                    .RootElement.GetProperty("paths")
                    .TryGetProperty("/hello", out _)
            )
            {
                throw new InvalidOperationException(
                    "Tutorial endpoint missing from OpenAPI."
                );
            }
            using HttpResponseMessage scalar = await client.GetAsync(
                "/scalar",
                timeout.Token
            );
            scalar.EnsureSuccessStatusCode();
            await Console.Out.WriteLineAsync(
                "First API tutorial: package-only build, real HTTP, JSON, OpenAPI and Scalar passed."
            );
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
            await process.WaitForExitAsync();
            await Task.WhenAll(output, errors);
        }
    }
}
