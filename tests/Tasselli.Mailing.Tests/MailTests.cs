using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MailKit;

namespace Tasselli.Integrations.Tests;

public sealed class MailTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RealSmtpSubmissionPreservesIdentityAndPropagatesFailure(
        bool reject
    )
    {
        await using var server = new SmtpFixture(reject);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var transport = new SmtpMailTransport(
            Options.Create(
                new SmtpOptions
                {
                    Host = "127.0.0.1",
                    Port = server.Port,
                    Security = SmtpSecurity.UnencryptedLoopback,
                }
            ),
            TimeProvider.System
        );
        var message = new OutgoingMail(
            "stable-id@example.test",
            "sender@example.test",
            ["recipient@example.test"],
            "Fixture",
            "Body"
        );
        if (reject)
        {
            MailSubmissionException failure =
                await Assert.ThrowsAsync<MailSubmissionException>(() =>
                    transport.SubmitAsync(message, stop.Token)
                );
            Assert.Equal(MailFailure.Rejected, failure.Failure);
            Assert.Equal(MailTransportNames.Smtp, failure.Transport);
            Assert.Null(failure.InnerException);
            Assert.DoesNotContain("recipient rejected", failure.ToString());
        }
        else
        {
            MailSubmission submission = await transport.SubmitAsync(
                message,
                stop.Token
            );
            Assert.Equal(message.MessageId, submission.MessageId);
            Assert.Equal(MailTransportNames.Smtp, submission.Transport);
            string accepted = await server.Body.Task.WaitAsync(stop.Token);
            Assert.Contains("Message-Id: <stable-id@example.test>", accepted);
            Assert.Contains("Body", accepted);
        }
        await server.Completion.WaitAsync(stop.Token);
    }

    internal static async Task ServeSessionAsync(
        Stream stream,
        TaskCompletionSource<string> body,
        TaskCompletionSource<string> authentication,
        ConcurrentQueue<string> recipients,
        bool reject,
        bool abort,
        CancellationToken token,
        bool sendGreeting = true,
        string? requiredAuthentication = null,
        ConcurrentQueue<string>? commands = null,
        long? maximumSize = 1_048_576,
        TaskCompletionSource<long>? mimeSize = null
    )
    {
        using var reader = new StreamReader(
            stream,
            Encoding.ASCII,
            leaveOpen: true
        );
        await using var writer = new StreamWriter(
            stream,
            Encoding.ASCII,
            leaveOpen: true
        )
        {
            AutoFlush = true,
            NewLine = "\r\n",
        };
        if (sendGreeting)
        {
            await writer.WriteLineAsync("220 fixture ESMTP".AsMemory(), token);
        }
        while (await reader.ReadLineAsync(token) is { } command)
        {
            commands?.Enqueue(command);
            if (command.StartsWith("EHLO", StringComparison.Ordinal))
            {
                await writer.WriteLineAsync(
                    (
                        "250-fixture\r\n250-AUTH PLAIN XOAUTH2\r\n250 "
                        + (
                            maximumSize is { } size
                                ? "SIZE "
                                    + size.ToString(
                                        System
                                            .Globalization
                                            .CultureInfo
                                            .InvariantCulture
                                    )
                                : "HELP"
                        )
                    ).AsMemory(),
                    token
                );
            }
            else if (command.StartsWith("AUTH ", StringComparison.Ordinal))
            {
                authentication.TrySetResult(command);
                await writer.WriteLineAsync(
                    (
                        requiredAuthentication is null
                        || command == requiredAuthentication
                            ? "235 authenticated"
                            : "535 sensitive-auth-failure-canary"
                    ).AsMemory(),
                    token
                );
            }
            else if (
                command.StartsWith("RCPT", StringComparison.Ordinal) && reject
            )
            {
                await writer.WriteLineAsync(
                    "550 recipient rejected".AsMemory(),
                    token
                );
            }
            else if (command == "DATA")
            {
                await writer.WriteLineAsync("354 send data".AsMemory(), token);
                var content = new StringBuilder();
                long bytes = 0;
                while (
                    await reader.ReadLineAsync(token) is { } line && line != "."
                )
                {
                    string decoded = line.StartsWith(
                        "..",
                        StringComparison.Ordinal
                    )
                        ? line[1..]
                        : line;
                    bytes += Encoding.ASCII.GetByteCount(decoded) + 2;
                    content.AppendLine(decoded);
                }
                body.TrySetResult(content.ToString());
                mimeSize?.TrySetResult(bytes);
                if (abort)
                {
                    return;
                }
                await writer.WriteLineAsync("250 accepted".AsMemory(), token);
            }
            else if (command == "QUIT")
            {
                await writer.WriteLineAsync("221 bye".AsMemory(), token);
                break;
            }
            else
            {
                if (command.StartsWith("RCPT ", StringComparison.Ordinal))
                {
                    recipients.Enqueue(command);
                }
                await writer.WriteLineAsync("250 ok".AsMemory(), token);
            }
        }
    }

    private static async Task ServeAsync(
        TcpListener listener,
        TaskCompletionSource<string> body,
        TaskCompletionSource<string> authentication,
        ConcurrentQueue<string> recipients,
        bool reject,
        bool abort,
        string? requiredAuthentication,
        ConcurrentQueue<string> commands,
        long? maximumSize,
        TaskCompletionSource<long> mimeSize,
        CancellationToken token
    )
    {
        using TcpClient client = await listener.AcceptTcpClientAsync(token);
        await using NetworkStream stream = client.GetStream();
        await ServeSessionAsync(
            stream,
            body,
            authentication,
            recipients,
            reject,
            abort,
            token,
            requiredAuthentication: requiredAuthentication,
            commands: commands,
            maximumSize: maximumSize,
            mimeSize: mimeSize
        );
    }

    internal sealed class SmtpFixture : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);

        // A minute, so a loaded machine does not stop the server in the
        // middle of an exchange.
        private readonly CancellationTokenSource _stop = new(
            TimeSpan.FromSeconds(60)
        );

        public TaskCompletionSource<string> Body { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
        public Task Completion { get; }
        public TaskCompletionSource<string> Authentication { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        public ConcurrentQueue<string> Recipients { get; } = new();
        public ConcurrentQueue<string> Commands { get; } = new();
        public TaskCompletionSource<long> MimeBytes { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public SmtpFixture(
            bool reject,
            bool abort = false,
            string? requiredAuthentication = null,
            long? maximumSize = 1_048_576
        )
        {
            _listener.Start();
            Completion = ServeAsync(
                _listener,
                Body,
                Authentication,
                Recipients,
                reject,
                abort,
                requiredAuthentication,
                Commands,
                maximumSize,
                MimeBytes,
                _stop.Token
            );
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            _listener.Stop();
            try
            {
                await Completion;
            }
            catch (OperationCanceledException)
                when (_stop.IsCancellationRequested)
            {
                // The listener task is observed before its resources are disposed.
            }
            _stop.Dispose();
            _listener.Dispose();
        }
    }
}
