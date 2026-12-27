using System.Net;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.AspNetCore;
using Answer = Tasselli.Integrations.Tests.IdempotencyHost.Answer;

namespace Tasselli.Integrations.Tests;

// The body of a keyed request when something before the endpoint read it.
public sealed class IdempotencyBodyTests
{
    private const string Form = "application/x-www-form-urlencoded";
    private const string Multipart = "multipart/form-data; boundary=cut";

    // The token travels in the form, so the check of the token reads the body
    // before the endpoint: the stock middleware for a bound form, and the one
    // of Tasselli for a handler that reads the form itself.
    [Theory]
    [InlineData("/bound", Form)]
    [InlineData("/read", Form)]
    [InlineData("/bound", Multipart)]
    [InlineData("/read", Multipart)]
    public async Task AFormReadBeforeTheEndpointIsPartOfTheRequest(
        string path,
        string type
    )
    {
        await using Forms forms = await Forms.StartAsync();
        Answer first = await forms.SendAsync(path, type, "1");
        Assert.Equal("paid 1 0", first.Body);
        Assert.False(first.Replayed);

        Answer other = await forms.SendAsync(path, type, "2");
        Assert.Equal(HttpStatusCode.UnprocessableEntity, other.Status);
        Assert.Equal(IdempotencyErrors.KeyReused, other.Code);

        Answer repeat = await forms.SendAsync(path, type, "1");
        Assert.True(repeat.Replayed);
        Assert.Equal("paid 1 0", repeat.Body);
        Assert.Equal(1, forms.Runs);
    }

    [Fact]
    public async Task AFileOfAFormReadBeforeIsPartOfTheRequest()
    {
        await using Forms forms = await Forms.StartAsync();
        Answer first = await forms.SendAsync("/read", Multipart, "1", "abc");
        Assert.Equal("paid 1 3", first.Body);
        foreach (
            (string text, string name) in new[]
            {
                ("abd", "a.txt"),
                ("abc", "b.txt"),
            }
        )
        {
            Assert.Equal(
                IdempotencyErrors.KeyReused,
                (
                    await forms.SendAsync("/read", Multipart, "1", text, name)
                ).Code
            );
        }
        Assert.True(
            (await forms.SendAsync("/read", Multipart, "1", "abc")).Replayed
        );
        Assert.Equal(1, forms.Runs);
    }

    // With and without a declared length, in the fields and in a file.
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task AFormReadBeforeHasTheLimitOfTheBody(
        bool chunked,
        bool file
    )
    {
        await using Forms forms = await Forms.StartAsync(options =>
            options.MaximumBodyBytes = 1024
        );
        string large = new('1', 1100);
        Answer answer = await forms.SendAsync(
            "/read",
            Multipart,
            file ? "1" : large,
            file ? large : null,
            chunked: chunked
        );
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, answer.Status);
        Assert.Equal(IdempotencyErrors.BodyTooLarge, answer.Code);
        Assert.Equal(0, forms.Runs);
        Assert.Empty(await forms.Fixture.RowsAsync());
    }

    // The stock middleware leaves the refusal to the endpoint.
    [Theory]
    [InlineData("/bound", false)]
    [InlineData("/read", true)]
    public async Task AFormWithAWrongTokenIsRefusedAndNotRecorded(
        string path,
        bool enforced
    )
    {
        await using Forms forms = await Forms.StartAsync(enforced: enforced);
        Answer answer = await forms.SendAsync(path, Form, "1", token: "wrong");
        Assert.Equal(HttpStatusCode.BadRequest, answer.Status);
        Assert.Equal(0, forms.Runs);
        Assert.Empty(await forms.Fixture.RowsAsync());
    }

    [Fact]
    public async Task ABufferedBodyIsReadFromItsStart()
    {
        await using Forms forms = await Forms.StartAsync();
        forms.Host.Around = async (http, next) =>
        {
            http.Request.EnableBuffering();
            await http.Request.Body.CopyToAsync(Stream.Null);
            await next(http);
        };
        Answer first = await forms.Host.SendAsync("/json");
        Assert.Equal("paid 1 0", first.Body);
        Assert.Equal(
            IdempotencyErrors.KeyReused,
            (await forms.Host.SendAsync("/json", body: "{\"amount\":2}")).Code
        );
        Assert.True((await forms.Host.SendAsync("/json")).Replayed);
        Assert.Equal(1, forms.Runs);
    }

    // Nothing is left to compare: a repeat with another body would pass.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ABodyThatIsGoneIsNotAnEmptyOne(bool chunked)
    {
        await using Forms forms = await Forms.StartAsync();
        forms.Host.Around = async (http, next) =>
        {
            await http.Request.Body.CopyToAsync(Stream.Null);
            await next(http);
        };
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                forms.Host.SendAsync("/any", chunked: chunked)
            );
        Assert.Contains(
            "EnableBuffering",
            error.Message,
            StringComparison.Ordinal
        );
        Assert.Equal(0, forms.Runs);
        Assert.Empty(await forms.Fixture.RowsAsync());
        forms.Host.Around = null;
        Assert.Equal(
            HttpStatusCode.OK,
            (await forms.Host.SendAsync("/any", body: "")).Status
        );
    }

    private sealed record Payment(int Amount);

    // Payments with a form or a body, behind both token checks.
    private sealed class Forms : IAsyncDisposable
    {
        private string _cookie = "";
        private string _token = "";
        private int _runs;

        public required IdempotencyFixture Fixture { get; init; }
        public IdempotencyHost Host { get; private set; } = null!;
        public int Runs => Volatile.Read(ref _runs);

        public static async Task<Forms> StartAsync(
            Action<TasselliIdempotencyOptions>? configure = null,
            bool enforced = true
        )
        {
            var forms = new Forms
            {
                Fixture = await IdempotencyFixture.CreateAsync(),
            };
            forms.Host = await IdempotencyHost.StartAsync(
                forms.Fixture,
                app => forms.Map(app, enforced),
                configure,
                services => services.AddAntiforgery()
            );
            using var request = new HttpRequestMessage(
                HttpMethod.Get,
                "/token"
            );
            request.Headers.Add("X-Caller", "acme");
            using HttpResponseMessage response =
                await forms.Host.Client.SendAsync(request);
            forms._token = await response.Content.ReadAsStringAsync();
            forms._cookie = response
                .Headers.GetValues("Set-Cookie")
                .Single()
                .Split(';')[0];
            return forms;
        }

        public Task<Answer> SendAsync(
            string path,
            string type,
            string amount,
            string? file = null,
            string name = "a.txt",
            bool chunked = false,
            string? token = null
        )
        {
            token ??= _token;
            const string Part =
                "--cut\r\nContent-Disposition: form-data; name=";
            string body =
                type == Form
                    ? "amount="
                        + amount
                        + "&__RequestVerificationToken="
                        + Uri.EscapeDataString(token)
                    : Part
                        + "amount\r\n\r\n"
                        + amount
                        + "\r\n"
                        + Part
                        + "__RequestVerificationToken\r\n\r\n"
                        + token
                        + "\r\n"
                        + (
                            file is null
                                ? ""
                                : Part
                                    + "file; filename="
                                    + name
                                    + "\r\nContent-Type: text/plain\r\n\r\n"
                                    + file
                                    + "\r\n"
                        )
                        + "--cut--\r\n";
            return Host.SendAsync(
                path,
                body: body,
                contentType: type,
                chunked: chunked,
                headers: ("Cookie", _cookie)
            );
        }

        public async ValueTask DisposeAsync()
        {
            await Host.DisposeAsync();
            await Fixture.DisposeAsync();
        }

        private string Pay(string amount, long size)
        {
            Interlocked.Increment(ref _runs);
            return "paid " + amount + " " + size;
        }

        private void Map(WebApplication app, bool enforced)
        {
            app.UseAntiforgery();
            if (enforced)
            {
                app.UseMiddleware<AntiforgeryEnforcementMiddleware>();
            }
            app.MapGet("/token", (HttpContext http, IAntiforgery antiforgery) =>
                antiforgery.GetAndStoreTokens(http).RequestToken
            );
            app.MapPost("/bound", ([FromForm] string amount) => Pay(amount, 0))
                .RequireAuthorization()
                .AcceptTasselliIdempotencyKey("bound");
            app.MapPost("/read", async (HttpRequest request) =>
                {
                    IFormCollection form = await request.ReadFormAsync();
                    return Pay(
                        form["amount"].ToString(),
                        form.Files.Sum(file => file.Length)
                    );
                })
                .RequireAuthorization()
                .AcceptTasselliIdempotencyKey("read");
            app.MapPost("/json", (Payment payment) =>
                    Pay(
                        payment.Amount.ToString(
                            System.Globalization.CultureInfo.InvariantCulture
                        ),
                        0
                    )
                )
                .RequireAuthorization()
                .DisableAntiforgery()
                .AcceptTasselliIdempotencyKey("json");
            app.MapPost("/any", () => Pay("any", 0))
                .RequireAuthorization()
                .DisableAntiforgery()
                .AcceptTasselliIdempotencyKey("any");
        }
    }
}
