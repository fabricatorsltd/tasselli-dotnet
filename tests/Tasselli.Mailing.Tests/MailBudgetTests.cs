using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using MimeKit;
using Scriban;
using Scriban.Syntax;
using Tasselli.Application.Mailing;
using Tasselli.Mailing;
using Tasselli.Templating.Scriban;

namespace Tasselli.Integrations.Tests;

public sealed class MailBudgetTests
{
    [Fact]
    public async Task MimeCounterMatchesSerializationIncludingEncodingAndBoundaries()
    {
        using MimeMessage mime = MailMessageComposer.Create(
            new OutgoingMail(
                "count@example.test",
                "sender@example.test",
                ["recipient@example.test"],
                "日本語",
                "Plain città\r\n.Next",
                "<b>日本語</b>"
            )
        );
        FormatOptions format = FormatOptions.Default.Clone();
        format.NewLineFormat = NewLineFormat.Dos;
        using var buffer = new MemoryStream();
        await mime.WriteToAsync(format, buffer);
        long actual = await MailMimeSize.MeasureAsync(
            mime,
            format,
            new(buffer.Length)
        );
        Assert.Equal(buffer.Length, actual);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                MailMimeSize.MeasureAsync(mime, format, new(actual - 1))
            );
        Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
        Assert.True(error.SizeViolation?.ObservedMinimumBytes > actual - 1);
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            MailMimeSize.MeasureAsync(
                mime,
                format,
                new(actual),
                cancelled.Token
            )
        );
    }

    [Fact]
    public async Task TrustedRenderBudgetsCanExceedOldCeilingsIndependentlyOfMimePolicy()
    {
        var options = new TemplateRenderOptions
        {
            MaximumSourceCharacters = 2_000_000,
            MaximumModelCharacters = 20_000_000,
            MaximumOutputCharacters = 2_000_000,
            MaximumLoopIterations = 200_000,
        };
        using var renderer = new ScribanTemplateRenderer(
            Options.Create(new TemplateCacheOptions { Enabled = false }),
            Options.Create(options)
        );
        string body = new('x', 1_100_000);
        JsonElement model = JsonSerializer.SerializeToElement(new { body });
        string output = await renderer.RenderAsync(
            "{{ body }}",
            model,
            TemplateOutputKind.Text
        );
        Assert.Equal(body, output);
        Assert.Equal(
            body,
            await renderer.RenderAsync(body, model, TemplateOutputKind.Text)
        );
        using MimeMessage mime = MailMessageComposer.Create(
            new OutgoingMail(
                "render@example.test",
                "sender@example.test",
                ["recipient@example.test"],
                "Subject",
                output
            )
        );
        await Assert.ThrowsAsync<MailSubmissionException>(() =>
            MailMimeSize.MeasureAsync(mime, FormatOptions.Default, new(1000))
        );
    }

    [Fact]
    public async Task RendererSnapshotsLimitsAndRejectsInvalidTrustedBudgets()
    {
        var options = new TemplateRenderOptions { MaximumOutputCharacters = 4 };
        using var renderer = new ScribanTemplateRenderer(
            Options.Create(new TemplateCacheOptions()),
            Options.Create(options)
        );
        options.MaximumOutputCharacters = 10;
        JsonElement model = JsonSerializer.SerializeToElement(new { });
        await Assert.ThrowsAsync<TemplateLimitException>(() =>
            renderer.RenderAsync("12345", model, TemplateOutputKind.Text)
        );
        foreach (int invalid in new[] { 0, -1 })
        {
            Assert.False(
                new TemplateRenderOptions
                {
                    MaximumSourceCharacters = invalid,
                }.IsValid()
            );
            Assert.False(
                new TemplateRenderOptions
                {
                    MaximumModelCharacters = invalid,
                }.IsValid()
            );
            Assert.False(
                new TemplateRenderOptions
                {
                    MaximumOutputCharacters = invalid,
                }.IsValid()
            );
            Assert.False(
                new TemplateRenderOptions
                {
                    MaximumLoopIterations = invalid,
                }.IsValid()
            );
        }
    }

    // The statement is running when the token is cancelled.
    [Fact]
    public async Task ARunningTemplateStopsWhenItsTokenIsCancelled()
    {
        string source =
            "{{ s = 'a' * 1000\n x = ["
            + string.Join(
                ",",
                Enumerable.Repeat("(regex.match s '[ab]*[ac]*[^a-z]x')", 300)
            )
            + "] }}";
        using var renderer = new ScribanTemplateRenderer();
        using var stop = new CancellationTokenSource(
            TimeSpan.FromMilliseconds(500)
        );
        JsonElement model = JsonSerializer.SerializeToElement(new { });

        // The engine blocks its thread while it runs.
        Task<string> running = Task.Run(() =>
            renderer.RenderAsync(
                source,
                model,
                TemplateOutputKind.Text,
                stop.Token
            )
        );

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            running.WaitAsync(TimeSpan.FromSeconds(20))
        );
    }

    [Fact]
    public async Task ARegularExpressionOfATemplateHasOneSecond()
    {
        using var renderer = new ScribanTemplateRenderer();
        JsonElement model = JsonSerializer.SerializeToElement(new { });

        Exception error = await Assert.ThrowsAnyAsync<Exception>(() =>
            Task.Run(() =>
                    renderer.RenderAsync(
                        "{{ s = 'a' * 40\n regex.match s '^(a+)+$x' }}",
                        model,
                        TemplateOutputKind.Text
                    )
                )
                .WaitAsync(TimeSpan.FromSeconds(30))
        );

        Assert.Equal(
            TimeSpan.FromSeconds(1),
            Assert
                .IsType<RegexMatchTimeoutException>(error.GetBaseException())
                .MatchTimeout
        );
        Assert.Equal(
            "b",
            await renderer.RenderAsync(
                "{{ regex.replace 'aaa' 'a+' 'b' }}",
                model,
                TemplateOutputKind.Text
            )
        );
    }

    // Each of these is one call of a function that took minutes.
    [Theory]
    [InlineData("string.index_of s t null null 'OrdinalIgnoreCase'")]
    [InlineData("string.replace_first s t 'c'")]
    [InlineData("string.remove_first s t")]
    [InlineData("string.remove_last s t")]
    public async Task ASearchInALongTextStopsWhenItsTokenIsCancelled(
        string call
    )
    {
        using var renderer = new ScribanTemplateRenderer();
        using var stop = new CancellationTokenSource(
            TimeSpan.FromMilliseconds(500)
        );

        Task<string> running = Task.Run(() =>
            renderer.RenderAsync(
                "{{ s = '\u0436\u044f' * 500000\n t = ('\u0436\u044f' * 200000) + 'c\u044f' + ('\u0436\u044f' * 50000)\n x = "
                    + call
                    + " }}",
                JsonSerializer.SerializeToElement(new { }),
                TemplateOutputKind.Text,
                stop.Token
            )
        );

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            running.WaitAsync(TimeSpan.FromSeconds(20))
        );
    }

    // Comparing two of these texts by culture takes some milliseconds, and one
    // call compares them tens of thousands of times.
    [Theory]
    [InlineData("[{v: s}, {v: t}]", "'v'")]
    [InlineData("[s, t]", "")]
    public async Task ASortOfLongTextsStopsWhenItsTokenIsCancelled(
        string items,
        string member
    )
    {
        using var renderer = new ScribanTemplateRenderer();
        using var stop = new CancellationTokenSource(
            TimeSpan.FromMilliseconds(500)
        );

        Task<string> running = Task.Run(() =>
            renderer.RenderAsync(
                "{{ s = ('a\u0323\u0307' * 300000) + 'a'\n t = ('a\u0307\u0323' * 300000) + 'b'\n x = ("
                    + items
                    + " * 2400) | array.sort "
                    + member
                    + " }}",
                JsonSerializer.SerializeToElement(new { }),
                TemplateOutputKind.Text,
                stop.Token
            )
        );

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            running.WaitAsync(TimeSpan.FromSeconds(20))
        );
    }

    // The order of the engine: by culture, so not by character code.
    [Theory]
    [InlineData("['b', 'A', 'a', 'B', '\u00e0']")]
    [InlineData("['b', null, 'a']")]
    [InlineData("[10, 2.5, 6, 2, -1]")]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("3")]
    [InlineData("'cab'")]
    [InlineData("items", "'name'")]
    [InlineData("items", "'price'")]
    [InlineData("items", "'maker.name'")]
    [InlineData("items", "'a.b'")]
    [InlineData("items", "'name.size'")]
    [InlineData("items", "'none'")]
    [InlineData("items", "member: 'name'")]
    [InlineData("[items[0]]", "'maker.name'")]
    [InlineData("['b', 1]")]
    [InlineData("[1, 'b']")]
    [InlineData("items")]
    [InlineData("items", "'maker'")]
    [InlineData("[items[1], items[1]]")]
    public async Task ASortAnswersLikeTheEngine(string list, string member = "")
    {
        using var renderer = new ScribanTemplateRenderer();
        const string Items =
            "items = [{name: 'pear', price: 2, maker: {name: 'Z'}, 'a.b': 'x', a: {b: 'q'}}, {name: 'fig', price: 1.5, maker: {name: 'a'}, a: {b: 'z'}}, {name: 'Apple', price: 3, maker: {name: 'b'}, 'a.b': 'c'}, {name: 'fig', price: 1}]\n";
        string source =
            "{{ "
            + Items
            + "(("
            + list
            + ") | array.sort "
            + member
            + ") | object.to_json }}";

        string expected;
        string? failure = null;
        try
        {
            expected = await Template.Parse(source).RenderAsync();
        }
        catch (ScriptRuntimeException error)
        {
            expected = "";
            failure = error.Message;
        }

        async Task<string> RenderAsync() =>
            await renderer.RenderAsync(
                source,
                JsonSerializer.SerializeToElement(new { }),
                TemplateOutputKind.Text
            );
        if (failure is null)
        {
            Assert.Equal(expected, await RenderAsync());
        }
        else
        {
            Assert.Equal(
                failure,
                (
                    await Assert.ThrowsAsync<ScriptRuntimeException>(
                        RenderAsync
                    )
                ).Message
            );
        }
    }

    [Fact]
    public async Task ASortFollowsTheCulture()
    {
        using var renderer = new ScribanTemplateRenderer();

        Assert.Equal(
            "a,A,\u00e0,b,B",
            await renderer.RenderAsync(
                "{{ ['b', 'A', 'a', 'B', '\u00e0'] | array.sort | array.join ',' }}",
                JsonSerializer.SerializeToElement(new { }),
                TemplateOutputKind.Text
            )
        );
    }

    [Theory]
    [InlineData("null")]
    [InlineData("'CurrentCultureIgnoreCase'")]
    public async Task ASearchByCultureInALongTextEnds(string comparison)
    {
        using var renderer = new ScribanTemplateRenderer();

        string found = await Task.Run(() =>
                renderer.RenderAsync(
                    "{{ s = 'a' * 1000000\n t = ('a' * 500000) + 'b'\n string.index_of s t null null "
                        + comparison
                        + " }}",
                    JsonSerializer.SerializeToElement(new { }),
                    TemplateOutputKind.Text
                )
            )
            .WaitAsync(TimeSpan.FromSeconds(20));

        Assert.Equal("-1", found);
    }

    // As the engine answers, defaults and named arguments included.
    [Theory]
    [InlineData("string.index_of 'Hello world' 'o'", "4")]
    [InlineData("'Hello world' | string.index_of 'o' 5", "7")]
    [InlineData("string.index_of 'Hello world' 'o' 5 2", "-1")]
    [InlineData("string.index_of 'Hello world' 'o' startIndex: 5", "7")]
    [InlineData("string.index_of 'Hello' 'L'", "-1")]
    [InlineData("string.index_of 'Citt\u00e0' '\u00c0'", "-1")]
    [InlineData(
        "string.index_of 'Citt\u00e0' '\u00c0' stringComparison: 'CurrentCultureIgnoreCase'",
        "4"
    )]
    [InlineData(
        "string.index_of 'Hello' 'L' null null 'InvariantCultureIgnoreCase'",
        "2"
    )]
    [InlineData("string.index_of 'Hello' 'l' null null 'Ordinal'", "2")]
    [InlineData("string.index_of 'Hello' ''", "0")]
    [InlineData("string.index_of 'Hello' '' 3", "3")]
    [InlineData("string.replace_first 'one two ONE' 'One' '1'", "1 two ONE")]
    [InlineData(
        "string.replace_first 'one two ONE' 'One' '1' true",
        "one two 1"
    )]
    [InlineData("'one two' | string.replace_first 'three' '3'", "one two")]
    [InlineData("string.replace_first 'one' '' '3'", "one")]
    [InlineData("string.replace_first null 'one' '3'", "")]
    [InlineData("'one two ONE' | string.remove_first 'ONE '", "two ONE")]
    [InlineData("'one two ONE' | string.remove_last ' one'", "one two")]
    [InlineData("string.remove_last 'one' 'three'", "one")]
    [InlineData("string.remove_last null 'three'", "")]
    public async Task TheSearchFunctionsAnswerLikeTheEngine(
        string call,
        string expected
    )
    {
        using var renderer = new ScribanTemplateRenderer();
        string source = "{{ " + call + " }}";

        Assert.Equal(
            expected,
            await renderer.RenderAsync(
                source,
                JsonSerializer.SerializeToElement(new { }),
                TemplateOutputKind.Text
            )
        );
        Assert.Equal(expected, await Template.Parse(source).RenderAsync());
    }

    [Theory]
    [InlineData("string.index_of 'Hello' 'l' null null 'Culture'")]
    [InlineData("string.index_of 'Hello' 'l' 9")]
    [InlineData("string.index_of null 'l'")]
    public async Task ASearchWithAnInvalidArgumentFailsLikeInTheEngine(
        string call
    )
    {
        using var renderer = new ScribanTemplateRenderer();
        string source = "{{ " + call + " }}";

        await Assert.ThrowsAsync<ScriptRuntimeException>(() =>
            renderer.RenderAsync(
                source,
                JsonSerializer.SerializeToElement(new { }),
                TemplateOutputKind.Text
            )
        );
        await Assert.ThrowsAsync<ScriptRuntimeException>(async () =>
            await Template.Parse(source).RenderAsync()
        );
    }

    // A long text is searched in parts, here of 16777 places.
    [Theory]
    [InlineData(0)]
    [InlineData(16_276)]
    [InlineData(16_776)]
    [InlineData(16_777)]
    [InlineData(40_000)]
    public async Task ASearchFindsATextAcrossTwoPartsOfALongOne(int before)
    {
        using var renderer = new ScribanTemplateRenderer();

        string found = await renderer.RenderAsync(
            "{{ t = 'b' * 1000\n s = ('a' * before) + t + ('a' * (50000 - before))\n string.index_of s t }} {{ string.size (string.remove_last s t) }} {{ (string.replace_first s t 'c') | string.index_of 'c' }} {{ (string.replace_first s t 'c' true) | string.index_of 'c' }}",
            JsonSerializer.SerializeToElement(new { before }),
            TemplateOutputKind.Text
        );

        Assert.Equal($"{before} 50000 {before} {before}", found);
    }
}
