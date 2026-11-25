using System.Text.Json;
using Fabricators.Application.Mailing;
using Fabricators.Mailing;
using Fabricators.Templating.Scriban;
using Microsoft.Extensions.Options;
using MimeKit;

namespace Fabricators.Integrations.Tests;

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
}
