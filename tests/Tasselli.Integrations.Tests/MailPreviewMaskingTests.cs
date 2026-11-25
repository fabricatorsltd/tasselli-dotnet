using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Integrations.Tests;

public sealed class MailPreviewMaskingTests
{
    // Test 21: previews mask personal values and the item's addresses by
    // default; the switch turns it off.
    [Fact]
    public async Task NewPreviewsMaskPersonalDataByDefault()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            await new EfMailTemplateStore<MailOutboxContext>(fixture).SaveAsync(
                "qa",
                "profile",
                "en",
                new MailTemplateContent(
                    "Profile of {{ Name }}",
                    "Hello {{ Name }}, mail {{ Email }}, phone {{ Phone }}, contact {{ Contact }}",
                    null
                ),
                null,
                MailOutboxFixture.Start,
                default
            );
        }
        object model = new
        {
            Name = "Ada Lovelace",
            Email = "ada.home@example.invalid",
            Phone = "+1 202 555 0100",
            Contact = "o'ada@example.invalid",
        };
        foreach (bool mask in new[] { true, false })
        {
            var transport = new RecordingTransport();
            await using ServiceProvider provider = fixture.Services(
                transport,
                previews: options =>
                {
                    options.Enabled = true;
                    if (!mask)
                    {
                        options.MaskPersonalData = false;
                    }
                }
            );
            MailEnqueueResult queued = await provider
                .GetRequiredService<IMailOutbox>()
                .EnqueueAndSaveAsync(
                    MailOutboxFixture.Item(
                        "o'ada@example.invalid",
                        "profile",
                        model
                    )
                );
            await provider
                .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
                .DispatchOnceAsync();
            LocalizedMail preview = (
                await provider
                    .GetRequiredService<IMailPreviewReader>()
                    .ReadAsync(queued.ItemId)
            )!;
            string text = preview.Subject + preview.TextBody;
            foreach (
                string value in new[]
                {
                    "Ada Lovelace",
                    "ada.home@example.invalid",
                    "+1 202 555 0100",
                    "o'ada@example.invalid",
                }
            )
            {
                Assert.Equal(
                    !mask,
                    text.Contains(value, StringComparison.OrdinalIgnoreCase)
                );
            }
            if (mask)
            {
                Assert.Equal(
                    "Hello [redacted], mail [redacted], phone [redacted], contact [redacted]",
                    preview.TextBody
                );
            }
            await using MailOutboxContext context = fixture.CreateDbContext();
            MailPreviewRecord row = await context
                .Set<MailPreviewRecord>()
                .SingleAsync(item => item.ItemId == queued.ItemId);
            Assert.Equal(
                row.CreatedUtcTicks + TimeSpan.FromDays(30).Ticks,
                row.ExpiresUtcTicks
            );
        }
    }

    // An address the parsers read differently (a trailing dot here) is still
    // masked in the preview: the transport may have mailed to it.
    [Fact]
    public async Task AnAddressParsersDisagreeOnIsMasked()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            await new EfMailTemplateStore<MailOutboxContext>(fixture).SaveAsync(
                "qa",
                "copy",
                "en",
                new MailTemplateContent("Copy", "Copy to {{ Copy }}", null),
                null,
                MailOutboxFixture.Start,
                default
            );
        }
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            previews: options => options.Enabled = true
        );
        MailEnqueueResult queued = await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(
                MailOutboxFixture.Item(
                    "grace@example.invalid",
                    "copy",
                    new { Copy = "ada.copy@example.invalid" }
                ) with
                {
                    Cc = ["ada.copy@example.invalid."],
                }
            );
        await provider
            .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
            .DispatchOnceAsync();
        LocalizedMail preview = (
            await provider
                .GetRequiredService<IMailPreviewReader>()
                .ReadAsync(queued.ItemId)
        )!;
        Assert.Equal("Copy to [redacted]", preview.TextBody);
    }
}
