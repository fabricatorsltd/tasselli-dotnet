using System.Text;
using MimeKit;
using Tasselli.Application.Mailing;
using Tasselli.Mailing;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

// The Graph request body against the string it used to be built from.
public sealed class GraphMimeContentTests
{
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(100_000)]
    public async Task TheBodyAndItsHeadersEqualTheBase64String(int extra)
    {
        (MimeMessage mime, FormatOptions format, byte[] wire) =
            await ComposeAsync(new string('x', extra));
        using (mime)
        {
            using var expected = new StringContent(
                Convert.ToBase64String(wire),
                Encoding.ASCII,
                "text/plain"
            );
            using HttpContent actual = await GraphMimeContent.CreateAsync(
                mime,
                format,
                wire.Length,
                default
            );
            Assert.Equal(
                expected.Headers.ContentType!.ToString(),
                actual.Headers.ContentType!.ToString()
            );
            Assert.Equal(
                expected.Headers.ContentLength,
                actual.Headers.ContentLength
            );
            Assert.Equal(
                await expected.ReadAsByteArrayAsync(),
                await actual.ReadAsByteArrayAsync()
            );
        }
    }

    [Fact]
    public async Task AMessageLongerThanMeasuredIsTooLargeAndAShorterOneIsSentWhole()
    {
        (MimeMessage mime, FormatOptions format, byte[] wire) =
            await ComposeAsync("");
        using (mime)
        {
            MailSubmissionException error =
                await Assert.ThrowsAsync<MailSubmissionException>(() =>
                    GraphMimeContent.CreateAsync(
                        mime,
                        format,
                        wire.Length - 1,
                        default
                    )
                );
            Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
            using HttpContent content = await GraphMimeContent.CreateAsync(
                mime,
                format,
                wire.Length + 100,
                default
            );
            Assert.Equal(
                Convert.ToBase64String(wire),
                await content.ReadAsStringAsync()
            );
        }
    }

    private static async Task<(
        MimeMessage Mime,
        FormatOptions Format,
        byte[] Wire
    )> ComposeAsync(string extra)
    {
        MimeMessage mime = MailMessageComposer.Create(
            new OutgoingMail(
                "content@example.test",
                "sender@example.test",
                ["recipient@example.test"],
                "Subject",
                "Plain body " + extra
            )
        );
        FormatOptions format = FormatOptions.Default.Clone();
        format.NewLineFormat = NewLineFormat.Dos;
        using var stream = new MemoryStream();
        await mime.WriteToAsync(format, stream);
        return (mime, format, stream.ToArray());
    }
}
