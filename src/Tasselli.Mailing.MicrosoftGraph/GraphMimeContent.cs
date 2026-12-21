using System.Buffers.Text;
using System.Net.Http.Headers;
using MimeKit;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MicrosoftGraph;

// The base64 MIME body Graph takes, written and encoded in one buffer of the
// request's size. The buffer is never pooled: a mail carries reset links and
// personal data.
internal static class GraphMimeContent
{
    public static long EncodedBytes(long mimeBytes) =>
        checked(4 * ((mimeBytes + 2) / 3));

    // mimeBytes is what MailMimeSize measured for this same message.
    public static async Task<HttpContent> CreateAsync(
        MimeMessage mime,
        FormatOptions format,
        long mimeBytes,
        CancellationToken cancellationToken
    )
    {
        byte[] buffer = new byte[EncodedBytes(mimeBytes)];
        using var wire = new MemoryStream(buffer, 0, checked((int)mimeBytes));
        try
        {
            await mime.WriteToAsync(format, wire, cancellationToken);
        }
        catch (NotSupportedException)
        {
            // Longer than measured: past the size that was checked.
            throw new MailSubmissionException(MailFailure.MessageTooLarge);
        }
        Base64.EncodeToUtf8InPlace(buffer, (int)wire.Position, out int encoded);
        var content = new ByteArrayContent(buffer, 0, encoded);
        content.Headers.ContentType = new MediaTypeHeaderValue(
            "text/plain",
            "us-ascii"
        );
        return content;
    }
}
