using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Tasselli.Webhooks;

// The value an endpoint echoes to prove that it takes the webhooks of its
// subscription. It lives in the sealed payload of its message only.
internal static class WebhookChallenge
{
    private const int NonceBytes = 32;
    private const string Property = "challenge";

    public static string Create() =>
        Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(NonceBytes));

    public static void Write(Utf8JsonWriter data, string challenge) =>
        data.WriteString(Property, challenge);

    // The value inside the data of a stored challenge message.
    public static string Read(ReadOnlyMemory<byte> payload)
    {
        using var document = JsonDocument.Parse(payload);
        return document
            .RootElement.GetProperty("data")
            .GetProperty(Property)
            .GetString()!;
    }

    // Whether the answer is a JSON object whose top-level string is the
    // challenge. An answer that repeats a property, or that the response cap
    // cut short, is not one.
    public static bool IsEchoed(ReadOnlyMemory<byte> answer, string challenge)
    {
        try
        {
            using var document = JsonDocument.Parse(
                answer,
                new JsonDocumentOptions { AllowDuplicateProperties = false }
            );
            return document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty(
                    Property,
                    out JsonElement value
                )
                && value.ValueKind == JsonValueKind.String
                && CryptographicOperations.FixedTimeEquals(
                    Encoding.UTF8.GetBytes(value.GetString()!),
                    Encoding.UTF8.GetBytes(challenge)
                );
        }
        // GetString refuses a lone surrogate with InvalidOperationException.
        catch (Exception error)
            when (error is JsonException or InvalidOperationException)
        {
            return false;
        }
    }
}
