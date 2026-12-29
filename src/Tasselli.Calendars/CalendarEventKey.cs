using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Tasselli.Calendars;

/// <summary>
/// The name of an event at the provider: 64 hexadecimal characters, the same
/// for the same key in the same calendar. The key of the host is never sent.
/// </summary>
internal static class CalendarEventKey
{
    // Another label would leave every event written before without its name.
    private const string Label = "tasselli.calendars.event.v1";

    public static string Of(string calendarId, string key)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (string part in new[] { Label, calendarId, key })
        {
            byte[] bytes = Encoding.UTF8.GetBytes(part);
            byte[] length = new byte[sizeof(int)];
            BinaryPrimitives.WriteInt32BigEndian(length, bytes.Length);
            hash.AppendData(length);
            hash.AppendData(bytes);
        }
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }
}
