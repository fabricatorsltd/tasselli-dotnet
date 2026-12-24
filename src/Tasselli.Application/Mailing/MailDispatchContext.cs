namespace Tasselli.Application.Mailing;

/// <summary>
/// The database of the outbox item being dispatched, for a renderer or locale
/// resolver that opens the database itself without reading the entry; null
/// outside a dispatch. Prefer MailOutboxEntry.DatabaseIndex. Direct sends
/// leave it null.
/// </summary>
public static class MailDispatchContext
{
    private static readonly AsyncLocal<Holder?> Ambient = new();

    public static short? DatabaseIndex => Ambient.Value?.Index;

    // Dispose clears the holder, so an ExecutionContext captured during the
    // item (a timer, a fire-and-forget task) reads null after it. The outbox
    // passes text to learn the locale and variant that a rendering uses.
    internal static IDisposable Begin(
        short? index,
        Action<string, string>? text = null
    )
    {
        var holder = new Holder(text) { Index = index };
        Ambient.Value = holder;
        return holder;
    }

    // Called before a text is rendered. It throws when the mail of the variant
    // has to wait, and does nothing without one or outside the outbox.
    internal static void Use(string locale, MailTemplateVariant? variant)
    {
        if (variant is not null)
        {
            Ambient.Value?.Text?.Invoke(locale, variant.Value);
        }
    }

    private sealed class Holder(Action<string, string>? text) : IDisposable
    {
        private const int None = int.MinValue;

        private int _index = None;
        private volatile Action<string, string>? _text = text;

        public Action<string, string>? Text => _text;

        public short? Index
        {
            get =>
                Volatile.Read(ref _index) is var value && value != None
                    ? (short)value
                    : null;
            init => _index = value ?? None;
        }

        public void Dispose()
        {
            Volatile.Write(ref _index, None);
            _text = null;
        }
    }
}
