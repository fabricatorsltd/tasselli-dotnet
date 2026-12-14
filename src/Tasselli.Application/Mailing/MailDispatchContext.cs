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
    // item (a timer, a fire-and-forget task) reads null after it.
    internal static IDisposable Begin(short? index)
    {
        var holder = new Holder { Index = index };
        Ambient.Value = holder;
        return holder;
    }

    private sealed class Holder : IDisposable
    {
        private const int None = int.MinValue;

        private int _index = None;

        public short? Index
        {
            get =>
                Volatile.Read(ref _index) is var value && value != None
                    ? (short)value
                    : null;
            init => _index = value ?? None;
        }

        public void Dispose() => Volatile.Write(ref _index, None);
    }
}
