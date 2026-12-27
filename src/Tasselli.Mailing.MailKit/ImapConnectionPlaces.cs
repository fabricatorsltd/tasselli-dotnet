namespace Tasselli.Mailing.MailKit;

/// <summary>
/// The connections this node has open for each connection id and database, at
/// most Maximum, of which MaximumDownloads for downloads: a slow one must not
/// hold back the import. A caller that finds no place waits until its token
/// ends. An entry lives only while someone holds or waits for a place in it.
/// </summary>
internal sealed class ImapConnectionPlaces
{
    public const int Maximum = 2;
    public const int MaximumDownloads = 1;

    private readonly Dictionary<(string, short?), Entry> _entries = [];

    /// <summary>The connections someone holds or waits for.</summary>
    public int Count
    {
        get
        {
            lock (_entries)
            {
                return _entries.Count;
            }
        }
    }

    public async Task<IDisposable> TakeAsync(
        string connectionId,
        short? databaseIndex,
        bool download,
        CancellationToken cancellationToken
    )
    {
        (string, short?) key = (connectionId, databaseIndex);
        Entry? entry;
        lock (_entries)
        {
            if (!_entries.TryGetValue(key, out entry))
            {
                entry = new Entry();
                _entries.Add(key, entry);
            }
            entry.Users++;
        }
        try
        {
            // First, so that a download that waits holds no other place.
            if (download)
            {
                await entry.Downloads.WaitAsync(cancellationToken);
            }
            try
            {
                await entry.Free.WaitAsync(cancellationToken);
            }
            catch when (download)
            {
                entry.Downloads.Release();
                throw;
            }
        }
        catch
        {
            Leave(key, entry);
            throw;
        }
        return new Place(this, key, entry, download);
    }

    private void Leave((string, short?) key, Entry entry)
    {
        lock (_entries)
        {
            if (--entry.Users > 0)
            {
                return;
            }
            _entries.Remove(key);
        }
        entry.Free.Dispose();
        entry.Downloads.Dispose();
    }

    private sealed class Entry
    {
        public SemaphoreSlim Free { get; } = new(Maximum, Maximum);
        public SemaphoreSlim Downloads { get; } =
            new(MaximumDownloads, MaximumDownloads);
        public int Users { get; set; }
    }

    private sealed class Place(
        ImapConnectionPlaces places,
        (string, short?) key,
        Entry entry,
        bool download
    ) : IDisposable
    {
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                entry.Free.Release();
                if (download)
                {
                    entry.Downloads.Release();
                }
                places.Leave(key, entry);
            }
        }
    }
}
