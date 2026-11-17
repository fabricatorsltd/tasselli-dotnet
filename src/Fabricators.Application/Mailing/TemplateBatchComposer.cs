using System.Collections.Immutable;
using System.Text.Json;

namespace Fabricators.Application.Mailing;

/// <summary>
/// One complete rendered part. The product assigns stable message identities,
/// recipients and subject numbering before enqueueing mail.
/// </summary>
public sealed record RenderedTemplatePart(
    int Number,
    int Total,
    int ItemOffset,
    int ItemCount,
    string Content
)
{
    public override string ToString() => "[rendered template part]";
}

/// <summary>
/// Prepares bounded digest parts without sending, truncating or retrying mail.
/// A failed part fails the whole composition; no partial result is returned.
/// </summary>
public sealed class TemplateBatchComposer(ITemplateRenderer renderer)
{
    public async Task<ImmutableArray<RenderedTemplatePart>> ComposeAsync<T>(
        string source,
        IReadOnlyList<T> items,
        Func<IReadOnlyList<T>, JsonElement> modelFactory,
        TemplateOutputKind kind,
        int maximumItemsPerPart = 500,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(items);
        ArgumentNullException.ThrowIfNull(modelFactory);
        if (items.Count > 50_000 || maximumItemsPerPart is < 1 or > 1000)
        {
            throw new ArgumentOutOfRangeException(nameof(items));
        }
        cancellationToken.ThrowIfCancellationRequested();
        T[] snapshot = [.. items];
        var parts = new List<RenderedTemplatePart>();
        long outputSize = 0;
        for (
            int offset = 0;
            offset < snapshot.Length;
            offset += maximumItemsPerPart
        )
        {
            await RenderAsync(
                offset,
                Math.Min(maximumItemsPerPart, snapshot.Length - offset)
            );
        }
        return
        [
            .. parts.Select(
                (part, index) =>
                    part with
                    {
                        Number = index + 1,
                        Total = parts.Count,
                    }
            ),
        ];

        async Task RenderAsync(int offset, int count)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string content;
            try
            {
                content = await renderer.RenderAsync(
                    source,
                    modelFactory(snapshot[offset..(offset + count)]),
                    kind,
                    cancellationToken
                );
            }
            catch (TemplateLimitException error)
                when (count > 1
                    && error.Limit
                        is TemplateLimit.Model
                            or TemplateLimit.Output
                )
            {
                int first = count / 2;
                await RenderAsync(offset, first);
                await RenderAsync(offset + first, count - first);
                return;
            }
            outputSize += content.Length;
            if (parts.Count >= 100 || outputSize > 16_777_216)
            {
                throw new TemplateLimitException(TemplateLimit.Output);
            }
            parts.Add(new(0, 0, offset, count, content));
        }
    }
}
