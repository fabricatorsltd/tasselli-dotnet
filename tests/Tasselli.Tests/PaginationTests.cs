using System.Text.Json;
using Tasselli.Kernel.Common;
using Tasselli.Kernel.Common.Pagination;
using Xunit;

namespace Tasselli.Tests;

public sealed class PaginationTests
{
    [Fact]
    public void PagesAndHalfOpenRangesNormalizeToTheSameBoundedWindow()
    {
        PageRequest page = Assert.IsType<PageRequest>(
            PaginationParser.Parse(new(Page: 2, PageSize: 50)).Value
        );
        RangeRequest range = Assert.IsType<RangeRequest>(
            PaginationParser.Parse(new(From: 50, To: 100)).Value
        );
        Assert.Equal(2, page.Page);
        Assert.Equal(50, page.Offset);
        Assert.Equal(page.Offset, range.From);
        Assert.Equal(100, range.To);
        Assert.Equal(page.Limit, range.Limit);
        Assert.Equal(51, page.WindowSize);
        Assert.Equal(PaginationMode.Page, page.Mode);
        Assert.Equal(PaginationMode.Range, range.Mode);
        Assert.Equal(
            1,
            Assert.IsType<PageRequest>(PaginationParser.Parse(new()).Value).Page
        );
    }

    [Fact]
    public void EndpointPolicyChoosesDefaultsSupportedModesAndBounds()
    {
        var cursorOnly = new PaginationPolicy(
            PaginationMode.Cursor,
            PaginationModes.Cursor,
            defaultSize: 20,
            maximumSize: 40,
            maximumCursorLength: 8
        );
        CursorRequest first = Assert.IsType<CursorRequest>(
            PaginationParser.Parse(new(), cursorOnly).Value
        );
        Assert.Null(first.After);
        Assert.Equal(20, first.Limit);
        Assert.False(
            PaginationParser.Parse(new(Page: 1), cursorOnly).IsSuccess
        );
        Assert.False(
            PaginationParser
                .Parse(new(After: "123456789"), cursorOnly)
                .IsSuccess
        );
        Assert.False(
            PaginationParser.Parse(new(Limit: 41), cursorOnly).IsSuccess
        );
        Assert.True(
            PaginationParser
                .Parse(new(After: "opaque_1", Limit: 40), cursorOnly)
                .IsSuccess
        );
        RangeRequest range = Assert.IsType<RangeRequest>(
            PaginationParser
                .Parse(
                    new(),
                    new(
                        PaginationMode.Range,
                        PaginationModes.Range,
                        defaultSize: 10
                    )
                )
                .Value
        );
        Assert.Equal(0, range.From);
        Assert.Equal(10, range.To);
    }

    [Fact]
    public void InvalidModesSizesOffsetsAndTokensFailWithoutClamping()
    {
        PaginationInput[] invalid =
        [
            new(Page: 0),
            new(Page: -1),
            new(PageSize: 0),
            new(PageSize: 201),
            new(Page: int.MaxValue, PageSize: int.MaxValue),
            new(Page: int.MaxValue, PageSize: 1),
            new(From: -1, To: 5),
            new(From: 1),
            new(To: 5),
            new(From: 5, To: 5),
            new(From: 6, To: 5),
            new(From: 0, To: int.MaxValue),
            new(Page: 1, After: "opaque"),
            new(PageSize: 10, Limit: 10),
            new(From: 0, To: 10, Limit: 10),
            new(After: ""),
            new(After: "two words"),
            new(After: "line\nbreak"),
            new(Limit: -1),
        ];
        foreach (PaginationInput input in invalid)
        {
            Result<PaginationRequest> result = PaginationParser.Parse(input);
            Assert.True(result.IsFailure);
            Assert.Equal(
                PaginationParser.InvalidRequestCode,
                result.Error.Code
            );
            Assert.Equal(ErrorType.Validation, result.Error.Type);
        }
        var maximum = new PaginationPolicy(maximumOffset: int.MaxValue);
        PageRequest edge = Assert.IsType<PageRequest>(
            PaginationParser
                .Parse(new(Page: int.MaxValue, PageSize: 1), maximum)
                .Value
        );
        Assert.Equal(int.MaxValue - 1, edge.Offset);
    }

    [Fact]
    public void InvalidServerConfigurationFailsAtConstruction()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new PaginationPolicy(defaultSize: 0)
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new PaginationPolicy(maximumSize: 49)
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new PaginationPolicy(maximumSize: int.MaxValue)
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new PaginationPolicy(maximumOffset: -1)
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new PaginationPolicy(maximumCursorLength: 0)
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new PaginationPolicy(supportedModes: PaginationModes.None)
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new PaginationPolicy(supportedModes: (PaginationModes)8)
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new PaginationPolicy(supportedModes: PaginationModes.Cursor)
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new PaginationPolicy(defaultMode: (PaginationMode)9)
        );
    }

    [Fact]
    public void OffsetResultsUseLookAheadCopyItemsAndDoNotRequireCount()
    {
        PageRequest request = Assert.IsType<PageRequest>(
            PaginationParser.Parse(new(Page: 2, PageSize: 2)).Value
        );
        int[] window = [3, 4, 5];
        var result = OffsetPage<int>.FromWindow(request, window);
        window[0] = 99;
        Assert.Equal([3, 4], result.Items);
        Assert.Equal(2, result.Offset);
        Assert.Equal(2, result.Page);
        Assert.True(result.HasMore);
        Assert.Null(result.TotalCount);
        Assert.Null(result.TotalPages);
        Assert.Equal(
            3,
            OffsetPage<int>.FromWindow(request, [3, 4, 5], 5).TotalPages
        );
        Assert.False(OffsetPage<int>.FromWindow(request, [3], 3).HasMore);
        PageRequest outside = Assert.IsType<PageRequest>(
            PaginationParser.Parse(new(Page: 20, PageSize: 2)).Value
        );
        Assert.Empty(OffsetPage<int>.FromWindow(outside, [], 3).Items);
        Assert.Throws<ArgumentException>(() =>
            OffsetPage<int>.FromWindow(request, [3], 5)
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            OffsetPage<int>.FromWindow(request, [1, 2, 3, 4])
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            OffsetPage<int>.FromWindow(request, [], -1)
        );
    }

    [Fact]
    public void LargeTotalsUseExactLongArithmeticAndLegacyWireFormatIsUnchanged()
    {
        PageRequest request = Assert.IsType<PageRequest>(
            PaginationParser.Parse(new(PageSize: 2)).Value
        );
        Assert.Equal(
            long.MaxValue / 2 + 1,
            OffsetPage<int>
                .FromWindow(request, [1, 2, 3], long.MaxValue)
                .TotalPages
        );
        var legacy = new PagedResult<int>([1], 1, 50, 101);
        using var json = JsonDocument.Parse(
            JsonSerializer.Serialize(legacy, JsonSerializerOptions.Web)
        );
        Assert.Equal(
            ["items", "page", "pageSize", "totalCount", "totalPages"],
            json.RootElement.EnumerateObject()
                .Select(value => value.Name)
                .Order()
        );
        Assert.Equal(3, legacy.TotalPages);
    }

    [Fact]
    public void CursorResultUsesLastReturnedRowAndNeverCallsFactoryOnFinalPage()
    {
        CursorRequest request = Assert.IsType<CursorRequest>(
            PaginationParser.Parse(new(After: "previous", Limit: 2)).Value
        );
        var page = CursorPage<int>.FromWindow(request, [11, 12, 13], value =>
            "row-" + value
        );
        Assert.Equal([11, 12], page.Items);
        Assert.Equal("row-12", page.NextCursor);
        Assert.True(page.HasMore);
        Assert.Null(page.TotalCount);
        Assert.False(
            CursorPage<int>
                .FromWindow(request, [13], _ =>
                    throw new InvalidOperationException()
                )
                .HasMore
        );
        Assert.Null(
            CursorPage<int>
                .FromWindow(request, [], _ =>
                    throw new InvalidOperationException()
                )
                .NextCursor
        );
        Assert.Throws<ArgumentException>(() =>
            CursorPage<int>.FromWindow(request, [1, 2, 3], _ => "")
        );
        Assert.Throws<ArgumentException>(() =>
            CursorPage<int>.FromWindow(request, [1, 2, 3], _ => "a b")
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            CursorPage<int>.FromWindow(request, [1, 2, 3, 4], _ => "next")
        );
    }

    [Fact]
    public void AChangeFeedReadThatStoppedBeforeTheHeadHasMore()
    {
        CursorRequest request = Assert.IsType<CursorRequest>(
            PaginationParser.Parse(new(After: "scan-0", Limit: 2)).Value
        );

        foreach (int[] window in new int[][] { [], [1] })
        {
            var stopped = ChangeFeedPage<int>.FromWindow(
                request,
                window,
                item => "after-" + item,
                "scan-500",
                stoppedBeforeHead: true
            );
            Assert.Equal(window, stopped.Items);
            Assert.Equal("scan-500", stopped.NextCursor);
            Assert.True(stopped.HasMore);
        }

        // Rows left in the window come first: they are not skipped.
        var full = ChangeFeedPage<int>.FromWindow(
            request,
            [1, 2, 3],
            item => "after-" + item,
            "scan-500",
            stoppedBeforeHead: true
        );
        Assert.Equal("after-2", full.NextCursor);
        Assert.True(full.HasMore);

        var head = ChangeFeedPage<int>.FromWindow(
            request,
            [1],
            item => "after-" + item,
            "head",
            stoppedBeforeHead: false
        );
        Assert.Equal("head", head.NextCursor);
        Assert.False(head.HasMore);

        // No progress and more to read would be polled without end.
        foreach (int[] window in new int[][] { [], [1], [1, 2, 3] })
        {
            Assert.Throws<ArgumentException>(() =>
                ChangeFeedPage<int>.FromWindow(
                    request,
                    window,
                    _ => "scan-0",
                    "scan-0",
                    stoppedBeforeHead: true
                )
            );
        }
    }

    [Fact]
    public void ChangeFeedPageAlwaysCarriesACursorAndAdvancesWhenEmpty()
    {
        CursorRequest first = Assert.IsType<CursorRequest>(
            PaginationParser.Parse(new(Limit: 2)).Value
        );
        var full = ChangeFeedPage<int>.FromWindow(
            first,
            [11, 12, 13],
            value => "row-" + value,
            "head-20"
        );
        Assert.Equal([11, 12], full.Items);
        Assert.Equal("row-12", full.NextCursor);
        Assert.True(full.HasMore);
        Assert.Equal(2, full.Limit);
        var partial = ChangeFeedPage<int>.FromWindow(
            first,
            [13],
            _ => throw new InvalidOperationException(),
            "head-20"
        );
        Assert.Equal([13], partial.Items);
        Assert.Equal("head-20", partial.NextCursor);
        Assert.False(partial.HasMore);
        CursorRequest later = Assert.IsType<CursorRequest>(
            PaginationParser.Parse(new(After: "head-20", Limit: 2)).Value
        );
        var empty = ChangeFeedPage<int>.FromWindow(
            later,
            [],
            _ => throw new InvalidOperationException(),
            "head-35"
        );
        Assert.Empty(empty.Items);
        Assert.Equal("head-35", empty.NextCursor);
        Assert.False(empty.HasMore);
        using var json = JsonDocument.Parse(
            JsonSerializer.Serialize(empty, JsonSerializerOptions.Web)
        );
        Assert.Equal(
            ["hasMore", "items", "limit", "nextCursor"],
            json.RootElement.EnumerateObject()
                .Select(value => value.Name)
                .Order()
        );
        Assert.False(json.RootElement.GetProperty("hasMore").GetBoolean());
        Assert.Equal(
            "head-35",
            json.RootElement.GetProperty("nextCursor").GetString()
        );
        Assert.Throws<ArgumentException>("headCursor", () =>
            ChangeFeedPage<int>.FromWindow(later, [], _ => "next", "")
        );
        Assert.Throws<ArgumentException>(() =>
            ChangeFeedPage<int>.FromWindow(later, [], _ => "next", "a b")
        );
        Assert.Throws<ArgumentNullException>(() =>
            ChangeFeedPage<int>.FromWindow(later, [], _ => "next", null!)
        );
        Assert.Throws<ArgumentException>(() =>
            ChangeFeedPage<int>.FromWindow(later, [1, 2, 3], _ => "", "head")
        );
        Assert.Throws<ArgumentException>(() =>
            ChangeFeedPage<int>.FromWindow(later, [1, 2, 3], _ => null!, "head")
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            ChangeFeedPage<int>.FromWindow(
                later,
                [1, 2, 3, 4],
                _ => "next",
                "head"
            )
        );
    }
}
