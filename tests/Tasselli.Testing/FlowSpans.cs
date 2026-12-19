using System.Diagnostics;

namespace Tasselli.Integrations.Tests;

// The internal flow spans listen process-wide, so the suites that read them
// run alone.
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class FlowSpanCollection
{
    public const string Name = "Flow spans";
}

// Records every span of every Tasselli source while a flow runs, then checks
// it against the one central allowlist: a tag key not listed here fails the
// suite, so a new span or tag is checked by default.
internal sealed class FlowSpans : IDisposable
{
    // Every tag key a Tasselli flow span may carry. Outcomes, enum names,
    // catalog type names, bounded error codes and counts only.
    public static readonly HashSet<string> AllowedTags = new(
        StringComparer.Ordinal
    )
    {
        "error.type",
        "tasselli.error.code",
        "tasselli.login.step",
        "tasselli.login.method",
        "tasselli.login.factor",
        "tasselli.login.outcome",
        "tasselli.refresh.outcome",
        "tasselli.step_up.phase",
        "tasselli.step_up.method",
        "tasselli.step_up.assurance",
        "tasselli.erasure.kind",
        "tasselli.erasure.status",
        "tasselli.erasure.stores",
        "tasselli.erasure.stores_failed",
        "tasselli.erasure.error_code",
        "tasselli.audit.sealed",
        "tasselli.audit.batches",
        "tasselli.audit.final",
        "tasselli.audit.anchors",
        "tasselli.audit.written",
        "tasselli.audit.entries_checked",
        "tasselli.audit.checkpoints_verified",
        "tasselli.audit.issues",
        "tasselli.audit.first_issue",
        "tasselli.audit.input",
        "tasselli.notification.type",
        "tasselli.notification.trusted",
        "tasselli.notification.duplicate",
        "tasselli.notifications.claimed",
        "tasselli.notifications.sent",
        "tasselli.notifications.found",
        "tasselli.realtime.registration",
        "tasselli.realtime.outcome",
        "tasselli.realtime.aborted",
        "tasselli.realtime.raised",
        "tasselli.search.providers",
        "tasselli.search.filters",
        "tasselli.search.result_count",
        "tasselli.search.incomplete",
        "tasselli.search.provider",
        "tasselli.search.provider.outcome",
    };

    private readonly List<Activity> _spans = [];
    private readonly ActivityListener _listener;

    public Activity[] All
    {
        get
        {
            lock (_spans)
            {
                return [.. _spans];
            }
        }
    }

    public FlowSpans()
    {
        _listener = new ActivityListener
        {
            ShouldListenTo = source =>
                source.Name.StartsWith("Tasselli.", StringComparison.Ordinal),
            Sample = (ref _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity =>
            {
                lock (_spans)
                {
                    _spans.Add(activity);
                }
            },
        };
        ActivitySource.AddActivityListener(_listener);
    }

    public Activity[] Named(string name) =>
        [.. All.Where(span => span.OperationName == name)];

    public string? Tag(Activity span, string key) =>
        span.TagObjects.FirstOrDefault(tag => tag.Key == key).Value?.ToString();

    // Exactly count spans of this name carry exactly these tag values.
    public void AssertSpans(
        string name,
        int count,
        params (string Key, string Value)[] tags
    )
    {
        Activity[] named = Named(name);
        Assert.Equal(count, named.Length);
        foreach ((string key, string value) in tags)
        {
            Assert.Contains(named, span => Tag(span, key) == value);
        }
    }

    // Every captured span: its tag keys are allowed, no tag value, display
    // name or status text carries a forbidden value, nothing is an event
    // and no failure carries a description.
    public void AssertClean(params string[] forbidden)
    {
        Activity[] spans = All;
        Assert.NotEmpty(spans);
        foreach (Activity span in spans)
        {
            Assert.Null(span.StatusDescription);
            Assert.Empty(span.Events);
            Assert.StartsWith(
                "tasselli.",
                span.OperationName,
                StringComparison.Ordinal
            );
            Assert.Matches("^[a-z0-9_.]+$", span.OperationName);
            foreach (KeyValuePair<string, object?> tag in span.TagObjects)
            {
                Assert.True(
                    AllowedTags.Contains(tag.Key),
                    $"{span.OperationName} carries the tag {tag.Key}."
                );
                AssertFree(span, tag.Key, tag.Value?.ToString(), forbidden);
            }
            AssertFree(span, "name", span.DisplayName, forbidden);
        }
    }

    // The forms a subject id takes in logs and keys.
    public static string[] Forms(params Guid[] ids) =>
        [.. ids.SelectMany(id => new[] { id.ToString("D"), id.ToString("N") })];

    public void Dispose() => _listener.Dispose();

    private static void AssertFree(
        Activity span,
        string where,
        string? text,
        string[] forbidden
    )
    {
        if (text is null)
        {
            return;
        }
        foreach (string value in forbidden)
        {
            Assert.False(
                text.Contains(value, StringComparison.OrdinalIgnoreCase),
                $"{span.OperationName} {where} carries a forbidden value."
            );
        }
    }
}
