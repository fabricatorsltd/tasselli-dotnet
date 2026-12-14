using System.Collections.Immutable;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

// The subject erasure (design 2 to 7). Step 1 only reads: request
// validation, the ErasureId conflict check, the optional gate and the
// fail-closed decoy check; any refusal there touches nothing. Then the
// stages run in order (mail, notifications, detection, legacy, product),
// the identity stage writes the one event in its transaction,
// notifications and mail run again and the recreation check reads the
// account row. A stage that throws is reported Failed and the next stage
// still runs, unless StopProductsAfterFailure holds back the product
// participants not yet run; every stage is idempotent, so a retry with the
// same ErasureId finishes the rest. A decoy subject is never erased: the run
// performs the same lookups without writing, reports what a subject with
// nothing to erase reports, writes the event and queues one
// decoy.erasure.attempt signal.
internal sealed class SubjectEraser : ISubjectEraser
{
    private readonly ISubjectErasureIdentity _identity;
    private readonly SubjectErasureStages _stages;
    private readonly ISubjectErasureGate? _gate;
    private readonly IDecoyCatalog? _catalog;
    private readonly ISecuritySignalWriter? _signals;
    private readonly SubjectErasureOptions _options;
    private readonly TimeProvider _clock;
    private readonly ISessionEndChannel[] _sessionEnds = [];

    public SubjectEraser(
        ISubjectErasureIdentity identity,
        IEnumerable<ISubjectErasureStore> stores,
        IEnumerable<ISubjectErasureParticipant> participants,
        IOptions<SubjectErasureOptions> options,
        TimeProvider clock,
        IEnumerable<ISessionEndChannel> sessionEnds,
        ISubjectErasureGate? gate = null,
        IDecoyCatalog? catalog = null,
        ISecuritySignalWriter? signals = null
    )
        : this(
            identity,
            stores,
            participants,
            options,
            clock,
            gate,
            catalog,
            signals
        )
    {
        _sessionEnds = [.. sessionEnds];
    }

    public SubjectEraser(
        ISubjectErasureIdentity identity,
        IEnumerable<ISubjectErasureStore> stores,
        IEnumerable<ISubjectErasureParticipant> participants,
        IOptions<SubjectErasureOptions> options,
        TimeProvider clock,
        ISubjectErasureGate? gate = null,
        IDecoyCatalog? catalog = null,
        ISecuritySignalWriter? signals = null
    )
    {
        _identity = identity;
        _stages = new(stores, participants);
        _options = options.Value;
        _clock = clock;
        _gate = gate;
        _catalog = catalog;
        _signals = signals;
    }

    public async Task<SubjectErasureReport> EraseAsync(
        SubjectErasureRequest request,
        CancellationToken cancellationToken
    )
    {
        using Activity? activity = SubjectErasureTelemetry.Start("subject");
        try
        {
            return SubjectErasureTelemetry.Outcome(
                activity,
                await EraseCoreAsync(request, cancellationToken)
            );
        }
        catch (Exception error)
            when (AuthenticationActivities.Fail(activity, error))
        {
            throw;
        }
    }

    public override string ToString() => "[subject eraser]";

    private async Task<SubjectErasureReport> EraseCoreAsync(
        SubjectErasureRequest request,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        DateTimeOffset started = _clock.GetUtcNow();
        if (SubjectErasureInput.Scope(request, started) is not { } scope)
        {
            return SubjectErasureRun.Refused(
                request.ErasureId,
                started,
                _clock,
                SubjectErasureErrors.InvalidRequest
            );
        }
        SubjectErasurePreflight preflight = await _identity.PreflightAsync(
            scope,
            cancellationToken
        );
        if (preflight.Conflict)
        {
            return SubjectErasureRun.Refused(
                scope.ErasureId,
                started,
                _clock,
                SubjectErasureErrors.InvalidRequest
            );
        }
        if (
            _gate is not null
            && !await ConfirmedAsync(request, scope, cancellationToken)
        )
        {
            return SubjectErasureRun.Refused(
                scope.ErasureId,
                started,
                _clock,
                SubjectErasureErrors.NotConfirmed
            );
        }
        DecoyLookup lookup = await SubjectErasureRun.DecoyAsync(
            _catalog,
            c => c.FindAccountFreshAsync(request.Subject, cancellationToken),
            cancellationToken
        );
        if (lookup.Result == DecoyLookupResult.Unavailable)
        {
            return SubjectErasureRun.Unavailable(
                scope.ErasureId,
                started,
                _clock
            ) with
            {
                PreviewTextsSkipped = scope.PreviewTextsSkipped,
            };
        }
        bool decoy = lookup.Result == DecoyLookupResult.Decoy;
        if (decoy)
        {
            // No actor, source or request field: the security team links the
            // signal to the event through the ErasureId.
            SubjectErasureRun.QueueDecoySignal(
                _signals,
                _clock,
                lookup.EntryId,
                scope.ErasureId
            );
        }
        if (
            SubjectErasureRun.WithoutDecoyTexts(_catalog, scope)
            is not { } checkedScope
        )
        {
            return SubjectErasureRun.Unavailable(
                scope.ErasureId,
                started,
                _clock
            ) with
            {
                PreviewTextsSkipped = scope.PreviewTextsSkipped,
            };
        }
        scope = checkedScope;
        scope = scope with
        {
            Probe = decoy,
            Request = request with
            {
                ErasureId = scope.ErasureId,
                Logins = scope.Logins,
                MailAddresses = scope.MailAddresses,
                MailMarkerKeys = scope.MailMarkerKeys,
                ActorKeys = scope.ActorKeys,
                PreviewTexts = scope.PreviewTexts,
            },
        };
        SubjectErasureReport report = await new SubjectErasureRun(
            _identity,
            _stages,
            _clock
        )
        {
            StopProductsAfterFailure = _options.StopProductsAfterFailure,
        }.RunAsync(
            scope,
            request.ActorKey,
            preflight,
            started,
            products: true,
            cancellationToken
        );
        // The identity stage deleted the session rows. A decoy run wrote
        // nothing, and no session of a decoy is ever live.
        if (!decoy)
        {
            await SessionEndPublisher.PublishAsync(
                _sessionEnds,
                new SessionEnd(
                    request.Subject,
                    null,
                    null,
                    _clock.GetUtcNow(),
                    SessionEndReasons.Erased
                )
            );
        }
        return report;
    }

    // Fail closed: only an exact, committed, post-claim match confirms. The
    // gate's own exception is never copied anywhere.
    private async Task<bool> ConfirmedAsync(
        SubjectErasureRequest request,
        SubjectErasureScope scope,
        CancellationToken cancellationToken
    )
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        timeout.CancelAfter(_options.GateTimeout);
        SubjectErasureClaim? claim;
        try
        {
            claim = await _gate!
                .FindClaimAsync(request.Subject, scope.ErasureId, timeout.Token)
                .WaitAsync(timeout.Token);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            SubjectErasureRun.GateFailures.Add(1);
            return false;
        }
        return claim is not null
            && string.Equals(
                claim.Authority,
                request.Subject.Authority,
                StringComparison.Ordinal
            )
            && claim.UserId == request.Subject.UserId
            && claim.ErasureId == scope.ErasureId
            && claim.State
                is SubjectErasureClaimState.Erasing
                    or SubjectErasureClaimState.Erased;
    }
}

// Request limits (design 2): any violation refuses the whole request before
// a store is touched. A preview text of 1 or 2 characters is no violation:
// it is left out and counted, because replacing it would mangle unrelated
// words, and the host learns it was not masked.
internal static class SubjectErasureInput
{
    private const int ShortestPreview = 3;

    public static SubjectErasureScope? Scope(
        SubjectErasureRequest request,
        DateTimeOffset now
    )
    {
        try
        {
            ArgumentNullException.ThrowIfNull(request.Subject);
            string key = AuthenticationRules.SubjectKey(request.Subject);
            AuthenticationRules.ActorKey(request.ActorKey);
            // The legacy token user id is the subject's own user id: a
            // different one would delete another user's legacy sessions and
            // reset their counter, which revives their revoked tokens.
            if (
                request.ErasureId == Guid.Empty
                || request.LegacyTokenUserId is { } legacy
                    && legacy != request.Subject.UserId
            )
            {
                return null;
            }
            return Texts(
                new SubjectErasureScope(
                    request.ErasureId,
                    request.Subject.Authority,
                    AuthenticationRules.UserId(request.Subject.UserId),
                    key,
                    now
                )
                {
                    LegacyTokenUserId = request.LegacyTokenUserId,
                },
                request.Logins,
                request.MailAddresses,
                request.MailMarkerKeys,
                request.ActorKeys,
                request.PreviewTexts
            );
        }
        catch (Exception error)
            when (error is StrongAuthenticationException or ArgumentException)
        {
            return null;
        }
    }

    // Validates and deduplicates the subject texts; throws on a violation.
    public static SubjectErasureScope Texts(
        SubjectErasureScope scope,
        ImmutableArray<string> logins,
        ImmutableArray<string> addresses,
        ImmutableArray<string> markerKeys,
        ImmutableArray<string> actorKeys,
        ImmutableArray<string> previewTexts
    )
    {
        ImmutableArray<string> previews = List(previewTexts, 8, PreviewText);
        ImmutableArray<string> kept =
        [
            .. previews.Where(value => value.Length >= ShortestPreview),
        ];
        return scope with
        {
            Logins = List(logins, 16, value =>
                AuthenticationRules.Text(value, 256)
            ),
            MailAddresses = List(addresses, 16, value =>
                AuthenticationRules.Text(value, 320)
            ),
            MailMarkerKeys = List(markerKeys, 64, value =>
                AuthenticationRules.Text(value, 100)
            ),
            ActorKeys = List(actorKeys, 16, AuthenticationRules.ActorKey),
            PreviewTexts = kept,
            PreviewTextsSkipped = previews.Length - kept.Length,
        };
    }

    private static ImmutableArray<string> List(
        ImmutableArray<string> values,
        int maximum,
        Func<string, string> check
    )
    {
        if (values.IsDefaultOrEmpty)
        {
            return [];
        }
        if (values.Length > maximum)
        {
            throw new ArgumentException("Too many values.");
        }
        return
        [
            .. values
                .Select(value =>
                    check(value ?? throw new ArgumentException("Null value."))
                )
                .Distinct(StringComparer.Ordinal),
        ];
    }

    private static string PreviewText(string value) =>
        value.Length > 200
        || string.IsNullOrWhiteSpace(value)
        || value.Any(char.IsControl)
            ? throw new ArgumentException("Invalid preview text.")
            : value;
}

// The registered stores and participants by stage, in registration order.
internal sealed class SubjectErasureStages(
    IEnumerable<ISubjectErasureStore> stores,
    IEnumerable<ISubjectErasureParticipant> participants
)
{
    public ImmutableArray<ISubjectErasureStore> Stores { get; } = [.. stores];

    public ImmutableArray<ISubjectErasureParticipant> Participants { get; } =
    [.. participants];

    public override string ToString() => "[subject erasure stages]";
}

// One run over a validated scope; shared by the subject and the legacy
// erasure.
internal sealed class SubjectErasureRun(
    ISubjectErasureIdentity identity,
    SubjectErasureStages stages,
    TimeProvider clock
)
{
    internal static readonly Counter<long> GateFailures =
        SubjectErasureTelemetry.Meter.CreateCounter<long>(
            "tasselli.erasure.gate_failures",
            description: "Erasure gate or authorizer calls that threw or timed out; the run was refused."
        );

    private static readonly Counter<long> Runs =
        SubjectErasureTelemetry.Meter.CreateCounter<long>(
            "tasselli.erasure.runs",
            description: "Subject erasure runs by outcome: completed, incomplete or refused."
        );

    private static readonly Counter<long> StageFailures =
        SubjectErasureTelemetry.Meter.CreateCounter<long>(
            "tasselli.erasure.stage_failures",
            description: "Erasure participants that threw; the run went on and ended incomplete."
        );

    private static readonly SubjectErasureStage[] Ordered =
    [
        SubjectErasureStage.Mail,
        SubjectErasureStage.Notifications,
        SubjectErasureStage.Detection,
        SubjectErasureStage.Legacy,
        SubjectErasureStage.Product,
    ];

    private readonly List<SubjectErasureStoreReport> _reports = [];
    private readonly Dictionary<object, List<int>> _owned = new(
        ReferenceEqualityComparer.Instance
    );
    private readonly HashSet<int> _merged = [];
    private bool _stopped;

    // Off for the legacy erasure, which runs no product participant.
    public bool StopProductsAfterFailure { get; init; }

    public async Task<SubjectErasureReport> RunAsync(
        SubjectErasureScope scope,
        string actorKey,
        SubjectErasurePreflight preflight,
        DateTimeOffset started,
        bool products,
        CancellationToken cancellationToken
    )
    {
        scope = scope with { EventAt = preflight.EventAt };
        foreach (SubjectErasureStage stage in Ordered)
        {
            if (stage == SubjectErasureStage.Legacy && !products)
            {
                continue;
            }
            await StageAsync(
                scope,
                stage,
                products,
                second: false,
                cancellationToken
            );
        }
        bool eventWritten = false;
        int loginsSkipped = 0;
        try
        {
            SubjectErasureIdentityResult result = await identity.EraseAsync(
                scope,
                actorKey,
                preflight,
                cancellationToken
            );
            _reports.AddRange(result.Stores);
            eventWritten = result.EventWritten;
            loginsSkipped = result.LoginsSkipped;
        }
        catch (Exception error) when (!Cancelled(error, cancellationToken))
        {
            StageFailures.Add(1);
            _reports.Add(
                new(
                    SubjectErasureNames.Identity,
                    "authentication_accounts",
                    SubjectErasureOutcome.Failed
                )
                {
                    ErrorCode = error
                        is StrongAuthenticationException
                        {
                            Code: SubjectErasureErrors.InvalidRequest,
                        }
                        ? SubjectErasureErrors.InvalidRequest
                        : SubjectErasureErrors.ParticipantFailed,
                }
            );
        }
        // Notifications a later stage wrote (a product participant, a
        // security notice) go before the last mail pass.
        await StageAsync(
            scope,
            SubjectErasureStage.Notifications,
            products,
            second: true,
            cancellationToken
        );
        await StageAsync(
            scope,
            SubjectErasureStage.Mail,
            products,
            second: true,
            cancellationToken
        );
        bool recreated =
            !scope.Probe
            && await identity.AccountExistsAsync(
                scope.AccountKey,
                cancellationToken
            );
        // The longest delay any store asks for. A run that still owes a
        // rerun, or after which the account row exists again, is not
        // finished: a host that stops on Completed must not stop here.
        TimeSpan? rerunAfter = _reports
            .Where(report => report.RerunAfter > TimeSpan.Zero)
            .Max(report => report.RerunAfter);
        SubjectErasureStatus status =
            recreated
            || rerunAfter is not null
            || _reports.Any(report =>
                report.Outcome
                    is SubjectErasureOutcome.Failed
                        or SubjectErasureOutcome.Partial
                || report.ErrorCode == SubjectErasureErrors.ParticipantNotRun
                || report.Pending > 0
                || report.Unreadable > 0
            )
                ? SubjectErasureStatus.Incomplete
                : SubjectErasureStatus.Completed;
        Count(status);
        return new(
            scope.ErasureId,
            status,
            started,
            clock.GetUtcNow(),
            [.. _reports]
        )
        {
            EventWritten = eventWritten,
            AccountRecreated = recreated,
            RerunAfter = rerunAfter,
            PreviewTextsSkipped = scope.PreviewTextsSkipped,
            LoginsSkipped = loginsSkipped,
        };
    }

    public static SubjectErasureReport Refused(
        Guid erasureId,
        DateTimeOffset started,
        TimeProvider clock,
        string code
    )
    {
        Count(SubjectErasureStatus.Refused);
        return new(
            erasureId,
            SubjectErasureStatus.Refused,
            started,
            clock.GetUtcNow(),
            []
        )
        {
            ErrorCode = code,
        };
    }

    public static SubjectErasureReport Unavailable(
        Guid erasureId,
        DateTimeOffset started,
        TimeProvider clock
    )
    {
        Count(SubjectErasureStatus.Incomplete);
        return new(
            erasureId,
            SubjectErasureStatus.Incomplete,
            started,
            clock.GetUtcNow(),
            [
                new(
                    SubjectErasureNames.Decoys,
                    "security_decoy_registry",
                    SubjectErasureOutcome.Failed
                )
                {
                    ErrorCode = SubjectErasureErrors.ParticipantFailed,
                },
            ]
        );
    }

    // NotDecoy without a catalog (a host without decoys has none);
    // Unavailable for any doubt.
    public static async Task<DecoyLookup> DecoyAsync(
        IDecoyCatalog? catalog,
        Func<IDecoyCatalog, Task<DecoyLookup>> find,
        CancellationToken cancellationToken
    )
    {
        if (catalog is null)
        {
            return DecoyLookup.NotDecoy;
        }
        try
        {
            return await find(catalog) ?? DecoyLookup.Unavailable;
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return DecoyLookup.Unavailable;
        }
    }

    // A mistaken request cannot reset decoy login limits or redact decoy
    // mail: texts the catalog knows as decoy logins are dropped. Null when
    // the catalog cannot check a text: the caller reports the run
    // unavailable instead of dropping a real address or login silently.
    public static SubjectErasureScope? WithoutDecoyTexts(
        IDecoyCatalog? catalog,
        SubjectErasureScope scope
    )
    {
        if (catalog is null)
        {
            return scope;
        }
        try
        {
            return scope with
            {
                Logins = [.. scope.Logins.Where(Real)],
                MailAddresses = [.. scope.MailAddresses.Where(Real)],
            };
        }
        catch (Exception)
        {
            return null;
        }

        bool Real(string text) => !catalog.IsDecoyLogin(text.Trim());
    }

    public static void QueueDecoySignal(
        ISecuritySignalWriter? signals,
        TimeProvider clock,
        Guid? entryId,
        Guid erasureId
    )
    {
        try
        {
            signals?.TryWrite(
                new SecuritySignal(
                    Guid.NewGuid(),
                    SecurityRules.DecoyErasureAttempt,
                    SecuritySeverity.High,
                    clock.GetUtcNow()
                )
                {
                    DecoyEntryId = entryId,
                    Detail = erasureId.ToString("D"),
                }
            );
        }
        catch (Exception)
        {
            // A broken writer never changes the outward result of a decoy
            // run; the writer counts what it refuses.
        }
    }

    public override string ToString() => "[subject erasure run]";

    private static void Count(SubjectErasureStatus status) =>
        Runs.Add(
            1,
            new KeyValuePair<string, object?>(
                "outcome",
                status switch
                {
                    SubjectErasureStatus.Completed => "completed",
                    SubjectErasureStatus.Incomplete => "incomplete",
                    _ => "refused",
                }
            )
        );

    private static bool Cancelled(
        Exception error,
        CancellationToken cancellationToken
    ) =>
        error is OperationCanceledException
        && cancellationToken.IsCancellationRequested;

    private async Task StageAsync(
        SubjectErasureScope scope,
        SubjectErasureStage stage,
        bool products,
        bool second,
        CancellationToken cancellationToken
    )
    {
        foreach (
            ISubjectErasureStore store in stages.Stores.Where(item =>
                item.Stage == stage
            )
        )
        {
            cancellationToken.ThrowIfCancellationRequested();
            ImmutableArray<SubjectErasureStoreReport> reports;
            try
            {
                reports = await store.EraseAsync(scope, cancellationToken);
            }
            catch (Exception error) when (!Cancelled(error, cancellationToken))
            {
                StageFailures.Add(1);
                reports =
                [
                    new(store.Name, store.Name, SubjectErasureOutcome.Failed)
                    {
                        ErrorCode = SubjectErasureErrors.ParticipantFailed,
                    },
                ];
            }
            Add(store, reports, second);
        }
        if (!products)
        {
            return;
        }
        foreach (
            ISubjectErasureParticipant participant in stages.Participants.Where(
                item => item.Stage == stage
            )
        )
        {
            cancellationToken.ThrowIfCancellationRequested();
            ImmutableArray<SubjectErasureStoreReport> reports =
                _stopped && stage == SubjectErasureStage.Product
                    ? NotRun(participant)
                    : await ParticipantAsync(
                        participant,
                        scope,
                        [.. _reports],
                        cancellationToken
                    );
            _stopped |=
                StopProductsAfterFailure
                && reports.Any(report =>
                    report.Outcome == SubjectErasureOutcome.Failed
                );
            Add(participant, reports, second);
        }
    }

    // A product participant the stop left out: Skipped with a code, so the
    // run stays Incomplete and a rerun with the same ErasureId runs it.
    private static ImmutableArray<SubjectErasureStoreReport> NotRun(
        ISubjectErasureParticipant participant
    ) =>
        [
            .. (participant.Stores.IsDefault ? [] : participant.Stores).Select(
                store => new SubjectErasureStoreReport(
                    participant.Name,
                    store,
                    SubjectErasureOutcome.Skipped
                )
                {
                    ErrorCode = SubjectErasureErrors.ParticipantNotRun,
                }
            ),
        ];

    // One report per declared store, in declared order, on every run. A
    // decoy run never calls a product participant: decoys have real product
    // rows. A report for an undeclared store breaks the contract, so the
    // participant's result is not trusted. A declared store the participant
    // did not report is Failed, never assumed Done: silence is no proof that
    // the store was erased.
    private static async Task<
        ImmutableArray<SubjectErasureStoreReport>
    > ParticipantAsync(
        ISubjectErasureParticipant participant,
        SubjectErasureScope scope,
        ImmutableArray<SubjectErasureStoreReport> earlier,
        CancellationToken cancellationToken
    )
    {
        ImmutableArray<string> declared = participant.Stores.IsDefault
            ? []
            : participant.Stores;
        if (scope.Probe || scope.Request is null)
        {
            return
            [
                .. declared.Select(store => new SubjectErasureStoreReport(
                    participant.Name,
                    store,
                    SubjectErasureOutcome.Done
                )),
            ];
        }
        ImmutableArray<SubjectErasureStoreReport> returned;
        try
        {
            returned = await participant.EraseAsync(
                new(scope.Request, scope.Now) { EarlierStores = earlier },
                cancellationToken
            );
            if (
                returned.IsDefault
                || returned.Any(report =>
                    report is null
                    || !declared.Contains(report.Store, StringComparer.Ordinal)
                )
            )
            {
                throw new InvalidOperationException(
                    "The participant reported an undeclared store."
                );
            }
        }
        catch (Exception error) when (!Cancelled(error, cancellationToken))
        {
            StageFailures.Add(1);
            return
            [
                .. declared.Select(store => new SubjectErasureStoreReport(
                    participant.Name,
                    store,
                    SubjectErasureOutcome.Failed
                )
                {
                    ErrorCode = SubjectErasureErrors.ParticipantFailed,
                }),
            ];
        }
        return
        [
            .. declared.Select(store =>
                (
                    returned.FirstOrDefault(report =>
                        string.Equals(
                            report.Store,
                            store,
                            StringComparison.Ordinal
                        )
                    )
                    ?? new(
                        participant.Name,
                        store,
                        SubjectErasureOutcome.Failed
                    )
                    {
                        ErrorCode = SubjectErasureErrors.StoreNotReported,
                    }
                ) with
                {
                    Participant = participant.Name,
                }
            ),
        ];
    }

    // The second mail pass adds its rows to the first pass's report of the
    // same registered instance (two tenant contexts report the same names).
    // Rows pending or unreadable in either pass stay reported, and the worse
    // outcome wins, so the merge never turns an incomplete pass into Done.
    private void Add(
        object owner,
        ImmutableArray<SubjectErasureStoreReport> reports,
        bool second
    )
    {
        if (!_owned.TryGetValue(owner, out List<int>? indexes))
        {
            indexes = [];
            _owned[owner] = indexes;
        }
        foreach (SubjectErasureStoreReport report in reports)
        {
            int slot = second
                ? indexes.FindIndex(item =>
                    _reports[item].Participant == report.Participant
                    && _reports[item].Store == report.Store
                    && !_merged.Contains(item)
                )
                : -1;
            if (slot < 0)
            {
                indexes.Add(_reports.Count);
                _reports.Add(report);
                continue;
            }
            int index = indexes[slot];
            _merged.Add(index);
            SubjectErasureStoreReport first = _reports[index];
            SubjectErasureStoreReport worse =
                Severity(first.Outcome) > Severity(report.Outcome)
                    ? first
                    : report;
            _reports[index] = report with
            {
                Outcome = worse.Outcome,
                ErrorCode = worse.ErrorCode,
                Deleted = first.Deleted + report.Deleted,
                Redacted = first.Redacted + report.Redacted,
                Kept = Math.Max(first.Kept, report.Kept),
                Pending = Math.Max(first.Pending, report.Pending),
                Unreadable = Math.Max(first.Unreadable, report.Unreadable),
                MatchedBySubjectKey =
                    first.MatchedBySubjectKey + report.MatchedBySubjectKey,
                MatchedByText = first.MatchedByText + report.MatchedByText,
                Protected = Math.Max(first.Protected, report.Protected),
                RerunAfter =
                    first.RerunAfter > report.RerunAfter
                        ? first.RerunAfter
                        : report.RerunAfter ?? first.RerunAfter,
            };
        }
    }

    private static int Severity(SubjectErasureOutcome outcome) =>
        outcome switch
        {
            SubjectErasureOutcome.Failed => 2,
            SubjectErasureOutcome.Partial => 1,
            _ => 0,
        };
}

// The Authentication packages have no logging dependency; operators read
// these through the "Tasselli.Authentication" meter. No subject, actor or
// participant text is ever a tag.
internal static class SubjectErasureTelemetry
{
    public static readonly Meter Meter = new("Tasselli.Authentication");

    public static Activity? Start(string kind)
    {
        Activity? activity = AuthenticationActivities.Source.StartActivity(
            AuthenticationActivities.Erasure
        );
        activity?.SetTag("tasselli.erasure.kind", kind);
        return activity;
    }

    // The status, the refusal code and store counts only. A decoy run
    // reports like any other run and adds nothing here.
    public static SubjectErasureReport Outcome(
        Activity? activity,
        SubjectErasureReport report
    )
    {
        if (activity is not null)
        {
            activity.SetTag(
                "tasselli.erasure.status",
                report.Status switch
                {
                    SubjectErasureStatus.Completed => "completed",
                    SubjectErasureStatus.Incomplete => "incomplete",
                    SubjectErasureStatus.Refused => "refused",
                    _ => "unknown",
                }
            );
            activity.SetTag("tasselli.erasure.stores", report.Stores.Length);
            activity.SetTag(
                "tasselli.erasure.stores_failed",
                report.Stores.Count(store =>
                    store.Outcome == SubjectErasureOutcome.Failed
                )
            );
            if (report.ErrorCode is { } code)
            {
                activity.SetTag("tasselli.erasure.error_code", code);
            }
        }
        return report;
    }
}
