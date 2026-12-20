using System.Buffers;
using System.Collections.Immutable;
using System.Text;

namespace Tasselli.Authentication.ActionConfirmation;

// The digests that bind a confirmation: SHA-256 as 64 lowercase hex over the
// purpose prefix and the RFC 8785 canonical JSON text (UTF-8). Inputs are
// assumed valid: the caller checks the records with ActionRules first.
internal static class ActionDigests
{
    private static readonly SearchValues<char> BidiControls =
        SearchValues.Create(
            "\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069"
        );

    internal static string Request(
        string authority,
        string user,
        string session,
        string? context,
        string action,
        ImmutableArray<ActionTarget> targets,
        ActionPayload payload,
        string? operationKey
    ) =>
        AuthenticationRules.Hash(
            "action-request:"
                + RequestJson(
                    authority,
                    user,
                    session,
                    context,
                    action,
                    targets,
                    payload,
                    operationKey
                )
        );

    internal static string RequestJson(
        string authority,
        string user,
        string session,
        string? context,
        string action,
        ImmutableArray<ActionTarget> targets,
        ActionPayload payload,
        string? operationKey
    ) =>
        CanonicalJson.Write(
            new Dictionary<string, object?>
            {
                ["v"] = "1",
                ["part"] = "request",
                ["authority"] = authority,
                ["user"] = user,
                ["session"] = session,
                ["context"] = context,
                ["action"] = action,
                ["targets"] = Sorted(targets)
                    .Select(t =>
                        (object?)
                            new Dictionary<string, object?>
                            {
                                ["kind"] = t.Kind,
                                ["id"] = t.Id,
                            }
                    )
                    .ToList(),
                ["payload"] = payload.ToNode(),
                ["operation"] = operationKey is null
                    ? null
                    : AuthenticationRules.Hash(
                        "action-operation:" + operationKey
                    ),
            }
        );

    // The phrase is the effective one: the display name under DisplayName,
    // the product's text under Custom, null under None.
    internal static string State(
        ImmutableArray<ActionTarget> targets,
        ActionState state,
        string? phrase
    ) =>
        AuthenticationRules.Hash(
            "action-state:" + StateJson(targets, state, phrase)
        );

    internal static string StateJson(
        ImmutableArray<ActionTarget> targets,
        ActionState state,
        string? phrase
    ) =>
        CanonicalJson.Write(
            new Dictionary<string, object?>
            {
                ["v"] = "1",
                ["part"] = "state",
                ["tenant"] = state.TenantId,
                ["versions"] = targets
                    .Select((t, i) => (Target: t, state.Targets[i].Version))
                    .OrderBy(p => p.Target.Kind, StringComparer.Ordinal)
                    .ThenBy(p => p.Target.Id, StringComparer.Ordinal)
                    .Select(p => (object?)p.Version)
                    .ToList(),
                ["phrase"] = phrase,
            }
        );

    internal static string PhraseDigest(
        string challengeId,
        string phrase,
        bool caseSensitive
    ) =>
        AuthenticationRules.Hash(
            "action-phrase:"
                + challengeId
                + "\n"
                + NormalizePhrase(phrase, caseSensitive)
        );

    // Without the bidirectional embeddings, overrides and isolates (U+202A to
    // U+202E, U+2066 to U+2069), then NFC, trimmed and, unless case
    // sensitive, folded with the invariant culture, on both sides of a
    // comparison. The controls only change the order text is shown in, and the
    // Kit shows the phrase without them, so the person types it without them.
    internal static string NormalizePhrase(string phrase, bool caseSensitive)
    {
        // Removed before NFC, so a control between a letter and its
        // combining mark does not keep them apart.
        string text = WithoutBidiControls(phrase)
            .Normalize(NormalizationForm.FormC)
            .Trim();
        return caseSensitive ? text : text.ToUpperInvariant();
    }

    internal static ImmutableArray<ActionTarget> Sorted(
        ImmutableArray<ActionTarget> targets
    ) =>
        [
            .. targets
                .OrderBy(t => t.Kind, StringComparer.Ordinal)
                .ThenBy(t => t.Id, StringComparer.Ordinal),
        ];

    private static string WithoutBidiControls(string text)
    {
        if (!text.AsSpan().ContainsAny(BidiControls))
        {
            return text;
        }
        var builder = new StringBuilder(text.Length);
        foreach (char c in text)
        {
            if (!BidiControls.Contains(c))
            {
                builder.Append(c);
            }
        }
        return builder.ToString();
    }
}
