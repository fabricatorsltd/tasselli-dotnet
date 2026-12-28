using System.Collections.Immutable;
using System.Text;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.ActionConfirmation;

// The digests that bind a confirmation: SHA-256 as 64 lowercase hex over the
// purpose prefix and the RFC 8785 canonical JSON text (UTF-8). Inputs are
// assumed valid: the caller checks the records with ActionRules first.
internal static class ActionDigests
{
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

    // Without the characters nobody sees, every run of white space as one
    // space, then NFC, trimmed and, unless case sensitive, folded with the
    // invariant culture, on both sides of a comparison: the person types what
    // the phrase shows, and a page shows a run as one space. A phrase of
    // invisible characters only keeps them, with each noncharacter, on which
    // Normalize can throw, as U+FFFD. The Kit has the same rule.
    internal static string NormalizePhrase(string phrase, bool caseSensitive)
    {
        // Removed before NFC, so a control between a letter and its
        // combining mark does not keep them apart.
        string visible = WithoutInvisible(phrase);
        string text = WithSingleSpaces(
                string.IsNullOrWhiteSpace(visible)
                    ? WithReplacedNoncharacters(phrase)
                    : visible
            )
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

    // White space is the categories Zs, Zl and Zp, U+0009 to U+000D and U+0085.
    private static string WithSingleSpaces(string text)
    {
        var builder = new StringBuilder(text.Length);
        bool space = false;
        foreach (char unit in text)
        {
            if (!char.IsWhiteSpace(unit))
            {
                builder.Append(unit);
                space = false;
            }
            else if (!space)
            {
                builder.Append(' ');
                space = true;
            }
        }
        return builder.ToString();
    }

    private static string WithReplacedNoncharacters(string text)
    {
        var builder = new StringBuilder(text.Length);
        foreach (Rune rune in text.EnumerateRunes())
        {
            builder.Append(
                (IsNoncharacter(rune) ? Rune.ReplacementChar : rune).ToString()
            );
        }
        return builder.ToString();
    }

    private static bool IsNoncharacter(Rune rune) =>
        rune.Value is >= 0xFDD0 and <= 0xFDEF
        || (rune.Value & 0xFFFE) == 0xFFFE;

    private static string WithoutInvisible(string text)
    {
        var builder = new StringBuilder(text.Length);
        foreach (Rune rune in text.EnumerateRunes())
        {
            if (!InvisibleText.IsInvisible(rune) && !IsNoncharacter(rune))
            {
                builder.Append(rune.ToString());
            }
        }
        return builder.ToString();
    }
}
