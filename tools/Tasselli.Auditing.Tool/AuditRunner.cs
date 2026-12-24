using System.Collections.Immutable;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing.Tool;

// Reads the bundle and the optional keys and checkpoints, hands them to the
// shared AuditChainVerifier and prints the outcome. Nothing here reimplements
// verification.
internal static class AuditRunner
{
    private const long MaximumSideFileBytes = 16 * 1024 * 1024;

    private static readonly JsonSerializerOptions Json = new(
        JsonSerializerDefaults.Web
    )
    {
        WriteIndented = true,
    };

    public static async Task<int> ExecuteAsync(
        IReadOnlyList<string> args,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken
    )
    {
        if (
            !AuditArguments.TryParse(
                args,
                out AuditArguments? arguments,
                out string? error,
                out bool help
            )
        )
        {
            await stderr.WriteLineAsync("tasselli-audit: " + error);
            await stderr.WriteLineAsync("Try: tasselli-audit --help");
            return ExitCodes.Usage;
        }
        if (help)
        {
            await stdout.WriteLineAsync(AuditArguments.Usage);
            return ExitCodes.Valid;
        }
        try
        {
            return await VerifyAsync(
                arguments!,
                stdout,
                stderr,
                cancellationToken
            );
        }
        catch (OperationCanceledException)
        {
            await stderr.WriteLineAsync("tasselli-audit: interrupted.");
            return ExitCodes.Usage;
        }
        catch (Exception exception)
            when (exception
                    is IOException
                        or UnauthorizedAccessException
                        or JsonException
                        or InvalidDataException
                        or InvalidOperationException
                        or KeyNotFoundException
                        or FormatException
                        or ArgumentException
                        or NotSupportedException
                        or AuditException
            )
        {
            await stderr.WriteLineAsync(
                "tasselli-audit: cannot verify "
                    + arguments!.Bundle
                    + ": "
                    + exception.Message
            );
            return ExitCodes.Usage;
        }
    }

    private static async Task<int> VerifyAsync(
        AuditArguments arguments,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken
    )
    {
        IReadOnlyList<AuditPublicKey>? keys = null;
        if (arguments.KeysFile is not null)
        {
            keys = await ReadKeysAsync(arguments.KeysFile, cancellationToken);
        }
        IReadOnlyList<AuditPublicKey> retentionKeys = [];
        if (arguments.RetentionKeysFile is not null)
        {
            retentionKeys = await ReadKeysAsync(
                arguments.RetentionKeysFile,
                cancellationToken
            );
        }
        ImmutableArray<AuditCheckpoint> anchors = [];
        if (arguments.CheckpointsFile is not null)
        {
            anchors = await ReadCheckpointsAsync(
                arguments.CheckpointsFile,
                cancellationToken
            );
        }
        await using var bundle = new FileStream(
            arguments.Bundle,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            64 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan
        );
        // A bundle that starts after a retirement needs the retention keys
        // and the minimum retention of its class; without them the origin
        // could not be checked, so nothing is verified.
        (AuditBundleManifest manifest, bool revealed) = await ReadManifestAsync(
            bundle,
            cancellationToken
        );
        if (manifest.Origin is not null)
        {
            string? retentionClass = AuditRetirements.RetentionClass(
                manifest.ChainId
            );
            if (
                retentionKeys.Count == 0
                || retentionClass is null
                || !arguments.MinimumRetention.ContainsKey(retentionClass)
            )
            {
                await stderr.WriteLineAsync(
                    "tasselli-audit: the bundle starts after a retirement of retention class "
                        + (
                            retentionClass is { Length: > 0 }
                                ? retentionClass
                                : AuditArguments.DefaultClass
                        )
                        + ": give --retention-keys and --minimum-retention for that class."
                );
                return ExitCodes.Usage;
            }
        }
        AuditVerificationReport report =
            await new AuditChainVerifier([]).VerifyBundleAsync(
                bundle,
                keys,
                anchors,
                new AuditVerificationOptions
                {
                    RetentionKeys = [.. retentionKeys],
                    MinimumRetention =
                        arguments.MinimumRetention.ToImmutableDictionary(
                            StringComparer.Ordinal
                        ),
                },
                cancellationToken
            );
        string status = Status(report);
        if (arguments.Json)
        {
            await stdout.WriteLineAsync(ToJson(report, status, keys is null));
        }
        else
        {
            await stdout.WriteAsync(
                ToText(report, status, keys is null, revealed)
            );
        }
        return report.IsValid ? ExitCodes.Valid : ExitCodes.Issues;
    }

    private static string Status(AuditVerificationReport report)
    {
        if (report.IsValid)
        {
            return "valid";
        }
        if (
            report.Issues.Any(issue =>
                issue.Kind == AuditVerificationIssueKind.RangeRetired
            )
            && report.Issues.All(issue =>
                issue.Kind
                    is AuditVerificationIssueKind.RangeRetired
                        or AuditVerificationIssueKind.Unauthenticated
                        or AuditVerificationIssueKind.RetirementUnattested
            )
        )
        {
            return "retired";
        }
        return report.Issues.All(issue =>
            issue.Kind
                is AuditVerificationIssueKind.Unauthenticated
                    or AuditVerificationIssueKind.RetirementUnattested
        )
            ? "unauthenticated"
            : "broken";
    }

    // The manifest is the last line; the stream is rewound for the verifier.
    // Revealed: an entry line shows decrypted values.
    private static async Task<(
        AuditBundleManifest Manifest,
        bool Revealed
    )> ReadManifestAsync(Stream bundle, CancellationToken cancellationToken)
    {
        AuditBundleManifest? manifest = null;
        bool revealed = false;
        await foreach (
            JsonElement line in AuditBundleFormat.ReadLinesAsync(
                bundle,
                cancellationToken
            )
        )
        {
            if (line.ValueKind != JsonValueKind.Object)
            {
                continue;
            }
            revealed |= line.TryGetProperty("revealed", out _);
            if (
                line.TryGetProperty("type", out JsonElement type)
                && type.ValueKind == JsonValueKind.String
                && type.GetString() == "manifest"
            )
            {
                manifest = AuditBundleFormat.ReadManifest(line);
            }
        }
        bundle.Position = 0;
        return manifest is null
            ? throw new InvalidDataException("The bundle has no manifest.")
            : (manifest, revealed);
    }

    private static async Task<IReadOnlyList<AuditPublicKey>> ReadKeysAsync(
        string path,
        CancellationToken cancellationToken
    )
    {
        AuditPublicKey[] keys;
        await using (FileStream stream = OpenSideFile(path))
        {
            keys = await JsonSerializer.DeserializeAsync<AuditPublicKey[]>(
                stream,
                Json,
                cancellationToken
            ) ?? [];
        }
        if (keys.Length == 0)
        {
            throw new InvalidDataException(
                "The keys file has no keys. Omit --keys to use the bundle's own keys."
            );
        }
        if (
            keys.Any(key =>
                key is null
                || string.IsNullOrWhiteSpace(key.KeyId)
                || string.IsNullOrWhiteSpace(key.Algorithm)
                || string.IsNullOrWhiteSpace(key.PublicKey)
            )
        )
        {
            throw new InvalidDataException(
                "Every key needs a keyId, an algorithm and a publicKey."
            );
        }
        return keys;
    }

    private static async Task<
        ImmutableArray<AuditCheckpoint>
    > ReadCheckpointsAsync(string path, CancellationToken cancellationToken)
    {
        ImmutableArray<AuditCheckpoint>.Builder anchors =
            ImmutableArray.CreateBuilder<AuditCheckpoint>();
        await using FileStream stream = OpenSideFile(path);
        await foreach (
            JsonElement line in AuditBundleFormat.ReadLinesAsync(
                stream,
                cancellationToken
            )
        )
        {
            if (
                line.ValueKind == JsonValueKind.Object
                && line.TryGetProperty("type", out JsonElement type)
                && type.ValueKind == JsonValueKind.String
                && type.GetString() == "checkpoint"
            )
            {
                anchors.Add(AuditBundleFormat.ReadCheckpoint(line));
            }
        }
        return anchors.ToImmutable();
    }

    private static FileStream OpenSideFile(string path)
    {
        var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            4096,
            FileOptions.Asynchronous | FileOptions.SequentialScan
        );
        if (stream.Length > MaximumSideFileBytes)
        {
            stream.Dispose();
            throw new InvalidDataException("The file is larger than 16 MiB.");
        }
        return stream;
    }

    private static string ToText(
        AuditVerificationReport report,
        string status,
        bool manifestKeys,
        bool revealed
    )
    {
        var text = new StringBuilder();
        text.Append(CultureInfo.InvariantCulture, $"Chain: {report.ChainId}\n")
            .Append(
                CultureInfo.InvariantCulture,
                $"Range: {report.FromSequence} to {report.LastSequence}\n"
            )
            .Append(
                CultureInfo.InvariantCulture,
                $"Entries checked: {report.EntriesChecked}\n"
            )
            .Append(
                CultureInfo.InvariantCulture,
                $"Checkpoints verified: {report.CheckpointsVerified}\n"
            )
            .Append(
                CultureInfo.InvariantCulture,
                $"Unsigned tail: {report.UnsignedTail}\n"
            )
            .Append(
                CultureInfo.InvariantCulture,
                $"First break: {(report.FirstBreak is { } first ? first.ToString(CultureInfo.InvariantCulture) : "none")}\n"
            )
            .Append(
                manifestKeys
                    ? "Keys: from the bundle (not trusted)\n"
                    : "Keys: from the keys file\n"
            );
        if (revealed)
        {
            text.Append(
                "Revealed values: present, not proven (the chain covers their ciphertext only)\n"
            );
        }
        if (report.RetiredThrough is { } retired)
        {
            text.Append(
                    CultureInfo.InvariantCulture,
                    $"Retired through: {retired}\n"
                )
                .Append(
                    CultureInfo.InvariantCulture,
                    $"Anchors retired: {report.AnchorsRetired}\n"
                );
        }
        foreach (AuditVerificationIssue issue in report.Issues)
        {
            text.Append(CultureInfo.InvariantCulture, $"Issue: {issue.Kind}")
                .Append(
                    CultureInfo.InvariantCulture,
                    $" sequence={(issue.Sequence is { } sequence ? sequence.ToString(CultureInfo.InvariantCulture) : "-")}"
                )
                .Append(
                    CultureInfo.InvariantCulture,
                    $" entryId={(issue.EntryId is { } id ? id.ToString("D") : "-")}\n"
                );
        }
        text.Append(
            status switch
            {
                "valid" =>
                    "Result: VALID. The bundle is consistent and a trusted key signed a checkpoint that covers it.\n",
                "unauthenticated" =>
                    "Result: CONSISTENT BUT NOT AUTHENTICATED. No tampering was found, but no checkpoint signed by a trusted key covers the last entry, or the time of the retirement the bundle starts after is unproven. Give --keys with the published public keys, and --checkpoints with checkpoints kept outside the database; a retirement time is proven by its anchor receipt or from the database.\n",
                "retired" =>
                    "Result: RETIRED. The bundle's range ends before the retirement it starts after, so no entry was checked. Export a range that ends after the retirement to verify entries.\n",
                _ =>
                    "Result: BROKEN. The issues above show where the bundle no longer matches its chain.\n",
            }
        );
        return text.ToString();
    }

    private static string ToJson(
        AuditVerificationReport report,
        string status,
        bool manifestKeys
    ) =>
        JsonSerializer.Serialize(
            new
            {
                status,
                keys = manifestKeys ? "bundle" : "file",
                chainId = report.ChainId,
                fromSequence = report.FromSequence,
                lastSequence = report.LastSequence,
                entriesChecked = report.EntriesChecked,
                checkpointsVerified = report.CheckpointsVerified,
                unsignedTail = report.UnsignedTail,
                firstBreak = report.FirstBreak,
                retiredThrough = report.RetiredThrough,
                anchorsRetired = report.AnchorsRetired,
                issues = report.Issues.Select(issue => new
                {
                    kind = issue.Kind.ToString(),
                    sequence = issue.Sequence,
                    entryId = issue.EntryId,
                }),
            },
            Json
        );
}
