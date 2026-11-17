using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;

namespace Fabricators.Infrastructure.Persistence;

/// <summary>Trusted model identity; revision changes whenever its mapping changes.</summary>
public sealed record ModuleModelContribution(
    string Id,
    string Revision,
    IModuleModel Model
);

/// <summary>Expose the same immutable model set used by OnModelCreating.</summary>
public interface IModuleModelContext
{
    ModuleModelSet ModuleModels { get; }
}

/// <summary>An ordered model snapshot and its deterministic, process-independent key.</summary>
public sealed class ModuleModelSet
{
    public IReadOnlyList<ModuleModelContribution> Contributions { get; }
    public string Fingerprint { get; }

    public ModuleModelSet(
        IEnumerable<ModuleModelContribution> contributions,
        string modelVariant = ""
    )
    {
        ArgumentNullException.ThrowIfNull(contributions);
        ArgumentNullException.ThrowIfNull(modelVariant);
        if (modelVariant.Length > 1024 || modelVariant.Any(char.IsControl))
        {
            throw new ArgumentException(
                "Invalid model variant.",
                nameof(modelVariant)
            );
        }
        ModuleModelContribution[] snapshot = [.. contributions];
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (ModuleModelContribution contribution in snapshot)
        {
            ArgumentNullException.ThrowIfNull(contribution);
            ArgumentNullException.ThrowIfNull(contribution.Model);
            RequireIdentity(contribution.Id);
            RequireIdentity(contribution.Revision);
            if (!ids.Add(contribution.Id))
            {
                throw new ArgumentException(
                    "Duplicate model contribution.",
                    nameof(contributions)
                );
            }
        }
        Contributions = Array.AsReadOnly(snapshot);
        string canonical = JsonSerializer.Serialize(
            new
            {
                variant = modelVariant,
                modules = snapshot.Select(value => new
                {
                    value.Id,
                    value.Revision,
                    type = value.Model.GetType().AssemblyQualifiedName,
                }),
            }
        );
        Fingerprint = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(canonical))
        );
    }

    public void ApplyTo(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyModuleModels(
            Contributions.Select(value => value.Model)
        );

    private static void RequireIdentity(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        if (value.Length > 256 || value.Any(char.IsControl))
        {
            throw new ArgumentException("Invalid model contribution identity.");
        }
    }
}
