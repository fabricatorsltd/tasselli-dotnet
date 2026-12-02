using System.Text;
using Microsoft.EntityFrameworkCore.Metadata;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing.EntityFrameworkCore;

/// <summary>
/// The audited shape of a model as text, for a product's snapshot test: it
/// fails when a code change alters an entity type key, a field key, a capture
/// or an enum label, which would split the history readers see.
/// </summary>
public static class AuditModelSnapshot
{
    /// <summary>
    /// One block per audited entity type key, ordinal order: the key, then one
    /// line per captured field (its stored name, capture, hint, enum member
    /// labels). A field without a declared key is listed under its property
    /// path; owned collections appear as Lines[].Sku. Validates the model like
    /// the first save does and throws InvalidOperationException when it is
    /// wrong.
    /// </summary>
    public static string Describe(IModel model)
    {
        ArgumentNullException.ThrowIfNull(model);
        var audited = AuditModel.For(model, AuditDisconnectedUpdates.Refuse);
        var groups = new Dictionary<AuditedRecordSettings, List<IEntityType>>(
            ReferenceEqualityComparer.Instance
        );
        foreach (
            KeyValuePair<
                IEntityType,
                AuditedRecordSettings
            > pair in audited.Types
        )
        {
            if (!groups.TryGetValue(pair.Value, out List<IEntityType>? types))
            {
                types = [];
                groups[pair.Value] = types;
            }
            types.Add(pair.Key);
        }
        var text = new StringBuilder();
        foreach (
            KeyValuePair<
                AuditedRecordSettings,
                List<IEntityType>
            > group in groups.OrderBy(
                pair => pair.Key.EntityType,
                StringComparer.Ordinal
            )
        )
        {
            AuditedRecordSettings settings = group.Key;
            text.Append(settings.EntityType).Append('\n');
            var lines = new SortedDictionary<string, string>(
                StringComparer.Ordinal
            );
            foreach (IEntityType type in group.Value)
            {
                foreach ((string path, _) in Paths(type))
                {
                    AuditFieldDeclaration? field = settings.Declaration(path);
                    AuditFieldCapture capture = path.Contains('[')
                        ? AuditFieldCapture.Plain
                        : settings.Capture(path);
                    lines[field?.Key ?? path] = Line(capture, field?.Hint);
                }
            }
            foreach (KeyValuePair<string, string> line in lines)
            {
                text.Append("  ")
                    .Append(line.Key)
                    .Append(' ')
                    .Append(line.Value)
                    .Append('\n');
            }
        }
        return text.ToString();
    }

    /// <summary>
    /// The stored names the interceptor can produce for a type and its derived
    /// types, with their CLR type: scalar and complex properties, owned
    /// references (Address.City) and owned collections (Lines[].Sku).
    /// </summary>
    internal static List<(string Path, Type Clr)> Paths(IEntityType type)
    {
        var paths = new List<(string, Type)>();
        foreach (IEntityType member in AuditModel.Family(type))
        {
            Collect(paths, member, "", owned: false);
        }
        return paths;
    }

    private static string Line(AuditFieldCapture capture, AuditFieldHint? hint)
    {
        var line = new StringBuilder(
            capture switch
            {
                AuditFieldCapture.Protected => "protected",
                AuditFieldCapture.Excluded => "excluded",
                _ => "plain",
            }
        );
        if (hint is null)
        {
            return line.ToString();
        }
        line.Append(' ').Append(hint.Format.ToString().ToUpperInvariant());
        if (hint.ReferenceType is { } reference)
        {
            line.Append(' ').Append(reference);
        }
        if (hint.EnumType is not null)
        {
            line.Append(" [")
                .AppendJoin(
                    ", ",
                    hint.Members()
                        .Select(member => member.Member + "=" + member.Label)
                )
                .Append(']');
        }
        return line.ToString();
    }

    private static void Collect(
        List<(string, Type)> paths,
        IEntityType type,
        string prefix,
        bool owned
    )
    {
        foreach (IProperty property in type.GetProperties())
        {
            if (!(owned && property.IsPrimaryKey()))
            {
                paths.Add((prefix + property.Name, property.ClrType));
            }
        }
        foreach (IComplexProperty complex in type.GetComplexProperties())
        {
            CollectComplex(paths, complex, prefix);
        }
        foreach (IForeignKey ownership in type.GetReferencingForeignKeys())
        {
            if (
                !ownership.IsOwnership
                || ownership.PrincipalToDependent is not { } navigation
            )
            {
                continue;
            }
            string segment = navigation.Name + (ownership.IsUnique ? "" : "[]");
            Collect(
                paths,
                ownership.DeclaringEntityType,
                prefix + segment + ".",
                owned: true
            );
        }
    }

    private static void CollectComplex(
        List<(string, Type)> paths,
        IComplexProperty complex,
        string prefix
    )
    {
        string path = prefix + complex.Name + ".";
        foreach (IProperty property in complex.ComplexType.GetProperties())
        {
            paths.Add((path + property.Name, property.ClrType));
        }
        foreach (
            IComplexProperty nested in complex.ComplexType.GetComplexProperties()
        )
        {
            CollectComplex(paths, nested, path);
        }
    }
}
