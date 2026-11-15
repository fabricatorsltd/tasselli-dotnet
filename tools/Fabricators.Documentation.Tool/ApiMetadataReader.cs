using System.Xml.Linq;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Fabricators.Documentation.Tool;

internal static class ApiMetadataReader
{
    private static readonly SymbolDisplayFormat SignatureFormat = new(
        typeQualificationStyle: SymbolDisplayTypeQualificationStyle.NameAndContainingTypesAndNamespaces,
        genericsOptions: SymbolDisplayGenericsOptions.IncludeTypeParameters
            | SymbolDisplayGenericsOptions.IncludeTypeConstraints,
        memberOptions: SymbolDisplayMemberOptions.IncludeAccessibility
            | SymbolDisplayMemberOptions.IncludeModifiers
            | SymbolDisplayMemberOptions.IncludeType
            | SymbolDisplayMemberOptions.IncludeParameters
            | SymbolDisplayMemberOptions.IncludeContainingType
            | SymbolDisplayMemberOptions.IncludeExplicitInterface,
        kindOptions: SymbolDisplayKindOptions.IncludeTypeKeyword
            | SymbolDisplayKindOptions.IncludeMemberKeyword,
        parameterOptions: SymbolDisplayParameterOptions.IncludeType
            | SymbolDisplayParameterOptions.IncludeName
            | SymbolDisplayParameterOptions.IncludeDefaultValue
            | SymbolDisplayParameterOptions.IncludeParamsRefOut,
        propertyStyle: SymbolDisplayPropertyStyle.ShowReadWriteDescriptor,
        miscellaneousOptions: SymbolDisplayMiscellaneousOptions.UseSpecialTypes
            | SymbolDisplayMiscellaneousOptions.EscapeKeywordIdentifiers
            | SymbolDisplayMiscellaneousOptions.IncludeNullableReferenceTypeModifier
    );

    public static ApiReference[] Read(
        string root,
        DocumentationManifest manifest,
        string configuration
    )
    {
        Dictionary<string, string> paths = manifest.Packages.ToDictionary(
            package => package.Id,
            package => AssemblyPath(root, package, configuration),
            StringComparer.Ordinal
        );
        IEnumerable<string> framework = (
            (string?)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES") ?? ""
        ).Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries);
        PortableExecutableReference[] references =
        [
            .. paths
                .Values.Concat(framework)
                .DistinctBy(
                    path => Path.GetFileName(path),
                    StringComparer.OrdinalIgnoreCase
                )
                .Select(path => MetadataReference.CreateFromFile(path)),
        ];
        var compilation = CSharpCompilation.Create(
            "Documentation.Metadata",
            references: references
        );
        var result = new List<ApiReference>();
        foreach (DocumentationPackage package in manifest.Packages)
        {
            string path = paths[package.Id];
            PortableExecutableReference reference = references.Single(value =>
                value.FilePath == path
            );
            var assembly = (IAssemblySymbol)
                compilation.GetAssemblyOrModuleSymbol(reference)!;
            string? version =
                assembly
                    .GetAttributes()
                    .SingleOrDefault(attribute =>
                        attribute.AttributeClass?.Name
                        == "AssemblyInformationalVersionAttribute"
                    )
                    ?.ConstructorArguments[0]
                    .Value as string;
            if (version?.Split('+')[0] != manifest.Version)
            {
                throw new InvalidDataException(
                    "Documentation version must match compiled package: "
                        + package.Id
                );
            }
            Dictionary<string, XElement> comments = ReadComments(
                Path.ChangeExtension(path, ".xml")
            );
            foreach (
                KeyValuePair<string, XElement> comment in ReadSourceComments(
                    root,
                    package,
                    references.Where(value => value.FilePath != path)
                )
            )
            {
                comments.TryAdd(comment.Key, comment.Value);
            }
            ApiSymbol[] symbols =
            [
                .. PublicSymbols(assembly.GlobalNamespace)
                    .Select(symbol => Describe(symbol, comments))
                    .OrderBy(symbol => symbol.Id, StringComparer.Ordinal),
            ];
            result.Add(
                new(
                    package.Id,
                    symbols,
                    Convert.ToHexStringLower(
                        System.Security.Cryptography.SHA256.HashData(
                            File.ReadAllBytes(path)
                        )
                    )
                )
            );
        }
        return [.. result];
    }

    private static string AssemblyPath(
        string root,
        DocumentationPackage package,
        string configuration
    )
    {
        DocumentationCompiler.ResolveSource(root, package.Project);
        string folder =
            Path.GetDirectoryName(package.Project)?.Replace('\\', '/') ?? "";
        string prefix = folder.Length == 0 ? "" : folder + "/";
        string relative =
            $"{prefix}bin/{configuration}/net10.0/{package.Id}.dll";
        return DocumentationCompiler.ResolveSource(root, relative);
    }

    private static Dictionary<string, XElement> ReadComments(string path)
    {
        if (!File.Exists(path))
        {
            return new(StringComparer.Ordinal);
        }
        var settings = new System.Xml.XmlReaderSettings
        {
            DtdProcessing = System.Xml.DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 16_777_216,
        };
        using var reader = System.Xml.XmlReader.Create(path, settings);
        return XDocument
            .Load(reader)
            .Descendants("member")
            .ToDictionary(
                element => (string)element.Attribute("name")!,
                StringComparer.Ordinal
            );
    }

    private static Dictionary<string, XElement> ReadSourceComments(
        string root,
        DocumentationPackage package,
        IEnumerable<MetadataReference> references
    )
    {
        string project = DocumentationCompiler.ResolveSource(
            root,
            package.Project
        );
        string folder = Path.GetDirectoryName(project)!;
        var parse = new CSharpParseOptions(
            documentationMode: DocumentationMode.Diagnose
        );
        var enumeration = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            AttributesToSkip = FileAttributes.ReparsePoint,
        };
        SyntaxTree[] trees =
        [
            .. Directory
                .EnumerateFiles(folder, "*.cs", enumeration)
                .Where(path =>
                    !Path.GetRelativePath(folder, path)
                        .Split(Path.DirectorySeparatorChar)
                        .Any(part => part is "obj" or "bin")
                )
                .Order(StringComparer.Ordinal)
                .Select(path =>
                    CSharpSyntaxTree.ParseText(
                        DocumentationCompiler.ReadSource(
                            root,
                            Path.GetRelativePath(root, path)
                                .Replace(Path.DirectorySeparatorChar, '/')
                        ),
                        parse,
                        Path.GetRelativePath(root, path)
                    )
                ),
        ];
        SyntaxTree usings = CSharpSyntaxTree.ParseText(
            """
            global using System;
            global using System.Collections.Generic;
            global using System.IO;
            global using System.Linq;
            global using System.Net.Http;
            global using System.Threading;
            global using System.Threading.Tasks;
            """,
            parse
        );
        var compilation = CSharpCompilation.Create(
            package.Id + ".Documentation",
            [.. trees, usings],
            references
        );
        var result = new Dictionary<string, XElement>(StringComparer.Ordinal);
        foreach (SyntaxTree tree in trees)
        {
            SemanticModel model = compilation.GetSemanticModel(tree);
            foreach (
                MemberDeclarationSyntax declaration in tree.GetRoot()
                    .DescendantNodes()
                    .OfType<MemberDeclarationSyntax>()
            )
            {
                ISymbol? symbol = model.GetDeclaredSymbol(declaration);
                string? id = symbol?.GetDocumentationCommentId();
                string? xml = symbol?.GetDocumentationCommentXml(
                    expandIncludes: false
                );
                if (id is not null && !string.IsNullOrWhiteSpace(xml))
                {
                    // Source comments are matched to compiled symbol IDs only;
                    // unresolved or undocumented API stays explicitly uncovered.
                    result.TryAdd(id, XElement.Parse(xml));
                }
            }
        }
        return result;
    }

    private static IEnumerable<ISymbol> PublicSymbols(INamespaceSymbol scope)
    {
        foreach (INamespaceSymbol child in scope.GetNamespaceMembers())
        {
            foreach (ISymbol symbol in PublicSymbols(child))
            {
                yield return symbol;
            }
        }
        foreach (INamedTypeSymbol type in scope.GetTypeMembers())
        {
            foreach (ISymbol symbol in PublicType(type))
            {
                yield return symbol;
            }
        }
    }

    private static IEnumerable<ISymbol> PublicType(INamedTypeSymbol type)
    {
        if (type.DeclaredAccessibility != Accessibility.Public)
        {
            yield break;
        }
        yield return type;
        foreach (ISymbol member in type.GetMembers())
        {
            if (member is INamedTypeSymbol nested)
            {
                foreach (ISymbol symbol in PublicType(nested))
                {
                    yield return symbol;
                }
            }
            else if (
                member.DeclaredAccessibility
                    is Accessibility.Public
                        or Accessibility.Protected
                        or Accessibility.ProtectedOrInternal
                && (
                    !member.IsImplicitlyDeclared
                    || member
                        is IMethodSymbol { MethodKind: MethodKind.Constructor }
                )
                && member.GetDocumentationCommentId() is not null
                && member
                    is not IMethodSymbol
                    {
                        MethodKind: MethodKind.PropertyGet
                            or MethodKind.PropertySet
                            or MethodKind.EventAdd
                            or MethodKind.EventRemove
                    }
            )
            {
                yield return member;
            }
        }
    }

    private static ApiSymbol Describe(
        ISymbol symbol,
        Dictionary<string, XElement> comments
    )
    {
        string id = symbol.GetDocumentationCommentId()!;
        comments.TryGetValue(id, out XElement? comment);
        ApiParameter[] parameters = symbol is IMethodSymbol method
            ?
            [
                .. method.Parameters.Select(parameter => new ApiParameter(
                    parameter.Name,
                    parameter.Type.ToDisplayString(),
                    CommentText(
                        comment
                            ?.Elements("param")
                            .SingleOrDefault(element =>
                                (string?)element.Attribute("name")
                                == parameter.Name
                            )
                    )
                )),
            ]
            : [];
        return new(
            id,
            symbol.Kind.ToString(),
            symbol.Name,
            symbol.ToDisplayString(SignatureFormat),
            CommentText(comment?.Element("summary")),
            parameters,
            CommentText(comment?.Element("returns"))
        );
    }

    private static string CommentText(XElement? element, int depth = 0)
    {
        if (element is null)
        {
            return "";
        }
        if (depth > 32)
        {
            throw new InvalidDataException(
                "API comment nesting exceeds its limit."
            );
        }
        if (
            element.Name.LocalName
            is "see"
                or "seealso"
                or "paramref"
                or "typeparamref"
        )
        {
            string reference =
                (string?)element.Attribute("cref")
                ?? (string?)element.Attribute("name")
                ?? (string?)element.Attribute("langword")
                ?? "";
            return reference.Length > 1 && reference[1] == ':'
                ? reference[2..]
                : reference;
        }
        string text = string.Concat(
            element
                .Nodes()
                .Select(node =>
                    node switch
                    {
                        XText value => value.Value,
                        XElement child => CommentText(child, depth + 1),
                        _ => "",
                    }
                )
        );
        return string.Join(
            ' ',
            text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)
        );
    }
}
