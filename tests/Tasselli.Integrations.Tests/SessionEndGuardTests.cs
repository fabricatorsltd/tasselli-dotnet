using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Tasselli.Integrations.Tests;

// Every write that ends a session must reach a SessionEnd funnel. The scan
// binds the authentication sources against the real EF Core and Tasselli
// assemblies, so a lambda such as value => value.ExpiresUtcTicks is matched
// on the entity it reads, and lists each security version increment, each
// revocation write, each session row delete and each token expiry write of
// an existing row. A site missing from the map below fails the build: add
// its funnel (RT 4.2), then its row here.
public sealed class SessionEndGuardTests
{
    private const string SecurityVersion = "SecurityVersion";
    private const string Revocation = "RevokedUtcTicks";
    private const string SessionDelete = "SessionDelete";
    private const string TokenExpiry = "TokenExpiry";

    // File, member and kind of a site, its count, and the funnel row of RT
    // 4.2 that publishes its SessionEnd.
    private static readonly Dictionary<string, (int Count, string Row)> Map =
        new(StringComparer.Ordinal)
        {
            // Service-side increments: TryCommitAsync compares the committed
            // security version with the one it replaced.
            [
                "StrongAuthenticationService.cs:ChangedCredentials:SecurityVersion"
            ] = (1, "Factor write"),
            ["StrongAuthenticationService.cs:Bumped:SecurityVersion"] = (
                1,
                "Factor write"
            ),
            ["EfFactorOperations.cs:ResetFactorsAsync:SecurityVersion"] = (
                1,
                "Admin factor reset"
            ),
            ["EfPasswordOperations.cs:WritePasswordAsync:SecurityVersion"] = (
                1,
                "Password write"
            ),
            ["EfPasswordOperations.cs:WritePasswordAsync:RevokedUtcTicks"] = (
                1,
                "Password write"
            ),
            [
                "EfStrongAuthenticationStore.cs:TryCommitCoreAsync:RevokedUtcTicks"
            ] = (1, "Factor write"),
            [
                "EfInteractiveSessionStore.cs:RefreshSessionAsync:RevokedUtcTicks"
            ] = (1, "Refresh-token replay"),
            [
                "EfInteractiveSessionStore.cs:StartImpersonationAsync:RevokedUtcTicks"
            ] = (1, "Impersonation start"),
            // The cascade shared by revoke, invalidation, password and factor
            // writes; each caller publishes the ended sessions by id.
            [
                "EfInteractiveSessionStore.cs:EndImpersonationsAsync:RevokedUtcTicks"
            ] = (1, "Impersonations ended in a cascade"),
            ["EfInteractiveSessionStore.cs:InvalidateAsync:RevokedUtcTicks"] = (
                1,
                "Subject invalidation"
            ),
            // Logout, revoke one or all, revoke the others and every
            // impersonation end of the service go through RevokeSessionsAsync.
            [
                "EfInteractiveSessionStore.cs:RevokeSessionsAsync:RevokedUtcTicks"
            ] = (
                1,
                "Logout; Revoke one or all; Revoke the others; Impersonation ended by the service"
            ),
            [
                "EfInteractiveSessionStore.cs:RaiseSessionAssuranceAsync:TokenExpiry"
            ] = (1, "Session elevation at factor enrollment"),
            // LegacySubjectEraser runs the same delete for an old key; no
            // live session carries such a key (SubjectKey only hashes the
            // canonical user id text), so that eraser publishes nothing.
            ["EfSubjectErasure.cs:EraseIdentityRowsAsync:SessionDelete"] = (
                1,
                "Subject erasure"
            ),
            // Rows past their absolute or idle expiry only: an access token
            // never outlives the refresh window it was issued in.
            [
                "EfInteractiveSessionStore.cs:PruneSessionsAsync:SessionDelete"
            ] = (1, "None: expired sessions"),
        };

    [Fact]
    public void EveryWriteThatEndsASessionHasAFunnel()
    {
        Dictionary<string, int> found = Scan();

        Assert.Empty(
            found
                .Where(site =>
                    !Map.TryGetValue(
                        site.Key,
                        out (int Count, string Row) mapped
                    )
                    || mapped.Count != site.Value
                )
                .Select(site => $"{site.Key} x{site.Value}")
        );
        Assert.Empty(Map.Keys.Except(found.Keys));
    }

    [Fact]
    public void TheScanFindsTheRaiseTokenExpiryAndSkipsTokenCreation()
    {
        Dictionary<string, int> found = Scan();

        // Positive control: T2's write of ExpiresUtcTicks = 0 on the
        // existing rows of a raised session.
        Assert.Equal(
            1,
            found.GetValueOrDefault(
                "EfInteractiveSessionStore.cs:RaiseSessionAssuranceAsync:TokenExpiry"
            )
        );
        // The initializers of new token rows are not session ends, and the
        // ExpiresUtcTicks writes of other entities are not token expiries.
        Assert.DoesNotContain(found.Keys, key =>
            key.EndsWith(":" + TokenExpiry, StringComparison.Ordinal)
            && !key.Contains(
                "RaiseSessionAssuranceAsync",
                StringComparison.Ordinal
            )
        );
        Assert.Contains(found.Keys, key =>
            key.EndsWith(":" + SessionDelete, StringComparison.Ordinal)
        );
        Assert.Contains(found.Keys, key =>
            key.EndsWith(":" + SecurityVersion, StringComparison.Ordinal)
        );
    }

    private static Dictionary<string, int> Scan()
    {
        string root = Root();
        SyntaxTree[] trees =
        [
            CSharpSyntaxTree.ParseText(
                """
                global using System;
                global using System.Collections.Generic;
                global using System.IO;
                global using System.Linq;
                global using System.Net.Http;
                global using System.Threading;
                global using System.Threading.Tasks;
                """
            ),
            .. sourceArray
                .SelectMany(folder =>
                    Directory.EnumerateFiles(
                        Path.Combine(root, folder),
                        "*.cs",
                        SearchOption.AllDirectories
                    )
                )
                .Where(path =>
                    !path.Contains(
                        Path.DirectorySeparatorChar
                            + "obj"
                            + Path.DirectorySeparatorChar,
                        StringComparison.Ordinal
                    )
                    && !path.Contains(
                        Path.DirectorySeparatorChar
                            + "bin"
                            + Path.DirectorySeparatorChar,
                        StringComparison.Ordinal
                    )
                )
                .Select(path =>
                    CSharpSyntaxTree.ParseText(
                        File.ReadAllText(path),
                        path: path
                    )
                ),
        ];
        // Named as the authentication assembly so the application package's
        // InternalsVisibleTo applies; the built copies are left out.
        var compilation = CSharpCompilation.Create(
            "Tasselli.Authentication",
            trees,
            References.Value,
            new CSharpCompilationOptions(
                OutputKind.DynamicallyLinkedLibrary,
                nullableContextOptions: NullableContextOptions.Enable
            )
        );
        var found = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (SyntaxTree tree in trees.Skip(1))
        {
            SemanticModel model = compilation.GetSemanticModel(tree);
            foreach (SyntaxNode node in tree.GetRoot().DescendantNodes())
            {
                if (Kind(node, model) is { } kind)
                {
                    string key =
                        Path.GetFileName(tree.FilePath)
                        + ":"
                        + Member(node)
                        + ":"
                        + kind;
                    found[key] = found.GetValueOrDefault(key) + 1;
                }
            }
        }
        return found;
    }

    private static string? Kind(SyntaxNode node, SemanticModel model)
    {
        switch (node)
        {
            case BinaryExpressionSyntax
            {
                RawKind: (int)SyntaxKind.AddExpression,
            } add
                when Reads(add.Left, model, "SecurityVersion", Accounts)
                    || Reads(add.Right, model, "SecurityVersion", Accounts):
                return SecurityVersion;
            case PostfixUnaryExpressionSyntax increment
                when Reads(
                    increment.Operand,
                    model,
                    "SecurityVersion",
                    Accounts
                ):
                return SecurityVersion;
            case PrefixUnaryExpressionSyntax increment
                when Reads(
                    increment.Operand,
                    model,
                    "SecurityVersion",
                    Accounts
                ):
                return SecurityVersion;
            case AssignmentExpressionSyntax assignment
                when assignment.Parent is not InitializerExpressionSyntax:
                if (
                    assignment.IsKind(SyntaxKind.AddAssignmentExpression)
                    && Reads(
                        assignment.Left,
                        model,
                        "SecurityVersion",
                        Accounts
                    )
                )
                {
                    return SecurityVersion;
                }
                if (Reads(assignment.Left, model, "RevokedUtcTicks", Sessions))
                {
                    return Revocation;
                }
                if (Reads(assignment.Left, model, "ExpiresUtcTicks", Tokens))
                {
                    return TokenExpiry;
                }
                return null;
            case InvocationExpressionSyntax invocation:
                return Invocation(invocation, model);
            default:
                return null;
        }
    }

    private static string? Invocation(
        InvocationExpressionSyntax invocation,
        SemanticModel model
    )
    {
        if (model.GetSymbolInfo(invocation).Symbol is not IMethodSymbol method)
        {
            return null;
        }
        switch (method.Name)
        {
            case "SetProperty"
                when invocation
                    .ArgumentList.Arguments.FirstOrDefault()
                    ?.Expression
                    is LambdaExpressionSyntax selector:
                if (Reads(selector.Body, model, "RevokedUtcTicks", Sessions))
                {
                    return Revocation;
                }
                if (Reads(selector.Body, model, "ExpiresUtcTicks", Tokens))
                {
                    return TokenExpiry;
                }
                return null;
            case "ExecuteDelete"
            or "ExecuteDeleteAsync"
                when Entity(method) == "InteractiveSessionRecord":
                return SessionDelete;
            case "Remove"
            or "RemoveRange"
                when method.Parameters.FirstOrDefault()?.Type
                    is INamedTypeSymbol { Name: "InteractiveSessionRecord" }
                    || method
                        .ContainingType.TypeArguments.FirstOrDefault()
                        ?.Name == "InteractiveSessionRecord":
                return SessionDelete;
            default:
                return null;
        }
    }

    private static readonly string[] Accounts =
    [
        "AuthenticationAccount",
        "AuthenticationAccountRecord",
    ];

    private static readonly string[] Sessions = ["InteractiveSessionRecord"];

    private static readonly string[] Tokens = ["InteractiveSessionTokenRecord"];

    private static bool Reads(
        SyntaxNode expression,
        SemanticModel model,
        string property,
        string[] types
    ) =>
        expression is MemberAccessExpressionSyntax access
        && access.Name.Identifier.Text == property
        && (
            model.GetSymbolInfo(access).Symbol
            ?? model.GetSymbolInfo(access).CandidateSymbols.FirstOrDefault()
        )
            is IPropertySymbol symbol
        && types.Contains(symbol.ContainingType.Name);

    private static string? Entity(IMethodSymbol method) =>
        method.TypeArguments.FirstOrDefault()?.Name
        ?? (method.ReceiverType as INamedTypeSymbol)
            ?.TypeArguments.FirstOrDefault()
            ?.Name;

    private static string Member(SyntaxNode node) =>
        node.Ancestors()
            .Select(ancestor =>
                ancestor switch
                {
                    MethodDeclarationSyntax method => method.Identifier.Text,
                    LocalFunctionStatementSyntax local => local.Identifier.Text,
                    ConstructorDeclarationSyntax constructor => constructor
                        .Identifier
                        .Text,
                    PropertyDeclarationSyntax property => property
                        .Identifier
                        .Text,
                    _ => null,
                }
            )
            .FirstOrDefault(name => name is not null)
        ?? "(type)";

    private static readonly Lazy<ImmutableArray<MetadataReference>> References =
        new(() =>
            [
                .. ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!)
                    .Split(Path.PathSeparator)
                    .Where(path =>
                        Path.GetFileName(path)
                            is not (
                                "Tasselli.Authentication.dll"
                                or "Tasselli.Authentication.EntityFrameworkCore.dll"
                            )
                    )
                    .Select(path => MetadataReference.CreateFromFile(path)),
            ]
        );
    private static readonly string[] sourceArray = new[]
    {
        "src/Tasselli.Authentication",
        "src/Tasselli.Authentication.EntityFrameworkCore",
    };

    private static string Root()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (
            directory is not null
            && !File.Exists(Path.Combine(directory.FullName, "Tasselli.slnx"))
        )
        {
            directory = directory.Parent;
        }
        return directory?.FullName
            ?? throw new InvalidOperationException(
                "Repository root not found."
            );
    }
}
