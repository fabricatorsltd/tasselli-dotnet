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
    private const string SessionVersion = "SessionVersion";
    private const string TokenDelete = "TokenDelete";

    private static readonly string[] SourceFolders =
    [
        "src/Tasselli.Authentication",
        "src/Tasselli.Authentication.EntityFrameworkCore",
    ];

    private static readonly string[] Accounts =
    [
        "AuthenticationAccount",
        "AuthenticationAccountRecord",
    ];

    private static readonly string[] Sessions = ["InteractiveSessionRecord"];

    private static readonly string[] Tokens = ["InteractiveSessionTokenRecord"];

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
            // Moves the expiry of a used token to the end of its session.
            ["EfInteractiveSessionStore.cs:RefreshSessionAsync:TokenExpiry"] = (
                1,
                "None: a used token kept for replays"
            ),
            // Revoke all and invalidation also move the account's session
            // version.
            ["EfInteractiveSessionStore.cs:InvalidateAsync:SessionVersion"] = (
                1,
                "Subject invalidation"
            ),
            [
                "EfInteractiveSessionStore.cs:RevokeSessionsAsync:SessionVersion"
            ] = (1, "Revoke one or all"),
            // The factor commit writes the versions the service built; only
            // the security version ever moves there (TryCommitAsync).
            [
                "EfStrongAuthenticationStore.cs:TryCommitCoreAsync:SecurityVersionWrite"
            ] = (1, "Factor write"),
            [
                "EfStrongAuthenticationStore.cs:TryCommitCoreAsync:SessionVersionWrite"
            ] = (1, "Factor write"),
            ["EfSubjectErasure.cs:EraseIdentityRowsAsync:TokenDelete"] = (
                1,
                "Subject erasure"
            ),
            ["EfInteractiveSessionStore.cs:PruneSessionsAsync:TokenDelete"] = (
                2,
                "None: expired tokens, used ones of ended sessions"
            ),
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
            // Runs from a command after a restore, with every process of the
            // host stopped: nobody listens to the end of a session.
            ["SessionRecovery.cs:RunAsync:RevokedUtcTicks"] = (
                1,
                "None: no process runs during a recovery"
            ),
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
        // ExpiresUtcTicks writes of other entities are not token expiries. The
        // refresh only prolongs a used token.
        Assert.DoesNotContain(found.Keys, key =>
            key.EndsWith(":" + TokenExpiry, StringComparison.Ordinal)
            && !key.Contains(
                "RaiseSessionAssuranceAsync",
                StringComparison.Ordinal
            )
            && !key.Contains("RefreshSessionAsync", StringComparison.Ordinal)
        );
        Assert.Contains(found.Keys, key =>
            key.EndsWith(":" + SessionDelete, StringComparison.Ordinal)
        );
        // The other kinds, on sites known to exist.
        Assert.Contains(
            "EfInteractiveSessionStore.cs:InvalidateAsync:SessionVersion",
            found.Keys
        );
        Assert.Contains(
            "EfStrongAuthenticationStore.cs:TryCommitCoreAsync:SecurityVersionWrite",
            found.Keys
        );
        Assert.Contains(
            "EfSubjectErasure.cs:EraseIdentityRowsAsync:TokenDelete",
            found.Keys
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
            .. SourceFolders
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
            } add:
                return Version(add.Left, model) ?? Version(add.Right, model);
            case PostfixUnaryExpressionSyntax increment:
                return Version(increment.Operand, model);
            case PrefixUnaryExpressionSyntax increment:
                return Version(increment.Operand, model);
            case AssignmentExpressionSyntax assignment
                when assignment.Parent is not InitializerExpressionSyntax:
                if (
                    assignment.IsKind(SyntaxKind.AddAssignmentExpression)
                    && Version(assignment.Left, model) is { } version
                )
                {
                    return version;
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

    // A read of an account's security or session version; either one moved
    // ends every session of the account.
    private static string? Version(
        SyntaxNode expression,
        SemanticModel model
    ) =>
        Reads(expression, model, "SecurityVersion", Accounts) ? SecurityVersion
        : Reads(expression, model, "SessionVersion", Accounts) ? SessionVersion
        : null;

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
                // Any bulk write of an account version, not only an
                // increment.
                if (Version(selector.Body, model) is { } version)
                {
                    return version + "Write";
                }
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
            case "ExecuteDelete"
            or "ExecuteDeleteAsync"
                when Entity(method) == "InteractiveSessionTokenRecord":
                return TokenDelete;
            case "Remove"
            or "RemoveRange"
                when method.Parameters.FirstOrDefault()?.Type
                    is INamedTypeSymbol
                    {
                        Name: "InteractiveSessionTokenRecord"
                    }
                    || method
                        .ContainingType.TypeArguments.FirstOrDefault()
                        ?.Name == "InteractiveSessionTokenRecord":
                return TokenDelete;
            default:
                return null;
        }
    }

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
