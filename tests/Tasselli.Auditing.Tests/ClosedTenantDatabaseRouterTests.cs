using System.Reflection;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

public sealed class ClosedTenantDatabaseRouterTests
{
    // Every public member of the interface.
    private const string Router = """
        using System;
        using System.Collections.Generic;
        using System.Threading;
        using System.Threading.Tasks;
        using Microsoft.EntityFrameworkCore;
        using Tasselli.Tenancy;
        public sealed class HostRouter : ITenantDatabaseRouter
        {
            public TenantDatabase AccountDatabase => new(0);
            public ValueTask<TenantDatabase?> ForScopeAsync(string scope, CancellationToken cancellationToken) => throw new NotSupportedException();
            public ValueTask<TenantDatabase?> ForIndexAsync(short index, CancellationToken cancellationToken) => throw new NotSupportedException();
            public IAsyncEnumerable<TenantDatabase> AllAsync(CancellationToken cancellationToken) => throw new NotSupportedException();
            public ValueTask<short?> IndexOfAsync(DbContext context, CancellationToken cancellationToken) => throw new NotSupportedException();
            public ValueTask<DbContext> OpenAsync(TenantDatabase database, TenantDatabaseAccess access, CancellationToken cancellationToken) => throw new NotSupportedException();
        }
        """;

    [Fact]
    public void AHostCannotImplementTheRouter()
    {
        string[] missing =
        [
            .. typeof(ITenantDatabaseRouter)
                .GetMethods(BindingFlags.Instance | BindingFlags.NonPublic)
                // One with a body of its own needs none in a host.
                .Where(method => method.IsAbstract)
                .Select(method =>
                    method.Name.Replace("get_", "", StringComparison.Ordinal)
                )
                .Order(StringComparer.Ordinal),
        ];
        Assert.Equal(
            [
                "AcceptsDispatch",
                "FaultOf",
                "HasPrincipal",
                "ListState",
                "RunAsync",
                "SnapshotAsync",
            ],
            missing
        );

        Diagnostic[] errors =
        [
            .. CSharpCompilation
                .Create(
                    "Host",
                    [CSharpSyntaxTree.ParseText(Router)],
                    ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!)
                        .Split(Path.PathSeparator)
                        .Select(path => MetadataReference.CreateFromFile(path)),
                    new CSharpCompilationOptions(
                        OutputKind.DynamicallyLinkedLibrary,
                        nullableContextOptions: NullableContextOptions.Enable
                    )
                )
                .GetDiagnostics()
                .Where(item => item.Severity == DiagnosticSeverity.Error),
        ];

        // CS0535: the class does not implement an interface member. One error
        // for each internal member and nothing else, so the source is a full
        // implementation of the public ones.
        Assert.Equal(missing.Length, errors.Length);
        Assert.All(errors, error => Assert.Equal("CS0535", error.Id));
        Assert.All(missing, name =>
            Assert.Single(errors, error =>
                error
                    .GetMessage(
                        System.Globalization.CultureInfo.InvariantCulture
                    )
                    .Contains(
                        "ITenantDatabaseRouter." + name,
                        StringComparison.Ordinal
                    )
            )
        );
    }
}
