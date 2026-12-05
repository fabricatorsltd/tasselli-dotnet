using System.Collections.Immutable;
using System.Reflection;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;
using Tasselli.Auditing.Analyzers;

namespace Tasselli.Integrations.Tests;

// TAS0101 over a hand-rolled compilation against the real EF Core and Tasselli
// assemblies, so the match is on the genuine ExecuteUpdate and ExecuteDelete
// symbols and the genuine marker attribute.
public sealed class AuditedBulkWriteAnalyzerTests
{
    private const string Prelude = """
        using System;
        using System.Linq;
        using System.Threading.Tasks;
        using Microsoft.EntityFrameworkCore;
        using Tasselli.Application.Auditing;

        [AuditedRecord]
        public class Doc { public Guid Id { get; set; } public string Name { get; set; } = ""; }
        public class Invoice : Doc { public int Amount { get; set; } }
        public class Plain { public Guid Id { get; set; } public string Name { get; set; } = ""; }

        public class Db : DbContext
        {
            public DbSet<Doc> Docs => Set<Doc>();
            public DbSet<Invoice> Invoices => Set<Invoice>();
            public DbSet<Plain> Plains => Set<Plain>();
        }

        namespace Other
        {
            public static class Extensions
            {
                public static int ExecuteDelete<T>(this IQueryable<T> source) => 0;
            }
        }
        """;

    private static readonly Lazy<ImmutableArray<MetadataReference>> References =
        new(() =>
            [
                .. ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!)
                    .Split(Path.PathSeparator)
                    .Select(path => MetadataReference.CreateFromFile(path)),
            ]
        );

    [Theory]
    [InlineData("static int M(Db db) => db.Docs.ExecuteDelete();")]
    [InlineData("static Task<int> M(Db db) => db.Docs.ExecuteDeleteAsync();")]
    [InlineData(
        "static int M(Db db) => db.Docs.Where(d => d.Name == \"a\").ExecuteDelete();"
    )]
    [InlineData(
        "static int M(Db db) => db.Docs.ExecuteUpdate(s => s.SetProperty(d => d.Name, \"b\"));"
    )]
    [InlineData(
        "static Task<int> M(Db db) => db.Docs.Where(d => d.Name == \"a\").ExecuteUpdateAsync(s => s.SetProperty(d => d.Name, \"b\"));"
    )]
    [InlineData("static int M(IQueryable<Doc> docs) => docs.ExecuteDelete();")]
    [InlineData("static int M(Db db) => db.Invoices.ExecuteDelete();")]
    public async Task ABulkWriteOnAnAuditedRecordIsReported(string member)
    {
        ImmutableArray<Diagnostic> found = await AnalyzeAsync(member);

        Diagnostic diagnostic = Assert.Single(found);
        Assert.Equal("TAS0101", diagnostic.Id);
        Assert.Equal(DiagnosticSeverity.Warning, diagnostic.Severity);
        Assert.Equal("Tasselli.Auditing", diagnostic.Descriptor.Category);
        Assert.Contains(
            "bypasses the change tracker",
            diagnostic.GetMessage(
                System.Globalization.CultureInfo.InvariantCulture
            )
        );
    }

    [Theory]
    [InlineData("static int M(Db db) => db.Plains.ExecuteDelete();")]
    [InlineData(
        "static int M(Db db) => db.Plains.ExecuteUpdate(s => s.SetProperty(p => p.Name, \"b\"));"
    )]
    [InlineData(
        "static async Task M(Db db) { db.Docs.Add(new Doc()); await db.SaveChangesAsync(); }"
    )]
    [InlineData(
        "static async Task M(Db db) { db.Docs.Remove(await db.Docs.FirstAsync()); await db.SaveChangesAsync(); }"
    )]
    [InlineData(
        "static int M(Db db) => Other.Extensions.ExecuteDelete(db.Docs);"
    )]
    [InlineData("static int M(Db db) => db.Docs.ExecuteDeleteSimilar();")]
    [InlineData(
        "static int M(Db db) => db.Database.ExecuteSqlRaw(\"DELETE FROM docs\");"
    )]
    public async Task OtherWritesAreNotReported(string member)
    {
        ImmutableArray<Diagnostic> found = await AnalyzeAsync(
            member,
            extra: "public static class Similar { public static int ExecuteDeleteSimilar<T>(this IQueryable<T> s) => 0; }"
        );

        Assert.Empty(found);
    }

    [Fact]
    public async Task TheSeverityFollowsTheConfiguredOverride()
    {
        ImmutableArray<Diagnostic> found = await AnalyzeAsync(
            "static int M(Db db) => db.Docs.ExecuteDelete();",
            severity: ReportDiagnostic.Error
        );

        Assert.Equal(DiagnosticSeverity.Error, Assert.Single(found).Severity);
    }

    [Fact]
    public async Task ACompilationWithoutTheMarkerIsLeftAlone()
    {
        const string source = """
            using System.Linq;
            using Microsoft.EntityFrameworkCore;
            public class Doc { public int Id { get; set; } }
            public class Db : DbContext { public DbSet<Doc> Docs => Set<Doc>(); }
            public static class C { public static int M(Db db) => db.Docs.ExecuteDelete(); }
            """;
        var compilation = CSharpCompilation.Create(
            "NoMarker",
            [CSharpSyntaxTree.ParseText(source)],
            References.Value.Where(reference =>
                !reference.Display!.Contains(
                    "Tasselli.Application.dll",
                    StringComparison.Ordinal
                )
            ),
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary)
        );

        Assert.Empty(await RunAsync(compilation));
    }

    [Fact]
    public void TheAnalyzerAssemblyDoesNotReferenceTasselliAssemblies()
    {
        AssemblyName[] referenced =
            typeof(AuditedBulkWriteAnalyzer).Assembly.GetReferencedAssemblies();

        Assert.DoesNotContain(referenced, name =>
            name.Name!.StartsWith("Tasselli.", StringComparison.Ordinal)
        );
    }

    private static async Task<ImmutableArray<Diagnostic>> AnalyzeAsync(
        string member,
        string extra = "",
        ReportDiagnostic? severity = null
    )
    {
        string source =
            Prelude
            + "\n"
            + extra
            + "\npublic static class C\n{\n    public "
            + member
            + "\n}\n";
        var options = new CSharpCompilationOptions(
            OutputKind.DynamicallyLinkedLibrary,
            nullableContextOptions: NullableContextOptions.Enable
        );
        if (severity is { } value)
        {
            options = options.WithSpecificDiagnosticOptions(
                new Dictionary<string, ReportDiagnostic> { ["TAS0101"] = value }
            );
        }
        var compilation = CSharpCompilation.Create(
            "Probe",
            [
                CSharpSyntaxTree.ParseText(
                    source,
                    new CSharpParseOptions(LanguageVersion.Latest)
                ),
            ],
            References.Value,
            options
        );
        // A source that does not compile would pass the negative cases for free.
        Assert.Empty(
            compilation
                .GetDiagnostics()
                .Where(item => item.Severity == DiagnosticSeverity.Error)
        );
        return await RunAsync(compilation);
    }

    private static async Task<ImmutableArray<Diagnostic>> RunAsync(
        CSharpCompilation compilation
    ) =>
        await compilation
            .WithAnalyzers([new AuditedBulkWriteAnalyzer()])
            .GetAnalyzerDiagnosticsAsync();
}
