using System.Reflection;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Emit;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design.Internal;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Scaffolding;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class AuditCompiledModelTests
{
    // The model dotnet ef dbcontext optimize writes, compiled and used.
    [Fact]
    public async Task EverySaveWithACompiledModelThrowsAndWritesNothing()
    {
        await using var connection = new SqliteConnection(
            "Data Source=:memory:"
        );
        await connection.OpenAsync();
        DbContextOptions<CompiledModelContext> plain =
            new DbContextOptionsBuilder<CompiledModelContext>()
                .UseSqlite(connection)
                .Options;
        await using var source = new CompiledModelContext(plain);
        await source.Database.EnsureCreatedAsync();
        await using ServiceProvider services = new ServiceCollection()
            .AddLogging()
            .AddTasselliAuditTrail<CompiledModelContext>()
            .BuildServiceProvider();
        await using var context = new CompiledModelContext(
            new DbContextOptionsBuilder<CompiledModelContext>(plain)
                .UseModel(CompiledModel(source))
                .UseTasselliAuditTrail(services)
                .Options
        );

        // Nothing to save, then an audited record.
        await RefusedAsync(context);
        context.Add(new CompiledModelRecord());
        await RefusedAsync(context);

        Assert.Equal(0, await source.Set<CompiledModelRecord>().CountAsync());
        Assert.Equal(0, await source.Set<AuditEntryRecord>().CountAsync());
    }

    private static async Task RefusedAsync(CompiledModelContext context)
    {
        InvalidOperationException[] errors =
        [
            Assert.Throws<InvalidOperationException>(() =>
                context.SaveChanges()
            ),
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                context.SaveChangesAsync()
            ),
        ];
        Assert.All(errors, error =>
            Assert.Contains(
                "a compiled model cannot hold them",
                error.Message,
                StringComparison.Ordinal
            )
        );
    }

    private static IModel CompiledModel(CompiledModelContext context)
    {
        Assembly tests = typeof(CompiledModelContext).Assembly;
#pragma warning disable EF1001 // The design services have no public entry.
        IServiceProvider design = new DesignTimeServicesBuilder(
            tests,
            tests,
            new OperationReporter(null),
            []
        ).Build(context);
#pragma warning restore EF1001
        using IServiceScope scope = design.CreateScope();
        var options = new CompiledModelCodeGenerationOptions
        {
            ContextType = typeof(CompiledModelContext),
            ModelNamespace = "Generated",
            Language = "C#",
        };
        IReadOnlyCollection<ScaffoldedFile> files = scope
            .ServiceProvider.GetRequiredService<ICompiledModelCodeGeneratorSelector>()
            .Select(options)
            .GenerateModel(
                context.GetService<IDesignTimeModel>().Model,
                options
            );
        string platform = (string)
            AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!;
        using var output = new MemoryStream();
        EmitResult result = CSharpCompilation
            .Create(
                "Generated",
                files.Select(file => CSharpSyntaxTree.ParseText(file.Code)),
                platform
                    .Split(Path.PathSeparator)
                    .Select(path => MetadataReference.CreateFromFile(path)),
                new(OutputKind.DynamicallyLinkedLibrary)
            )
            .Emit(output);
        Assert.True(result.Success, string.Join('\n', result.Diagnostics));
        return (IModel)
            Assembly
                .Load(output.ToArray())
                .GetType("Generated.CompiledModelContextModel")!
                .GetProperty("Instance")!
                .GetValue(null)!;
    }
}

// Public, because the generated code names both types.
[AuditedRecord]
public sealed class CompiledModelRecord
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid Version { get; set; } = Guid.NewGuid();
}

public sealed class CompiledModelContext(
    DbContextOptions<CompiledModelContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyTasselliAuditTables();
        modelBuilder.Entity<CompiledModelRecord>(record =>
        {
            record.ToTable("compiled_model_records");
            record.Property(row => row.Version).IsConcurrencyToken();
            record.IsAuditedRecord(options => options.EntityType("record"));
        });
    }
}
