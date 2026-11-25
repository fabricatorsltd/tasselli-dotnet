using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace Tasselli.Auditing.Analyzers;

/// <summary>
/// TAS0101: <c>ExecuteUpdate</c> and <c>ExecuteDelete</c> (sync and async) on a
/// set of an <c>[AuditedRecord]</c> type write without the change tracker, so
/// no audit entry is created. Raw SQL is out of scope.
/// </summary>
[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class AuditedBulkWriteAnalyzer : DiagnosticAnalyzer
{
    public const string DiagnosticId = "TAS0101";

    private const string MarkerNamespace = "Tasselli.Application.Auditing";
    private const string MarkerName = "AuditedRecordAttribute";
    private const string EfNamespace = "Microsoft.EntityFrameworkCore";

    private static readonly DiagnosticDescriptor Rule = new(
        DiagnosticId,
        "Bulk write on an audited record",
        "{0} on audited record '{1}' bypasses the change tracker, so no audit entry is written; load the entities and save them instead",
        "Tasselli.Auditing",
        DiagnosticSeverity.Warning,
        isEnabledByDefault: true,
        description: "ExecuteUpdate and ExecuteDelete run as one statement without SaveChanges. The audit trail records changes in SaveChanges, so a bulk write on a type marked [AuditedRecord] leaves no entry and the electronic record changes unrecorded.",
        helpLinkUri: "https://github.com/fabricatorsltd/tasselli-dotnet/blob/main/docs/content/audit-trail.md"
    );

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } =
        ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationStartAction(start =>
        {
            if (
                start.Compilation.GetTypeByMetadataName(
                    MarkerNamespace + "." + MarkerName
                )
                is null
            )
            {
                return;
            }
            start.RegisterOperationAction(Analyze, OperationKind.Invocation);
        });
    }

    private static void Analyze(OperationAnalysisContext context)
    {
        var invocation = (IInvocationOperation)context.Operation;
        IMethodSymbol method = invocation.TargetMethod;
        if (
            method.Name
                is not (
                    "ExecuteUpdate"
                    or "ExecuteUpdateAsync"
                    or "ExecuteDelete"
                    or "ExecuteDeleteAsync"
                )
            || !IsEntityFrameworkNamespace(method.ContainingNamespace)
            || method.TypeArguments.Length != 1
            || method.TypeArguments[0] is not INamedTypeSymbol entity
            || !IsAuditedRecord(entity)
        )
        {
            return;
        }
        context.ReportDiagnostic(
            Diagnostic.Create(
                Rule,
                invocation.Syntax.GetLocation(),
                method.Name,
                entity.Name
            )
        );
    }

    private static bool IsEntityFrameworkNamespace(INamespaceSymbol? ns) =>
        ns?.ToDisplayString() == EfNamespace;

    // The attribute is not inherited, but a record type whose base is marked is
    // audited through its base, so the hierarchy is walked.
    private static bool IsAuditedRecord(INamedTypeSymbol type)
    {
        for (
            INamedTypeSymbol? current = type;
            current is not null;
            current = current.BaseType
        )
        {
            foreach (AttributeData attribute in current.GetAttributes())
            {
                INamedTypeSymbol? marker = attribute.AttributeClass;
                if (
                    marker is { Name: MarkerName }
                    && marker.ContainingNamespace?.ToDisplayString()
                        == MarkerNamespace
                )
                {
                    return true;
                }
            }
        }
        return false;
    }
}
