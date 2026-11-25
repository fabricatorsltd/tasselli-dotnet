using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Fabricators.Authoring.Tool;

internal static class Program
{
    public static int Main(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine(
                "Usage: fabricators-source-check <paths...>"
            );
            return 2;
        }
        int violations = 0;
        foreach (string input in args)
        {
            if (!File.Exists(input) && !Directory.Exists(input))
            {
                Console.Error.WriteLine($"Path does not exist: {input}");
                return 2;
            }
            IEnumerable<string> files = Directory.Exists(input)
                ? Directory.EnumerateFiles(
                    input,
                    "*.cs",
                    SearchOption.AllDirectories
                )
                : [input];
            foreach (string path in files.Where(IsHandwritten))
            {
                SyntaxNode root = CSharpSyntaxTree
                    .ParseText(File.ReadAllText(path))
                    .GetRoot();
                foreach (
                    TypeDeclarationSyntax type in root.DescendantNodes()
                        .OfType<TypeDeclarationSyntax>()
                )
                {
                    int previous = 0;
                    foreach (MemberDeclarationSyntax member in type.Members)
                    {
                        int rank = Rank(member);
                        if (rank < previous)
                        {
                            int line =
                                member
                                    .GetLocation()
                                    .GetLineSpan()
                                    .StartLinePosition.Line + 1;
                            Console.Error.WriteLine(
                                $"{path}:{line}: FAB0001: State, constructors, public "
                                    + "behavior, private helpers, then nested types."
                            );
                            violations++;
                        }
                        previous = rank;
                    }
                }
            }
        }
        return violations == 0 ? 0 : 1;
    }

    private static int Rank(MemberDeclarationSyntax member) =>
        member switch
        {
            BaseFieldDeclarationSyntax or BasePropertyDeclarationSyntax => 0,
            ConstructorDeclarationSyntax => 1,
            BaseTypeDeclarationSyntax or DelegateDeclarationSyntax => 4,
            _ => member.Modifiers.Any(SyntaxKind.PrivateKeyword) ? 3 : 2,
        };

    private static bool IsHandwritten(string path) =>
        path.EndsWith(".cs", StringComparison.OrdinalIgnoreCase)
        && !path.EndsWith(".g.cs", StringComparison.OrdinalIgnoreCase)
        && !path.EndsWith(".generated.cs", StringComparison.OrdinalIgnoreCase)
        && !Path.GetFullPath(path)
            .Split(Path.DirectorySeparatorChar)
            .Any(part => part is "bin" or "obj" or "Migrations");
}
