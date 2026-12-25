using System.Text;
using System.Text.Json;

namespace Tasselli.Validation;

internal static class FieldPath
{
    /// <summary>Each name of the path as System.Text.Json writes it; an index stays as it is.</summary>
    public static string CamelCase(string path)
    {
        var result = new StringBuilder(path.Length);
        int start = 0;
        bool index = false;
        for (int i = 0; i <= path.Length; i++)
        {
            if (
                i < path.Length
                && (index ? path[i] != ']' : path[i] is not ('.' or '['))
            )
            {
                continue;
            }
            string part = path[start..i];
            result.Append(
                index ? part : JsonNamingPolicy.CamelCase.ConvertName(part)
            );
            if (i < path.Length)
            {
                result.Append(path[i]);
                index = path[i] == '[';
            }
            start = i + 1;
        }
        return result.ToString();
    }
}
