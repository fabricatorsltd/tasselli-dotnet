using System.Reflection;

namespace Tasselli.Integrations.Tests;

// For options that the code copies by hand, property by property.
internal static class OptionCopies
{
    /// <summary>
    /// Every settable property of source has the same value in copy, read from
    /// the property of the same name. The test sets each one to something else
    /// than its default, so a new option fails here until the copy has it;
    /// except names those this call does not cover.
    /// </summary>
    public static void AssertComplete<T>(
        T source,
        object copy,
        params string[] except
    )
        where T : class, new()
    {
        var unset = new T();
        PropertyInfo[] options =
        [
            .. typeof(T)
                .GetProperties(BindingFlags.Public | BindingFlags.Instance)
                .Where(option => option.SetMethod is { IsPublic: true })
                .Where(option => !except.Contains(option.Name)),
        ];
        foreach (PropertyInfo option in options)
        {
            string name = typeof(T).Name + "." + option.Name;
            object? value = option.GetValue(source);
            if (Equals(value, option.GetValue(unset)))
            {
                throw new InvalidOperationException(
                    $"Set {name} in this test to a value other than its default."
                );
            }
            PropertyInfo? copied = copy.GetType().GetProperty(option.Name);
            if (copied is null || !Equals(value, copied.GetValue(copy)))
            {
                throw new InvalidOperationException($"{name} is not copied.");
            }
        }
    }
}
