namespace Fabricators.Kernel.AspNetCore;

/// <summary>
/// Orders modules so every module follows the modules it depends on. Names
/// compare case-insensitively. Traverses supplied modules and their dependencies
/// in order, moving dependencies before dependents for a deterministic result.
/// </summary>
public static class ModuleOrder
{
    /// <exception cref="InvalidOperationException">
    /// Two modules share a name, a dependency names a module that was not
    /// supplied, or the dependencies form a cycle.
    /// </exception>
    public static IReadOnlyList<IModule> Sort(IEnumerable<IModule> modules)
    {
        ArgumentNullException.ThrowIfNull(modules);
        IModule[] supplied = [.. modules];
        Dictionary<string, IModule> byName = new(
            StringComparer.OrdinalIgnoreCase
        );
        foreach (IModule module in supplied)
        {
            ArgumentNullException.ThrowIfNull(module);
            if (
                string.IsNullOrWhiteSpace(module.Name)
                || module.Name.Any(char.IsControl)
            )
            {
                throw new ArgumentException(
                    "Modules need nonempty names without control characters."
                );
            }
            if (!byName.TryAdd(module.Name, module))
            {
                throw new InvalidOperationException(
                    $"Module '{module.Name}' is registered more than once."
                );
            }
        }

        List<IModule> sorted = new(supplied.Length);
        HashSet<string> done = new(StringComparer.OrdinalIgnoreCase);
        List<string> path = [];
        foreach (IModule module in supplied)
        {
            Visit(module, byName, sorted, done, path);
        }

        return sorted.AsReadOnly();
    }

    private static void Visit(
        IModule module,
        Dictionary<string, IModule> byName,
        List<IModule> sorted,
        HashSet<string> done,
        List<string> path
    )
    {
        if (done.Contains(module.Name))
        {
            return;
        }

        if (path.Contains(module.Name, StringComparer.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"Circular module dependency: {string.Join(" -> ", path)} -> {module.Name}."
            );
        }

        path.Add(module.Name);
        foreach (string dependency in module.Dependencies ?? [])
        {
            if (!byName.TryGetValue(dependency, out IModule? required))
            {
                throw new InvalidOperationException(
                    $"Module '{module.Name}' depends on unknown module '{dependency}'."
                );
            }

            Visit(required, byName, sorted, done, path);
        }

        path.RemoveAt(path.Count - 1);
        done.Add(module.Name);
        sorted.Add(module);
    }
}
