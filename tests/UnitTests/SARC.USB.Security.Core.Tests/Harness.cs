using System.Diagnostics;
using System.Reflection;

namespace SARC.USB.Security.Core.Tests;

[AttributeUsage(AttributeTargets.Method)]
internal sealed class TestAttribute : Attribute
{
    /// <summary>Optional link to a section 34 acceptance test or requirement ID.</summary>
    public string? Covers { get; init; }
}

internal sealed class AssertionException(string message) : Exception(message);

internal static class Assert
{
    public static void True(bool condition, string message = "Expected true.") { if (!condition) throw new AssertionException(message); }
    public static void False(bool condition, string message = "Expected false.") { if (condition) throw new AssertionException(message); }

    public static void Equal<T>(T expected, T actual, string? message = null)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new AssertionException(message ?? $"Expected <{expected}> but was <{actual}>.");
    }

    public static void Null(object? value, string message = "Expected null.") { if (value is not null) throw new AssertionException(message); }
    public static T NotNull<T>(T? value, string message = "Expected non-null.") where T : class => value ?? throw new AssertionException(message);

    public static TException Throws<TException>(Action action) where TException : Exception
    {
        try { action(); }
        catch (TException ex) { return ex; }
        catch (Exception ex) { throw new AssertionException($"Expected {typeof(TException).Name} but got {ex.GetType().Name}: {ex.Message}"); }
        throw new AssertionException($"Expected {typeof(TException).Name} but nothing was thrown.");
    }
}

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        string? filter = args.Length > 0 ? args[0] : null;
        var tests = typeof(Program).Assembly.GetTypes()
            .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Static)
                .Where(m => m.GetCustomAttribute<TestAttribute>() is not null)
                .Select(m => (Type: t, Method: m, Attr: m.GetCustomAttribute<TestAttribute>()!)))
            .Where(x => filter is null || $"{x.Type.Name}.{x.Method.Name}".Contains(filter, StringComparison.OrdinalIgnoreCase))
            .OrderBy(x => x.Type.Name, StringComparer.Ordinal).ThenBy(x => x.Method.Name, StringComparer.Ordinal)
            .ToList();

        int passed = 0, failed = 0;
        var total = Stopwatch.StartNew();
        foreach (var (type, method, attr) in tests)
        {
            var name = $"{type.Name}.{method.Name}";
            var sw = Stopwatch.StartNew();
            try
            {
                var result = method.Invoke(null, null);
                if (result is Task task) { await task.ConfigureAwait(false); }
                passed++;
                Console.WriteLine($"PASS  {name}  ({sw.ElapsedMilliseconds} ms){(attr.Covers is null ? "" : $"  [{attr.Covers}]")}");
            }
            catch (Exception ex)
            {
                var inner = ex is TargetInvocationException { InnerException: { } ie } ? ie : ex;
                failed++;
                Console.WriteLine($"FAIL  {name}  ({sw.ElapsedMilliseconds} ms)  {inner.GetType().Name}: {inner.Message}");
            }
        }
        Console.WriteLine();
        Console.WriteLine($"Total: {tests.Count}  Passed: {passed}  Failed: {failed}  Time: {total.ElapsedMilliseconds} ms");
        return failed == 0 && tests.Count > 0 ? 0 : 1;
    }
}
