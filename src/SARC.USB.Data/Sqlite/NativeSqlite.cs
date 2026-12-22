using System.Reflection;
using System.Runtime.InteropServices;

namespace SARC.USB.Data.Sqlite;

/// <summary>
/// Minimal binding to the SQLite C API. The library name "sqlite3" is resolved at run time:
/// Windows → winsqlite3.dll (ships with Windows) then sqlite3.dll next to the app (public-domain fallback);
/// Linux → libsqlite3.so.0.
/// </summary>
internal static unsafe partial class NativeSqlite
{
    private const string Lib = "sqlite3";

    public const int SQLITE_OK = 0;
    public const int SQLITE_ROW = 100;
    public const int SQLITE_DONE = 101;
    public const int SQLITE_NULL = 5;

    public const int SQLITE_OPEN_READWRITE = 0x00000002;
    public const int SQLITE_OPEN_CREATE = 0x00000004;
    public const int SQLITE_OPEN_FULLMUTEX = 0x00010000;
    public const int SQLITE_OPEN_PRIVATECACHE = 0x00040000;

    /// <summary>SQLITE_TRANSIENT: SQLite copies bound data immediately.</summary>
    public static readonly IntPtr Transient = new(-1);

    static NativeSqlite()
    {
        NativeLibrary.SetDllImportResolver(typeof(NativeSqlite).Assembly, Resolve);
    }

    /// <summary>Forces the static constructor (and so the resolver) to run before the first native call.</summary>
    public static void EnsureLoaded() { }

    private static IntPtr Resolve(string name, Assembly assembly, DllImportSearchPath? path)
    {
        if (name != Lib) { return IntPtr.Zero; }
        string[] candidates = OperatingSystem.IsWindows()
            ? ["winsqlite3.dll", "sqlite3.dll"]
            : OperatingSystem.IsMacOS() ? ["libsqlite3.dylib"] : ["libsqlite3.so.0", "libsqlite3.so"];
        foreach (var c in candidates)
        {
            // System32 search only for the Windows built-in copy, so a planted DLL in the app folder cannot win.
            var searchPath = c == "winsqlite3.dll" ? DllImportSearchPath.System32 : path;
            if (NativeLibrary.TryLoad(c, assembly, searchPath, out var handle)) { return handle; }
        }
        return IntPtr.Zero;
    }

    [LibraryImport(Lib)] public static partial int sqlite3_libversion_number();
    [LibraryImport(Lib)] public static partial int sqlite3_open_v2(byte* filename, out IntPtr db, int flags, IntPtr vfs);
    [LibraryImport(Lib)] public static partial int sqlite3_close_v2(IntPtr db);
    [LibraryImport(Lib)] public static partial int sqlite3_busy_timeout(IntPtr db, int ms);
    [LibraryImport(Lib)] public static partial int sqlite3_exec(IntPtr db, byte* sql, IntPtr callback, IntPtr arg, out IntPtr errmsg);
    [LibraryImport(Lib)] public static partial void sqlite3_free(IntPtr p);
    [LibraryImport(Lib)] public static partial IntPtr sqlite3_errmsg(IntPtr db);
    [LibraryImport(Lib)] public static partial int sqlite3_extended_errcode(IntPtr db);
    [LibraryImport(Lib)] public static partial int sqlite3_changes(IntPtr db);

    [LibraryImport(Lib)] public static partial int sqlite3_prepare_v2(IntPtr db, byte* sql, int nByte, out IntPtr stmt, IntPtr tail);
    [LibraryImport(Lib)] public static partial int sqlite3_step(IntPtr stmt);
    [LibraryImport(Lib)] public static partial int sqlite3_reset(IntPtr stmt);
    [LibraryImport(Lib)] public static partial int sqlite3_clear_bindings(IntPtr stmt);
    [LibraryImport(Lib)] public static partial int sqlite3_finalize(IntPtr stmt);

    [LibraryImport(Lib)] public static partial int sqlite3_bind_parameter_index(IntPtr stmt, byte* name);
    [LibraryImport(Lib)] public static partial int sqlite3_bind_int64(IntPtr stmt, int index, long value);
    [LibraryImport(Lib)] public static partial int sqlite3_bind_text(IntPtr stmt, int index, byte* text, int n, IntPtr destructor);
    [LibraryImport(Lib)] public static partial int sqlite3_bind_blob(IntPtr stmt, int index, byte* data, int n, IntPtr destructor);
    [LibraryImport(Lib)] public static partial int sqlite3_bind_null(IntPtr stmt, int index);

    [LibraryImport(Lib)] public static partial int sqlite3_column_count(IntPtr stmt);
    [LibraryImport(Lib)] public static partial int sqlite3_column_type(IntPtr stmt, int col);
    [LibraryImport(Lib)] public static partial long sqlite3_column_int64(IntPtr stmt, int col);
    [LibraryImport(Lib)] public static partial IntPtr sqlite3_column_text(IntPtr stmt, int col);
    [LibraryImport(Lib)] public static partial IntPtr sqlite3_column_blob(IntPtr stmt, int col);
    [LibraryImport(Lib)] public static partial int sqlite3_column_bytes(IntPtr stmt, int col);
}
