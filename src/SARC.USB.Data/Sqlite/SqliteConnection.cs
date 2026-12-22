using System.Runtime.InteropServices;
using System.Text;
using static SARC.USB.Data.Sqlite.NativeSqlite;

namespace SARC.USB.Data.Sqlite;

public sealed class SqliteException(string message, int resultCode) : Exception(message)
{
    /// <summary>Extended SQLite result code (e.g. 275 = SQLITE_CONSTRAINT_CHECK, 787 = SQLITE_CONSTRAINT_FOREIGNKEY).</summary>
    public int ResultCode { get; } = resultCode;

    /// <summary>True for any constraint violation (primary result code 19).</summary>
    public bool IsConstraintViolation => (ResultCode & 0xFF) == 19;
}

/// <summary>
/// One SQLite connection. Opened in serialized (full-mutex) mode with foreign keys enforced, WAL journaling,
/// secure_delete (freed pages are zeroed) and a busy timeout. Callers that need atomic read-then-write
/// use <see cref="InImmediateTransaction{T}"/>.
/// </summary>
public sealed unsafe class SqliteConnection : IDisposable
{
    /// <summary>3.24 (2018): oldest version accepted. Windows 10 22H2 and Windows 11 ship newer.</summary>
    public const int MinimumVersion = 3_024_000;

    private IntPtr _db;
    private readonly object _txGate = new();

    private SqliteConnection(IntPtr db) => _db = db;

    public static int LibraryVersion
    {
        get { EnsureLoaded(); return sqlite3_libversion_number(); }
    }

    public static SqliteConnection Open(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        EnsureLoaded();
        int version = sqlite3_libversion_number();
        if (version < MinimumVersion)
        {
            throw new SqliteException($"SQLite {version} is too old; {MinimumVersion} or newer is required.", 0);
        }

        var bytes = Utf8Z(path);
        IntPtr db;
        int rc;
        fixed (byte* p = bytes)
        {
            rc = sqlite3_open_v2(p, out db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_PRIVATECACHE, IntPtr.Zero);
        }
        if (rc != SQLITE_OK)
        {
            var msg = db != IntPtr.Zero ? Marshal.PtrToStringUTF8(sqlite3_errmsg(db)) : "out of memory";
            if (db != IntPtr.Zero) { _ = sqlite3_close_v2(db); }
            throw new SqliteException($"Cannot open database: {msg}", rc);
        }

        var conn = new SqliteConnection(db);
        try
        {
            _ = sqlite3_busy_timeout(db, 5000);
            conn.Execute("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA secure_delete = ON;");
            using var check = conn.Prepare("PRAGMA foreign_keys;");
            if (!check.Step() || check.GetInt64(0) != 1)
            {
                throw new SqliteException("Foreign key enforcement could not be enabled.", 0);
            }
            return conn;
        }
        catch
        {
            conn.Dispose();
            throw;
        }
    }

    /// <summary>Runs one or more SQL statements without parameters (schema, pragmas).</summary>
    public void Execute(string sql)
    {
        ObjectDisposedException.ThrowIf(_db == IntPtr.Zero, this);
        var bytes = Utf8Z(sql);
        fixed (byte* p = bytes)
        {
            int rc = sqlite3_exec(_db, p, IntPtr.Zero, IntPtr.Zero, out var err);
            if (rc != SQLITE_OK)
            {
                var msg = err != IntPtr.Zero ? Marshal.PtrToStringUTF8(err) : null;
                if (err != IntPtr.Zero) { sqlite3_free(err); }
                throw new SqliteException(msg ?? "SQL error", sqlite3_extended_errcode(_db));
            }
        }
    }

    public SqliteStatement Prepare(string sql)
    {
        ObjectDisposedException.ThrowIf(_db == IntPtr.Zero, this);
        var bytes = Encoding.UTF8.GetBytes(sql);
        fixed (byte* p = bytes)
        {
            int rc = sqlite3_prepare_v2(_db, p, bytes.Length, out var stmt, IntPtr.Zero);
            if (rc != SQLITE_OK) { throw Error(rc); }
            return new SqliteStatement(this, stmt);
        }
    }

    /// <summary>Executes one parameterized statement that returns no rows. Returns the number of changed rows.</summary>
    public int Run(string sql, params (string Name, object? Value)[] parameters)
    {
        using var s = Prepare(sql);
        foreach (var (name, value) in parameters) { s.Bind(name, value); }
        s.Step();
        return sqlite3_changes(_db);
    }

    /// <summary>
    /// Runs <paramref name="work"/> inside BEGIN IMMEDIATE … COMMIT (write lock taken up front, so
    /// check-then-write sequences are atomic across processes). Rolls back on any exception.
    /// </summary>
    public T InImmediateTransaction<T>(Func<T> work)
    {
        ArgumentNullException.ThrowIfNull(work);
        lock (_txGate)
        {
            Execute("BEGIN IMMEDIATE;");
            try
            {
                var result = work();
                Execute("COMMIT;");
                return result;
            }
            catch
            {
                try { Execute("ROLLBACK;"); } catch (SqliteException) { /* already rolled back by SQLite */ }
                throw;
            }
        }
    }

    internal SqliteException Error(int rc) =>
        new(Marshal.PtrToStringUTF8(sqlite3_errmsg(_db)) ?? $"SQLite error {rc}", sqlite3_extended_errcode(_db));

    internal static byte[] Utf8Z(string s)
    {
        var b = new byte[Encoding.UTF8.GetByteCount(s) + 1];
        Encoding.UTF8.GetBytes(s, b);
        return b;
    }

    public void Dispose()
    {
        if (_db == IntPtr.Zero) { return; }
        _ = sqlite3_close_v2(_db);
        _db = IntPtr.Zero;
    }
}

/// <summary>A prepared statement. Parameters are bound by name (":name"); never build SQL from strings.</summary>
public sealed unsafe class SqliteStatement : IDisposable
{
    private readonly SqliteConnection _conn;
    private IntPtr _stmt;

    internal SqliteStatement(SqliteConnection conn, IntPtr stmt)
    {
        _conn = conn;
        _stmt = stmt;
    }

    public SqliteStatement Bind(string name, object? value)
    {
        ObjectDisposedException.ThrowIf(_stmt == IntPtr.Zero, this);
        var nameBytes = SqliteConnection.Utf8Z(name);
        int index;
        fixed (byte* n = nameBytes) { index = sqlite3_bind_parameter_index(_stmt, n); }
        if (index == 0) { throw new ArgumentException($"Unknown SQL parameter {name}.", nameof(name)); }

        int rc = value switch
        {
            null => sqlite3_bind_null(_stmt, index),
            bool b => sqlite3_bind_int64(_stmt, index, b ? 1 : 0),
            int i => sqlite3_bind_int64(_stmt, index, i),
            long l => sqlite3_bind_int64(_stmt, index, l),
            Guid g => BindText(index, g.ToString("D")),
            string s => BindText(index, s),
            byte[] bytes => BindBlob(index, bytes),
            DateTimeOffset d => BindText(index, d.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", System.Globalization.CultureInfo.InvariantCulture)),
            _ => throw new ArgumentException($"Unsupported parameter type {value.GetType().Name}.", nameof(value)),
        };
        if (rc != SQLITE_OK) { throw _conn.Error(rc); }
        return this;
    }

    private int BindText(int index, string s)
    {
        var b = Encoding.UTF8.GetBytes(s);
        fixed (byte* p = b) { return sqlite3_bind_text(_stmt, index, p, b.Length, Transient); }
    }

    private int BindBlob(int index, byte[] data)
    {
        // A zero-length blob must not be bound as NULL: pin a non-null pointer.
        fixed (byte* p = data.Length == 0 ? new byte[1] : data) { return sqlite3_bind_blob(_stmt, index, p, data.Length, Transient); }
    }

    /// <summary>Advances. Returns true if a row is available, false when done.</summary>
    public bool Step()
    {
        ObjectDisposedException.ThrowIf(_stmt == IntPtr.Zero, this);
        int rc = sqlite3_step(_stmt);
        if (rc == SQLITE_ROW) { return true; }
        if (rc == SQLITE_DONE) { return false; }
        var ex = _conn.Error(rc);
        _ = sqlite3_reset(_stmt);
        throw ex;
    }

    public bool IsNull(int col) => sqlite3_column_type(_stmt, col) == SQLITE_NULL;
    public long GetInt64(int col) => sqlite3_column_int64(_stmt, col);
    public string? GetString(int col) => IsNull(col) ? null : Marshal.PtrToStringUTF8(sqlite3_column_text(_stmt, col), sqlite3_column_bytes(_stmt, col));

    public byte[]? GetBlob(int col)
    {
        if (IsNull(col)) { return null; }
        var p = sqlite3_column_blob(_stmt, col);
        var result = new byte[sqlite3_column_bytes(_stmt, col)];
        if (result.Length > 0) { Marshal.Copy(p, result, 0, result.Length); }
        return result;
    }

    public void Reset()
    {
        _ = sqlite3_reset(_stmt);
        _ = sqlite3_clear_bindings(_stmt);
    }

    public void Dispose()
    {
        if (_stmt == IntPtr.Zero) { return; }
        _ = sqlite3_finalize(_stmt);
        _stmt = IntPtr.Zero;
    }
}
