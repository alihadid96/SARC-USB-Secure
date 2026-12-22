using System.Reflection;
using SARC.USB.Data.Sqlite;

namespace SARC.USB.Data;

/// <summary>
/// The central server's database: one SQLite file (default under
/// <c>%ProgramData%\SARC USB Secure\server.db</c>). Applies embedded schema migrations on open, in order,
/// each inside a transaction. The installer must restrict the folder ACL to the service account and
/// administrators (planned, Phase 6).
/// </summary>
public static class UsbSecureDatabase
{
    /// <summary>Highest schema version this build knows.</summary>
    public const int CurrentSchemaVersion = 1;

    public static string DefaultPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SARC USB Secure", "server.db");

    public static SqliteConnection OpenAndMigrate(string path)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(dir)) { Directory.CreateDirectory(dir); }

        var conn = SqliteConnection.Open(path);
        try
        {
            int version = GetSchemaVersion(conn);
            if (version > CurrentSchemaVersion)
            {
                // Never run an old build against a newer database (could misread or corrupt data).
                throw new SqliteException($"Database schema {version} is newer than this program supports ({CurrentSchemaVersion}).", 0);
            }
            for (int v = version + 1; v <= CurrentSchemaVersion; v++)
            {
                var sql = LoadMigration(v);
                conn.InImmediateTransaction(() =>
                {
                    conn.Execute(sql);
                    conn.Execute($"PRAGMA user_version = {v};");
                    return 0;
                });
            }
            return conn;
        }
        catch
        {
            conn.Dispose();
            throw;
        }
    }

    public static int GetSchemaVersion(SqliteConnection conn)
    {
        ArgumentNullException.ThrowIfNull(conn);
        using var s = conn.Prepare("PRAGMA user_version;");
        s.Step();
        return (int)s.GetInt64(0);
    }

    private static string LoadMigration(int version)
    {
        var asm = Assembly.GetExecutingAssembly();
        var name = asm.GetManifestResourceNames().SingleOrDefault(n => n.EndsWith($".{version:000}_Initial.sql", StringComparison.Ordinal) || n.Contains($".{version:000}_", StringComparison.Ordinal))
            ?? throw new InvalidOperationException($"Migration {version} is missing from the build.");
        using var stream = asm.GetManifestResourceStream(name)!;
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}
