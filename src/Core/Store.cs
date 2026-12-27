using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SSHExplorer.Core;

public static class Json
{
    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };
}

/// <summary>
/// All per-user data. Each operation reads the file again under a cross-process lock, so the settings
/// window and the agent never overwrite each other's changes.
/// </summary>
public sealed class Store
{
    public string Folder { get; }
    public KnownHosts KnownHosts { get; }

    public Store(string? folder = null, string? userSshFolder = null)
    {
        Folder = folder ?? DefaultFolder;
        Directory.CreateDirectory(Folder);
        userSshFolder ??= Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh");
        UserSshFolder = userSshFolder;
        KnownHosts = new KnownHosts(Path.Combine(Folder, "known_hosts"), Path.Combine(userSshFolder, "known_hosts"));
    }

    public string UserSshFolder { get; }

    public static string DefaultFolder =>
        Environment.GetEnvironmentVariable("SSHE_DATA_DIR") is { Length: > 0 } dir
            ? dir
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "SSHExplorer");

    T Locked<T>(Func<T> action)
    {
        var id = Compat.Hex(Compat.Sha256(Encoding.UTF8.GetBytes(Folder.ToUpperInvariant()))).Substring(0, 16);
        using var mutex = new Mutex(false, @"Local\SSHExplorer-store-" + id);
        try { if (!mutex.WaitOne(TimeSpan.FromSeconds(10))) throw new IOException("Settings are locked by another process."); }
        catch (AbandonedMutexException) { }
        try { return action(); }
        finally { mutex.ReleaseMutex(); }
    }

    T Read<T>(string file) where T : new()
    {
        var path = Path.Combine(Folder, file);
        if (!File.Exists(path)) return new T();
        try { return JsonSerializer.Deserialize<T>(File.ReadAllText(path), Json.Options) ?? new T(); }
        catch (JsonException)
        {
            // Keep the unreadable file for recovery instead of overwriting it.
            File.Copy(path, path + ".bad-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss"), true);
            File.Delete(path);
            return new T();
        }
    }

    void Write<T>(string file, T value)
    {
        var path = Path.Combine(Folder, file);
        File.WriteAllText(path + ".tmp", JsonSerializer.Serialize(value, Json.Options));
        Compat.Replace(path + ".tmp", path);
    }

    public AppConfig LoadConfig() => Locked(() => Read<AppConfig>("config.json"));

    public AppConfig UpdateConfig(Action<AppConfig> change) => Locked(() =>
    {
        var config = Read<AppConfig>("config.json");
        change(config);
        Write("config.json", config);
        return config;
    });

    public ServerSettings LoadServer() => Locked(() => Read<ServerSettings>("server.json"));

    public ServerSettings UpdateServer(Action<ServerSettings> change) => Locked(() =>
    {
        var server = Read<ServerSettings>("server.json");
        change(server);
        Write("server.json", server);
        return server;
    });

    public List<HistoryEntry> LoadHistory() => Locked(() => Read<List<HistoryEntry>>("history.json"));

    public void UpdateHistory(Action<List<HistoryEntry>> change) => Locked(() =>
    {
        var history = Read<List<HistoryEntry>>("history.json");
        change(history);
        Write("history.json", history);
        return 0;
    });

    public LibraryData LoadLibrary() => Locked(() => Read<LibraryData>("library.json"));

    public LibraryData UpdateLibrary(Action<LibraryData> change) => Locked(() =>
    {
        var library = Read<LibraryData>("library.json");
        change(library);
        Write("library.json", library);
        return library;
    });

    public void RecordConnection(string user, string host, int port, DateTime nowUtc)
    {
        var config = LoadConfig();
        PruneHistory(config.HistoryDays, nowUtc);
        if (!config.RecordHistory) return;
        UpdateHistory(list =>
        {
        var entry = list.FirstOrDefault(e => e.User == user && e.Port == port && e.Host.Equals(host, StringComparison.OrdinalIgnoreCase));
        if (entry is null) list.Add(entry = new HistoryEntry { User = user, Host = host, Port = port, FirstConnectedUtc = nowUtc });
        entry.LastConnectedUtc = nowUtc;
        });
    }

    public void PruneHistory(int days, DateTime nowUtc)
    {
        if (days > 0) UpdateHistory(list => list.RemoveAll(e => e.LastConnectedUtc < nowUtc.AddDays(-days)));
    }

    public static string HistoryCsv(IEnumerable<HistoryEntry> entries)
    {
        // Quote everything and defuse cells a spreadsheet would treat as formulas.
        static string Cell(string v) => "\"" + (v.Length > 0 && "=+-@".Contains(v[0]) ? "'" : "") + v.Replace("\"", "\"\"") + "\"";
        var sb = new StringBuilder("Host,User,Port,First connected (UTC),Last connected (UTC)\r\n");
        foreach (var e in entries)
            sb.Append(string.Join(",", Cell(e.Host), Cell(e.User), e.Port,
                e.FirstConnectedUtc.ToString("yyyy-MM-dd HH:mm:ss"), e.LastConnectedUtc.ToString("yyyy-MM-dd HH:mm:ss"))).Append("\r\n");
        return sb.ToString();
    }

    // Secrets: protected with DPAPI, so only this Windows user can read them.
    public enum SecretKind { Password, Passphrase }

    static string SecretKey(SecretKind kind, string subject) => kind + ":" + subject;

    public void SaveSecret(SecretKind kind, string subject, string value) => Locked(() =>
    {
        var all = Read<Dictionary<string, string>>("secrets.json");
        all[SecretKey(kind, subject)] = Convert.ToBase64String(
            ProtectedData.Protect(Encoding.UTF8.GetBytes(value), null, DataProtectionScope.CurrentUser));
        Write("secrets.json", all);
        return 0;
    });

    public string? LoadSecret(SecretKind kind, string subject) => Locked(() =>
    {
        if (!Read<Dictionary<string, string>>("secrets.json").TryGetValue(SecretKey(kind, subject), out var v)) return null;
        try { return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(v), null, DataProtectionScope.CurrentUser)); }
        catch (Exception e) when (e is CryptographicException or FormatException) { return null; }
    });

    public void DeleteSecret(SecretKind kind, string subject) => Locked(() =>
    {
        var all = Read<Dictionary<string, string>>("secrets.json");
        if (all.Remove(SecretKey(kind, subject))) Write("secrets.json", all);
        return 0;
    });

    /// <summary>What has a saved password or passphrase, without reading any of them.</summary>
    public IReadOnlyList<(SecretKind Kind, string Subject)> SecretSubjects()
    {
        var result = new List<(SecretKind, string)>();
        foreach (var key in Locked(() => Read<Dictionary<string, string>>("secrets.json")).Keys)
        {
            var parts = key.Split(new[] { ':' }, 2);
            if (parts.Length == 2 && Enum.TryParse<SecretKind>(parts[0], out var kind)) result.Add((kind, parts[1]));
        }
        return result;
    }

    public Dictionary<string, string> AllSecrets()
    {
        var result = new Dictionary<string, string>();
        foreach (var key in Locked(() => Read<Dictionary<string, string>>("secrets.json")).Keys)
        {
            var parts = key.Split(new[] { ':' }, 2);
            if (parts.Length == 2 && Enum.TryParse<SecretKind>(parts[0], out var kind) && LoadSecret(kind, parts[1]) is { } value)
                result[key] = value;
        }
        return result;
    }

    /// <summary>A stored password belongs to one user on one host and port.</summary>
    public static string PasswordSubject(string user, string host, int port) => $"{user}@{host.ToLowerInvariant()}:{port}";
}
