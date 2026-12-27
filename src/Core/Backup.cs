using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SSHExplorer.Core;

public sealed class BackupFile
{
    public const string Magic = "SSHExplorer backup";
    public string Format { get; set; } = Magic;
    public int Version { get; set; } = 1;
    public AppConfig? Settings { get; set; }
    public List<Rule> Rules { get; set; } = [];
    public List<HistoryEntry> History { get; set; } = [];
    public List<string> KnownHosts { get; set; } = [];
    /// <summary>The saved hosts and their categories, with the settings.</summary>
    public LibraryData? Library { get; set; }
    public string? Salt { get; set; }
    public string? Secrets { get; set; }
}

/// <summary>What to put in a backup. Null lists mean all.</summary>
public sealed record BackupChoice(bool Settings, ICollection<Guid>? Rules, ICollection<HistoryEntry>? Hosts,
    bool KnownHosts, string? SecretsPassphrase);

public static class Backup
{
    const int Iterations = 600_000;

    static byte[] Derive(string passphrase, byte[] salt) =>
        new Rfc2898DeriveBytes(passphrase, salt, Iterations, HashAlgorithmName.SHA256).GetBytes(32);

    public static string Export(Store store, BackupChoice choice)
    {
        var config = store.LoadConfig();
        var history = store.LoadHistory();
        var file = new BackupFile
        {
            Rules = config.Rules.Where(r => choice.Rules is null || choice.Rules.Contains(r.Id)).ToList(),
            History = choice.Hosts is null ? history : choice.Hosts.ToList(),
            KnownHosts = choice.KnownHosts ? store.KnownHosts.OwnLines().ToList() : [],
        };
        if (choice.Settings)
        {
            config.Rules = [];
            file.Settings = config;
            var library = store.LoadLibrary();
            if (library.Hosts.Count > 0 || library.Categories.Count > 0) file.Library = library;
        }
        // Secrets leave this PC only encrypted with a passphrase; DPAPI data cannot move between machines.
        if (!string.IsNullOrEmpty(choice.SecretsPassphrase))
        {
            var salt = Compat.Random(16);
            var plain = JsonSerializer.SerializeToUtf8Bytes(store.AllSecrets());
            file.Salt = Convert.ToBase64String(salt);
            file.Secrets = Convert.ToBase64String(Compat.GcmSeal(Derive(choice.SecretsPassphrase!, salt), plain));
        }
        return JsonSerializer.Serialize(file, Json.Options);
    }

    public static BackupFile Parse(string text)
    {
        BackupFile? file;
        try { file = JsonSerializer.Deserialize<BackupFile>(text, Json.Options); }
        catch (JsonException) { throw new InvalidDataException("This is not an SSHExplorer backup."); }
        if (file?.Format != BackupFile.Magic || !text.Contains(BackupFile.Magic))
            throw new InvalidDataException("This is not an SSHExplorer backup.");
        if (file.Version != 1) throw new InvalidDataException("This backup is from a newer version.");
        // Keep only what SSHExplorer itself could have written: these values end up in shortcut files,
        // and server keys decide what is trusted.
        file.Rules = (file.Rules ?? []).Where(r => r is not null && r.Pattern is not null && r.BannerRegex is not null).ToList();
        file.History = (file.History ?? []).Where(IsValid).ToList();
        file.KnownHosts = (file.KnownHosts ?? []).Where(l => l is not null && KeyLine.IsMatch(l)).ToList();
        if (file.Settings is { } s) { s.Permanent ??= []; s.Rules ??= []; }
        return file;
    }

    // One exact host: no wildcards, lists, hashes or @markers.
    static readonly Regex KeyLine = new(
        @"^(\[[\p{L}\p{N}_.\-:%]+\]:[0-9]{1,5}|[\p{L}\p{N}_.\-:%]+) (ssh-|ecdsa-|sk-)[A-Za-z0-9_.@\-]+ [A-Za-z0-9+/]+={0,2}$");

    public static bool IsValid(HistoryEntry? h) =>
        h is { Host: not null, User: not null, Port: >= 1 and <= 65535 }
        && SshAddress.IsValidHost(h.Host) && SshAddress.IsValidUser(h.User);

    /// <summary>
    /// Merges a backup. A wrong passphrase fails before anything changes. Rules with the same Id are
    /// replaced; others are added. Imported "accept everything" rules arrive disabled.
    /// </summary>
    public static (int Rules, int Hosts, int Secrets) Import(Store store, BackupFile file, string? passphrase)
    {
        var secrets = new Dictionary<string, string>();
        if (file.Secrets is not null && !string.IsNullOrEmpty(passphrase))
        {
            try
            {
                var blob = Convert.FromBase64String(file.Secrets);
                var plain = Compat.GcmOpen(Derive(passphrase!, Convert.FromBase64String(file.Salt!)), blob);
                secrets = JsonSerializer.Deserialize<Dictionary<string, string>>(plain)!;
            }
            catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException or OverflowException)
            {
                throw new InvalidDataException("Wrong passphrase, or the backup is damaged.");
            }
        }
        var rules = file.Rules.Where(r => r.Validate() is null).ToList();
        foreach (var r in rules.Where(r => r.HostKeyPolicy == HostKeyPolicy.AcceptAll)) r.Enabled = false;
        store.UpdateConfig(config =>
        {
            if (file.Settings is { } s)
            {
                config.DefaultHostKeyPolicy = s.DefaultHostKeyPolicy == HostKeyPolicy.AcceptAll ? HostKeyPolicy.Ask : s.DefaultHostKeyPolicy;
                config.Theme = s.Theme;
                config.UntrustedZone = s.UntrustedZone;
                config.HandleSshScheme = s.HandleSshScheme;
                config.SidebarFolder = s.SidebarFolder;
                config.HideDotFiles = s.HideDotFiles;
                config.CopyLinkMenu = s.CopyLinkMenu;
                config.Notifications = s.Notifications;
                config.StartAtSignIn = s.StartAtSignIn;
                config.DisconnectOnLock = s.DisconnectOnLock;
                config.RecordHistory = s.RecordHistory;
                config.HistoryDays = s.HistoryDays;
            }
            var added = new List<Rule>();
            foreach (var rule in rules)
            {
                var i = config.Rules.FindIndex(r => r.Id == rule.Id);
                if (i >= 0) config.Rules[i] = rule;
                else added.Add(rule);
            }
            // Keep the backup's order: exact rules go on top, the rest at the bottom.
            config.Rules.InsertRange(0, added.Where(r => r.IsExact));
            config.Rules.AddRange(added.Where(r => !r.IsExact));
        });
        store.UpdateHistory(list =>
        {
            foreach (var h in file.History)
            {
                var old = list.FirstOrDefault(e => e.User == h.User && e.Port == h.Port && e.Host.Equals(h.Host, StringComparison.OrdinalIgnoreCase));
                if (old is null) list.Add(h);
                else
                {
                    if (h.FirstConnectedUtc < old.FirstConnectedUtc) old.FirstConnectedUtc = h.FirstConnectedUtc;
                    if (h.LastConnectedUtc > old.LastConnectedUtc) old.LastConnectedUtc = h.LastConnectedUtc;
                }
            }
        });
        // The library goes through the same checks as a library file: unusable hosts are left out.
        if (file.Library is { } library)
        {
            var text = SSHExplorer.Core.Library.Export(library);
            store.UpdateLibrary(l => SSHExplorer.Core.Library.Import(l, text));
        }
        store.KnownHosts.ImportLines(file.KnownHosts);
        foreach (var (key, value) in secrets)
        {
            var parts = key.Split(new[] { ':' }, 2);
            if (parts.Length == 2 && Enum.TryParse<Store.SecretKind>(parts[0], out var kind)) store.SaveSecret(kind, parts[1], value);
        }
        return (rules.Count, file.History.Count, secrets.Count);
    }
}
