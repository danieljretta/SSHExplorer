using System.Text.RegularExpressions;

namespace SSHExplorer.Core;

public sealed record SshConfigHost(string? HostName, string? User, int? Port, IReadOnlyList<string> IdentityFiles, bool IdentitiesOnly);

/// <summary>The parts of ~/.ssh/config we honour. Like OpenSSH, the first value obtained wins.</summary>
public sealed class SshConfig
{
    readonly List<(string[] Patterns, string Key, string Value)> entries = [];
    readonly List<string> aliases = [];
    readonly string home;

    SshConfig(string home) => this.home = home;

    public static SshConfig Load(string path, string? home = null)
    {
        var config = new SshConfig(home ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        if (File.Exists(path)) config.Read(path, ["*"], 0);
        return config;
    }

    void Read(string path, string[] patterns, int depth)
    {
        foreach (var raw in File.ReadLines(path))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#') continue;
            var m = Regex.Match(line, @"^(\w+)(?:\s*=\s*|\s+)(.+)$");
            if (!m.Success) continue;
            var key = m.Groups[1].Value.ToLowerInvariant();
            var value = m.Groups[2].Value.Trim().Trim('"');
            if (key == "host")
            {
                patterns = value.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
                aliases.AddRange(patterns.Where(p => p.IndexOfAny(['*', '?', '!']) < 0));
            }
            else if (key == "match") patterns = []; // Match blocks are not supported: skip them.
            else if (key == "include" && depth < 4)
            {
                var target = Expand(value);
                if (!Path.IsPathRooted(target)) target = Path.Combine(home, ".ssh", target);
                var dir = Path.GetDirectoryName(target)!;
                if (Directory.Exists(dir))
                    foreach (var file in Directory.GetFiles(dir, Path.GetFileName(target)).Order()) Read(file, patterns, depth + 1);
            }
            else if (patterns.Length > 0) entries.Add((patterns, key, value));
        }
    }

    string Expand(string value) => value.StartsWith('~') ? home + value[1..].Replace('/', '\\') : value;

    static bool Matches(string[] patterns, string host)
    {
        var matched = false;
        foreach (var pattern in patterns)
        {
            var negate = pattern.StartsWith('!');
            var regex = "^" + Regex.Escape(negate ? pattern[1..] : pattern).Replace(@"\*", ".*").Replace(@"\?", ".") + "$";
            if (!Regex.IsMatch(host, regex, RegexOptions.IgnoreCase)) continue;
            if (negate) return false;
            matched = true;
        }
        return matched;
    }

    public SshConfigHost Lookup(string host)
    {
        string? hostName = null, user = null;
        int? port = null;
        bool? only = null;
        var identities = new List<string>();
        foreach (var (patterns, key, value) in entries)
        {
            if (!Matches(patterns, host)) continue;
            if (key == "hostname") hostName ??= value.Replace("%h", host);
            else if (key == "user") user ??= value;
            else if (key == "port" && int.TryParse(value, out var p)) port ??= p;
            else if (key == "identityfile") identities.Add(Expand(value.Replace("%d", "~")));
            else if (key == "identitiesonly") only ??= value.Equals("yes", StringComparison.OrdinalIgnoreCase);
        }
        return new SshConfigHost(hostName, user, port, identities, only ?? false);
    }

    /// <summary>Concrete host aliases, used to prefill rules.</summary>
    public IReadOnlyList<string> Aliases => aliases.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
}
