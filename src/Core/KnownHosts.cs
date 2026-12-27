using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace SSHExplorer.Core;

public enum HostKeyStatus { Trusted, Unknown, Changed, Revoked }

/// <summary>OpenSSH known_hosts. Reads ours and the user's; only ever writes ours.</summary>
public sealed class KnownHosts(string own, string user)
{
    static string HostToken(string host, int port) =>
        port == 22 ? host.ToLowerInvariant() : $"[{host.ToLowerInvariant()}]:{port}";

    record Line(string Marker, string Hosts, string Type, string Key);

    static IEnumerable<Line> Read(string path)
    {
        if (!File.Exists(path)) yield break;
        foreach (var raw in File.ReadLines(path))
        {
            var p = raw.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            if (p.Length < 3 || p[0].StartsWith("#")) continue;
            if (p[0].StartsWith("@"))
            {
                if (p.Length >= 4) yield return new Line(p[0], p[1], p[2], p[3]);
            }
            else yield return new Line("", p[0], p[1], p[2]);
        }
    }

    static bool HostMatches(string patterns, string token)
    {
        if (patterns.StartsWith("|1|"))
        {
            var parts = patterns.Split('|');
            if (parts.Length < 4) return false;
            try
            {
                using var hmac = new HMACSHA1(Convert.FromBase64String(parts[2]));
                return Convert.ToBase64String(hmac.ComputeHash(Encoding.ASCII.GetBytes(token))) == parts[3];
            }
            catch (FormatException) { return false; }
        }
        var matched = false;
        foreach (var pattern in patterns.Split(','))
        {
            var negate = pattern.StartsWith("!");
            var regex = "^" + Regex.Escape(negate ? pattern.Substring(1) : pattern).Replace(@"\*", ".*").Replace(@"\?", ".") + "$";
            if (!Regex.IsMatch(token, regex, RegexOptions.IgnoreCase)) continue;
            if (negate) return false;
            matched = true;
        }
        return matched;
    }

    IEnumerable<Line> Entries(string host, int port) =>
        Read(own).Concat(Read(user)).Where(l => HostMatches(l.Hosts, HostToken(host, port)));

    public HostKeyStatus Check(string host, int port, byte[] key)
    {
        var encoded = Convert.ToBase64String(key);
        var entries = Entries(host, port).ToList();
        if (entries.Any(l => l.Marker == "@revoked" && l.Key == encoded)) return HostKeyStatus.Revoked;
        var plain = entries.Where(l => l.Marker == "").ToList();
        if (plain.Any(l => l.Key == encoded)) return HostKeyStatus.Trusted;
        // Any other recorded key for this host counts as a change, whatever its type, so that an
        // attacker cannot get past a pinned key by offering a different algorithm.
        return plain.Count > 0 ? HostKeyStatus.Changed : HostKeyStatus.Unknown;
    }

    public bool HasEntry(string host, int port) => Entries(host, port).Any(l => l.Marker == "");

    /// <summary>Key types already recorded, so the connection can ask for the same ones.</summary>
    public IReadOnlyList<string> KeyTypes(string host, int port) =>
        Entries(host, port).Where(l => l.Marker == "").Select(l => l.Type).Distinct().ToList();

    static string TypeOf(byte[] key)
    {
        var length = (key[0] << 24) | (key[1] << 16) | (key[2] << 8) | key[3];
        return Encoding.ASCII.GetString(key, 4, length);
    }

    public void Add(string host, int port, byte[] key)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(own)!);
        File.AppendAllText(own, $"{HostToken(host, port)} {TypeOf(key)} {Convert.ToBase64String(key)}\n");
    }

    /// <summary>Removes our own records for a host. The user's ~/.ssh/known_hosts is never edited.</summary>
    public void Forget(string host, int port)
    {
        if (!File.Exists(own)) return;
        var token = HostToken(host, port);
        var keep = File.ReadAllLines(own).Where(l => !l.StartsWith(token + " ", StringComparison.OrdinalIgnoreCase));
        File.WriteAllLines(own, keep.ToList());
    }

    public IReadOnlyList<string> OwnLines() => File.Exists(own) ? File.ReadAllLines(own) : [];

    /// <summary>The keys we recorded: host token, key type and fingerprint.</summary>
    public IReadOnlyList<(string Host, string Type, string Fingerprint)> OwnEntries()
    {
        var result = new List<(string, string, string)>();
        foreach (var line in Read(own))
        {
            try { result.Add((line.Hosts, line.Type, Fingerprint(Convert.FromBase64String(line.Key)))); }
            catch (FormatException) { }
        }
        return result;
    }

    public void ImportLines(IEnumerable<string> lines)
    {
        var existing = OwnLines().ToHashSet();
        var added = lines.Where(l => l.Split(' ').Length >= 3 && !l.Contains('\n') && !existing.Contains(l)).ToList();
        if (added.Count == 0) return;
        Directory.CreateDirectory(Path.GetDirectoryName(own)!);
        File.AppendAllLines(own, added);
    }

    public static string Fingerprint(byte[] key) => "SHA256:" + Convert.ToBase64String(Compat.Sha256(key)).TrimEnd('=');
}
