using System.Text;
using System.Text.RegularExpressions;

namespace SSHExplorer.Core;

/// <summary>A server named by a past ssh, scp or sftp command.</summary>
public sealed record PastConnection(string User, string Host, int Port, string? KeyFile, bool Confirmed)
{
    public string Name => $"{User}@{Host}" + (Port == 22 ? "" : ":" + Port);
}

/// <param name="Found">Servers that could be added to the history.</param>
/// <param name="NeedJump">Ones that were reached through a jump host or proxy, which is not supported.</param>
public sealed record PastConnections(IReadOnlyList<PastConnection> Found, IReadOnlyList<string> NeedJump);

/// <summary>
/// Reads connections out of shell history files. Only the connection details leave this class: history can
/// hold passwords typed on a command line, so no line is kept or shown.
/// </summary>
public static class ShellHistory
{
    /// <summary>The history files of PowerShell, and of bash and zsh in the Windows user folder.</summary>
    public static IReadOnlyList<string> Files(string appData, string home)
    {
        var files = new List<string>();
        var powershell = Path.Combine(appData, "Microsoft", "Windows", "PowerShell", "PSReadLine");
        if (Directory.Exists(powershell)) files.AddRange(Directory.GetFiles(powershell, "*_history.txt"));
        files.AddRange(new[] { ".bash_history", ".zsh_history" }.Select(n => Path.Combine(home, n)).Where(File.Exists));
        return files;
    }

    /// <summary>Lines of every file that can be read; one that cannot is passed over.</summary>
    public static IEnumerable<string> Lines(IEnumerable<string> files)
    {
        foreach (var file in files)
        {
            var lines = new List<string>();
            try
            {
                if (new FileInfo(file).Length > 20_000_000) continue;
                using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream);
                while (reader.ReadLine() is { } line) lines.Add(line);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            foreach (var line in lines) yield return line;
        }
    }

    // Services that take git over SSH and have no files to browse.
    static readonly HashSet<string> GitHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "github.com", "ssh.github.com", "gitlab.com", "altssh.gitlab.com", "bitbucket.org", "altssh.bitbucket.org",
        "ssh.dev.azure.com", "vs-ssh.visualstudio.com", "codeberg.org",
    };

    public static PastConnections Find(IEnumerable<string> lines, SshConfig ssh, KnownHosts known, string windowsUser)
    {
        var found = new Dictionary<string, PastConnection>(StringComparer.OrdinalIgnoreCase);
        var jumps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines)
        foreach (var command in Commands(line))
        {
            if (Read(command) is not { } read) continue;
            var fromSsh = ssh.Lookup(read.Host);
            var user = read.User ?? fromSsh.User ?? windowsUser;
            var port = read.Port ?? fromSsh.Port ?? 22;
            if (!SshAddress.IsValidHost(read.Host) || !SshAddress.IsValidUser(user) || port is < 1 or > 65535) continue;
            if (user.Equals("git", StringComparison.OrdinalIgnoreCase) || GitHosts.Contains(fromSsh.HostName ?? read.Host)) continue;
            var item = new PastConnection(user, read.Host.ToLowerInvariant(), port, KeyPath(read.Key),
                known.HasEntry(read.Host, port) || (fromSsh.HostName is { } real && known.HasEntry(real, port)));
            if (read.Jump) { jumps.Add(item.Name); continue; }
            // A later command wins, but does not lose a key an earlier one named.
            found[item.Name] = found.TryGetValue(item.Name, out var before) && item.KeyFile == null ? item with { KeyFile = before.KeyFile } : item;
        }
        foreach (var direct in found.Keys) jumps.Remove(direct);
        return new PastConnections(found.Values.OrderByDescending(f => f.Confirmed).ThenBy(f => f.Host, StringComparer.Ordinal).ToList(),
            jumps.OrderBy(n => n, StringComparer.Ordinal).ToList());
    }

    /// <summary>A named key, only when it can be found without knowing which folder the command ran in.</summary>
    static string? KeyPath(string? key)
    {
        if (string.IsNullOrEmpty(key)) return null;
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        key = Regex.Replace(key!, @"^(~|\$HOME|\$env:USERPROFILE|%USERPROFILE%)(?=[/\\])", _ => home, RegexOptions.IgnoreCase);
        try { return Path.IsPathRooted(key) && key.Contains(':') && File.Exists(key) ? Path.GetFullPath(key) : null; }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or IOException) { return null; }
    }

    /// <summary>Splits a history line into commands of words, minding quotes.</summary>
    static IEnumerable<List<string>> Commands(string line)
    {
        // zsh can put a time in front of each command.
        line = Regex.Replace(line, @"^: \d+:\d+;", "");
        if (line.IndexOf("ssh", StringComparison.OrdinalIgnoreCase) < 0 && line.IndexOf("scp", StringComparison.OrdinalIgnoreCase) < 0
            && line.IndexOf("sftp", StringComparison.OrdinalIgnoreCase) < 0) yield break;
        var words = new List<string>();
        var word = new StringBuilder();
        var quote = '\0';
        var started = false;
        foreach (var c in line)
        {
            if (quote != '\0')
            {
                if (c == quote) quote = '\0';
                else word.Append(c);
            }
            else if (c is '"' or '\'') (quote, started) = (c, true);
            else if (char.IsWhiteSpace(c) || c is ';' or '|' or '&' or '>' or '<' || (c == '#' && !started))
            {
                if (started) words.Add(word.ToString());
                word.Clear();
                started = false;
                if (c == '#') break;
                if (c is ';' or '|' or '&' or '>' or '<')
                {
                    if (words.Count > 0) yield return words;
                    words = new List<string>();
                }
            }
            else
            {
                word.Append(c);
                started = true;
            }
        }
        if (started) words.Add(word.ToString());
        if (words.Count > 0) yield return words;
    }

    sealed record Command(string? User, string Host, int? Port, string? Key, bool Jump);

    static Command? Read(List<string> words)
    {
        var program = words[0].Substring(words[0].LastIndexOfAny(['/', '\\']) + 1).ToLowerInvariant();
        if (program.EndsWith(".exe")) program = program.Substring(0, program.Length - 4);
        // Which options take a value differs between the three.
        var takesValue = program switch
        {
            "ssh" => "bBcDEeFIiJLlmOoPpQRSWw",
            "sftp" => "BbcDFiJloPRSsX",
            "scp" => "cDFiJloPSX",
            _ => null,
        };
        if (takesValue == null) return null;

        string? user = null, key = null;
        int? port = null;
        var jump = false;
        var operands = new List<string>();
        var options = true;
        for (var i = 1; i < words.Count; i++)
        {
            var w = words[i];
            if (options && w == "--") { options = false; continue; }
            if (!options || w.Length < 2 || w[0] != '-')
            {
                operands.Add(w);
                // What follows ssh's destination and its options is the command run on the server.
                if (program == "ssh" && operands.Count == 2) break;
                continue;
            }
            for (var j = 1; j < w.Length; j++)
            {
                var letter = w[j];
                if (takesValue.IndexOf(letter) < 0) continue;
                var value = j + 1 < w.Length ? w.Substring(j + 1) : ++i < words.Count ? words[i] : "";
                if (letter == 'i') key = value;
                else if (letter == 'J') jump = true;
                else if (letter == (program == "ssh" ? 'p' : 'P') && int.TryParse(value, out var p)) port = p;
                else if (letter == 'l' && program == "ssh") user = value;
                else if (letter == 'o') Setting(value);
                break;
            }
        }

        void Setting(string setting)
        {
            var m = Regex.Match(setting, @"^\s*(\w+)\s*[=\s]\s*(.+?)\s*$");
            if (!m.Success) return;
            var value = m.Groups[2].Value;
            switch (m.Groups[1].Value.ToLowerInvariant())
            {
                case "port" when int.TryParse(value, out var p): port ??= p; break;
                case "user": user ??= value; break;
                case "identityfile": key ??= value; break;
                case "proxyjump" or "proxycommand" when !value.Equals("none", StringComparison.OrdinalIgnoreCase): jump = true; break;
            }
        }

        if (program == "scp")
        {
            // The remote side is the operand written host:path; a single letter before the colon is a drive.
            var remote = operands.FirstOrDefault(o => o.StartsWith("scp://", StringComparison.OrdinalIgnoreCase)
                                                      || Regex.IsMatch(o, @"^([^/\\:]+@)?(\[[^\]]+\]|[^/\\:@\[]{2,}):"));
            return remote == null ? null : Destination(remote, program, user, port, key, jump);
        }
        return operands.Count == 0 ? null : Destination(operands[0], program, user, port, key, jump);
    }

    static Command? Destination(string text, string program, string? user, int? port, string? key, bool jump)
    {
        var url = Regex.Match(text, @"^(ssh|sftp|scp)://(?:([^@/]+)@)?(\[[^\]]+\]|[^:/]+)(?::(\d+))?", RegexOptions.IgnoreCase);
        if (url.Success)
            return new Command(url.Groups[2].Success ? url.Groups[2].Value : user, url.Groups[3].Value.Trim('[', ']'),
                url.Groups[4].Success && int.TryParse(url.Groups[4].Value, out var p) ? p : port, key, jump);

        var at = text.LastIndexOf('@', text.IndexOf(':') is var colon && colon > 0 && program != "ssh" ? colon : text.Length - 1);
        if (at >= 0)
        {
            user = text.Substring(0, at);
            text = text.Substring(at + 1);
        }
        var bracket = Regex.Match(text, @"^\[([^\]]+)\]");
        if (bracket.Success) text = bracket.Groups[1].Value;
        else if (program != "ssh" && text.IndexOf(':') is var end && end >= 0) text = text.Substring(0, end);
        return text.Length == 0 ? null : new Command(user, text, port, key, jump);
    }
}
