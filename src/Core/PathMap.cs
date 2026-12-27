using System.Text;
using System.Text.RegularExpressions;

namespace SSHExplorer.Core;

/// <summary>Converts between Windows paths inside a share and SFTP paths.</summary>
public static class PathMap
{
    const string Bad = "\\:*?\"<>|";

    /// <summary>Remote names may hold characters Windows forbids; shift those into the private use area.</summary>
    public static string ToWindowsName(string name)
    {
        var sb = new StringBuilder(name);
        for (var i = 0; i < sb.Length; i++)
            if (sb[i] < 32 || Bad.Contains(sb[i]) || (i == sb.Length - 1 && sb[i] is '.' or ' '))
                sb[i] = (char)(0xF000 + sb[i]);
        return sb.ToString();
    }

    public static string FromWindowsName(string name) =>
        string.Concat(name.Select(c => c is >= '\uF000' and <= '\uF0FF' ? (char)(c - 0xF000) : c));

    static bool IsDrive(string segment) => segment.Length == 2 && Compat.IsAsciiLetter(segment[0]) && segment[1] == ':';

    /// <summary>"\C$\Windows" to "/C:/Windows" (Windows remotes), otherwise relative to the remote root "/".</summary>
    public static string ToRemote(string windowsPath, bool windowsRemote)
    {
        var parts = windowsPath.Split('\\', StringSplitOptions.RemoveEmptyEntries).Select(FromWindowsName).ToArray();
        if (parts.Any(p => p is "." or ".." || p.Contains('/')))
            throw new ArgumentException("Invalid path segment.");
        if (windowsRemote && parts.Length > 0 && parts[0].Length == 2 && Compat.IsAsciiLetter(parts[0][0]) && parts[0][1] == '$')
            parts[0] = parts[0][0] + ":";
        return "/" + string.Join("/", parts);
    }

    /// <summary>SFTP path to the part after \\sshe\share, starting with a backslash, or "" for the root.</summary>
    public static string ToWindows(string remotePath, bool windowsRemote)
    {
        var parts = remotePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var mapped = parts.Select((p, i) => windowsRemote && i == 0 && IsDrive(p) ? p[0] + "$" : ToWindowsName(p));
        return string.Concat(mapped.Select(p => "\\" + p));
    }

    public static readonly Regex Variable = new(@"%([A-Za-z_][A-Za-z0-9_()]*)%", RegexOptions.Compiled);

    /// <summary>
    /// Turns a link path into an absolute SFTP path. ~ and %USERPROFILE% map to the SFTP home folder.
    /// Other variables go through <paramref name="lookup"/>, which only ever receives a validated name.
    /// </summary>
    public static string Resolve(string linkPath, string home, Func<string, string?>? lookup = null)
    {
        if (linkPath.Length == 0) return home;
        var p = linkPath.TrimStart('/');
        if (p == "~" || p.StartsWith("~/")) p = home.TrimEnd('/') + p[1..];
        p = Variable.Replace(p, m =>
        {
            var name = m.Groups[1].Value;
            if (name.Equals("USERPROFILE", StringComparison.OrdinalIgnoreCase)) return home;
            var value = lookup?.Invoke(name);
            if (value == null || value.Trim().Length == 0) throw new ArgumentException($"Unknown remote variable %{name}%.");
            return value.Trim().Replace('\\', '/');
        });
        p = p.Replace('\\', '/').TrimStart('/');
        var segments = new List<string>();
        foreach (var s in p.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (s == ".") continue;
            if (s == "..") { if (segments.Count > 0) segments.RemoveAt(segments.Count - 1); }
            else segments.Add(s);
        }
        return "/" + string.Join("/", segments);
    }
}
