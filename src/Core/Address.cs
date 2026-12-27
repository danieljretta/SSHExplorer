using System.Text.RegularExpressions;

namespace SSHExplorer.Core;

/// <summary>A parsed sshe:// or ssh:// link. A link only says where to go: nothing here affects security.</summary>
public sealed record SshAddress(string Host, string? User, int? Port, string Path)
{
    static readonly Regex HostName = new(@"^[\p{L}\p{N}_]([\p{L}\p{N}_\-.]*[\p{L}\p{N}_.])?$", RegexOptions.Compiled);
    static readonly Regex UserName = new(@"^[\p{L}\p{N}_.][\p{L}\p{N}_.\-$\\@]*$", RegexOptions.Compiled);

    public static bool IsValidHost(string host) =>
        host.Contains(':')
            ? System.Net.IPAddress.TryParse(host, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
            : host.Length <= 253 && HostName.IsMatch(host);

    public static bool IsValidUser(string user) => user.Length <= 128 && UserName.IsMatch(user);

    public static SshAddress Parse(string text) =>
        TryParse(text, out var a, out var error) ? a! : throw new FormatException(error);

    public static bool TryParse(string text, out SshAddress? address, out string error)
    {
        address = null;
        error = "";
        text = text.Trim();
        var scheme = text.IndexOf("://", StringComparison.Ordinal);
        if (scheme < 0 || text[..scheme].ToLowerInvariant() is not ("ssh" or "sshe"))
            return Fail("Not an ssh:// or sshe:// link.", out error);
        var rest = text[(scheme + 3)..];
        if (rest.Contains('?') && rest.IndexOf('?') < IndexOfSlash(rest))
            return Fail("Links cannot carry options.", out error);

        var slash = IndexOfSlash(rest);
        var authority = rest[..slash];
        var path = slash < rest.Length ? rest[slash..] : "";
        // Browsers may turn a backslash right after the host into %5C.
        var encoded = authority.IndexOf("%5C", StringComparison.OrdinalIgnoreCase);
        if (encoded >= 0) { path = authority[encoded..] + path; authority = authority[..encoded]; }

        string? user = null;
        var at = authority.LastIndexOf('@');
        if (at >= 0)
        {
            user = Uri.UnescapeDataString(authority[..at]);
            authority = authority[(at + 1)..];
            if (user.Contains(':')) return Fail("Links cannot carry passwords.", out error);
            if (!IsValidUser(user)) return Fail("Invalid user name.", out error);
        }

        string host;
        string? portText = null;
        if (authority.StartsWith('['))
        {
            var close = authority.IndexOf(']');
            if (close < 0) return Fail("Unclosed IPv6 address.", out error);
            host = authority[1..close].Replace("%25", "%");
            var tail = authority[(close + 1)..];
            if (tail.Length > 0)
            {
                if (tail[0] != ':') return Fail("Invalid address.", out error);
                portText = tail[1..];
            }
            if (!host.Contains(':')) return Fail("Brackets are for IPv6 addresses.", out error);
        }
        else
        {
            var colon = authority.IndexOf(':');
            host = colon < 0 ? authority : authority[..colon];
            if (colon >= 0) portText = authority[(colon + 1)..];
        }
        host = Uri.UnescapeDataString(host).ToLowerInvariant();
        if (!IsValidHost(host)) return Fail("Invalid host name.", out error);

        int? port = null;
        if (!string.IsNullOrEmpty(portText))
        {
            if (!int.TryParse(portText, System.Globalization.NumberStyles.None, null, out var p) || p is < 1 or > 65535)
                return Fail("Invalid port.", out error);
            port = p;
        }

        path = DecodePath(path);
        if (path.Any(char.IsControl)) return Fail("Invalid characters in path.", out error);
        address = new SshAddress(host, user, port, path);
        return true;

        static bool Fail(string message, out string error) { error = message; return false; }
    }

    static int IndexOfSlash(string s)
    {
        var i = s.IndexOfAny(['/', '\\']);
        return i < 0 ? s.Length : i;
    }

    // Accept encoded and literal forms. A lone % (as in %USERPROFILE%) is left as it is.
    static string DecodePath(string path)
    {
        if (path.Length == 0) return "";
        // "%USERPROFILE%" must not be mangled when a variable name starts with two hex digits (%APPDATA%).
        var protectedVars = Regex.Replace(path, @"%([A-Za-z_][A-Za-z0-9_()]{2,})%", "\u0001$1\u0001");
        var decoded = Uri.UnescapeDataString(protectedVars).Replace('\u0001', '%').Replace('\\', '/');
        if (!decoded.StartsWith('/')) decoded = "/" + decoded;
        decoded = Regex.Replace(decoded, "/{2,}", "/");
        return decoded == "/" ? "/" : decoded.TrimEnd('/');
    }

    public string ToUrl()
    {
        var host = Host.Contains(':') ? $"[{Host.Replace("%", "%25")}]" : Host;
        var user = User is null ? "" : Uri.EscapeDataString(User) + "@";
        var port = Port is null or 22 ? "" : ":" + Port;
        var path = string.Join("/", Path.Split('/').Select(s => Uri.EscapeDataString(s).Replace("%3A", ":").Replace("%7E", "~").Replace("%24", "$")));
        return $"sshe://{user}{host}{port}{path}";
    }
}

/// <summary>Naming of the \\sshe\user@host!port share.</summary>
public static class UncPath
{
    public const string Server = "sshe";

    public static string ShareName(string user, string host, int port)
    {
        // UNC names cannot hold ':', so IPv6 uses '~' for it and '=' for the zone marker.
        var h = host.Contains(':') ? "ipv6~" + host.Replace(':', '~').Replace('%', '=') : host;
        var u = user.Replace("\\", "+").Replace("@", "^");
        return port == 22 ? $"{u}@{h}" : $"{u}@{h}!{port}";
    }

    public static bool TryParseShare(string share, out string user, out string host, out int port)
    {
        user = host = "";
        port = 22;
        var at = share.IndexOf('@');
        if (at <= 0) return false;
        user = share[..at].Replace("+", "\\").Replace("^", "@");
        host = share[(at + 1)..];
        var bang = host.LastIndexOf('!');
        if (bang >= 0)
        {
            if (!int.TryParse(host[(bang + 1)..], out port)) return false;
            host = host[..bang];
        }
        if (host.StartsWith("ipv6~")) host = host[5..].Replace('~', ':').Replace('=', '%');
        return host.Length > 0;
    }

    public static string Root(string share) => $@"\\{Server}\{share}";
}
