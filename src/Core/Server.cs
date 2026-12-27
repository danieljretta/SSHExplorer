using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SSHExplorer.Core;

/// <summary>A public key that may sign in to this PC.</summary>
public sealed record ServerKey(string Type, string Data, string Name)
{
    static readonly string[] Types =
    {
        "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
    };

    /// <summary>Reads one "type base64 comment" line. Lines with options, and private keys, are refused.</summary>
    public static ServerKey Parse(string line, string? name = null)
    {
        line = line.Trim();
        if (line.Contains("PRIVATE KEY")) throw new FormatException("That is a private key. Give the public one (the .pub file).");
        if (line.IndexOfAny(new[] { '\r', '\n' }) >= 0) throw new FormatException("One key per line.");
        var parts = line.Split(new[] { ' ', '\t' }, 3, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2 || Array.IndexOf(Types, parts[0]) < 0)
            throw new FormatException("That is not a public key. It should start with ssh-ed25519, ssh-rsa or ecdsa-.");
        byte[] blob;
        try { blob = Convert.FromBase64String(parts[1]); }
        catch (FormatException) { throw new FormatException("The key is damaged or cut short."); }
        // The blob starts with its own type name; they must agree.
        if (blob.Length < 8) throw new FormatException("The key is damaged or cut short.");
        var length = (blob[0] << 24) | (blob[1] << 16) | (blob[2] << 8) | blob[3];
        if (length < 0 || length > blob.Length - 4 || Encoding.ASCII.GetString(blob, 4, length) != parts[0])
            throw new FormatException("The key is damaged or cut short.");
        var label = Clean(name ?? "");
        if (label.Length == 0 && parts.Length > 2) label = Clean(parts[2]);
        return new ServerKey(parts[0], parts[1], label.Length > 0 ? label : "Unnamed key");
    }

    static string Clean(string text)
    {
        var plain = new string(text.Where(c => !char.IsControl(c)).ToArray()).Trim();
        return plain.Length > 80 ? plain.Substring(0, 80) : plain;
    }

    /// <summary>The same text as "ssh-keygen -l".</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string Fingerprint => "SHA256:" + Convert.ToBase64String(Compat.Sha256(Convert.FromBase64String(Data))).TrimEnd('=');

    [System.Text.Json.Serialization.JsonIgnore]
    public string Line => $"{Type} {Data} {Name}";

    public bool Same(ServerKey other) => Type == other.Type && Data == other.Data;

    [System.Text.Json.Serialization.JsonIgnore]
    public string Kind => Type switch
    {
        "ssh-ed25519" => "ed25519",
        "ssh-rsa" => "rsa",
        _ when Type.StartsWith("sk-") => "security key",
        _ => "ecdsa",
    };
}


/// <summary>What the Server tab asks for. The allowed keys are not here: they live in the usual key file.</summary>
public sealed class ServerSettings
{
    public bool PasswordLogin { get; set; }
    /// <summary>
    /// When the user typed their Windows password and it was strong enough and really theirs. Only the date is kept,
    /// never the password. Password sign-in cannot be on without it.
    /// </summary>
    public DateTime? PasswordChecked { get; set; }
    /// <summary>Block a PC after too many wrong passwords.</summary>
    public bool LimitTries { get; set; } = true;
    public int MaxTries { get; set; } = 3;
    public int ResetMinutes { get; set; } = 10;
    /// <summary>Open the port on public networks too, not just private ones.</summary>
    public bool PublicNetworks { get; set; }
    /// <summary>Let any address in, the internet included, not just the local network and the ranges below. For a PC whose port is forwarded on purpose.</summary>
    public bool AnyAddress { get; set; }
    /// <summary>More addresses that may connect besides the local subnet, e.g. a VPN: "10.6.0.0/24". Private ranges only.</summary>
    public string ExtraAddresses { get; set; } = "";
    /// <summary>What was last applied, to tell whether there is something to apply.</summary>
    public string? Applied { get; set; }

    public void Validate()
    {
        if (MaxTries is < 1 or > 20) throw new ArgumentException("Tries must be 1 to 20.");
        if (ResetMinutes is < 1 or > 1440) throw new ArgumentException("Minutes must be 1 to 1440.");
        if (PasswordLogin && PasswordChecked == null)
            throw new ArgumentException("Check your Windows password first: type it in the Server tab (or run server check-password). It needs " + PasswordRules.MinLength + " characters, a capital, a number and a symbol.");
        // The whole internet will try these passwords, so the limit is not optional.
        if (AnyAddress && PasswordLogin && !LimitTries)
            throw new ArgumentException("Any address with a password needs the wrong-password limit on.");
        Ranges();
    }

    /// <summary>The extra addresses as a clean list ("10.6.0.0/24"), or an exception saying what is wrong.</summary>
    public List<string> Ranges() => ParseRanges(ExtraAddresses);

    static readonly (uint Net, int Prefix)[] Private =
    {
        (0x0A000000, 8),   // 10.0.0.0/8
        (0xAC100000, 12),  // 172.16.0.0/12
        (0xC0A80000, 16),  // 192.168.0.0/16
        (0x64400000, 10),  // 100.64.0.0/10, used by some VPNs
    };

    public static List<string> ParseRanges(string? text)
    {
        var result = new List<string>();
        foreach (var part in (text ?? "").Split(',', ';', ' ', '\t', '\r', '\n').Where(p => p.Length > 0))
        {
            var m = System.Text.RegularExpressions.Regex.Match(part, @"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:/(\d{1,2}))?$");
            if (!m.Success) throw new ArgumentException($"\"{part}\" is not an address like 10.6.0.0/24.");
            uint ip = 0;
            for (var i = 1; i <= 4; i++)
            {
                var octet = int.Parse(m.Groups[i].Value);
                if (octet > 255) throw new ArgumentException($"\"{part}\" is not an address like 10.6.0.0/24.");
                ip = (ip << 8) | (uint)octet;
            }
            var prefix = m.Groups[5].Success ? int.Parse(m.Groups[5].Value) : 32;
            if (prefix > 32) throw new ArgumentException($"\"{part}\" has a bad length after the slash.");
            var mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
            var net = ip & mask;
            // Only private ranges: this is for a VPN or another local network, never the open internet.
            if (!Private.Any(p => prefix >= p.Prefix && (net & (uint.MaxValue << (32 - p.Prefix))) == p.Net))
                throw new ArgumentException($"\"{part}\" is not a private range (10.x, 172.16-31.x, 192.168.x or 100.64-127.x).");
            var clean = $"{net >> 24}.{(net >> 16) & 255}.{(net >> 8) & 255}.{net & 255}/{prefix}";
            if (!result.Contains(clean)) result.Add(clean);
        }
        if (result.Count > 8) throw new ArgumentException("At most 8 ranges.");
        return result;
    }

    /// <summary>Identifies the settings that reach the server.</summary>
    public string Signature() => Compat.Hex(Compat.Sha256(Encoding.UTF8.GetBytes(string.Join("\n",
        PasswordLogin ? "P" : "p", LimitTries ? "L" : "l", MaxTries.ToString(), ResetMinutes.ToString())
        // Only said when on, so settings applied before this existed still count as applied.
        + (PublicNetworks ? "\nU" : "")
        + (AnyAddress ? "\nA" : "")
        + (ExtraAddresses.Trim().Length > 0 ? "\nX" + string.Join(",", Ranges()) : ""))));

    public bool IsApplied => Applied == Signature();
}

/// <summary>The request the elevated half receives on its command line. It checks everything again.</summary>
public sealed class ServerRequest
{
    public string Nonce { get; set; } = "";
    public string User { get; set; } = "";
    public string Sid { get; set; } = "";
    public string Profile { get; set; } = "";
    public bool PasswordLogin { get; set; }
    public DateTime? PasswordChecked { get; set; }
    public bool LimitTries { get; set; }
    public int MaxTries { get; set; }
    public int ResetMinutes { get; set; }
    public bool PublicNetworks { get; set; }
    public bool AnyAddress { get; set; }
    public string ExtraAddresses { get; set; } = "";

    public static ServerRequest From(ServerSettings s, string user, string sid, string profile, string nonce) => new()
    {
        Nonce = nonce, User = user, Sid = sid, Profile = profile,
        PasswordLogin = s.PasswordLogin, PasswordChecked = s.PasswordChecked, LimitTries = s.LimitTries, MaxTries = s.MaxTries, ResetMinutes = s.ResetMinutes, PublicNetworks = s.PublicNetworks, AnyAddress = s.AnyAddress, ExtraAddresses = s.ExtraAddresses,
    };

    public string Encode() => Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(this)));

    public static ServerRequest Decode(string text)
    {
        try { return JsonSerializer.Deserialize<ServerRequest>(Encoding.UTF8.GetString(Convert.FromBase64String(text))) ?? throw new FormatException(); }
        catch (Exception e) when (e is FormatException or JsonException or ArgumentException)
        { throw new FormatException("The request was not understood."); }
    }

    /// <summary>The settings it asks for, or an exception saying what is wrong with them.</summary>
    public ServerSettings Settings()
    {
        var s = new ServerSettings { PasswordLogin = PasswordLogin, PasswordChecked = PasswordChecked, LimitTries = LimitTries, MaxTries = MaxTries, ResetMinutes = ResetMinutes, PublicNetworks = PublicNetworks, AnyAddress = AnyAddress, ExtraAddresses = ExtraAddresses ?? "" };
        s.Validate();
        if (Nonce.Length is 0 or > 64 || !Nonce.All(c => char.IsLetterOrDigit(c))) throw new ArgumentException("Bad request id.");
        return s;
    }
}

/// <summary>Adds a marked block to the server's settings file and takes it away again.</summary>
public static class SshdConfig
{
    public const string Begin = "# BEGIN SSHExplorer (managed by SSHExplorer; changes here are overwritten)";
    public const string End = "# END SSHExplorer";
    /// <summary>Put in front of a line of the server's own settings that is switched off. Taking it away switches it on again.</summary>
    public const string Off = "#SSHE# ";

    static readonly Regex AdminGroup = new(@"^\s*Match\s+Group\s+administrators\s*$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex AdminKeys = new(@"^\s*AuthorizedKeysFile\s+\S*administrators_authorized_keys\s*$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex AnyMatch = new(@"^\s*Match\s", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    static string Newline(string text) => text.Contains("\r\n") || text.Length == 0 ? "\r\n" : "\n";

    public static string Remove(string existing)
    {
        var lines = existing.Replace("\r\n", "\n").Split('\n').ToList();
        var start = lines.FindIndex(l => l.StartsWith("# BEGIN SSHExplorer"));
        var end = lines.FindIndex(l => l.TrimEnd() == End);
        if (start >= 0 && end > start)
        {
            var count = end - start + 1;
            // The blank line that was put after the block goes with it.
            if (start + count < lines.Count && lines[start + count].Length == 0) count++;
            lines.RemoveRange(start, count);
        }
        for (var i = 0; i < lines.Count; i++)
            if (lines[i].StartsWith(Off)) lines[i] = lines[i].Substring(Off.Length);
        return string.Join(Newline(existing), lines);
    }

    /// <summary>
    /// Windows sends administrators to one shared key file. Switching that off sends them, like everyone else,
    /// to the keys in their own folder. Only done when that block holds nothing but that line.
    /// </summary>
    static void UseOwnKeyFiles(List<string> lines)
    {
        for (var i = 0; i < lines.Count; i++)
        {
            if (!AdminGroup.IsMatch(lines[i])) continue;
            var end = i + 1;
            while (end < lines.Count && !AnyMatch.IsMatch(lines[end])) end++;
            var body = Enumerable.Range(i + 1, end - i - 1).Where(j => lines[j].Trim().Length > 0 && !lines[j].TrimStart().StartsWith("#")).ToList();
            if (body.Count == 0) continue;
            if (body.Count != 1 || !AdminKeys.IsMatch(lines[body[0]]))
                throw new InvalidOperationException("The server's settings have more under \"Match Group administrators\" than I can safely change. Remove its AuthorizedKeysFile line yourself.");
            lines[i] = Off + lines[i];
            lines[body[0]] = Off + lines[body[0]];
        }
    }

    /// <summary>The block goes first: for these keywords the first value found is the one that counts.</summary>
    public static string Apply(string existing, bool passwordLogin, bool ownKeyFiles = false, string? bannerFile = null)
    {
        var nl = Newline(existing);
        var parts = new List<string> { Begin, "PubkeyAuthentication yes", "PasswordAuthentication " + (passwordLogin ? "yes" : "no") };
        if (bannerFile != null) parts.Add("Banner " + bannerFile.Replace('\\', '/'));
        parts.Add(End);
        var block = string.Join(nl, parts);
        var lines = Remove(existing).Replace("\r\n", "\n").Split('\n').ToList();
        if (ownKeyFiles) UseOwnKeyFiles(lines);
        var rest = string.Join(nl, lines).TrimStart('\r', '\n');
        return block + nl + (rest.Length > 0 ? nl + rest : "");
    }

    public static bool HasBlock(string text) => text.Contains("# BEGIN SSHExplorer");
}

/// <summary>
/// What a server with a password announces before anyone signs in, so that SSHExplorer on another PC
/// can fill in the account name and use the saved password.
/// </summary>
public static class PasswordBanner
{
    const string Marker = "SSHExplorer password sign-in, user: ";
    static readonly Regex Line = new(@"^" + Regex.Escape(Marker) + @"(\S+)\s*$", RegexOptions.Multiline | RegexOptions.Compiled);

    public static string Text(string user) => Marker + user + "\r\n";

    /// <summary>The account name a banner announces, or null.</summary>
    public static string? User(string? banner)
    {
        if (banner is null) return null;
        Match m;
        try { m = Line.Match(banner); } catch (RegexMatchTimeoutException) { return null; }
        return m.Success && SshAddress.IsValidUser(m.Groups[1].Value) ? m.Groups[1].Value : null;
    }
}

/// <summary>The usual file of allowed keys. Lines that are not plain keys (comments, keys with options) are left alone.</summary>
public static class AuthorizedKeysFile
{
    static string Newline(string text) => text.Contains("\r\n") || text.Length == 0 ? "\r\n" : "\n";

    /// <summary>The plain public keys in the file.</summary>
    public static List<ServerKey> Keys(string text)
    {
        var keys = new List<ServerKey>();
        foreach (var raw in text.Replace("\r\n", "\n").Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#') continue;
            try { keys.Add(ServerKey.Parse(line)); }
            catch (FormatException) { }
        }
        return keys;
    }

    /// <summary>How many lines are something else than a comment or a plain key.</summary>
    public static int Other(string text) => text.Replace("\r\n", "\n").Split('\n').Select(l => l.Trim())
        .Count(l => l.Length > 0 && l[0] != '#' && !Parses(l));

    static bool Parses(string line)
    {
        try { ServerKey.Parse(line); return true; }
        catch (FormatException) { return false; }
    }

    public static string Add(string text, ServerKey key)
    {
        if (Keys(text).Any(k => k.Same(key))) return text;
        var nl = Newline(text);
        return (text.Length > 0 && !text.EndsWith("\n") ? text + nl : text) + key.Line + nl;
    }

    public static string Remove(string text, ServerKey key)
    {
        var nl = Newline(text);
        var kept = text.Replace("\r\n", "\n").Split('\n').Where(l => !(Parses(l.Trim()) && ServerKey.Parse(l.Trim()).Same(key)));
        return string.Join(nl, kept);
    }
}


/// <summary>Spots wrong passwords in the server's log.</summary>
public static class FailedLogin
{
    static readonly Regex Pattern = new(@"Failed password for (?:invalid user )?(?<user>.+?) from (?<ip>[0-9A-Fa-f:.]+)(?:%\S+)? port \d+",
        RegexOptions.Compiled);

    /// <summary>The address a wrong password came from; null for any other line.</summary>
    public static IPAddress? Parse(string message)
    {
        var m = Pattern.Match(message);
        if (!m.Success || !IPAddress.TryParse(m.Groups["ip"].Value, out var ip)) return null;
        return ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
    }
}

/// <summary>Counts wrong passwords per PC and says when one has had enough.</summary>
public sealed class AttemptCounter(int maxTries, TimeSpan reset)
{
    readonly Dictionary<string, List<DateTime>> failures = new();
    readonly Dictionary<string, DateTime> blocked = new();

    public int MaxTries { get; } = maxTries;
    public TimeSpan Reset { get; } = reset;

    /// <summary>Records a wrong password. True if the PC is to be blocked now.</summary>
    public bool Fail(IPAddress address, DateTime now)
    {
        // Never lock out this PC itself.
        if (IPAddress.IsLoopback(address)) return false;
        var key = address.ToString();
        if (blocked.ContainsKey(key)) return false;
        if (!failures.TryGetValue(key, out var times)) failures[key] = times = new List<DateTime>();
        times.RemoveAll(t => now - t >= Reset);
        times.Add(now);
        if (times.Count < MaxTries) return false;
        failures.Remove(key);
        blocked[key] = now + Reset;
        return true;
    }

    public bool IsBlocked(IPAddress address) => blocked.ContainsKey(address.ToString());

    /// <summary>The PCs whose time is up; they are no longer blocked.</summary>
    public List<IPAddress> Release(DateTime now)
    {
        var due = blocked.Where(b => b.Value <= now).Select(b => b.Key).ToList();
        foreach (var key in due) blocked.Remove(key);
        foreach (var gone in failures.Where(f => f.Value.All(t => now - t >= Reset)).Select(f => f.Key).ToList()) failures.Remove(gone);
        return due.Select(IPAddress.Parse).ToList();
    }
}
