using System.Text.RegularExpressions;

namespace SSHExplorer.Core;

public enum HostKeyPolicy { Ask, TrustOnFirstUse, AcceptAll }
public enum MountMode { None, Timed, Permanent }
public enum Theme { System, Light, Dark }

public sealed class Rule
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public bool Enabled { get; set; } = true;
    /// <summary>Host pattern; * and ? are wildcards. "*" matches everything.</summary>
    public string Pattern { get; set; } = "";
    public int? Port { get; set; }
    public string? User { get; set; }
    public string? KeyFile { get; set; }
    public bool UseAgent { get; set; } = true;
    public bool UsePassword { get; set; }
    public HostKeyPolicy? HostKeyPolicy { get; set; }
    public bool UserFromBanner { get; set; }
    public string BannerRegex { get; set; } = @"(?im)^\s*(?:login as|username|user)\s*[:=]\s*(\S+)";
    public MountMode Mount { get; set; } = MountMode.None;
    public int TimedMinutes { get; set; } = 30;
    public int IdleMinutes { get; set; } = 10;
    /// <summary>0 means keep nothing in memory; passphrases saved in the vault are unaffected.</summary>
    public int PassphraseMinutes { get; set; } = 15;
    /// <summary>Nothing on the server can be changed through the share.</summary>
    public bool ReadOnly { get; set; }
    /// <summary>Where a link without a path goes; empty for the home folder.</summary>
    public string? StartFolder { get; set; }
    /// <summary>A drive letter the share also gets, e.g. "S".</summary>
    public string? DriveLetter { get; set; }
    /// <summary>Long enough by default to answer a two-factor prompt.</summary>
    public int ConnectSeconds { get; set; } = 90;
    /// <summary>0 sends no keep-alives.</summary>
    public int KeepAliveSeconds { get; set; } = 30;

    public bool IsExact => Pattern.IndexOfAny(['*', '?']) < 0;

    public bool Matches(string host, int port)
    {
        if (!Enabled || Pattern.Length == 0 || (Port is { } p && p != port)) return false;
        var regex = "^" + Regex.Escape(Pattern).Replace(@"\*", ".*").Replace(@"\?", ".") + "$";
        return Regex.IsMatch(host, regex, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    public string? Validate()
    {
        if (string.IsNullOrWhiteSpace(Pattern)) return "Enter a host or pattern.";
        if (Port is < 1 or > 65535) return "Port must be 1-65535.";
        if (User is { Length: > 0 } && !SshAddress.IsValidUser(User)) return "Invalid user name.";
        if (HostKeyPolicy == Core.HostKeyPolicy.AcceptAll && UsePassword && !IsExact)
            return "\"Accept everything\" cannot send passwords for a wildcard rule.";
        if (Mount == MountMode.Timed && (TimedMinutes < 1 || IdleMinutes < 1)) return "Times must be at least 1 minute.";
        if (StartFolder is { Length: > 0 } f && !Regex.IsMatch(f, @"^([/~%]|[A-Za-z]:)"))
            return "Start folder must begin with /, ~, a drive letter or a %variable%.";
        if (DriveLetter is { Length: > 0 } d && !Regex.IsMatch(d, "^[D-Z]$")) return "Drive letter must be D to Z.";
        if (ConnectSeconds is < 5 or > 600) return "Connect timeout must be 5-600 seconds.";
        if (KeepAliveSeconds is < 0 or > 3600) return "Keep-alive must be 0-3600 seconds.";
        if (UserFromBanner)
        {
            try { _ = new Regex(BannerRegex); }
            catch (ArgumentException) { return "Banner pattern is not a valid regular expression."; }
        }
        return null;
    }

    public Rule Clone() => (Rule)MemberwiseClone();

    /// <summary>This copy signs in with a password, using the one saved for the host.</summary>
    public Rule WithPassword() { UsePassword = true; return this; }
}

public sealed class AppConfig
{
    public int Version { get; set; } = 1;
    public HostKeyPolicy DefaultHostKeyPolicy { get; set; } = HostKeyPolicy.Ask;
    public Theme Theme { get; set; } = Theme.System;
    public bool UntrustedZone { get; set; } = true;
    public bool HandleSshScheme { get; set; }
    /// <summary>The "SSH Hosts" folder in Explorer's sidebar.</summary>
    public bool SidebarFolder { get; set; } = true;
    /// <summary>Names starting with a dot are marked hidden.</summary>
    public bool HideDotFiles { get; set; }
    /// <summary>"Copy SSH link" in Explorer's right-click menu.</summary>
    public bool CopyLinkMenu { get; set; } = true;
    public bool Notifications { get; set; } = true;
    public bool StartAtSignIn { get; set; }
    public bool DisconnectOnLock { get; set; }
    public bool RecordHistory { get; set; } = true;
    /// <summary>Hosts not visited for this many days leave the history; 0 keeps them.</summary>
    public int HistoryDays { get; set; }
    public List<Rule> Rules { get; set; } = [];
    /// <summary>Links to restore at sign-in (rules with a permanent mount).</summary>
    public List<string> Permanent { get; set; } = [];

    /// <summary>First match wins; only one rule applies.</summary>
    public Rule? Match(string host, int port) => Rules.FirstOrDefault(r => r.Matches(host, port));

    /// <summary>Exact-host rules go to the top so a broader rule cannot take their place.</summary>
    public void Add(Rule rule)
    {
        if (rule.IsExact) Rules.Insert(0, rule);
        else Rules.Add(rule);
    }

    public void Move(int from, int to)
    {
        var rule = Rules[from];
        Rules.RemoveAt(from);
        Rules.Insert(Compat.Clamp(to, 0, Rules.Count), rule);
    }
}

public sealed class HistoryEntry
{
    public string Host { get; set; } = "";
    public string User { get; set; } = "";
    public int Port { get; set; } = 22;
    public DateTime FirstConnectedUtc { get; set; }
    public DateTime LastConnectedUtc { get; set; }
}
