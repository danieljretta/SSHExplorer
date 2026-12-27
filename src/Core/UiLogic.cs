using Renci.SshNet;
using Renci.SshNet.Common;

namespace SSHExplorer.Core;

/// <summary>Small decisions behind the screens, kept here so they can be tested.</summary>
public static class UiLogic
{
    public static string Ago(DateTime utc, DateTime nowUtc)
    {
        var age = nowUtc - utc;
        if (age < TimeSpan.FromMinutes(1)) return "just now";
        if (age < TimeSpan.FromHours(1)) return $"{(int)age.TotalMinutes} min ago";
        if (age < TimeSpan.FromDays(1)) return $"{(int)age.TotalHours} h ago";
        if (age < TimeSpan.FromDays(2)) return "yesterday";
        if (age < TimeSpan.FromDays(30)) return $"{(int)age.TotalDays} days ago";
        return utc.ToLocalTime().ToString("yyyy-MM-dd");
    }

    /// <summary>"user@host:port/path" or a full link, as typed by hand; null if it is neither.</summary>
    public static string? QuickAddress(string text)
    {
        text = text.Trim();
        if (text.Length == 0 || text.Any(char.IsWhiteSpace)) return null;
        var url = text.Contains("://") ? text : "sshe://" + text;
        return SshAddress.TryParse(url, out _, out _) ? url : null;
    }

    /// <summary>The earlier rule that takes every connection this one could match, if there is one.</summary>
    public static Rule? ShadowedBy(IReadOnlyList<Rule> rules, Rule rule)
    {
        foreach (var earlier in rules)
        {
            if (earlier.Id == rule.Id) return null;
            if (!earlier.Enabled || (earlier.Port is { } p && p != rule.Port) || earlier.Pattern.Length == 0) continue;
            if (earlier.Pattern == "*" || earlier.Pattern.Equals(rule.Pattern, StringComparison.OrdinalIgnoreCase)) return earlier;
            // "?" stands for one character, so it cannot be said to cover another pattern's "*".
            if (earlier.Pattern.Contains('?') && !rule.IsExact) continue;
            var probe = earlier.Clone();
            probe.Port = null;
            if (probe.Matches(rule.Pattern, rule.Port ?? 22)) return earlier;
        }
        return null;
    }

    /// <summary>The hosts in the history that this rule is the one used for.</summary>
    public static IReadOnlyList<string> UsedFor(AppConfig config, Rule rule, IEnumerable<HistoryEntry> history) =>
        history.Where(h => config.Match(h.Host, h.Port)?.Id == rule.Id).Select(h => h.Host)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>What is wrong with, or worth knowing about, a key file.</summary>
    public static (bool Ok, string Text) KeyFile(string path)
    {
        path = Environment.ExpandEnvironmentVariables(path.Trim().Trim('"'));
        if (path.Length == 0) return (true, "");
        if (!File.Exists(path)) return (false, "File not found.");
        if (path.EndsWith(".pub", StringComparison.OrdinalIgnoreCase)) return (true, "Uses this key from the agent.");
        try
        {
            using var key = new PrivateKeyFile(path);
            return (true, "Key readable.");
        }
        catch (SshPassPhraseNullOrEmptyException) { return (true, "Needs its passphrase."); }
        catch (Exception e) when (e is SshException or NotSupportedException or FormatException or IOException or UnauthorizedAccessException)
        {
            return (false, "Not a private key that can be read.");
        }
    }
}
