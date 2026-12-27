using System;
using System.Collections.Generic;
using System.Linq;
using SSHExplorer.Core;

namespace SSHExplorer.App;

/// <summary>What the top of the Server tab lists: can other PCs get in, who, and which firewall rules make it so.</summary>
sealed record ServerNotice(IReadOnlyList<(string Item, string Value)> Lines, bool Reachable)
{
    public const string LanRule = "SSH from this local network (SSHExplorer)";
    public const string AnyRule = "SSH from any address (SSHExplorer)";

    public static string RuleName(bool anyAddress) => anyAddress ? AnyRule : LanRule;

    public string Value(string item) => Lines.First(l => l.Item == item).Value;

    /// <param name="publicOnly">Every network this PC is on is marked Public.</param>
    /// <param name="subnets">The address ranges of this PC's networks, like "192.168.1.0/24" (what Windows calls the local subnet).</param>
    public static ServerNotice Build(ServerStatus status, ServerSettings s, bool publicOnly, bool guardAlive, IReadOnlyList<string>? subnets = null)
    {
        var allowed = (subnets ?? Array.Empty<string>()).Concat(s.Ranges()).Distinct().ToList();
        var from = s.AnyAddress ? "any address" : allowed.Count == 0 ? "the local subnet" : string.Join(", ", allowed);

        string state;
        bool reachable = false;
        if (!status.Installed) state = "Not reachable (not installed)";
        else if (!status.Running) state = "Not reachable (stopped)";
        else if (publicOnly && !s.PublicNetworks) state = "Not reachable (network is Public: set it to Private, or allow public networks below)";
        else if (publicOnly) state = "Reachable, but on a Public network";
        else { state = "Reachable"; reachable = true; }

        var lines = new List<(string, string)>
        {
            ("Status", state),
            ("Who", s.AnyAddress ? "Any PC, the internet included" : allowed.Count == 0 ? "PCs on this local network" : "PCs in " + from),
            ("Networks", s.PublicNetworks ? "Private and Public" : "Private only"),
            ("Sign in", s.PasswordLogin ? "Key or Windows password" : "Key only"),
            ("Firewall rule", status.Installed ? RuleName(s.AnyAddress) + ". Windows' own OpenSSH rule is off" : "None yet"),
            ("Allows", $"TCP port 22 from {from}"),
            ("Wrong passwords", !s.PasswordLogin ? "Not applicable"
                : !s.LimitTries ? "Not limited"
                : $"Block that PC for {s.ResetMinutes} min after {s.MaxTries}, by rule \u201CSSHExplorer block <address>\u201D"
                  + (status.Installed && !guardAlive ? " (guard not running)" : "")),
            ("Applied", !status.Installed ? "No" : s.IsApplied ? "Yes" : "Not yet; Windows has the previous rules"),
        };
        return new ServerNotice(lines, reachable);
    }
}
