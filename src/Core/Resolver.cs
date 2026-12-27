namespace SSHExplorer.Core;

/// <summary>Everything decided about a connection before it is made.</summary>
public sealed record Target(
    string Host,          // as typed: used for rules, host keys, history and the share name
    string ConnectHost,   // after ~/.ssh/config HostName
    int Port,
    string User,
    Rule Rule,
    bool HasRule,
    HostKeyPolicy Policy,
    IReadOnlyList<string> KeyFiles,
    bool ExplicitKey,     // true: offer only these keys, never the agent's others
    string Path)
{
    public string Share => UncPath.ShareName(User, Host, Port);
}

public static class Resolver
{
    static readonly string[] DefaultKeys = ["id_ed25519", "id_ecdsa", "id_rsa"];

    /// <summary>Precedence: link, then the matching rule, then ~/.ssh/config, then defaults.</summary>
    public static Target Resolve(SshAddress address, AppConfig config, SshConfig ssh, string sshFolder, string windowsUser)
    {
        var fromSsh = ssh.Lookup(address.Host);
        var port = address.Port ?? fromSsh.Port ?? 22;
        var matched = config.Match(address.Host, port);
        var rule = matched?.Clone() ?? new Rule { Pattern = address.Host, Port = port, UsePassword = true };
        var user = address.User
            ?? (string.IsNullOrEmpty(rule.User) ? null : rule.User)
            ?? fromSsh.User
            ?? windowsUser;
        if (!SshAddress.IsValidUser(user)) throw new ArgumentException("Invalid user name.");

        var policy = rule.HostKeyPolicy ?? config.DefaultHostKeyPolicy;
        // "Accept everything" is only ever a per-rule choice.
        if (rule.HostKeyPolicy is null && policy == HostKeyPolicy.AcceptAll) policy = HostKeyPolicy.Ask;

        List<string> keys;
        bool explicitKey;
        if (!string.IsNullOrWhiteSpace(rule.KeyFile))
        {
            keys = [Environment.ExpandEnvironmentVariables(rule.KeyFile)];
            explicitKey = true;
        }
        else
        {
            keys = fromSsh.IdentityFiles.Count > 0
                ? fromSsh.IdentityFiles.ToList()
                : DefaultKeys.Select(k => System.IO.Path.Combine(sshFolder, k)).ToList();
            keys = keys.Where(File.Exists).ToList();
            explicitKey = fromSsh.IdentitiesOnly && fromSsh.IdentityFiles.Count > 0;
        }
        return new Target(address.Host, fromSsh.HostName ?? address.Host, port, user, rule, matched is not null,
            policy, keys, explicitKey, address.Path);
    }
}
