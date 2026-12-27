using System.Text.RegularExpressions;
using Renci.SshNet;
using Renci.SshNet.Common;
using SshNet.Agent;

namespace SSHExplorer.Core;

/// <summary>Questions the connection may need to ask. Returning null or false cancels.</summary>
public interface IPrompter
{
    bool ConfirmHostKey(Target target, string keyType, string fingerprint, bool passwordAtStake);
    Secret? AskPassword(Target target);
    Secret? AskPassphrase(Target target, string keyFile);
    string? AskInteractive(Target target, string instruction, string prompt, bool echo);
}

public sealed record Secret(string Value, bool Remember);

public sealed class HostKeyRejectedException(string message) : Exception(message);
public sealed class SignInCancelledException() : Exception("Sign-in was cancelled.");

/// <summary>Signed in, but the server cannot serve files.</summary>
public sealed class NoSftpException(Target target, Exception inner)
    : Exception("File browsing isn't available: this server has no SFTP. A terminal still works.", inner)
{
    public Target Target { get; } = target;
}

/// <summary>Where agent identities come from; replaceable so tests can use their own agent.</summary>
public sealed record AgentOptions(string? OpenSshPipe = "openssh-ssh-agent", bool Pageant = true);

/// <summary>Passphrases remembered in memory for a few minutes.</summary>
public sealed class PassphraseCache(Func<DateTime>? clock = null)
{
    readonly Dictionary<string, (string Value, DateTime Expires)> items = new(StringComparer.OrdinalIgnoreCase);
    readonly Func<DateTime> now = clock ?? (() => DateTime.UtcNow);

    public void Put(string key, string value, int minutes)
    {
        if (minutes > 0) lock (items) items[key] = (value, now().AddMinutes(minutes));
    }

    public string? Get(string key)
    {
        lock (items)
        {
            if (!items.TryGetValue(key, out var item)) return null;
            if (item.Expires > now()) return item.Value;
            items.Remove(key);
            return null;
        }
    }

    public void Clear() { lock (items) items.Clear(); }
}

public sealed class Connector(Store store, IPrompter prompter, PassphraseCache? cache = null, AgentOptions? agents = null)
{
    readonly PassphraseCache cache = cache ?? new PassphraseCache();
    readonly AgentOptions agents = agents ?? new AgentOptions();

    public sealed class Connection : IDisposable
    {
        public required SftpClient Client { get; init; }
        public required ConnectionInfo Info { get; init; }
        public required Target Target { get; init; }
        public required string Home { get; init; }
        public required bool WindowsRemote { get; init; }
        /// <summary>The server asked questions (2FA and the like), so it cannot reconnect silently.</summary>
        public required bool Interactive { get; init; }
        internal Action<object, HostKeyEventArgs> VerifyHostKey = null!;

        readonly object shellGate = new();
        volatile bool silent;
        SshClient? shell;

        // A second connection for the few things SFTP cannot say; made when first needed and kept.
        SshClient Shell()
        {
            lock (shellGate)
            {
                if (shell is { IsConnected: true }) return shell;
                shell?.Dispose();
                var ssh = new SshClient(Info) { KeepAliveInterval = KeepAlive(Target.Rule) };
                ssh.HostKeyReceived += (s, e) => VerifyHostKey(s!, e);
                try { ssh.Connect(); }
                catch { ssh.Dispose(); throw; }
                return shell = ssh;
            }
        }

        /// <summary>Looks up a remote environment variable. The name must already be validated.</summary>
        public string? Variable(string name)
        {
            if (!PathMap.Variable.IsMatch($"%{name}%")) return null;
            if (!WindowsRemote && !Regex.IsMatch(name, "^[A-Za-z_][A-Za-z0-9_]*$")) return null;
            using var command = Shell().CreateCommand(WindowsRemote ? $"cmd /c \"echo %{name}%\"" : $"printf %s \"${name}\"");
            command.CommandTimeout = TimeSpan.FromSeconds(20);
            var value = command.Execute().Trim();
            return value.Length == 0 || value == $"%{name}%" ? null : value;
        }

        /// <summary>
        /// Windows remotes only: the names in a folder that are junctions or symbolic links, which their
        /// SFTP server reports as ordinary folders and files. Null if the server will not say.
        /// </summary>
        public HashSet<string>? ReparsePoints(string sftpFolder)
        {
            if (silent) return null; // it did not answer before: do not make every folder wait again
            var folder = sftpFolder.TrimStart('/').Replace('/', '\\');
            if (folder.Length == 2) folder += "\\";
            if (folder.IndexOfAny(['"', '%']) >= 0) return null; // cmd would not take these literally
            try
            {
                // /u gives UTF-16, so any file name survives. ":end" (no name can hold ':') proves it ran.
                using var command = Shell().CreateCommand($"cmd /u /c \"dir /AL /B \"{folder}\" 2>nul & echo :end\"");
                var running = command.ExecuteAsync();
                // A server that runs something else instead (SFTP-only accounts) may never finish.
                if (!running.Wait(TimeSpan.FromSeconds(10)))
                {
                    silent = true;
                    command.CancelAsync();
                    return null;
                }
                var output = new MemoryStream();
                command.OutputStream.CopyTo(output);
                var lines = System.Text.Encoding.Unicode.GetString(output.ToArray())
                    .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
                if (!lines.Any(l => l.TrimEnd() == ":end")) return null;
                return new HashSet<string>(lines.Where(l => l.TrimEnd() != ":end"), StringComparer.OrdinalIgnoreCase);
            }
            catch (Exception e) when (e is SshException or System.Net.Sockets.SocketException or InvalidOperationException or IOException or AggregateException) { return null; }
        }

        public void Dispose()
        {
            try { shell?.Dispose(); Client.Dispose(); }
            catch (Exception e) when (e is SshException or System.Net.Sockets.SocketException or ObjectDisposedException) { }
        }
    }
    static TimeSpan KeepAlive(Rule rule) =>
        rule.KeepAliveSeconds > 0 ? TimeSpan.FromSeconds(rule.KeepAliveSeconds) : System.Threading.Timeout.InfiniteTimeSpan;

    /// <summary>
    /// Applies the rule's "username from banner" option. Call before naming the share. The banner is
    /// server-controlled, so the result is validated and only used when the link gave no user.
    /// </summary>
    static readonly TimeSpan BannerMemory = TimeSpan.FromMinutes(10);
    readonly Dictionary<string, (string? Banner, DateTime At)> banners = new();
    /// <summary>How many times a server was really asked for its banner.</summary>
    public int BannerProbes { get; private set; }

    public Target ApplyBannerUser(Target target, bool linkHasUser)
    {
        // A link or rule that names the user needs no asking; a server may still announce one otherwise.
        if (linkHasUser || (!target.Rule.UserFromBanner && target.Rule.User is { Length: > 0 })) return target;
        // Asking costs a failed sign-in on the server, which some servers count against this PC, so each host is asked once in a while.
        var asked = $"{target.ConnectHost.ToLowerInvariant()}:{target.Port}";
        string? banner = null;
        (string? Banner, DateTime At) seen = default;
        bool known;
        lock (banners) known = banners.TryGetValue(asked, out seen) && DateTime.UtcNow - seen.At < BannerMemory;
        if (known) banner = seen.Banner;
        HostKeyProblem? problem = null;
        for (var attempt = 0; attempt < 2 && !known; attempt++)
        {
            BannerProbes++;
            var info = new ConnectionInfo(target.ConnectHost, target.Port, target.User, new NoneAuthenticationMethod(target.User));
            info.AuthenticationBanner += (_, e) => banner = e.BannerMessage;
            using var probe = new SshClient(info);
            problem = null;
            var verify = Verifier(target, info, p => problem = p);
            probe.HostKeyReceived += (_, e) => verify(e);
            try { probe.Connect(); }
            catch (SshException) when (problem is null) { break; } // "none" is expected to fail
            catch (SshException) { }
            if (problem is null) break;
            Decide(target, problem, passwordAtStake: PasswordAtStake(target, true));
        }
        if (!known && problem is null) lock (banners) banners[asked] = (banner, DateTime.UtcNow);
        if (banner is null) return target;
        // A server set up by SSHExplorer with a password says so: use its account and the saved password.
        if (PasswordBanner.User(banner) is { } announced)
            return target with { User = announced, Rule = target.Rule.Clone().WithPassword() };
        if (!target.Rule.UserFromBanner) return target;
        Match match;
        try { match = Regex.Match(banner, target.Rule.BannerRegex, RegexOptions.None, TimeSpan.FromMilliseconds(250)); }
        catch (Exception e) when (e is RegexMatchTimeoutException or ArgumentException) { return target; }
        var user = match.Success && match.Groups.Count > 1 ? match.Groups[1].Value : "";
        return SshAddress.IsValidUser(user) ? target with { User = user } : target;
    }

    sealed record HostKeyProblem(HostKeyStatus Status, string Type, byte[] Key);

    Action<HostKeyEventArgs> Verifier(Target t, ConnectionInfo info, Action<HostKeyProblem> report)
    {
        // Ask for the key types we already know, so a server's other keys do not look like a change.
        var known = store.KnownHosts.KeyTypes(t.Host, t.Port);
        if (known.Count == 0) known = store.KnownHosts.KeyTypes(t.ConnectHost, t.Port);
        if (known.Count > 0 && t.Policy != HostKeyPolicy.AcceptAll)
        {
            bool Wanted(string algorithm) => known.Any(k => algorithm == k || (k == "ssh-rsa" && algorithm.StartsWith("rsa-sha2-")));
            foreach (var name in info.HostKeyAlgorithms.Keys.Where(a => !Wanted(a)).ToList())
                info.HostKeyAlgorithms.Remove(name);
        }
        return e =>
        {
            var status = KeyStatus(t, e.HostKey);
            if (status == HostKeyStatus.Trusted) { e.CanTrust = true; return; }
            if (status != HostKeyStatus.Revoked && t.Policy == HostKeyPolicy.AcceptAll) { e.CanTrust = true; return; }
            if (status == HostKeyStatus.Unknown && t.Policy == HostKeyPolicy.TrustOnFirstUse && !PasswordAtStake(t, true))
            {
                store.KnownHosts.Add(t.Host, t.Port, e.HostKey);
                e.CanTrust = true;
                return;
            }
            // Decide after the handshake: a dialog here would outlive the key exchange timeout.
            report(new HostKeyProblem(status, e.HostKeyName, e.HostKey));
            e.CanTrust = false;
        };
    }

    /// <summary>
    /// For a ~/.ssh/config alias, OpenSSH records keys under the real host name, so that record counts
    /// when there is none under the alias.
    /// </summary>
    HostKeyStatus KeyStatus(Target t, byte[] key)
    {
        var status = store.KnownHosts.Check(t.Host, t.Port, key);
        return status == HostKeyStatus.Unknown && !t.ConnectHost.Equals(t.Host, StringComparison.OrdinalIgnoreCase)
            ? store.KnownHosts.Check(t.ConnectHost, t.Port, key)
            : status;
    }

    /// <summary>A password would go to a never-seen host without a rule naming exactly that host.</summary>
    static bool PasswordAtStake(Target t, bool unknownHost) =>
        unknownHost && t.Rule.UsePassword && !(t.HasRule && t.Rule.IsExact);

    void Decide(Target t, HostKeyProblem p, bool passwordAtStake)
    {
        var print = KnownHosts.Fingerprint(p.Key);
        if (p.Status == HostKeyStatus.Revoked)
            throw new HostKeyRejectedException($"The host key of {t.Host} has been revoked.\n{print}");
        if (p.Status == HostKeyStatus.Changed)
            throw new HostKeyRejectedException(
                $"The host key of {t.Host} has CHANGED. Someone may be intercepting the connection.\n" +
                $"New key: {p.Type} {print}\nIf the change is expected, forget the old key in Settings.");
        if (!prompter.ConfirmHostKey(t, p.Type, print, passwordAtStake))
            throw new HostKeyRejectedException($"The host key of {t.Host} was not accepted.");
        store.KnownHosts.Add(t.Host, t.Port, p.Key);
    }

    List<IPrivateKeySource> LoadKeys(Target t)
    {
        var sources = new List<IPrivateKeySource>();
        foreach (var path in t.KeyFiles)
        {
            if (path.EndsWith(".pub", StringComparison.OrdinalIgnoreCase)) continue;
            if (!File.Exists(path))
            {
                if (t.ExplicitKey && t.Rule.KeyFile is { Length: > 0 }) throw new FileNotFoundException($"Key file not found: {path}");
                continue;
            }
            if (LoadKey(t, path) is { } key) sources.Add(key);
        }
        return sources;
    }

    PrivateKeyFile? LoadKey(Target t, string path)
    {
        var passphrase = cache.Get(path) ?? store.LoadSecret(Store.SecretKind.Passphrase, path);
        var asked = false;
        var remember = false;
        for (var attempt = 0; attempt < 4; attempt++)
        {
            try
            {
                var key = passphrase is null ? new PrivateKeyFile(path) : new PrivateKeyFile(path, passphrase);
                if (asked)
                {
                    cache.Put(path, passphrase!, t.Rule.PassphraseMinutes);
                    if (remember) store.SaveSecret(Store.SecretKind.Passphrase, path, passphrase!);
                }
                return key;
            }
            catch (Exception e) when (passphrase is null && e is SshPassPhraseNullOrEmptyException) { }
            catch (Exception e) when (passphrase is not null && e is SshException or InvalidOperationException or System.Security.Cryptography.CryptographicException) { }
            catch (Exception e) when (e is SshException or NotSupportedException or FormatException)
            {
                if (t.ExplicitKey) throw new SshException($"Cannot read key {path}: {e.Message}");
                return null;
            }
            if (attempt == 3) break;
            var answer = prompter.AskPassphrase(t, path) ?? throw new SignInCancelledException();
            (passphrase, remember, asked) = (answer.Value, answer.Remember, true);
        }
        throw new SshAuthenticationException($"Wrong passphrase for {path}.");
    }

    List<IPrivateKeySource> AgentKeys(Target t)
    {
        var result = new List<IPrivateKeySource>();
        if (!t.Rule.UseAgent) return result;
        // A .pub file picks one identity out of the agent; a private key file rules the agent out.
        var wanted = t.KeyFiles.Where(f => f.EndsWith(".pub", StringComparison.OrdinalIgnoreCase) && File.Exists(f))
            .Select(f => File.ReadAllText(f).Split(' ', StringSplitOptions.RemoveEmptyEntries))
            .Where(p => p.Length > 1).Select(p => p[1].Trim()).ToHashSet();
        if (t.ExplicitKey && wanted.Count == 0) return result;

        void Collect(Func<IEnumerable<IPrivateKeySource>> request)
        {
            try { result.AddRange(request()); }
            catch (Exception e) when (e is IOException or TimeoutException or SshException or InvalidOperationException
                                        or UnauthorizedAccessException or System.ComponentModel.Win32Exception) { }
        }
        if (agents.OpenSshPipe is { } pipe && PipeExists(pipe))
            Collect(() => new SshAgent(pipe).RequestIdentities());
        if (agents.Pageant && System.Diagnostics.Process.GetProcessesByName("pageant").Length > 0)
            Collect(() => new Pageant().RequestIdentities());
        if (wanted.Count > 0)
            result = result.Where(k => k.HostKeyAlgorithms.Any(a => wanted.Contains(Convert.ToBase64String(a.Data)))).ToList();
        return result;
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    static extern bool WaitNamedPipe(string name, int milliseconds);

    // File.Exists does not work on pipes. Any error but "not found" means the pipe is there.
    static bool PipeExists(string name) =>
        WaitNamedPipe(@"\\.\pipe\" + name, 1) || System.Runtime.InteropServices.Marshal.GetLastWin32Error() != 2;

    /// <param name="record">False for a trial run from the rule editor, which is not a visit.</param>
    public Connection Connect(Target target, bool record = true)
    {
        var (client, info, interactive) = SignIn(target,
            i => new SftpClient(i) { OperationTimeout = TimeSpan.FromSeconds(60) }, record);
        var home = client.WorkingDirectory;
        var connection = new Connection
        {
            Client = client, Info = info, Target = target, Home = home, Interactive = interactive,
            WindowsRemote = Regex.IsMatch(home, "^/[A-Za-z]:"),
        };
        connection.VerifyHostKey = (_, e) => e.CanTrust = KeyStatus(target, e.HostKey) == HostKeyStatus.Trusted
                                                        || target.Policy == HostKeyPolicy.AcceptAll;
        return connection;
    }

    /// <summary>Signs in for a terminal, with everything a share would use.</summary>
    public SshClient ConnectShell(Target target) => SignIn(target, i => new SshClient(i), record: true).Client;

    (T Client, ConnectionInfo Info, bool Interactive) SignIn<T>(Target target, Func<ConnectionInfo, T> create, bool record)
        where T : BaseClient
    {
        var keys = LoadKeys(target);
        keys.AddRange(AgentKeys(target));
        var passwordSubject = Store.PasswordSubject(target.User, target.Host, target.Port);
        var password = target.Rule.UsePassword ? store.LoadSecret(Store.SecretKind.Password, passwordSubject) : null;
        var storedPassword = password is not null;
        var rememberPassword = false;
        var withSecondStage = keys.Count == 0;
        var passwordTries = 0;
        var knownHostAtStart = store.KnownHosts.HasEntry(target.Host, target.Port)
                               || store.KnownHosts.HasEntry(target.ConnectHost, target.Port);

        void Remember()
        {
            if (rememberPassword && password is not null) store.SaveSecret(Store.SecretKind.Password, passwordSubject, password);
            if (record) store.RecordConnection(target.User, target.Host, target.Port, DateTime.UtcNow);
        }

        for (var attempt = 0; attempt < 8; attempt++)
        {
            // Settle the host's identity before asking the user for anything secret.
            if (withSecondStage && target.Rule.UsePassword && password is null)
            {
                if (!knownHostAtStart) { Probe(target); knownHostAtStart = true; }
                var answer = prompter.AskPassword(target) ?? throw new SignInCancelledException();
                (password, rememberPassword, storedPassword) = (answer.Value, answer.Remember, false);
            }

            var methods = new List<AuthenticationMethod>();
            if (keys.Count > 0) methods.Add(new PrivateKeyAuthenticationMethod(target.User, keys.ToArray()));
            var interactive = false;
            var cancelled = false;
            if (withSecondStage)
            {
                if (password is not null) methods.Add(new PasswordAuthenticationMethod(target.User, password));
                var keyboard = new KeyboardInteractiveAuthenticationMethod(target.User);
                var passwordAnswered = false;
                keyboard.AuthenticationPrompt += (_, e) =>
                {
                    foreach (var prompt in e.Prompts)
                    {
                        if (!passwordAnswered && password is not null && prompt.Request.Contains("password", StringComparison.OrdinalIgnoreCase))
                        {
                            prompt.Response = password;
                            passwordAnswered = true;
                            continue;
                        }
                        interactive = true;
                        var answer = cancelled ? null : prompter.AskInteractive(target, e.Instruction, prompt.Request, prompt.IsEchoed);
                        cancelled = answer is null;
                        prompt.Response = answer ?? "";
                    }
                };
                methods.Add(keyboard);
            }

            var info = new ConnectionInfo(target.ConnectHost, target.Port, target.User, methods.ToArray())
            {
                Timeout = TimeSpan.FromSeconds(target.Rule.ConnectSeconds),
            };
            HostKeyProblem? problem = null;
            var verify = Verifier(target, info, p => problem = p);
            var client = create(info);
            client.KeepAliveInterval = KeepAlive(target.Rule);
            client.HostKeyReceived += (_, e) => verify(e);
            try
            {
                client.Connect();
            }
            catch (Exception e)
            {
                client.Dispose();
                if (cancelled) throw new SignInCancelledException();
                if (problem is not null)
                {
                    Decide(target, problem, PasswordAtStake(target, problem.Status == HostKeyStatus.Unknown));
                    knownHostAtStart = true;
                    continue;
                }
                // A known host that no longer offers any of its recorded key types.
                if (e is SshConnectionException && e.Message.Contains("host key", StringComparison.OrdinalIgnoreCase))
                    throw new HostKeyRejectedException($"{target.Host} no longer offers its recorded host key type. {e.Message}");
                // Signed in, then the file channel was refused or closed. Network failures have their own types.
                if (client is SftpClient && info.IsAuthenticated && e.GetType() == typeof(SshException))
                {
                    // The sign-in itself worked, so keep what a terminal will want.
                    Remember();
                    throw new NoSftpException(target, e);
                }
                if (e is not SshAuthenticationException) throw;
                if (!withSecondStage) { withSecondStage = true; continue; }
                if (password is null || ++passwordTries >= 3) throw;
                if (storedPassword) store.DeleteSecret(Store.SecretKind.Password, passwordSubject);
                password = null;
                continue;
            }

            Remember();
            return (client, info, interactive);
        }
        throw new SshAuthenticationException("Could not sign in.");
    }

    /// <summary>Runs a handshake only, to check the host key.</summary>
    void Probe(Target target)
    {
        var info = new ConnectionInfo(target.ConnectHost, target.Port, target.User, new NoneAuthenticationMethod(target.User));
        HostKeyProblem? problem = null;
        var verify = Verifier(target, info, p => problem = p);
        using var probe = new SshClient(info);
        probe.HostKeyReceived += (_, e) => verify(e);
        try { probe.Connect(); }
        catch (SshException) { }
        if (problem is not null) Decide(target, problem, PasswordAtStake(target, problem.Status == HostKeyStatus.Unknown));
    }
}
