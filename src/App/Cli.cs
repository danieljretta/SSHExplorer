using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Renci.SshNet.Common;
using SSHExplorer.Core;

namespace SSHExplorer.App;

/// <summary>
/// The program run from a terminal or by a script or an AI: plain words as commands, text or JSON out, nothing asked.
/// A window never opens for these, except the agent that `open` starts.
/// </summary>
static partial class Cli
{
    // Exit codes, the same for every command (exec passes the server command's own code instead; its own failures are 255).
    public const int Ok = 0, Failed = 1, Usage = 2, NeedsInput = 3, NotFound = 4, NeedsApproval = 5;

    /// <summary>Replaced by tests.</summary>
    internal static Func<ServerStatus> ServerState = () => ServerSetup.Status();
    internal static Func<string, string?, string, (bool Ok, string Message)> Elevate = (verb, arg, nonce) => ServerSetup.Elevate(verb, arg, nonce);
    internal static Func<int, string[], string?> Agent = (timeout, fields) => Ipc.Send(timeout, fields);
    internal static Func<string, bool> StartAgent = StartAgentFor;
    internal static Func<Stream> BinaryOut = () => Console.OpenStandardOutput();

    sealed record Command(string Name, string Usage, string Summary, string[] Examples);

    static readonly Command[] Commands =
    {
        new("status", "status", "Version, whether the agent runs, open shares, and the server.", new[] { "status --json" }),
        new("hosts", "hosts", "Servers that were connected to before.", new[] { "hosts --json" }),
        new("rules", "rules [add|remove] ...", "List, add or remove sign-in rules.",
            new[] { "rules", "rules add lab-vm --user me --key C:\\Users\\me\\.ssh\\id_ed25519 --host-keys first", "rules add nas --user admin --password --read-only", "rules remove lab-vm" }),
        new("library", "library [list|add|remove|move|category|export|import] ...", "Saved hosts in categories up to five levels deep (A/B/C). Export and import a category as a file.",
            new[] { "library --json", "library add me@web1 --name \"Web 1\" --category Work/Servers", "library move me@web1 --to Work/Production", "library category move Work/Servers Work/Hosts", "library export web.json --category Work/Servers", "library import web.json --under Clients/Acme" }),
        new("password", "password set|forget|list <user@host[:port]>", "Saved passwords. The value comes from standard input; it is never shown.",
            new[] { "password set me@lab-vm --password-stdin", "password forget me@lab-vm", "password list" }),
        new("test", "test <user@host[:port]>", "Sign in and hang up again. Says who it signed in as.", new[] { "test me@lab-vm --json" }),
        new("ls", "ls <user@host[:port]> [path]", "List a folder (or describe a file). Relative paths start in the home folder.", new[] { "ls me@lab-vm /var/log --long" }),
        new("cat", "cat <user@host[:port]> <path>", "Print a file. With --json the text is in the result (up to 1 MB).", new[] { "cat me@lab-vm /etc/hostname" }),
        new("get", "get <user@host[:port]> <remote> <local> [--force]", "Download a file. Never replaces a local file without --force.", new[] { "get me@lab-vm /var/log/syslog C:\\temp\\syslog" }),
        new("put", "put <user@host[:port]> <local> <remote> [--force]", "Upload a file. Never replaces a remote file without --force.", new[] { "put me@lab-vm C:\\temp\\a.txt /tmp/a.txt" }),
        new("exec", "exec <user@host[:port]> <command> [--timeout seconds]", "Run one command. The exit code is the command's own. Quote the command as one argument.", new[] { "exec me@lab-vm \"uname -a\" --json" }),
        new("open", "open <user@host[:port]>[/path]", "Mount the server in File Explorer (starts the agent). Shows windows only if a sign-in question needs one.", new[] { "open me@lab-vm" }),
        new("mounts", "mounts", "Open shares, from the running agent.", new[] { "mounts --json" }),
        new("unmount", "unmount <share>", "Remove an open share (the name from `mounts`).", new[] { "unmount me@lab-vm" }),
        new("quit", "quit", "Stop the agent.", new[] { "quit" }),
        new("server", "server status|set|apply|install|uninstall|start|stop|keys ...", "This PC as an SSH server. install, apply, uninstall, start and stop need a person to approve a Windows prompt.",
            new[] { "server status --json", "server set --passwords on --tries 3 --minutes 10 --allow 10.6.0.0/24", "server set --any-address on", "server keys add key.pub", "server apply" }),
        new("help", "help [command]", "This text. With --json it lists every command for a program to read.", new[] { "help --json" }),
        new("version", "version", "The version number.", Array.Empty<string>()),
    };

    static readonly HashSet<string> Flags = new(StringComparer.OrdinalIgnoreCase)
    {
        "json", "password-stdin", "trust-new", "force", "long", "password", "read-only", "help", "yes", "delete-hosts",
    };

    /// <summary>True if the first word is a command of this kind, not one of the older --options.</summary>
    internal static bool IsCli(string[] args) =>
        args.Length > 0 && (args[0] is "-h" or "-?" or "/?" or "--help" || (!args[0].StartsWith("-") && !args[0].StartsWith("/")
            && !args[0].StartsWith("sshe:", StringComparison.OrdinalIgnoreCase)));

    // ---- reading the command line ----

    sealed class Opts
    {
        public readonly List<string> Words = new();
        readonly Dictionary<string, string?> values = new(StringComparer.OrdinalIgnoreCase);
        public bool Has(string name) => values.ContainsKey(name);
        public string? Get(string name) => values.TryGetValue(name, out var v) ? v : null;
        public bool Json => Has("json");

        public static Opts Parse(IEnumerable<string> args)
        {
            var o = new Opts();
            var list = args.ToList();
            for (var i = 0; i < list.Count; i++)
            {
                var a = list[i];
                if (a == "--") { o.Words.AddRange(list.Skip(i + 1)); break; }
                if (!a.StartsWith("--") || a.Length == 2) { o.Words.Add(a); continue; }
                var name = a.Substring(2);
                var eq = name.IndexOf('=');
                if (eq > 0) { o.values[name.Substring(0, eq)] = name.Substring(eq + 1); continue; }
                if (Flags.Contains(name)) { o.values[name] = null; continue; }
                if (i + 1 >= list.Count) throw new UsageException($"--{name} needs a value.");
                o.values[name] = list[++i];
            }
            return o;
        }

        public int Number(string name, int fallback, int min, int max)
        {
            if (Get(name) is not { } text) return fallback;
            if (!int.TryParse(text, out var n) || n < min || n > max) throw new UsageException($"--{name} must be a number from {min} to {max}.");
            return n;
        }

        public bool? OnOff(string name)
        {
            if (Get(name) is not { } text) return null;
            return text.ToLowerInvariant() switch
            {
                "on" or "yes" or "true" or "1" => true,
                "off" or "no" or "false" or "0" => false,
                _ => throw new UsageException($"--{name} must be on or off."),
            };
        }
    }

    sealed class UsageException(string message) : Exception(message);
    sealed class CliException(string code, string message, int exit = Failed) : Exception(message)
    {
        public string Code { get; } = code;
        public int Exit { get; } = exit;
    }

    // ---- the answers to sign-in questions: none, unless the command line gave them ----

    sealed class CliPrompter(string? secret, bool trustNew) : IPrompter
    {
        public string? Needed;
        public (string Type, string Fingerprint)? Unknown;
        int used;

        public bool ConfirmHostKey(Target target, string keyType, string fingerprint, bool passwordAtStake)
        {
            Unknown = (keyType, fingerprint);
            return trustNew;
        }

        Secret? Answer(string what)
        {
            if (secret is null) { Needed ??= what; return null; }
            // A wrong one is not tried again and again.
            if (used++ > 0) { Needed = what + "-rejected"; return null; }
            return new Secret(secret, false);
        }

        public Secret? AskPassword(Target target) => Answer("password");
        public Secret? AskPassphrase(Target target, string keyFile) => Answer("passphrase");
        public string? AskInteractive(Target target, string instruction, string prompt, bool echo) { Needed ??= "interactive"; return null; }
    }

    // ---- running ----

    sealed class Run
    {
        public required Store Store { get; init; }
        public required TextReader In { get; init; }
        public required TextWriter Out { get; init; }
        public required TextWriter Err { get; init; }
        public required Opts Opts { get; init; }
        public string Command = "";
        public CliPrompter Prompter = new(null, false);
        /// <summary>The password or passphrase from standard input, if --password-stdin was given.</summary>
        public string? Secret;
    }

    internal static int Execute(string[] args, TextReader stdin, TextWriter stdout, TextWriter stderr, Store store)
    {
        Opts opts;
        try { opts = Opts.Parse(args); }
        catch (UsageException e) { stderr.WriteLine(e.Message); return Usage; }
        var run = new Run { Store = store, In = stdin, Out = stdout, Err = stderr, Opts = opts };
        try
        {
            if (opts.Has("help") || args[0] is "-h" or "-?" or "/?") { Help(run, opts.Words.FirstOrDefault(w => Commands.Any(c => c.Name == w))); return Ok; }
            if (opts.Words.Count == 0) throw new UsageException("Say what to do. Try: help");
            run.Command = opts.Words[0].ToLowerInvariant();
            string? secret = null;
            if (opts.Has("password-stdin")) secret = stdin.ReadLine() ?? throw new UsageException("--password-stdin needs a line on standard input.");
            run.Secret = secret;
            run.Prompter = new CliPrompter(secret, opts.Has("trust-new"));
            return Dispatch(run);
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            return Report(run, e);
        }
    }

    static int Dispatch(Run r)
    {
        var rest = r.Opts.Words.Skip(1).ToList();
        switch (r.Command)
        {
            case "help": Help(r, rest.FirstOrDefault()); return Ok;
            case "version": Say(r, new Dictionary<string, object?> { ["version"] = Installer.Version }, Installer.Version); return Ok;
            case "status": return Status(r);
            case "hosts": return Hosts(r);
            case "rules": return Rules(r, rest);
            case "library": return LibraryCommand(r, rest);
            case "password": return PasswordCommand(r, rest);
            case "test": return TestSignIn(r, rest);
            case "ls": return List(r, rest);
            case "cat": return Cat(r, rest);
            case "get": return Get(r, rest);
            case "put": return Put(r, rest);
            case "exec": return Exec(r, rest);
            case "open": return Open(r, rest);
            case "mounts": return Mounts(r);
            case "unmount": return Unmount(r, rest);
            case "quit": return Quit(r);
            case "server": return ServerCommand(r, rest);
            default: throw new UsageException($"Unknown command \"{r.Command}\". Try: help");
        }
    }

    /// <summary>Turns a failure into a message, a code and an exit code.</summary>
    static int Report(Run r, Exception e)
    {
        var (code, message, exit) = e switch
        {
            UsageException u => ("usage", u.Message, Usage),
            CliException c => (c.Code, c.Message, c.Exit),
            HostKeyRejectedException h when r.Prompter.Unknown is { } k =>
                ("unknown-host-key", $"The server's key is not trusted yet ({k.Type} {k.Fingerprint}). Check that fingerprint, then repeat with --trust-new.", NeedsInput),
            HostKeyRejectedException h => ("host-key", h.Message, Failed),
            SignInCancelledException when r.Prompter.Needed is "password-rejected" or "passphrase-rejected" =>
                ("bad-password", "The password or passphrase was not accepted.", Failed),
            SignInCancelledException => NeedsMessage(r.Prompter.Needed),
            NoSftpException n => ("no-sftp", n.Message, Failed),
            SshAuthenticationException a => ("auth-failed", "Sign-in failed: " + a.Message, Failed),
            FormatException f => ("usage", f.Message, Usage),
            ArgumentException a => ("usage", a.Message, Usage),
            RemoteTools.AlreadyExistsException x => ("exists", x.Message, Failed),
            FileNotFoundException f => ("not-found", f.Message, NotFound),
            SocketException s => ("unreachable", "Could not reach the server: " + s.Message, Failed),
            SshConnectionException s => ("unreachable", "Could not connect: " + s.Message, Failed),
            Renci.SshNet.Common.SftpPathNotFoundException s => ("not-found", s.Message, NotFound),
            System.TimeoutException t => ("timeout", "Timed out. " + t.Message, Failed),
            Renci.SshNet.Common.SshOperationTimeoutException t => ("timeout", "Timed out. " + t.Message, Failed),
            _ => ("error", e.Message, Failed),
        };
        if (r.Command == "exec" && exit is Failed or NeedsInput or NotFound) exit = 255;
        if (r.Opts.Json) r.Out.WriteLine(Json(new Dictionary<string, object?> { ["ok"] = false, ["code"] = code, ["error"] = message }));
        else r.Err.WriteLine(message);
        Env.Log($"cli {r.Command}: {code}: {message}");
        return exit;
    }

    static (string, string, int) NeedsMessage(string? needed) => needed switch
    {
        "password" => ("needs-password", "A password is needed. Pass it on standard input with --password-stdin, or save one first: password set <user@host> --password-stdin", NeedsInput),
        "passphrase" => ("needs-passphrase", "A key passphrase is needed. Pass it on standard input with --password-stdin.", NeedsInput),
        "interactive" => ("needs-interaction", "The server asks questions (two-factor or similar) that cannot be answered here.", NeedsInput),
        _ => ("cancelled", "Sign-in was cancelled.", NeedsInput),
    };

    // ---- output ----

    static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        // Keep quotes and apostrophes readable instead of \u0027.
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };
    static string Json(object o) => JsonSerializer.Serialize(o, JsonOptions);

    /// <summary>JSON when asked for, otherwise the text.</summary>
    static void Say(Run r, Dictionary<string, object?> data, string text)
    {
        if (r.Opts.Json)
        {
            var all = new Dictionary<string, object?> { ["ok"] = true };
            foreach (var kv in data) all[kv.Key] = kv.Value;
            r.Out.WriteLine(Json(all));
        }
        else if (text.Length > 0) r.Out.WriteLine(text);
    }

    static string Date(DateTime utc) => utc.ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture);

    // ---- help ----

    static void Help(Run r, string? command)
    {
        var chosen = command is null ? Commands : Commands.Where(c => c.Name == command).ToArray();
        if (r.Opts.Json)
        {
            Say(r, new Dictionary<string, object?>
            {
                ["commands"] = chosen.Select(c => new { name = c.Name, usage = c.Usage, summary = c.Summary, examples = c.Examples }).ToList(),
                ["options"] = new Dictionary<string, string>
                {
                    ["--json"] = "Machine-readable output: one JSON object per command, with ok true or false.",
                    ["--password-stdin"] = "Read a password or key passphrase from the first line of standard input.",
                    ["--trust-new"] = "Accept a server key never seen before. A changed key is always refused.",
                    ["--force"] = "Let get and put replace an existing file.",
                },
                ["exitCodes"] = new Dictionary<string, string>
                {
                    ["0"] = "ok", ["1"] = "failed", ["2"] = "usage", ["3"] = "needs input: a password, passphrase or a host key to trust",
                    ["4"] = "not found, or the agent is not running", ["5"] = "needs a person to approve a Windows prompt, or it was declined",
                    ["exec"] = "the command's own exit code; 255 if SSHExplorer itself failed",
                },
            }, "");
            return;
        }
        var w = r.Out;
        if (command is null)
        {
            w.WriteLine("SSHExplorer command line. Run: sshe <command> [options]");
            w.WriteLine();
        }
        foreach (var c in chosen)
        {
            w.WriteLine($"  {c.Usage}");
            w.WriteLine($"      {c.Summary}");
            foreach (var e in c.Examples) w.WriteLine($"      e.g. sshe {e}");
        }
        if (command is null)
        {
            w.WriteLine();
            w.WriteLine("Options for every command: --json (machine-readable), --password-stdin (password or passphrase on stdin),");
            w.WriteLine("  --trust-new (accept a server key not seen before; a changed key is always refused).");
            w.WriteLine("An address is user@host, user@host:port or sshe://user@host:port. Rules, saved passwords and trusted keys");
            w.WriteLine("are the same ones the app uses. Nothing here asks a question; what is missing is reported with exit code 3.");
            w.WriteLine("Exit codes: 0 ok, 1 failed, 2 usage, 3 needs input, 4 not found/agent not running, 5 needs approval. (exec: the command's own code, 255 on our own failure.)");
        }
    }

    // ---- status and lists ----

    static List<Dictionary<string, object?>> MountList(Run r, out bool agentRunning)
    {
        var reply = Agent(1500, new[] { "MOUNTS" });
        agentRunning = reply != null && reply.StartsWith("OK");
        var list = new List<Dictionary<string, object?>>();
        if (!agentRunning) return list;
        foreach (var item in reply!.Split('\t').Skip(1).Where(s => s.Length > 0))
        {
            var p = item.Split('|');
            if (p.Length < 4) continue;
            list.Add(new Dictionary<string, object?> { ["share"] = p[0], ["state"] = p[1], ["kept"] = p[2], ["readOnly"] = p[3] == "1", ["path"] = @"\\sshe\" + p[0] });
        }
        return list;
    }

    static int Status(Run r)
    {
        var mounts = MountList(r, out var running);
        var server = ServerState();
        var s = r.Store.LoadServer();
        var data = new Dictionary<string, object?>
        {
            ["version"] = Installer.Version,
            ["agentRunning"] = running,
            ["mounts"] = mounts,
            ["server"] = new Dictionary<string, object?>
            {
                ["installed"] = server.Installed, ["running"] = server.Running, ["passwordLogin"] = s.PasswordLogin, ["passwordChecked"] = s.PasswordChecked != null,
                ["applied"] = s.IsApplied, ["address"] = ServerSetup.LocalAddress(),
            },
        };
        var text = new StringBuilder();
        text.AppendLine($"SSHExplorer {Installer.Version}");
        text.AppendLine($"agent: {(running ? "running" : "not running")}");
        text.AppendLine(mounts.Count == 0 ? "shares: none" : "shares: " + string.Join(", ", mounts.Select(m => $"{m["share"]} ({m["state"]})")));
        text.Append($"server: {(!server.Installed ? "not installed" : server.Running ? "running" : "stopped")}"
                    + (server.Installed ? $", passwords {(s.PasswordLogin ? "on" : "off")}, {(s.IsApplied ? "applied" : "not applied")}" : ""));
        Say(r, data, text.ToString());
        return Ok;
    }

    static int Hosts(Run r)
    {
        var list = r.Store.LoadHistory().OrderByDescending(h => h.LastConnectedUtc).ToList();
        Say(r, new Dictionary<string, object?>
        {
            ["hosts"] = list.Select(h => new { host = h.Host, user = h.User, port = h.Port, lastConnectedUtc = h.LastConnectedUtc, firstConnectedUtc = h.FirstConnectedUtc }).ToList(),
        }, list.Count == 0 ? "No hosts yet." : string.Join("\n", list.Select(h => $"{h.User}@{h.Host}:{h.Port}  last {Date(h.LastConnectedUtc)}")));
        return Ok;
    }

    // ---- rules ----

    static object RuleInfo(Rule x) => new
    {
        id = x.Id, enabled = x.Enabled, host = x.Pattern, port = x.Port, user = x.User, keyFile = x.KeyFile,
        agent = x.UseAgent, password = x.UsePassword, hostKeys = x.HostKeyPolicy switch { null => "default", HostKeyPolicy.Ask => "ask", HostKeyPolicy.TrustOnFirstUse => "first", _ => "any" },
        readOnly = x.ReadOnly, keep = x.Mount switch { MountMode.None => "open", MountMode.Timed => "timed", _ => "always" }, drive = x.DriveLetter,
    };

    static int Rules(Run r, List<string> rest)
    {
        if (rest.Count == 0)
        {
            var rules = r.Store.LoadConfig().Rules;
            Say(r, new Dictionary<string, object?> { ["rules"] = rules.Select(RuleInfo).ToList() },
                rules.Count == 0 ? "No rules." : string.Join("\n", rules.Select(x =>
                    $"{x.Pattern}{(x.Port is { } p ? ":" + p : "")}  user {x.User ?? "-"}  {(x.UsePassword ? "password" : x.KeyFile != null ? "key " + x.KeyFile : "agent/default keys")}{(x.Enabled ? "" : "  (off)")}")));
            return Ok;
        }
        switch (rest[0])
        {
            case "add": return AddRule(r, rest.Skip(1).ToList());
            case "remove": return RemoveRule(r, rest.Skip(1).ToList());
            default: throw new UsageException("rules: use add or remove, or nothing to list.");
        }
    }

    static int AddRule(Run r, List<string> rest)
    {
        if (rest.Count != 1) throw new UsageException("rules add <host> [--user U] [--port N] [--key FILE | --password] [--host-keys ask|first|any] [--read-only] [--keep open|timed|always] [--drive X] [--force]");
        var o = r.Opts;
        var rule = new Rule { Pattern = rest[0], User = o.Get("user"), Port = o.Get("port") is null ? null : o.Number("port", 22, 1, 65535) };
        if (o.Has("password") && o.Get("key") != null) throw new UsageException("Use a key or a password for one rule, not both.");
        if (o.Has("password")) { rule.UsePassword = true; rule.UseAgent = false; }
        else if (o.Get("key") is { } key) rule.KeyFile = key.Trim('"');
        rule.HostKeyPolicy = o.Get("host-keys") switch
        {
            null => null, "ask" => HostKeyPolicy.Ask, "first" => HostKeyPolicy.TrustOnFirstUse, "any" => HostKeyPolicy.AcceptAll,
            _ => throw new UsageException("--host-keys must be ask, first or any."),
        };
        rule.ReadOnly = o.Has("read-only");
        rule.Mount = o.Get("keep") switch
        {
            null or "open" => MountMode.None, "timed" => MountMode.Timed, "always" => MountMode.Permanent,
            _ => throw new UsageException("--keep must be open, timed or always."),
        };
        rule.DriveLetter = o.Get("drive")?.TrimEnd(':').ToUpperInvariant();
        if (rule.Validate() is { } problem) throw new UsageException(problem);

        var added = false;
        r.Store.UpdateConfig(c =>
        {
            var same = c.Rules.FindIndex(x => x.Pattern.Equals(rule.Pattern, StringComparison.OrdinalIgnoreCase) && x.Port == rule.Port);
            if (same >= 0)
            {
                if (!o.Has("force")) throw new CliException("exists", $"A rule for {rule.Pattern} already exists. Use --force to replace it.", Failed);
                rule.Id = c.Rules[same].Id;
                c.Rules[same] = rule;
            }
            else { c.Add(rule); added = true; }
        });
        Agent(2000, new[] { "RULES" });
        Say(r, new Dictionary<string, object?> { ["rule"] = RuleInfo(rule), ["added"] = added }, $"{(added ? "Added" : "Replaced")} the rule for {rule.Pattern}.");
        return Ok;
    }

    static int RemoveRule(Run r, List<string> rest)
    {
        if (rest.Count != 1) throw new UsageException("rules remove <host or id> [--port N]");
        var what = rest[0];
        var port = r.Opts.Get("port") is null ? (int?)null : r.Opts.Number("port", 22, 1, 65535);
        var removed = 0;
        r.Store.UpdateConfig(c => removed = c.Rules.RemoveAll(x =>
            (Guid.TryParse(what, out var id) && x.Id == id) || (x.Pattern.Equals(what, StringComparison.OrdinalIgnoreCase) && (port is null || x.Port == port))));
        if (removed == 0) throw new CliException("not-found", $"No rule for {what}.", NotFound);
        Agent(2000, new[] { "RULES" });
        Say(r, new Dictionary<string, object?> { ["removed"] = removed }, $"Removed {removed} rule{(removed == 1 ? "" : "s")}.");
        return Ok;
    }

    // ---- saved passwords ----

    static int PasswordCommand(Run r, List<string> rest)
    {
        if (rest.Count >= 1 && rest[0] == "list")
        {
            var subjects = r.Store.SecretSubjects().Where(s => s.Kind == Store.SecretKind.Password).Select(s => s.Subject).ToList();
            Say(r, new Dictionary<string, object?> { ["passwords"] = subjects }, subjects.Count == 0 ? "No saved passwords." : string.Join("\n", subjects));
            return Ok;
        }
        if (rest.Count != 2 || rest[0] is not ("set" or "forget")) throw new UsageException("password set|forget <user@host[:port]>, or password list");
        var a = ParseAddress(rest[1]);
        var user = a.User ?? throw new UsageException("Give the user: user@host");
        var subject = Store.PasswordSubject(user, a.Host, a.Port ?? 22);
        if (rest[0] == "forget")
        {
            if (r.Store.LoadSecret(Store.SecretKind.Password, subject) is null) throw new CliException("not-found", $"No saved password for {subject}.", NotFound);
            r.Store.DeleteSecret(Store.SecretKind.Password, subject);
            Say(r, new Dictionary<string, object?> { ["forgotten"] = subject }, $"Forgot the password for {subject}.");
            return Ok;
        }
        if (!r.Opts.Has("password-stdin")) throw new UsageException("The password is read from standard input: add --password-stdin and pipe it in.");
        if (string.IsNullOrEmpty(r.Secret)) throw new UsageException("The password on standard input was empty.");
        r.Store.SaveSecret(Store.SecretKind.Password, subject, r.Secret!);
        Say(r, new Dictionary<string, object?> { ["saved"] = subject }, $"Saved the password for {subject}.");
        return Ok;
    }

    // ---- connecting ----

    static SshAddress ParseAddress(string text)
    {
        text = text.Trim();
        if (text.StartsWith("ssh://", StringComparison.OrdinalIgnoreCase)) text = "sshe://" + text.Substring(6);
        else if (!text.Contains("://")) text = "sshe://" + text;
        return SshAddress.Parse(text);
    }

    static Target Resolve(Run r, SshAddress address)
    {
        var connector = NewConnector(r);
        var target = Resolver.Resolve(address, r.Store.LoadConfig(), SshConfig.Load(Path.Combine(r.Store.UserSshFolder, "config")),
            r.Store.UserSshFolder, Environment.UserName);
        return connector.ApplyBannerUser(target, address.User != null);
    }

    static Connector NewConnector(Run r) => new(r.Store, r.Prompter, null, new AgentOptions());

    static (Connector.Connection Connection, Target Target, SshAddress Address) ConnectFiles(Run r, string text)
    {
        var address = ParseAddress(text);
        var connector = NewConnector(r);
        var target = connector.ApplyBannerUser(Resolver.Resolve(address, r.Store.LoadConfig(),
            SshConfig.Load(Path.Combine(r.Store.UserSshFolder, "config")), r.Store.UserSshFolder, Environment.UserName), address.User != null);
        return (connector.Connect(target, record: false), target, address);
    }

    static int TestSignIn(Run r, List<string> rest)
    {
        if (rest.Count != 1) throw new UsageException("test <user@host[:port]>");
        var address = ParseAddress(rest[0]);
        var before = Resolver.Resolve(address, r.Store.LoadConfig(), SshConfig.Load(Path.Combine(r.Store.UserSshFolder, "config")),
            r.Store.UserSshFolder, Environment.UserName);
        var (c, target, _) = ConnectFiles(r, rest[0]);
        using (c)
            Say(r, new Dictionary<string, object?>
            {
                ["host"] = target.Host, ["port"] = target.Port, ["user"] = target.User, ["userFromServer"] = target.User != before.User,
                ["home"] = c.Home, ["windowsServer"] = c.WindowsRemote, ["rule"] = target.HasRule ? target.Rule.Pattern : null,
            }, $"Signed in as {target.User}@{target.Host}:{target.Port}{(target.User != before.User ? " (the name the server announced)" : "")}. Home: {c.Home}");
        return Ok;
    }

    // ---- files ----

    static string PathArg(List<string> rest, int index, SshAddress a) =>
        rest.Count > index ? rest[index] : (a.Path.Length > 0 ? a.Path : "");

    static int List(Run r, List<string> rest)
    {
        if (rest.Count is < 1 or > 2) throw new UsageException("ls <user@host[:port]> [path]");
        var (c, target, address) = ConnectFiles(r, rest[0]);
        using (c)
        {
            var path = PathArg(rest, 1, address);
            var entries = RemoteTools.List(c, path);
            var listing = new Dictionary<string, object?>
            {
                ["path"] = RemoteTools.Resolve(c, path),
                ["entries"] = entries.Select(e => new { name = e.Name, path = e.Path, type = e.IsDirectory ? "dir" : e.IsLink ? "link" : "file", size = e.Size, modifiedUtc = e.ModifiedUtc, mode = e.Mode }).ToList(),
            };
            Say(r, listing, string.Join("\n", entries.Select(e => r.Opts.Has("long")
                ? $"{(e.IsDirectory ? "d" : e.IsLink ? "l" : "-")}{e.Mode} {e.Size,12} {Date(e.ModifiedUtc)} {e.Name}{(e.IsDirectory ? "/" : "")}"
                : e.Name + (e.IsDirectory ? "/" : ""))));
        }
        return Ok;
    }

    static int Cat(Run r, List<string> rest)
    {
        if (rest.Count < 1 || rest.Count > 2) throw new UsageException("cat <user@host[:port]> <path>");
        var (c, _, address) = ConnectFiles(r, rest[0]);
        using (c)
        {
            var path = PathArg(rest, 1, address);
            if (path.Length == 0) throw new UsageException("cat needs a file path.");
            if (r.Opts.Json)
            {
                using var buffer = new MemoryStream();
                if (c.Client.GetAttributes(RemoteTools.Resolve(c, path)).Size > 1_000_000) throw new CliException("too-big", "The file is over 1 MB. Use get to save it, or cat without --json.", Failed);
                RemoteTools.Read(c, path, buffer);
                Say(r, new Dictionary<string, object?> { ["path"] = RemoteTools.Resolve(c, path), ["size"] = buffer.Length, ["text"] = new UTF8Encoding(false).GetString(buffer.ToArray()) }, "");
            }
            else
            {
                var stream = BinaryOut();
                RemoteTools.Read(c, path, stream);
                stream.Flush();
            }
        }
        return Ok;
    }

    static int Get(Run r, List<string> rest)
    {
        if (rest.Count != 3) throw new UsageException("get <user@host[:port]> <remote> <local> [--force]");
        var (c, _, _) = ConnectFiles(r, rest[0]);
        using (c)
        {
            var bytes = RemoteTools.Download(c, rest[1], rest[2], r.Opts.Has("force"));
            Say(r, new Dictionary<string, object?> { ["remote"] = RemoteTools.Resolve(c, rest[1]), ["local"] = Path.GetFullPath(rest[2]), ["bytes"] = bytes }, $"Saved {bytes} bytes to {rest[2]}.");
        }
        return Ok;
    }

    static int Put(Run r, List<string> rest)
    {
        if (rest.Count != 3) throw new UsageException("put <user@host[:port]> <local> <remote> [--force]");
        if (!File.Exists(rest[1])) throw new CliException("not-found", $"{rest[1]} was not found.", NotFound);
        var (c, _, _) = ConnectFiles(r, rest[0]);
        using (c)
        {
            var bytes = RemoteTools.Upload(c, rest[1], rest[2], r.Opts.Has("force"));
            Say(r, new Dictionary<string, object?> { ["local"] = Path.GetFullPath(rest[1]), ["remote"] = RemoteTools.Resolve(c, rest[2]), ["bytes"] = bytes }, $"Sent {bytes} bytes to {rest[2]}.");
        }
        return Ok;
    }

    static int Exec(Run r, List<string> rest)
    {
        if (rest.Count < 2) throw new UsageException("exec <user@host[:port]> <command> [--timeout seconds]");
        var command = string.Join(" ", rest.Skip(1));
        var seconds = r.Opts.Number("timeout", 60, 1, 3600);
        var address = ParseAddress(rest[0]);
        var connector = NewConnector(r);
        var target = connector.ApplyBannerUser(Resolver.Resolve(address, r.Store.LoadConfig(),
            SshConfig.Load(Path.Combine(r.Store.UserSshFolder, "config")), r.Store.UserSshFolder, Environment.UserName), address.User != null);
        using var client = connector.ConnectShell(target);
        var result = RemoteTools.Exec(client, command, TimeSpan.FromSeconds(seconds));
        if (r.Opts.Json)
            Say(r, new Dictionary<string, object?> { ["exitCode"] = result.ExitCode, ["stdout"] = result.Output, ["stderr"] = result.Error }, "");
        else
        {
            r.Out.Write(result.Output);
            r.Err.Write(result.Error);
        }
        return result.ExitCode;
    }

    // ---- the agent ----

    static bool StartAgentFor(string url)
    {
        try
        {
            // Through the shell, so the agent does not inherit this command's output: a caller reading it would wait for the agent to end.
            using var p = Process.Start(new ProcessStartInfo(ServerSetup.Self, "--link " + url) { UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden });
            return p != null;
        }
        catch (Win32Exception) { return false; }
    }

    static int Open(Run r, List<string> rest)
    {
        if (rest.Count != 1) throw new UsageException("open <user@host[:port]>[/path]");
        var address = ParseAddress(rest[0]);
        var url = address.ToUrl();
        var reply = Agent(10000, new[] { "LINK", url });
        if (reply == null && !StartAgent(url)) throw new CliException("agent", "The agent could not be started.", Failed);
        // The share exists once the sign-in is done; wait for it.
        var seconds = r.Opts.Number("timeout", 90, 5, 600);
        var until = DateTime.UtcNow.AddSeconds(seconds);
        var wanted = address.User is null ? null : UncPath.ShareName(address.User, address.Host, address.Port ?? 22);
        while (DateTime.UtcNow < until)
        {
            var mounts = MountList(r, out _);
            var found = mounts.FirstOrDefault(m => wanted is null
                ? ((string)m["share"]!).IndexOf(address.Host, StringComparison.OrdinalIgnoreCase) >= 0
                : string.Equals((string)m["share"]!, wanted, StringComparison.OrdinalIgnoreCase));
            if (found != null)
            {
                Say(r, new Dictionary<string, object?> { ["share"] = found["share"], ["path"] = found["path"] }, (string)found["path"]!);
                return Ok;
            }
            System.Threading.Thread.Sleep(500);
        }
        throw new CliException("timeout", "The share did not appear. A sign-in question may be waiting in a window, or the server is not reachable.", Failed);
    }

    static int Mounts(Run r)
    {
        var mounts = MountList(r, out var running);
        if (!running) throw new CliException("agent-not-running", "The agent is not running, so no shares are open.", NotFound);
        Say(r, new Dictionary<string, object?> { ["mounts"] = mounts },
            mounts.Count == 0 ? "No shares." : string.Join("\n", mounts.Select(m => $"{m["path"]}  {m["state"]}  {m["kept"]}{((bool)m["readOnly"]! ? "  read-only" : "")}")));
        return Ok;
    }

    static int Unmount(Run r, List<string> rest)
    {
        if (rest.Count != 1) throw new UsageException("unmount <share>");
        var share = rest[0].StartsWith(@"\\sshe\", StringComparison.OrdinalIgnoreCase) ? rest[0].Substring(7).TrimEnd('\\') : rest[0];
        var reply = Agent(5000, new[] { "UNMOUNT", share });
        if (reply == null) throw new CliException("agent-not-running", "The agent is not running.", NotFound);
        if (!reply.StartsWith("OK")) throw new CliException("not-found", reply.Replace("ERR\t", ""), NotFound);
        Say(r, new Dictionary<string, object?> { ["unmounted"] = share }, $"Removed {share}.");
        return Ok;
    }

    static int Quit(Run r)
    {
        var reply = Agent(3000, new[] { "QUIT" });
        Say(r, new Dictionary<string, object?> { ["wasRunning"] = reply != null }, reply != null ? "The agent is stopping." : "The agent was not running.");
        return Ok;
    }

    // ---- the server ----

    static string KeyFilePath(Run r) => Path.Combine(r.Store.UserSshFolder, "authorized_keys");

    static string ReadKeys(Run r) => File.Exists(KeyFilePath(r)) ? File.ReadAllText(KeyFilePath(r)) : "";

    static object SettingsInfo(ServerSettings s) => new
    {
        passwordLogin = s.PasswordLogin, passwordChecked = s.PasswordChecked != null, anyAddress = s.AnyAddress, limitTries = s.LimitTries, maxTries = s.MaxTries, resetMinutes = s.ResetMinutes,
        publicNetworks = s.PublicNetworks, allow = s.Ranges(), applied = s.IsApplied,
    };

    static int ServerCommand(Run r, List<string> rest)
    {
        if (rest.Count == 0) throw new UsageException("server status|set|check-password|apply|install|uninstall|start|stop|keys ...");
        switch (rest[0])
        {
            case "status": return ServerStatusCommand(r);
            case "set": return ServerSet(r);
            case "check-password": return ServerCheckPassword(r);
            case "keys": return ServerKeys(r, rest.Skip(1).ToList());
            case "apply": case "install": return ServerRequestVerb(r, rest[0]);
            case "start": case "stop": return ServerSimpleVerb(r, rest[0]);
            case "uninstall":
                if (!r.Opts.Has("yes")) throw new UsageException("uninstall removes OpenSSH Server and its settings from this PC. Repeat with --yes if that is meant.");
                return ServerSimpleVerb(r, "uninstall");
            default: throw new UsageException("server status|set|check-password|apply|install|uninstall|start|stop|keys ...");
        }
    }

    static int ServerStatusCommand(Run r)
    {
        var status = ServerState();
        var s = r.Store.LoadServer();
        var text = ReadKeys(r);
        var keys = AuthorizedKeysFile.Keys(text);
        Say(r, new Dictionary<string, object?>
        {
            ["installed"] = status.Installed, ["running"] = status.Running, ["address"] = ServerSetup.LocalAddress(),
            ["guard"] = GuardText(s),
            ["settings"] = SettingsInfo(s), ["keysFile"] = KeyFilePath(r),
            ["keys"] = keys.Select(k => new { name = k.Name, type = k.Kind, fingerprint = k.Fingerprint }).ToList(),
            ["otherKeyLines"] = AuthorizedKeysFile.Other(text),
        }, $"{(!status.Installed ? "not installed" : status.Running ? "running" : "stopped")}; passwords {(s.PasswordLogin ? "on" : "off")}; "
           + $"{keys.Count} key{(keys.Count == 1 ? "" : "s")}; {(s.IsApplied ? "applied" : "settings not applied yet")}"
           + (GuardText(s) == "not running" ? "; WARNING: the wrong-password limit is not running, run: server apply" : ""));
        return Ok;
    }

    /// <summary>"off" when no limit is wanted or applied, else whether the guard enforcing it has checked in lately.</summary>
    internal static Func<bool> GuardAlive = () => ServerSetup.GuardIsAlive();
    static string GuardText(ServerSettings s) => !(s.IsApplied && s.PasswordLogin && s.LimitTries) ? "off" : GuardAlive() ? "running" : "not running";

    /// <summary>Replaced by tests, so no real sign-in is tried.</summary>
    internal static Func<string, (bool Ok, string Message)> VerifyPassword = WindowsAccount.Verify;

    /// <summary>Password sign-in can only be turned on after this: the Windows password, strong and really this account's.</summary>
    static int ServerCheckPassword(Run r)
    {
        if (r.Secret == null) throw new UsageException("The Windows password is read from standard input: add --password-stdin and pipe it in.");
        var (ok, message) = WindowsAccount.Confirm(r.Store, r.Secret, VerifyPassword);
        if (!ok) throw new CliException("weak-password", message, Failed);
        Say(r, new Dictionary<string, object?> { ["checked"] = true }, "Password accepted. Now: server set --passwords on");
        return Ok;
    }

    static int ServerSet(Run r)
    {
        var o = r.Opts;
        r.Store.UpdateServer(s =>
        {
            if (o.OnOff("passwords") is { } p) s.PasswordLogin = p;
            if (o.OnOff("limit") is { } l) s.LimitTries = l;
            if (o.Get("tries") != null) s.MaxTries = o.Number("tries", s.MaxTries, 1, 20);
            if (o.Get("minutes") != null) s.ResetMinutes = o.Number("minutes", s.ResetMinutes, 1, 1440);
            if (o.OnOff("public-networks") is { } pn) s.PublicNetworks = pn;
            if (o.OnOff("any-address") is { } any) s.AnyAddress = any;
            if (o.Get("allow") is { } allow) s.ExtraAddresses = allow.Equals("none", StringComparison.OrdinalIgnoreCase) ? "" : string.Join(", ", ServerSettings.ParseRanges(allow));
            s.Validate();
        });
        var now = r.Store.LoadServer();
        Say(r, new Dictionary<string, object?> { ["settings"] = SettingsInfo(now) }, now.IsApplied ? "Saved. Already applied." : "Saved. Not applied yet: run server apply.");
        return Ok;
    }

    static (string Id, string Text) KeyArgument(Run r, List<string> rest)
    {
        if (rest.Count < 2) throw new UsageException("server keys add <file or - for standard input>, or server keys remove <fingerprint or name>");
        return (rest[0], rest[1]);
    }

    static int ServerKeys(Run r, List<string> rest)
    {
        if (rest.Count == 0 || rest[0] == "list") return ServerStatusKeys(r);
        var (verb, what) = KeyArgument(r, rest);
        var before = ReadKeys(r);
        string after;
        if (verb == "add")
        {
            var input = what == "-" ? r.In.ReadToEnd() : File.Exists(what) ? File.ReadAllText(what) : throw new CliException("not-found", $"{what} was not found.", NotFound);
            var lines = input.Replace("\r", "").Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && l[0] != '#').ToList();
            if (lines.Count == 0) throw new UsageException("No public key found.");
            var added = 0;
            after = before;
            foreach (var line in lines)
            {
                var next = AuthorizedKeysFile.Add(after, ServerKey.Parse(line, lines.Count == 1 ? r.Opts.Get("name") : null));
                if (next != after) { after = next; added++; }
            }
            if (added == 0) throw new CliException("exists", "Already in the list.", Failed);
            ServerSetup.WriteKeys(KeyFilePath(r), after);
            Say(r, new Dictionary<string, object?> { ["added"] = added }, $"Added {added} key{(added == 1 ? "" : "s")} to {KeyFilePath(r)}. Effective at once.");
            return Ok;
        }
        if (verb == "remove")
        {
            var gone = AuthorizedKeysFile.Keys(before).Where(k => k.Fingerprint == what || k.Name.Equals(what, StringComparison.OrdinalIgnoreCase)).ToList();
            if (gone.Count == 0) throw new CliException("not-found", $"No key matches {what}.", NotFound);
            if (gone.Count > 1 && !r.Opts.Has("force")) throw new CliException("ambiguous", $"{gone.Count} keys match; use the fingerprint, or --force to remove all of them.", Failed);
            after = before;
            foreach (var k in gone) after = AuthorizedKeysFile.Remove(after, k);
            ServerSetup.WriteKeys(KeyFilePath(r), after);
            Say(r, new Dictionary<string, object?> { ["removed"] = gone.Count }, $"Removed {gone.Count} key{(gone.Count == 1 ? "" : "s")}.");
            return Ok;
        }
        throw new UsageException("server keys list|add|remove");
    }

    static int ServerStatusKeys(Run r)
    {
        var text = ReadKeys(r);
        var keys = AuthorizedKeysFile.Keys(text);
        Say(r, new Dictionary<string, object?>
        {
            ["file"] = KeyFilePath(r), ["otherLines"] = AuthorizedKeysFile.Other(text),
            ["keys"] = keys.Select(k => new { name = k.Name, type = k.Kind, fingerprint = k.Fingerprint }).ToList(),
        }, keys.Count == 0 ? "No keys." : string.Join("\n", keys.Select(k => $"{k.Fingerprint}  {k.Kind}  {k.Name}")));
        return Ok;
    }

    static int Approved(Run r, (bool Ok, string Message) result, string verb)
    {
        if (!result.Ok)
        {
            var declined = result.Message is "Cancelled." or "Nothing was done. Try again.";
            throw new CliException(declined ? "not-approved" : "failed", declined
                ? "Nothing was changed: the Windows approval prompt was declined or not answered."
                : result.Message, declined ? NeedsApproval : Failed);
        }
        return Ok;
    }

    static int ServerSimpleVerb(Run r, string verb)
    {
        var nonce = ServerSetup.NewNonce();
        Env.Log($"cli server {verb}: waiting for Windows approval");
        var result = Elevate(verb, null, nonce);
        Approved(r, result, verb);
        if (verb == "uninstall") r.Store.UpdateServer(s => s.Applied = null);
        Say(r, new Dictionary<string, object?> { ["done"] = verb, ["message"] = result.Message }, result.Message.Length > 0 ? result.Message : $"Done: {verb}.");
        return Ok;
    }

    static int ServerRequestVerb(Run r, string verb)
    {
        var sent = r.Store.LoadServer();
        sent.Validate();
        var nonce = ServerSetup.NewNonce();
        var request = ServerRequest.From(sent, Environment.UserName, WindowsIdentity.GetCurrent().User!.Value,
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), nonce);
        var result = Elevate(verb, request.Encode(), nonce);
        Approved(r, result, verb);
        r.Store.UpdateServer(s => s.Applied = sent.Signature());
        Say(r, new Dictionary<string, object?> { ["done"] = verb, ["message"] = result.Message }, result.Message.Length > 0 ? result.Message : $"Done: {verb}.");
        return Ok;
    }
}

/// <summary>The program is a windowed one: a command typed in a terminal needs its output tied to that terminal.</summary>
static class ConsoleHost
{
    [DllImport("kernel32.dll")] static extern bool AttachConsole(int processId);
    [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int which);
    [DllImport("kernel32.dll")] static extern bool SetStdHandle(int which, IntPtr handle);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    const int In = -10, Out = -11, Err = -12;

    static bool Missing(IntPtr h) => h == IntPtr.Zero || h == new IntPtr(-1);

    public static void Attach()
    {
        AttachConsole(-1); // the parent's console, if it has one
        Fix(Out, "CONOUT$", 0xC0000000);
        Fix(Err, "CONOUT$", 0xC0000000);
        Fix(In, "CONIN$", 0x80000000);
    }

    static void Fix(int which, string device, uint access)
    {
        if (!Missing(GetStdHandle(which))) return;
        var h = CreateFile(device, access, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (!Missing(h)) SetStdHandle(which, h);
    }

    public static (TextReader In, TextWriter Out, TextWriter Err) Streams()
    {
        var utf8 = new UTF8Encoding(false);
        return (new StreamReader(Console.OpenStandardInput(), utf8),
                new StreamWriter(Console.OpenStandardOutput(), utf8) { AutoFlush = true },
                new StreamWriter(Console.OpenStandardError(), utf8) { AutoFlush = true });
    }
}
