// The command line, with a sandbox store and no real server, agent or Windows prompt.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using SSHExplorer.App;
using SSHExplorer.Core;
using Xunit;

namespace Setup;

[Collection("cli")]
public sealed class CliTests : IDisposable
{
    const string Ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEbhn2M0QuFQG0JzoonElKk4GOvKpCBV696o3xfKCLbE laptop";

    readonly string temp = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "sshe-cli-" + Guid.NewGuid().ToString("N"))).FullName;
    readonly Store store;
    readonly Func<ServerStatus> state0 = Cli.ServerState;
    readonly Func<string, string?, string, (bool Ok, string Message)> elevate0 = Cli.Elevate;
    readonly Func<int, string[], string?> agent0 = Cli.Agent;
    readonly Func<string, (bool Ok, string Message)> verify0 = Cli.VerifyPassword;

    public CliTests()
    {
        var ssh = Directory.CreateDirectory(Path.Combine(temp, "dotssh")).FullName;
        store = new Store(Path.Combine(temp, "data"), ssh);
        Cli.Agent = (_, _) => null;
    }

    public void Dispose()
    {
        Cli.ServerState = state0; Cli.Elevate = elevate0; Cli.Agent = agent0; Cli.VerifyPassword = verify0;
        try { Directory.Delete(temp, true); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    sealed record Result(int Code, string Out, string Err)
    {
        public JsonElement Json => JsonDocument.Parse(Out).RootElement.Clone();
    }

    Result In(string stdin, params string[] args)
    {
        var o = new StringWriter(); var e = new StringWriter();
        var code = Cli.Execute(args, new StringReader(stdin), o, e, store);
        return new Result(code, o.ToString(), e.ToString());
    }

    Result Run(params string[] args) => In("", args);

    [Theory]
    [InlineData("status", true)]
    [InlineData("rules", true)]
    [InlineData("help", true)]
    [InlineData("-h", true)]
    [InlineData("/?", true)]
    [InlineData("--help", true)]
    [InlineData("--link", false)]
    [InlineData("--install", false)]
    [InlineData("sshe://me@box", false)]
    [InlineData("", false)]
    public void OnlyPlainWordsAreCommands(string first, bool cli) =>
        Assert.Equal(cli, Cli.IsCli(first.Length == 0 ? new string[0] : new[] { first }));

    static int Subsystem(byte[] pe) => BitConverter.ToUInt16(pe, BitConverter.ToInt32(pe, 0x3C) + 24 + 68);

    [Fact]
    public void TheConsoleCopyIsTheSameProgramFlaggedAsAConsoleProgram()
    {
        var real = typeof(Installer).Assembly.Location;
        var copy = Path.Combine(temp, "sshe.exe");
        Installer.MakeConsoleCopy(real, copy);
        var original = File.ReadAllBytes(real);
        var changed = File.ReadAllBytes(copy);
        Assert.Equal(2, Subsystem(original));
        Assert.Equal(3, Subsystem(changed));
        // Only that one byte differs.
        Assert.Equal(1, original.Zip(changed, (a, b) => a != b).Count(d => d));

        // Not a program at all: copied as it is.
        var text = Path.Combine(temp, "plain.txt"); File.WriteAllText(text, "program");
        var plain = Path.Combine(temp, "plain2.txt");
        Installer.MakeConsoleCopy(text, plain);
        Assert.Equal("program", File.ReadAllText(plain));
    }

    [Fact]
    public void TheConsoleCopyWaitsAndHandsBackItsOutputAndExitCode()
    {
        var copy = Path.Combine(temp, "sshe.exe");
        Installer.MakeConsoleCopy(typeof(Installer).Assembly.Location, copy);
        // Next to it there is no windowed program, so it must still run commands itself.
        (int Code, string Out, string Err) Go(params string[] args)
        {
            var psi = new System.Diagnostics.ProcessStartInfo(copy, string.Join(" ", args.Select(a => a.Contains(' ') ? "\"" + a + "\"" : a)))
            { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true };
            psi.EnvironmentVariables["SSHE_DATA_DIR"] = Path.Combine(temp, "run-data");
            using var p = System.Diagnostics.Process.Start(psi)!;
            p.StandardInput.Close();
            var o = p.StandardOutput.ReadToEndAsync(); var e = p.StandardError.ReadToEndAsync();
            Assert.True(p.WaitForExit(30000), "it did not finish");
            return (p.ExitCode, o.Result, e.Result);
        }
        var version = Go("version");
        Assert.Equal(0, version.Code);
        Assert.Equal(Installer.Version, version.Out.Trim());
        var status = Go("hosts", "--json");
        Assert.Equal(0, status.Code);
        Assert.True(JsonDocument.Parse(status.Out).RootElement.GetProperty("ok").GetBoolean());
        var bad = Go("frobnicate");
        Assert.Equal(2, bad.Code);
        Assert.Contains("Unknown command", bad.Err);
    }

    [Fact]
    public void HelpListsEveryCommandForAProgramToRead()
    {
        var r = Run("help", "--json");
        Assert.Equal(0, r.Code);
        var json = r.Json;
        Assert.True(json.GetProperty("ok").GetBoolean());
        var names = json.GetProperty("commands").EnumerateArray().Select(c => c.GetProperty("name").GetString()).ToList();
        foreach (var want in new[] { "status", "ls", "cat", "get", "put", "exec", "open", "rules", "password", "server", "test" })
            Assert.Contains(want, names);
        Assert.True(json.TryGetProperty("exitCodes", out _));
        // The plain text help names the same commands.
        Assert.Contains("exec <user@host", Run("help").Out);
        Assert.Contains("exec <user@host", Run("exec", "--help").Out);
    }

    [Fact]
    public void MistakesAreUsageErrorsWithAClearMessage()
    {
        var r = Run("frobnicate");
        Assert.Equal(2, r.Code);
        Assert.Contains("Unknown command", r.Err);
        var j = Run("frobnicate", "--json");
        Assert.Equal(2, j.Code);
        Assert.False(j.Json.GetProperty("ok").GetBoolean());
        Assert.Equal("usage", j.Json.GetProperty("code").GetString());
        Assert.Equal(2, Run("ls").Code);
        Assert.Equal(2, Run("ls", "--port").Code); // needs a value
        Assert.Equal(2, Run("exec", "me@box").Code);
    }

    [Fact]
    public void RulesCanBeAddedListedReplacedAndRemoved()
    {
        Assert.Contains("No rules", Run("rules").Out);
        var add = Run("rules", "add", "lab-vm", "--user", "me", "--port", "2222", "--key", @"C:\k\id", "--host-keys", "first", "--read-only", "--keep", "timed", "--json");
        Assert.Equal(0, add.Code);
        Assert.True(add.Json.GetProperty("added").GetBoolean());
        var rule = store.LoadConfig().Rules.Single();
        Assert.Equal(("lab-vm", "me", 2222, @"C:\k\id"), (rule.Pattern, rule.User, rule.Port, rule.KeyFile));
        Assert.Equal((HostKeyPolicy.TrustOnFirstUse, true, MountMode.Timed), (rule.HostKeyPolicy, rule.ReadOnly, rule.Mount));

        var list = Run("rules", "--json").Json.GetProperty("rules");
        Assert.Equal("first", list[0].GetProperty("hostKeys").GetString());
        // The same host and port is not added twice without --force.
        var again = Run("rules", "add", "lab-vm", "--port", "2222");
        Assert.Equal(1, again.Code);
        Assert.Contains("--force", again.Err);
        var id = rule.Id;
        Assert.Equal(0, Run("rules", "add", "lab-vm", "--port", "2222", "--password", "--force").Code);
        var replaced = store.LoadConfig().Rules.Single();
        Assert.Equal(id, replaced.Id);
        Assert.True(replaced.UsePassword);
        Assert.False(replaced.UseAgent);
        Assert.Null(replaced.KeyFile);

        Assert.Equal(4, Run("rules", "remove", "nowhere").Code);
        Assert.Equal(0, Run("rules", "remove", "LAB-VM").Code);
        Assert.Empty(store.LoadConfig().Rules);
    }

    [Theory]
    [InlineData("rules add x --host-keys sometimes")]
    [InlineData("rules add x --keep forever")]
    [InlineData("rules add x --password --key k")]
    [InlineData("rules add x --port 99999")]
    [InlineData("rules add x --user bad;user")]
    [InlineData("rules add 1.2.3.* --password --host-keys any")]
    [InlineData("rules add")]
    public void BadRulesAreRefusedAndNothingIsSaved(string line)
    {
        Assert.Equal(2, Run(line.Split(' ')).Code);
        Assert.Empty(store.LoadConfig().Rules);
    }

    [Fact]
    public void RemovingARuleByIdWorks()
    {
        Run("rules", "add", "a");
        Run("rules", "add", "b");
        var id = store.LoadConfig().Rules.First(r => r.Pattern == "a").Id;
        Assert.Equal(0, Run("rules", "remove", id.ToString()).Code);
        Assert.Equal("b", store.LoadConfig().Rules.Single().Pattern);
    }

    [Fact]
    public void SavedPasswordsComeFromStandardInputAndAreNeverShown()
    {
        var r = In("hunter2\n", "password", "set", "me@lab-vm:2222", "--password-stdin", "--json");
        Assert.Equal(0, r.Code);
        Assert.DoesNotContain("hunter2", r.Out + r.Err);
        Assert.Equal("hunter2", store.LoadSecret(Store.SecretKind.Password, Store.PasswordSubject("me", "lab-vm", 2222)));
        var list = Run("password", "list");
        Assert.Contains("me@lab-vm:2222", list.Out);
        Assert.DoesNotContain("hunter2", list.Out);
        Assert.Equal(2, Run("password", "set", "me@lab-vm").Code); // no --password-stdin
        Assert.Equal(2, In("", "password", "set", "me@lab-vm", "--password-stdin").Code); // empty line
        Assert.Equal(2, In("x\n", "password", "set", "lab-vm", "--password-stdin").Code); // no user
        Assert.Equal(0, Run("password", "forget", "me@lab-vm:2222").Code);
        Assert.Null(store.LoadSecret(Store.SecretKind.Password, Store.PasswordSubject("me", "lab-vm", 2222)));
        Assert.Equal(4, Run("password", "forget", "me@lab-vm:2222").Code);
    }

    [Fact]
    public void TheLibraryIsManagedFromTheCommandLine()
    {
        Assert.Contains("empty", Run("library").Out);
        var add = Run("library", "add", "me@web1:2222", "--name", "Web 1", "--category", " Work / Servers ", "--notes", "front", "--json");
        Assert.Equal(0, add.Code);
        Assert.Equal("Work/Servers", add.Json.GetProperty("host").GetProperty("category").GetString());
        Assert.Equal(1, Run("library", "add", "me@web1:2222", "--category", "Work/Servers").Code); // same one again
        Assert.Contains("--force", Run("library", "add", "me@web1:2222", "--category", "Work/Servers").Err);
        Assert.Equal(0, Run("library", "add", "me@web1:2222", "--category", "Work/Servers", "--name", "Renamed", "--force").Code);
        Assert.Equal(0, Run("library", "add", "me@web1:2222", "--category", "Home").Code); // another category is another entry
        Assert.Equal(2, store.LoadLibrary().Hosts.Count);
        Assert.Equal("Renamed", store.LoadLibrary().Hosts.First(h => h.Category == "Work/Servers").Name);

        var list = Run("library", "--category", "Work", "--json").Json;
        Assert.Equal(1, list.GetProperty("hosts").GetArrayLength());
        Assert.Equal("me@web1:2222", list.GetProperty("hosts")[0].GetProperty("address").GetString());
        Assert.Contains("Work", list.GetProperty("categories").EnumerateArray().Select(c => c.GetString()));

        // Five levels are allowed, a sixth is a usage error and changes nothing.
        Assert.Equal(0, Run("library", "add", "deep", "--category", "1/2/3/4/5").Code);
        var six = Run("library", "add", "toodeep", "--category", "1/2/3/4/5/6");
        Assert.Equal(2, six.Code);
        Assert.DoesNotContain(store.LoadLibrary().Hosts, h => h.Host == "toodeep");
        Assert.Equal(2, Run("library", "add", "bad host").Code);

        Assert.Equal(0, Run("library", "move", "me@web1:2222", "--category", "Home", "--to", "Work/Production").Code);
        Assert.Contains(store.LoadLibrary().Hosts, h => h.Category == "Work/Production");
        Assert.Equal(4, Run("library", "move", "nobody@nowhere", "--to", "X").Code);

        Assert.Equal(0, Run("library", "category", "move", "Work", "Jobs").Code);
        Assert.Equal(new[] { "Jobs/Production", "Jobs/Servers" }, store.LoadLibrary().Hosts.Where(h => h.Host == "web1").Select(h => h.Category).OrderBy(c => c));
        Assert.Equal(2, Run("library", "category", "move", "Jobs", "Jobs/Servers/Inside").Code); // into itself
        Assert.Equal(4, Run("library", "category", "move", "Nope", "X").Code);
        Assert.Equal(0, Run("library", "category", "add", "Empty/One").Code);
        Assert.Equal(0, Run("library", "category", "remove", "Jobs").Code);
        Assert.DoesNotContain(store.LoadLibrary().Hosts, h => h.Category.StartsWith("Jobs"));
        Assert.Equal(new[] { "Production", "Servers" }, store.LoadLibrary().Hosts.Where(h => h.Host == "web1").Select(h => h.Category).OrderBy(c => c));
        Assert.Equal(0, Run("library", "category", "remove", "Servers", "--delete-hosts").Code);
        Assert.DoesNotContain(store.LoadLibrary().Hosts, h => h.Category == "Servers");

        Assert.Equal(4, Run("library", "remove", "nobody@nowhere").Code);
        Assert.Equal(0, Run("library", "remove", "deep").Code);
        Assert.DoesNotContain(store.LoadLibrary().Hosts, h => h.Host == "deep");
    }

    [Fact]
    public void ALibraryCategoryTravelsAsAFile()
    {
        Run("library", "add", "me@a", "--category", "Work/Servers");
        Run("library", "add", "me@b", "--category", "Work/Servers/Web");
        Run("library", "add", "me@c", "--category", "Home");
        var file = Path.Combine(temp, "work.json");
        Assert.Equal(0, Run("library", "export", file, "--category", "Work").Code);
        Assert.Equal(1, Run("library", "export", file, "--category", "Work").Code); // would replace it
        Assert.Equal(0, Run("library", "export", file, "--category", "Work", "--force").Code);
        var text = File.ReadAllText(file);
        Assert.Contains("me", text);
        Assert.DoesNotContain("\"Host\": \"c\"", text);

        var piped = Run("library", "export", "-", "--category", "Work/Servers/Web");
        Assert.Contains("\"Host\": \"b\"", piped.Out);
        Assert.DoesNotContain("\"Host\": \"a\"", piped.Out);

        // Into a fresh library, under another category.
        store.UpdateLibrary(l => { l.Hosts.Clear(); l.Categories.Clear(); });
        var imported = Run("library", "import", file, "--under", "Clients/Acme", "--json");
        Assert.Equal(0, imported.Code);
        Assert.Equal(2, imported.Json.GetProperty("added").GetInt32());
        Assert.Equal(new[] { "Clients/Acme/Work/Servers", "Clients/Acme/Work/Servers/Web" }, store.LoadLibrary().Hosts.Select(h => h.Category).OrderBy(c => c));
        // Importing it again repeats nothing.
        var again = Run("library", "import", file, "--under", "Clients/Acme", "--json").Json;
        Assert.Equal((0, 2), (again.GetProperty("added").GetInt32(), again.GetProperty("updated").GetInt32()));
        Assert.Equal(2, store.LoadLibrary().Hosts.Count);
    }

    [Fact]
    public void LibraryFilesCanComeFromStandardInput()
    {
        Run("library", "add", "me@a", "--category", "X");
        var json = Run("library", "export", "-").Out;
        store.UpdateLibrary(l => { l.Hosts.Clear(); l.Categories.Clear(); });
        Assert.Equal(0, In(json, "library", "import", "-").Code);
        Assert.Equal("X", store.LoadLibrary().Hosts.Single().Category);
        Assert.Equal(2, In("not json", "library", "import", "-").Code);
        Assert.Equal(4, Run("library", "import", Path.Combine(temp, "missing.json")).Code);
    }

    [Fact]
    public void HostsComeFromTheHistory()
    {
        Assert.Contains("No hosts", Run("hosts").Out);
        store.RecordConnection("me", "lab-vm", 22, new DateTime(2026, 12, 1, 10, 0, 0, DateTimeKind.Utc));
        var j = Run("hosts", "--json").Json.GetProperty("hosts");
        Assert.Equal("lab-vm", j[0].GetProperty("host").GetString());
        Assert.Contains("me@lab-vm:22", Run("hosts").Out);
    }

    [Fact]
    public void ARefusedConnectionIsReportedNotThrown()
    {
        var r = Run("test", "me@127.0.0.1:1", "--json");
        Assert.Equal(1, r.Code);
        Assert.Equal("unreachable", r.Json.GetProperty("code").GetString());
        // exec uses 255 for its own failures, as ssh does.
        Assert.Equal(255, Run("exec", "me@127.0.0.1:1", "true").Code);
        Assert.Equal(2, Run("test", "me@").Code);
    }

    [Fact]
    public void TheAgentIsOptional()
    {
        var r = Run("status", "--json");
        Assert.Equal(0, r.Code);
        Assert.False(r.Json.GetProperty("agentRunning").GetBoolean());
        Assert.Equal(4, Run("mounts").Code);
        Assert.Equal(4, Run("unmount", "me@box").Code);
        Assert.Contains("was not running", Run("quit").Out);

        Cli.Agent = (_, fields) => fields[0] switch
        {
            "MOUNTS" => "OK\tme@box|Connected|While open|0\tme@nas!2222|Disconnected|Always|1",
            "UNMOUNT" => fields[1] == "me@box" ? "OK" : "ERR\tNo such share.",
            "QUIT" => "OK",
            _ => "OK",
        };
        var s = Run("status", "--json").Json;
        Assert.True(s.GetProperty("agentRunning").GetBoolean());
        Assert.Equal(2, s.GetProperty("mounts").GetArrayLength());
        var m = Run("mounts", "--json").Json.GetProperty("mounts");
        Assert.Equal(@"\\sshe\me@nas!2222", m[1].GetProperty("path").GetString());
        Assert.True(m[1].GetProperty("readOnly").GetBoolean());
        Assert.Equal(0, Run("unmount", @"\\sshe\me@box").Code);
        Assert.Equal(4, Run("unmount", "nobody@nowhere").Code);
    }

    [Fact]
    public void OpenWaitsForTheShareAndNamesIt()
    {
        var calls = new List<string>();
        var shown = false;
        Cli.Agent = (_, fields) =>
        {
            calls.Add(fields[0]);
            if (fields[0] == "LINK") { shown = true; return "OK"; }
            return shown ? "OK\tme@box|Connected|While open|0" : "OK\t";
        };
        var r = Run("open", "me@box", "--json", "--timeout", "5");
        Assert.Equal(0, r.Code);
        Assert.Equal(@"\\sshe\me@box", r.Json.GetProperty("path").GetString());
        Assert.Equal("LINK", calls[0]);
    }

    [Fact]
    public void OpenStartsTheAgentWhenNoneRuns()
    {
        string? started = null;
        var up = false;
        Cli.Agent = (_, fields) => fields[0] == "MOUNTS" && up ? "OK\tme@box|Connected|While open|0" : null;
        Cli.StartAgent = url => { started = url; up = true; return true; };
        try
        {
            var r = Run("open", "me@box", "--timeout", "5");
            Assert.Equal(0, r.Code);
            Assert.Equal("sshe://me@box", started);
        }
        finally { Cli.StartAgent = _ => false; }
    }

    [Fact]
    public void ServerSettingsAreCheckedAndSavedButNotAppliedBehindYourBack()
    {
        Cli.ServerState = () => new ServerStatus(true, System.ServiceProcess.ServiceControllerStatus.Running);
        // Passwords cannot be turned on before the Windows password has been checked.
        var early = Run("server", "set", "--passwords", "on", "--json");
        Assert.Equal(2, early.Code);
        Assert.False(store.LoadServer().PasswordLogin);
        Cli.VerifyPassword = _ => (true, "");
        Assert.Equal(0, In("Str0ng!pass\n", "server", "check-password", "--password-stdin").Code);
        var r = Run("server", "set", "--passwords", "on", "--tries", "5", "--minutes", "30", "--public-networks", "on", "--allow", "10.6.0.9/24", "--json");
        Assert.Equal(0, r.Code);
        var s = store.LoadServer();
        Assert.Equal((true, 5, 30, true, "10.6.0.0/24"), (s.PasswordLogin, s.MaxTries, s.ResetMinutes, s.PublicNetworks, s.ExtraAddresses));
        Assert.False(r.Json.GetProperty("settings").GetProperty("applied").GetBoolean());

        foreach (var bad in new[] { "--tries 99", "--minutes 0", "--allow 8.8.8.0/24", "--passwords maybe", "--tries x" })
        {
            Assert.Equal(2, Run(("server set " + bad).Split(' ')).Code);
            Assert.Equal(5, store.LoadServer().MaxTries); // unchanged
        }
        Assert.Equal(0, Run("server", "set", "--allow", "none").Code);
        Assert.Equal("", store.LoadServer().ExtraAddresses);
        var status = Run("server", "status", "--json").Json;
        Assert.True(status.GetProperty("installed").GetBoolean());
        Assert.True(status.GetProperty("settings").GetProperty("passwordLogin").GetBoolean());
    }

    [Fact]
    public void ThePasswordMustBeStrongAndReallyTheAccountsBeforePasswordsAreAllowed()
    {
        var tried = new List<string>();
        Cli.VerifyPassword = p => { tried.Add(p); return (p == "Str0ng!pass", "That is not this account's password."); };
        // Too weak: Windows is not even asked.
        var weak = In("password\n", "server", "check-password", "--password-stdin", "--json");
        Assert.Equal(1, weak.Code);
        Assert.Equal("weak-password", weak.Json.GetProperty("code").GetString());
        Assert.Contains("a capital", weak.Json.GetProperty("error").GetString());
        Assert.Empty(tried);
        // Strong, but not the account's.
        var wrong = In("Wr0ng!pass\n", "server", "check-password", "--password-stdin", "--json");
        Assert.Equal(1, wrong.Code);
        Assert.Contains("not this account", wrong.Json.GetProperty("error").GetString());
        Assert.Null(store.LoadServer().PasswordChecked);
        Assert.Equal(2, Run("server", "set", "--passwords", "on").Code);
        // Without --password-stdin there is nothing to check.
        Assert.Equal(2, Run("server", "check-password").Code);
        // The right one.
        var ok = In("Str0ng!pass\n", "server", "check-password", "--password-stdin", "--json");
        Assert.Equal(0, ok.Code);
        Assert.DoesNotContain("Str0ng", ok.Out + ok.Err);
        Assert.NotNull(store.LoadServer().PasswordChecked);
        Assert.DoesNotContain("Str0ng", File.ReadAllText(Path.Combine(store.Folder, "server.json")));
        Assert.Equal(0, Run("server", "set", "--passwords", "on").Code);
        Assert.True(store.LoadServer().PasswordLogin);
        Assert.True(Run("server", "status", "--json").Json.GetProperty("settings").GetProperty("passwordChecked").GetBoolean());
    }

    [Fact]
    public void StatusSaysWhetherTheTriesLimitIsReallyRunning()
    {
        Cli.ServerState = () => new ServerStatus(true, System.ServiceProcess.ServiceControllerStatus.Running);
        var alive = false;
        Cli.GuardAlive = () => alive;
        Assert.Equal("off", Run("server", "status", "--json").Json.GetProperty("guard").GetString());
        store.UpdateServer(s => { s.PasswordLogin = true; s.PasswordChecked = DateTime.UtcNow; s.LimitTries = true; s.Applied = s.Signature(); });
        var down = Run("server", "status", "--json");
        Assert.Equal("not running", down.Json.GetProperty("guard").GetString());
        Assert.Contains("WARNING", Run("server", "status").Out);
        alive = true;
        Assert.Equal("running", Run("server", "status", "--json").Json.GetProperty("guard").GetString());
        Assert.DoesNotContain("WARNING", Run("server", "status").Out);
    }

    [Fact]
    public void ApplyAsksWindowsAndOnlyThenRemembersIt()
    {
        var asked = new List<string>();
        Cli.Elevate = (verb, arg, nonce) => { asked.Add(verb + ":" + (arg != null ? ServerRequest.Decode(arg).MaxTries : 0)); return (true, "Applied: test."); };
        store.UpdateServer(s => s.PasswordChecked = DateTime.UtcNow);
        Run("server", "set", "--passwords", "on", "--tries", "4");
        var r = Run("server", "apply", "--json");
        Assert.Equal(0, r.Code);
        Assert.Equal(new[] { "apply:4" }, asked);
        Assert.True(store.LoadServer().IsApplied);

        // Declined: nothing is remembered and the code says why.
        Run("server", "set", "--tries", "6");
        Cli.Elevate = (_, _, _) => (false, "Cancelled.");
        var no = Run("server", "apply", "--json");
        Assert.Equal(5, no.Code);
        Assert.Equal("not-approved", no.Json.GetProperty("code").GetString());
        Assert.False(store.LoadServer().IsApplied);
    }

    [Fact]
    public void UninstallNeedsYesAndForgetsWhatWasApplied()
    {
        var asked = new List<string>();
        Cli.Elevate = (verb, _, _) => { asked.Add(verb); return (true, "Uninstalled."); };
        store.UpdateServer(s => s.Applied = "x");
        Assert.Equal(2, Run("server", "uninstall").Code);
        Assert.Empty(asked);
        Assert.Equal(0, Run("server", "uninstall", "--yes").Code);
        Assert.Equal(new[] { "uninstall" }, asked);
        Assert.Null(store.LoadServer().Applied);
        Assert.Equal(0, Run("server", "stop").Code);
        Assert.Equal(0, Run("server", "start").Code);
        Assert.Equal(new[] { "uninstall", "stop", "start" }, asked);
    }

    [Fact]
    public void KeysAreEditedInTheUsualFileAndOtherLinesAreLeftAlone()
    {
        var file = Path.Combine(store.UserSshFolder, "authorized_keys");
        File.WriteAllText(file, "# mine\r\ncommand=\"calc\" " + Ed + "\r\n");
        var add = In(Ed + "\n", "server", "keys", "add", "-", "--name", "laptop", "--json");
        Assert.Equal(0, add.Code);
        Assert.Equal(1, add.Json.GetProperty("added").GetInt32());
        Assert.Contains("# mine", File.ReadAllText(file));
        var list = Run("server", "keys", "list", "--json").Json;
        Assert.Equal(1, list.GetProperty("keys").GetArrayLength());
        Assert.Equal(1, list.GetProperty("otherLines").GetInt32());
        var print = list.GetProperty("keys")[0].GetProperty("fingerprint").GetString()!;
        Assert.StartsWith("SHA256:", print);
        // Adding the same key again is reported, not repeated.
        Assert.Equal(1, In(Ed + "\n", "server", "keys", "add", "-").Code);
        Assert.Equal(4, Run("server", "keys", "remove", "SHA256:nothing").Code);
        Assert.Equal(0, Run("server", "keys", "remove", print).Code);
        Assert.Contains("command=\"calc\"", File.ReadAllText(file));
        Assert.Empty(AuthorizedKeysFile.Keys(File.ReadAllText(file)));
        Assert.Equal(2, In("not a key\n", "server", "keys", "add", "-").Code);
        Assert.Equal(4, Run("server", "keys", "add", Path.Combine(temp, "nope.pub")).Code);
    }
}
