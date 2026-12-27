using Renci.SshNet.Common;

namespace Integration;

sealed class Prompter : IPrompter
{
    public bool AcceptHostKey = true;
    public readonly Queue<string> Passwords = new();
    public readonly Queue<string> Passphrases = new();
    public string? Interactive;
    public bool Remember;
    public readonly List<string> Asked = new();

    public bool ConfirmHostKey(Target t, string type, string print, bool passwordAtStake)
    {
        Asked.Add(passwordAtStake ? "hostkey+password" : "hostkey");
        return AcceptHostKey;
    }
    Secret? Next(Queue<string> q, string what)
    {
        Asked.Add(what);
        return q.Count > 0 ? new Secret(q.Dequeue(), Remember) : null;
    }
    public Secret? AskPassword(Target t) => Next(Passwords, "password");
    public Secret? AskPassphrase(Target t, string file) => Next(Passphrases, "passphrase");
    public string? AskInteractive(Target t, string instruction, string prompt, bool echo)
    {
        Asked.Add("interactive");
        return Interactive;
    }
}

// One collection: the reconnect test kills every test-user session on the VM.
[Collection("vm")]
public class SessionTests(Vm vm) : IClassFixture<Vm>, IDisposable
{
    readonly string data = Directory.CreateDirectory(Path.Combine(vm.Temp, Guid.NewGuid().ToString("N"))).FullName;
    readonly Prompter prompter = new();
    Store? store;
    Store Store => store ??= new Store(data, data);
    public void Dispose() { }

    Target Target(Action<Rule>? rule = null, int port = Vm.Port, string url = "")
    {
        var r = new Rule { Pattern = "127.0.0.1", User = "test", UseAgent = false, HostKeyPolicy = HostKeyPolicy.TrustOnFirstUse };
        rule?.Invoke(r);
        var config = new AppConfig { Rules = { r } };
        return Resolver.Resolve(SshAddress.Parse(url.Length > 0 ? url : $"sshe://127.0.0.1:{port}"), config,
            SshConfig.Load(Path.Combine(data, "none"), data), data, "nobody");
    }

    Connector Connector(AgentOptions? agents = null, PassphraseCache? cache = null) =>
        new(Store, prompter, cache, agents ?? new AgentOptions(null, false));

    static void Works(Connector.Connection c)
    {
        Assert.Equal("/home/test", c.Home);
        Assert.False(c.WindowsRemote);
        Assert.NotEmpty(c.Client.ListDirectory(c.Home));
    }

    [Theory]
    [InlineData("plain", null)]
    [InlineData("ecdsa", null)]
    [InlineData("locked", Vm.Passphrase)]
    [InlineData("rsapem", Vm.Passphrase)]
    [InlineData("v2.ppk", null)]
    [InlineData("v3.ppk", null)]
    [InlineData("v2e.ppk", Vm.Passphrase)]
    [InlineData("v3e.ppk", Vm.Passphrase)]
    public void KeyFormats(string key, string? passphrase)
    {
        if (passphrase != null) prompter.Passphrases.Enqueue(passphrase);
        using var c = Connector().Connect(Target(r => r.KeyFile = vm.Key(key)));
        Works(c);
        Assert.Equal(passphrase == null ? 0 : 1, prompter.Asked.Count);
        Assert.Single(Store.LoadHistory());
    }

    [Fact]
    public void WrongPassphraseIsAskedAgain_ThenCachedOrRemembered()
    {
        var cache = new PassphraseCache();
        prompter.Passphrases.Enqueue("nope");
        prompter.Passphrases.Enqueue(Vm.Passphrase);
        Target T() => Target(r => r.KeyFile = vm.Key("locked"));
        using (var c = Connector(cache: cache).Connect(T())) Works(c);
        using (var c = Connector(cache: cache).Connect(T())) Works(c);
        Assert.Equal(2, prompter.Asked.Count);
        Assert.Null(Store.LoadSecret(Store.SecretKind.Passphrase, vm.Key("locked")));

        prompter.Remember = true;
        prompter.Passphrases.Enqueue(Vm.Passphrase);
        using (var c = Connector().Connect(T())) Works(c);
        using (var c = Connector().Connect(T())) Works(c);
        Assert.Equal(3, prompter.Asked.Count);
    }

    [Fact]
    public void CancellingThePassphraseStopsSignIn() =>
        Assert.Throws<SignInCancelledException>(() => Connector().Connect(Target(r => r.KeyFile = vm.Key("locked"))));

    [Fact]
    public void AskPolicy()
    {
        Target T() => Target(r => { r.KeyFile = vm.Key("plain"); r.HostKeyPolicy = HostKeyPolicy.Ask; });
        prompter.AcceptHostKey = false;
        Assert.Throws<HostKeyRejectedException>(() => Connector().Connect(T()));
        Assert.Empty(Store.KnownHosts.OwnLines());
        prompter.AcceptHostKey = true;
        using (var c = Connector().Connect(T())) Works(c);
        using (var c = Connector().Connect(T())) Works(c);
        Assert.Equal(new[] { "hostkey", "hostkey" }, prompter.Asked);
    }

    [Theory]
    [InlineData(HostKeyPolicy.Ask)]
    [InlineData(HostKeyPolicy.TrustOnFirstUse)]
    public void ChangedHostKeyIsAHardStop(HostKeyPolicy policy)
    {
        byte[] other = [0, 0, 0, 11, .. System.Text.Encoding.ASCII.GetBytes("ssh-ed25519"), 1, 2, 3];
        Store.KnownHosts.Add("127.0.0.1", Vm.Port, other);
        var e = Assert.Throws<HostKeyRejectedException>(() =>
            Connector().Connect(Target(r => { r.KeyFile = vm.Key("plain"); r.HostKeyPolicy = policy; })));
        Assert.Contains("CHANGED", e.Message);
        Assert.Empty(prompter.Asked);
        Assert.Empty(Store.LoadHistory());

        using var c = Connector().Connect(Target(r => { r.KeyFile = vm.Key("plain"); r.HostKeyPolicy = HostKeyPolicy.AcceptAll; }));
        Works(c);
    }

    [Fact]
    public void PasswordIsAskedSavedAndReplacedWhenStale()
    {
        var subject = Store.PasswordSubject("test", "127.0.0.1", Vm.Port);
        Target T() => Target(r => { r.UsePassword = true; });
        prompter.Remember = true;
        prompter.Passwords.Enqueue(vm.Password);
        using (var c = Connector().Connect(T())) Works(c);
        using (var c = Connector().Connect(T())) Works(c);
        Assert.Equal(new[] { "password" }, prompter.Asked);

        Store.SaveSecret(Store.SecretKind.Password, subject, "stale");
        prompter.Passwords.Enqueue(vm.Password);
        using (var c = Connector().Connect(T())) Works(c);
        Assert.Equal(vm.Password, Store.LoadSecret(Store.SecretKind.Password, subject));
    }

    [Fact]
    public void PasswordToANewHostByWildcardRuleNeedsConfirmation()
    {
        prompter.AcceptHostKey = false;
        prompter.Passwords.Enqueue(vm.Password);
        Store.SaveSecret(Store.SecretKind.Password, Store.PasswordSubject("test", "127.0.0.1", Vm.Port), vm.Password);
        Assert.Throws<HostKeyRejectedException>(() =>
            Connector().Connect(Target(r => { r.Pattern = "127.*"; r.UsePassword = true; })));
        Assert.Equal(new[] { "hostkey+password" }, prompter.Asked);
    }

    [Fact]
    public void KeyboardInteractiveIsMarked()
    {
        prompter.Interactive = vm.Password;
        using var c = Connector().Connect(Target(port: Vm.PamPort));
        Works(c);
        Assert.True(c.Interactive);
        Assert.Contains("interactive", prompter.Asked);
    }

    [Fact]
    public void KeyboardInteractiveCanBeCancelled() =>
        Assert.Throws<SignInCancelledException>(() => Connector().Connect(Target(port: Vm.PamPort)));

    [Fact]
    public void UserNameFromBanner()
    {
        var connector = Connector();
        var t = Target(r => { r.User = null; r.UserFromBanner = true; r.UsePassword = true; r.Pattern = "127.0.0.1"; }, Vm.PamPort);
        Assert.Equal("nobody", t.User);
        Assert.Equal("test", connector.ApplyBannerUser(t, linkHasUser: false).User);
        Assert.Equal("nobody", connector.ApplyBannerUser(t, linkHasUser: true).User);
        // The password server's banner also announces the account, so even without the option it is used.
        var plain = Target(r => { r.User = null; r.UsePassword = true; r.Pattern = "127.0.0.1"; }, Vm.PamPort);
        Assert.Equal("test", connector.ApplyBannerUser(plain, linkHasUser: false).User);
    }

    [Fact]
    public void AnAnnouncingServerGivesItsAccountAndTheSavedPasswordIsUsed()
    {
        // No rule settings about the user or the password at all, and no keys.
        var t = Target(r => { r.User = null; r.UsePassword = false; r.UseAgent = false; r.Pattern = "127.0.0.1"; }, Vm.PamPort);
        Assert.False(t.Rule.UsePassword);
        var found = Connector().ApplyBannerUser(t, linkHasUser: false);
        Assert.Equal("test", found.User);
        Assert.True(found.Rule.UsePassword);
        // The rule that was passed in is not changed.
        Assert.False(t.Rule.UsePassword);
        Assert.Null(t.Rule.User);

        Store.SaveSecret(Store.SecretKind.Password, Store.PasswordSubject("test", "127.0.0.1", Vm.PamPort), vm.Password);
        using var c = Connector().Connect(found);
        Works(c);
        // Signed in with the saved password, so nothing was asked.
        Assert.DoesNotContain("password", prompter.Asked);
        Assert.DoesNotContain("interactive", prompter.Asked);
    }

    [Fact]
    public void AnAnnouncingServerWithNoSavedPasswordAsksOnceAndCanRemember()
    {
        var t = Target(r => { r.User = null; r.UseAgent = false; r.Pattern = "127.0.0.1"; }, Vm.PamPort);
        var found = Connector().ApplyBannerUser(t, linkHasUser: false);
        prompter.Passwords.Enqueue(vm.Password);
        prompter.Interactive = vm.Password;
        prompter.Remember = true;
        using (var c = Connector().Connect(found)) Works(c);
        Assert.Equal(vm.Password, Store.LoadSecret(Store.SecretKind.Password, Store.PasswordSubject("test", "127.0.0.1", Vm.PamPort)));
    }

    [Fact]
    public void AHostIsAskedForItsBannerOnlyOnce()
    {
        var connector = Connector();
        var t = Target(r => { r.User = null; r.Pattern = "127.0.0.1"; }, Vm.PamPort);
        Assert.Equal("test", connector.ApplyBannerUser(t, linkHasUser: false).User);
        Assert.Equal("test", connector.ApplyBannerUser(t, linkHasUser: false).User);
        Assert.Equal("test", connector.ApplyBannerUser(t, linkHasUser: false).Rule.UsePassword ? "test" : "no");
        Assert.Equal(1, connector.BannerProbes);
        // A link that names the user never asks.
        Connector other = Connector();
        other.ApplyBannerUser(t, linkHasUser: true);
        Assert.Equal(0, other.BannerProbes);
    }

    [Fact]
    public void ANamedUserIsNeverReplacedByTheAnnouncement()
    {
        var named = Target(r => { r.User = "someone"; r.Pattern = "127.0.0.1"; }, Vm.PamPort);
        Assert.Equal("someone", Connector().ApplyBannerUser(named, linkHasUser: false).User);
        var link = Target(r => { r.User = null; r.Pattern = "127.0.0.1"; }, Vm.PamPort, $"sshe://link@127.0.0.1:{Vm.PamPort}");
        Assert.Equal("link", Connector().ApplyBannerUser(link, linkHasUser: true).User);
    }

    [Fact]
    public void AServerWithoutAnAnnouncementChangesNothing()
    {
        // The key-only server has no banner at all.
        var t = Target(r => { r.User = null; r.UsePassword = false; r.KeyFile = vm.Key("plain"); r.Pattern = "127.0.0.1"; });
        var after = Connector().ApplyBannerUser(t, linkHasUser: false);
        Assert.Equal("nobody", after.User);
        Assert.False(after.Rule.UsePassword);
    }

    [Fact]
    public void AgentKeyWorks_AndANamedKeyExcludesIt()
    {
        using var agent = new FakeAgent(vm.AgentKey);
        var options = new AgentOptions(agent.PipeName, false);
        using (var c = Connector(options).Connect(Target(r => r.UseAgent = true))) Works(c);
        Assert.True(agent.Signatures > 0);

        var before = agent.Signatures;
        Assert.Throws<SshAuthenticationException>(() =>
            Connector(options).Connect(Target(r => { r.UseAgent = true; r.KeyFile = vm.Key("stranger"); })));
        Assert.Equal(before, agent.Signatures);
    }

    [Fact]
    public void RemoteVariables()
    {
        using var c = Connector().Connect(Target(r => r.KeyFile = vm.Key("plain")));
        Assert.Equal("/home/test", c.Variable("HOME"));
        Assert.Null(c.Variable("SSHE_NOT_SET"));
        Assert.Null(c.Variable("a;id"));
    }
}

/// <summary>Asking a Windows server which items are junctions, with a stand-in "cmd" on the VM.</summary>
[Collection("vm")]
public class JunctionQueryTests(Vm vm) : IClassFixture<Vm>
{
    void Root(string command)
    {
        using var ssh = new Renci.SshNet.SshClient(vm.Info("root", vm.AdminKey));
        ssh.Connect();
        using var run = ssh.RunCommand(command);
        Assert.Equal(0, run.ExitStatus);
    }

    Connector.Connection Connect()
    {
        var data = Directory.CreateDirectory(Path.Combine(vm.Temp, Guid.NewGuid().ToString("N"))).FullName;
        var store = new Store(data, data);
        var target = Resolver.Resolve(SshAddress.Parse($"sshe://test@127.0.0.1:{Vm.Port}"),
            new AppConfig { Rules = { new Rule { Pattern = "127.0.0.1", KeyFile = vm.Key("plain"), UseAgent = false, HostKeyPolicy = HostKeyPolicy.TrustOnFirstUse } } },
            SshConfig.Load(Path.Combine(data, "none"), data), data, "nobody");
        return new Connector(store, new Prompter(), null, new AgentOptions(null, false)).Connect(target);
    }

    [Fact]
    public void AnswersAreReadAndSilenceIsNotTakenForNone()
    {
        const string cmd = "/usr/local/bin/cmd";
        try
        {
            // No cmd at all: unknown, not "no junctions".
            using (var c = Connect()) Assert.Null(c.ReparsePoints("/C:/x"));

            // UTF-16 like "cmd /u": two names and the end mark.
            Root($"printf '#!/bin/sh\\nprintf \"a\\\\0\\\\n\\\\0b\\\\0\\\\n\\\\0:\\\\0e\\\\0n\\\\0d\\\\0\"\\n' > {cmd} && chmod 755 {cmd}");
            using (var c = Connect()) Assert.Equal(new[] { "a", "b" }, c.ReparsePoints("/C:/x")!.OrderBy(n => n));

            // A server that runs something that never ends.
            Root($"printf '#!/bin/sh\\nsleep 40\\n' > {cmd}");
            using (var c = Connect())
            {
                var watch = System.Diagnostics.Stopwatch.StartNew();
                Assert.Null(c.ReparsePoints("/C:/x"));
                Assert.InRange(watch.Elapsed.TotalSeconds, 5, 20);
                watch.Restart();
                Assert.Null(c.ReparsePoints("/C:/y"));
                Assert.True(watch.Elapsed.TotalSeconds < 1);
            }
        }
        finally { Root($"rm -f {cmd}"); }
    }
}
