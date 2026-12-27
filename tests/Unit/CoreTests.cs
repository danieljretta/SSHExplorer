namespace Unit;

public sealed class TempDir : IDisposable
{
    public string Path { get; } = Directory.CreateDirectory(System.IO.Path.Combine(System.IO.Path.GetTempPath(), "sshe-test-" + Guid.NewGuid().ToString("N"))).FullName;
    public string File(string name, string content)
    {
        var p = System.IO.Path.Combine(Path, name);
        System.IO.File.WriteAllText(p, content);
        return p;
    }
    public void Dispose() => Directory.Delete(Path, true);
}

public class AddressTests
{
    [Theory]
    [InlineData("sshe://192.168.1.1", null, "192.168.1.1", null, "")]
    [InlineData("ssh://root@Box.local:2222/etc/nginx", "root", "box.local", 2222, "/etc/nginx")]
    [InlineData("sshe://host/~/src/", null, "host", null, "/~/src")]
    [InlineData(@"sshe://192.168.1.1/C:\Windows\", null, "192.168.1.1", null, "/C:/Windows")]
    [InlineData("sshe://h/C:%5CWindows%5C", null, "h", null, "/C:/Windows")]
    [InlineData(@"sshe://h/%USERPROFILE%\Desktop", null, "h", null, "/%USERPROFILE%/Desktop")]
    [InlineData("sshe://h/%25USERPROFILE%25%5CDesktop", null, "h", null, "/%USERPROFILE%/Desktop")]
    [InlineData("sshe://h/%APPDATA%", null, "h", null, "/%APPDATA%")]
    [InlineData("sshe://h/a%20b", null, "h", null, "/a b")]
    [InlineData("sshe://h%5CC:", null, "h", null, "/C:")]
    [InlineData("sshe://[fe80::1]:22/x", null, "fe80::1", 22, "/x")]
    [InlineData("sshe://me@[::1]", "me", "::1", null, "")]
    public void Parses(string url, string? user, string host, int? port, string path) =>
        Assert.Equal(new SshAddress(host, user, port, path), SshAddress.Parse(url));

    [Theory]
    [InlineData("http://host")]
    [InlineData("sshe://")]
    [InlineData("sshe://host?hostkey=accept")]
    [InlineData("sshe://u:pw@host")]
    [InlineData("sshe://-oProxyCommand=x")]
    [InlineData("sshe://ho st")]
    [InlineData("sshe://host:0")]
    [InlineData("sshe://host:99999")]
    [InlineData("sshe://[host]")]
    [InlineData("sshe://::1")]
    [InlineData("sshe://h/a%0Ab")]
    [InlineData("sshe://a!22")]
    public void Rejects(string url) => Assert.False(SshAddress.TryParse(url, out _, out _));

    [Theory]
    [InlineData("sshe://root@host:2222/a%20b/c%23d")]
    [InlineData("sshe://[fe80::1]/C:/Program%20Files")]
    [InlineData("sshe://host")]
    public void UrlRoundTrips(string url) => Assert.Equal(url, SshAddress.Parse(url).ToUrl());

    [Theory]
    [InlineData("root", "box", 22, "root@box")]
    [InlineData("root", "box", 2222, "root@box!2222")]
    [InlineData(@"DOM\me", "fe80::1%3", 22, "DOM+me@ipv6~fe80~~1=3")]
    public void ShareNames(string user, string host, int port, string share)
    {
        Assert.Equal(share, UncPath.ShareName(user, host, port));
        Assert.True(UncPath.TryParseShare(share, out var u, out var h, out var p));
        Assert.Equal((user, host, port), (u, h, p));
    }
}

public class PathMapTests
{
    [Fact]
    public void ForbiddenCharactersRoundTrip()
    {
        foreach (var name in new[] { "a:b", "what?", "dot.", "space ", "x\\y", "q\"<>|*" })
        {
            var mapped = PathMap.ToWindowsName(name);
            Assert.DoesNotContain(mapped, c => "\\:*?\"<>|".Contains(c));
            Assert.Equal(name, PathMap.FromWindowsName(mapped));
        }
    }

    [Fact]
    public void WindowsDrives()
    {
        Assert.Equal(@"\C$\Windows", PathMap.ToWindows("/C:/Windows", true));
        Assert.Equal("/C:/Windows", PathMap.ToRemote(@"\C$\Windows", true));
        Assert.Equal("/C$/x", PathMap.ToRemote(@"\C$\x", false));
        Assert.Equal("/", PathMap.ToRemote(@"\", false));
    }

    [Fact]
    public void RejectsTraversal()
    {
        Assert.Throws<ArgumentException>(() => PathMap.ToRemote(@"\a\..\b", false));
        Assert.Throws<ArgumentException>(() => PathMap.ToRemote("\\a/b", false));
    }

    [Theory]
    [InlineData("", "/home/me")]
    [InlineData("/~", "/home/me")]
    [InlineData("/~/src", "/home/me/src")]
    [InlineData("/%USERPROFILE%/Desktop", "/home/me/Desktop")]
    [InlineData("/etc/../var/./log", "/var/log")]
    [InlineData("/C:/Windows", "/C:/Windows")]
    public void Resolves(string link, string expected) => Assert.Equal(expected, PathMap.Resolve(link, "/home/me"));

    [Fact]
    public void OnlyValidatedVariableNamesReachTheLookup()
    {
        var asked = new List<string>();
        Assert.Equal("/C:/Users/me/AppData", PathMap.Resolve("/%APPDATA%", "/h", n => { asked.Add(n); return @"C:\Users\me\AppData"; }));
        Assert.Equal("/%a&calc%", PathMap.Resolve("/%a&calc%", "/h", n => { asked.Add(n); return "x"; }));
        Assert.Equal(["APPDATA"], asked);
        Assert.Throws<ArgumentException>(() => PathMap.Resolve("/%NOPE%", "/h", _ => null));
    }
}

public class RuleTests
{
    [Theory]
    [InlineData("sys*.local", "sys1.local", true)]
    [InlineData("sys*.local", "sys1.lan", false)]
    [InlineData("sys*", "SYS2", true)]
    [InlineData("*.local", "a.local.evil.com", false)]
    [InlineData("box", "box", true)]
    [InlineData("box", "boxx", false)]
    [InlineData("a.b", "aXb", false)]
    public void Matching(string pattern, string host, bool expected) =>
        Assert.Equal(expected, new Rule { Pattern = pattern }.Matches(host, 22));

    [Fact]
    public void FirstMatchWinsAndExactRulesGoOnTop()
    {
        var c = new AppConfig();
        c.Add(new Rule { Pattern = "*", User = "any" });
        c.Add(new Rule { Pattern = "*", Port = 2222, User = "port" });
        Assert.Equal("any", c.Match("x", 2222)!.User);
        c.Add(new Rule { Pattern = "x", User = "exact" });
        Assert.Equal("exact", c.Match("x", 2222)!.User);
        c.Move(2, 1);
        Assert.Equal("port", c.Match("y", 2222)!.User);
        Assert.Equal("any", c.Match("y", 22)!.User);
    }

    [Fact]
    public void AcceptAllWithWildcardPasswordIsInvalid()
    {
        Assert.NotNull(new Rule { Pattern = "*", HostKeyPolicy = HostKeyPolicy.AcceptAll, UsePassword = true }.Validate());
        Assert.Null(new Rule { Pattern = "lab", HostKeyPolicy = HostKeyPolicy.AcceptAll, UsePassword = true }.Validate());
    }
}

public class ResolverTests
{
    [Fact]
    public void Precedence()
    {
        using var t = new TempDir();
        var ssh = SshConfig.Load(t.File("config", "Host web\n HostName 10.0.0.5\n User fromssh\n Port 2200\nHost *\n User fallback\n"), t.Path);
        var config = new AppConfig();
        Target Resolve(string url) => Resolver.Resolve(SshAddress.Parse(url), config, ssh, t.Path, "winuser");

        var a = Resolve("sshe://web");
        Assert.Equal(("web", "10.0.0.5", 2200, "fromssh"), (a.Host, a.ConnectHost, a.Port, a.User));
        config.Add(new Rule { Pattern = "web", User = "fromrule" });
        Assert.Equal("fromrule", Resolve("sshe://web").User);
        Assert.Equal("fromlink", Resolve("sshe://fromlink@web:9").User);
        Assert.Equal("fallback", Resolve("sshe://other").User);
        Assert.False(Resolve("sshe://other").HasRule);
    }

    [Fact]
    public void NamedKeyIsUsedAlone_AndAcceptAllIsNeverGlobal()
    {
        using var t = new TempDir();
        t.File("id_ed25519", "k");
        var ssh = SshConfig.Load(Path.Combine(t.Path, "none"), t.Path);
        var config = new AppConfig { DefaultHostKeyPolicy = HostKeyPolicy.AcceptAll };
        var plain = Resolver.Resolve(SshAddress.Parse("sshe://h"), config, ssh, t.Path, "u");
        Assert.False(plain.ExplicitKey);
        Assert.Single(plain.KeyFiles);
        Assert.Equal(HostKeyPolicy.Ask, plain.Policy);
        config.Add(new Rule { Pattern = "h", KeyFile = @"C:\k\mine" });
        var named = Resolver.Resolve(SshAddress.Parse("sshe://h"), config, ssh, t.Path, "u");
        Assert.True(named.ExplicitKey);
        Assert.Equal([@"C:\k\mine"], named.KeyFiles);
    }
}

public class StoreTests
{
    static byte[] Key(byte n) => [0, 0, 0, 11, .. "ssh-ed25519"u8, n, n, n];

    [Fact]
    public void KnownHostStates()
    {
        using var t = new TempDir();
        var users = t.File("users_known", "");
        var k = new KnownHosts(Path.Combine(t.Path, "own"), users);
        Assert.Equal(HostKeyStatus.Unknown, k.Check("h", 22, Key(1)));
        k.Add("H", 22, Key(1));
        Assert.Equal(HostKeyStatus.Trusted, k.Check("h", 22, Key(1)));
        Assert.Equal(HostKeyStatus.Changed, k.Check("h", 22, Key(2)));
        Assert.Equal(HostKeyStatus.Unknown, k.Check("h", 2222, Key(2)));
        File.WriteAllText(users, "@revoked h ssh-ed25519 " + Convert.ToBase64String(Key(1)));
        Assert.Equal(HostKeyStatus.Revoked, k.Check("h", 22, Key(1)));
        k.Forget("h", 22);
        Assert.Equal(HostKeyStatus.Unknown, k.Check("h", 22, Key(2)));
    }

    [Fact]
    public void HashedEntriesMatch()
    {
        using var t = new TempDir();
        var salt = new byte[20];
        using var hmac = new System.Security.Cryptography.HMACSHA1(salt);
        var line = $"|1|{Convert.ToBase64String(salt)}|{Convert.ToBase64String(hmac.ComputeHash("[h]:2222"u8.ToArray()))} ssh-ed25519 {Convert.ToBase64String(Key(1))}";
        var k = new KnownHosts(Path.Combine(t.Path, "own"), t.File("users", line));
        Assert.Equal(HostKeyStatus.Trusted, k.Check("h", 2222, Key(1)));
    }

    [Fact]
    public void SecretsAreNotStoredInClear()
    {
        using var t = new TempDir();
        var s = new Store(t.Path, t.Path);
        s.SaveSecret(Store.SecretKind.Password, "u@h:22", "hunter2-secret");
        Assert.DoesNotContain("hunter2", File.ReadAllText(Path.Combine(t.Path, "secrets.json")));
        Assert.Equal("hunter2-secret", s.LoadSecret(Store.SecretKind.Password, "u@h:22"));
        s.DeleteSecret(Store.SecretKind.Password, "u@h:22");
        Assert.Null(s.LoadSecret(Store.SecretKind.Password, "u@h:22"));
    }

    [Fact]
    public void HistoryAndCsv()
    {
        using var t = new TempDir();
        var s = new Store(t.Path, t.Path);
        var first = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        s.RecordConnection("=cmd", "h", 22, first);
        s.RecordConnection("=cmd", "H", 22, first.AddDays(1));
        var e = Assert.Single(s.LoadHistory());
        Assert.Equal((first, first.AddDays(1)), (e.FirstConnectedUtc, e.LastConnectedUtc));
        Assert.Contains("\"'=cmd\"", Store.HistoryCsv([e]));
    }

    [Fact]
    public void CorruptConfigIsKeptNotLost()
    {
        using var t = new TempDir();
        t.File("config.json", "{ not json");
        Assert.Empty(new Store(t.Path, t.Path).LoadConfig().Rules);
        Assert.Single(Directory.GetFiles(t.Path, "config.json.bad-*"));
    }

    [Fact]
    public void BackupRoundTrip()
    {
        using var a = new TempDir();
        using var b = new TempDir();
        var src = new Store(a.Path, a.Path);
        var keep = new Rule { Pattern = "keep" };
        src.UpdateConfig(c => { c.Add(keep); c.Add(new Rule { Pattern = "lab", HostKeyPolicy = HostKeyPolicy.AcceptAll }); c.Theme = Theme.Dark; });
        src.RecordConnection("u", "keep", 22, DateTime.UtcNow);
        src.SaveSecret(Store.SecretKind.Password, "u@keep:22", "pw-value");
        src.KnownHosts.Add("keep", 22, Key(3));

        var text = Backup.Export(src, new BackupChoice(true, null, null, true, "open sesame"));
        Assert.DoesNotContain("pw-value", text);
        var dst = new Store(b.Path, b.Path);
        Assert.Throws<InvalidDataException>(() => Backup.Import(dst, Backup.Parse(text), "wrong"));
        Assert.Empty(dst.LoadConfig().Rules);

        Assert.Equal((2, 1, 1), Backup.Import(dst, Backup.Parse(text), "open sesame"));
        Backup.Import(dst, Backup.Parse(text), "open sesame");
        var c2 = dst.LoadConfig();
        Assert.Equal(2, c2.Rules.Count);
        Assert.Equal(Theme.Dark, c2.Theme);
        Assert.False(c2.Rules.Single(r => r.Pattern == "lab").Enabled);
        Assert.Equal("pw-value", dst.LoadSecret(Store.SecretKind.Password, "u@keep:22"));
        Assert.Equal(HostKeyStatus.Trusted, dst.KnownHosts.Check("keep", 22, Key(3)));
        Assert.Single(dst.LoadHistory());

        var only = Backup.Parse(Backup.Export(src, new BackupChoice(false, [keep.Id], [], false, null)));
        Assert.Single(only.Rules);
        Assert.Empty(only.History);
        Assert.Null(only.Secrets);
        Assert.Throws<InvalidDataException>(() => Backup.Parse("{}"));
    }
}

public class BackupHardeningTests
{
    static BackupFile Parse(string body) => Backup.Parse("{\"Format\":\"SSHExplorer backup\",\"Version\":1," + body + "}");

    [Fact]
    public void ImportKeepsOnlyWellFormedEntries()
    {
        var file = Parse("\"Rules\":[null,{\"Pattern\":null},{\"Pattern\":\"a\"}]," +
            "\"History\":[null,{\"Host\":\"ok.local\",\"User\":\"me\",\"Port\":22}," +
            "{\"Host\":\"x\\r\\nIconFile=\\\\\\\\evil\\\\a\",\"User\":\"me\",\"Port\":22},{\"Host\":\"h\",\"User\":\"me\",\"Port\":0}]," +
            "\"KnownHosts\":[\"host ssh-ed25519 AAAA\",\"[h]:2222 ecdsa-sha2-nistp256 AAAA=\",\"* ssh-ed25519 AAAA\"," +
            "\"@cert-authority x ssh-rsa AAAA\",\"a,b ssh-rsa AAAA\",\"|1|abc|def ssh-rsa AAAA\"]");
        Assert.Equal("a", Assert.Single(file.Rules).Pattern);
        Assert.Equal("ok.local", Assert.Single(file.History).Host);
        Assert.Equal(2, file.KnownHosts.Count);
    }

    [Fact]
    public void ImportToleratesNullLists()
    {
        var file = Parse("\"Rules\":null,\"History\":null,\"KnownHosts\":null");
        Assert.Empty(file.Rules);
        Assert.Empty(file.History);
        Assert.Empty(file.KnownHosts);
    }
}

public class OptionTests
{
    [Theory]
    [InlineData("", null)]
    [InlineData("/", null)]
    [InlineData("/var/www", " cd -- '/var/www'")]
    [InlineData("/a b/it's", " cd -- '/a b/it'\\''s'")]
    [InlineData("/x$(reboot);y", " cd -- '/x$(reboot);y'")]
    [InlineData("/back\\slash", null)]
    [InlineData("/bang!", null)]
    [InlineData("/line\nbreak", null)]
    [InlineData("/tab\there", null)]
    [InlineData("/C:/Program Files", "pushd \"C:\\Program Files\"")]
    [InlineData("/C:", "pushd \"C:\\\"")]
    [InlineData("/C:/a%TEMP%", null)]
    [InlineData("/C:/a\"&calc", null)]
    public void ChangeFolder(string folder, string? expected) => Assert.Equal(expected, Terminal.ChangeFolder(folder));

    [Theory]
    [InlineData("/var/www", "S", 90, 30, true)]
    [InlineData("%USERPROFILE%\\x", null, 5, 0, true)]
    [InlineData("www", null, 90, 30, false)]
    [InlineData(null, "C", 90, 30, false)]
    [InlineData(null, null, 4, 30, false)]
    [InlineData(null, null, 90, -1, false)]
    public void NewRuleSettingsAreChecked(string? folder, string? drive, int connect, int alive, bool ok)
    {
        var rule = new Rule { Pattern = "a", StartFolder = folder, DriveLetter = drive, ConnectSeconds = connect, KeepAliveSeconds = alive };
        Assert.Equal(ok, rule.Validate() == null);
    }

    [Fact]
    public void HistoryCanBeOffOrExpire()
    {
        var folder = Path.Combine(Path.GetTempPath(), "sshe-hist-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new Store(folder, folder);
            var now = DateTime.UtcNow;
            store.RecordConnection("a", "old", 22, now.AddDays(-100));
            store.UpdateConfig(c => c.HistoryDays = 90);
            store.RecordConnection("a", "new", 22, now);
            Assert.Equal(new[] { "new" }, store.LoadHistory().Select(h => h.Host));
            store.UpdateConfig(c => c.RecordHistory = false);
            store.RecordConnection("a", "unrecorded", 22, now);
            Assert.Equal(new[] { "new" }, store.LoadHistory().Select(h => h.Host));
        }
        finally { Directory.Delete(folder, true); }
    }
}

public class UpdateTests
{
    const string Ours = "https://github.com/danieljretta/SSHExplorer/releases/tag/v0.3.0";

    [Theory]
    [InlineData("v0.3.0", Ours, "Version 0.3.0 is available.", Ours)]
    [InlineData("0.3.0", "https://example.com/x", "Version 0.3.0 is available.", "https://github.com/danieljretta/SSHExplorer/releases")]
    [InlineData("v0.2.0", Ours, "You have the latest version.", null)]
    [InlineData("v0.1.9", Ours, "You have the latest version.", null)]
    [InlineData("nightly", Ours, "Could not read the latest release.", null)]
    public void LatestRelease(string tag, string url, string text, string? page)
    {
        var result = Updates.Read($"{{\"tag_name\":\"{tag}\",\"html_url\":\"{url}\"}}", new Version(0, 2, 0));
        Assert.Equal((text, page), (result.Text, result.Page));
    }
}

public class SidebarSettingTests
{
    [Fact]
    public void OldSettingsKeepTheSidebar() =>
        Assert.True(System.Text.Json.JsonSerializer.Deserialize<AppConfig>("{}")!.SidebarFolder);
}

public class UiLogicTests
{
    static Rule R(string pattern, int? port = null) => new() { Pattern = pattern, Port = port };

    [Theory]
    [InlineData(5, "just now")]
    [InlineData(300, "5 min ago")]
    [InlineData(7200, "2 h ago")]
    [InlineData(100000, "yesterday")]
    [InlineData(500000, "5 days ago")]
    public void Ago(int seconds, string expected)
    {
        var now = new DateTime(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);
        Assert.Equal(expected, UiLogic.Ago(now.AddSeconds(-seconds), now));
    }

    [Theory]
    [InlineData("me@box:2222/etc", "sshe://me@box:2222/etc")]
    [InlineData(" box.local ", "sshe://box.local")]
    [InlineData("ssh://me@box", "ssh://me@box")]
    [InlineData("two words", null)]
    [InlineData("me:secret@box", null)]
    [InlineData("", null)]
    public void QuickAddress(string typed, string? expected) => Assert.Equal(expected, UiLogic.QuickAddress(typed));

    [Fact]
    public void RulesThatCanNeverBeUsedAreFound()
    {
        Rule wide = R("sys*"), inside = R("sys1.local"), narrower = R("sys1*"), other = R("web"), anyPort = R("*", 22), elsewhere = R("db", 2222), sameName = R("web", 2222);
        var rules = new[] { wide, inside, narrower, other, anyPort, elsewhere, sameName };
        Assert.Null(UiLogic.ShadowedBy(rules, wide));
        Assert.Same(wide, UiLogic.ShadowedBy(rules, inside));
        Assert.Same(wide, UiLogic.ShadowedBy(rules, narrower));
        Assert.Null(UiLogic.ShadowedBy(rules, other));
        Assert.Null(UiLogic.ShadowedBy(rules, elsewhere)); // the "*" above is for port 22 only
        Assert.Same(other, UiLogic.ShadowedBy(rules, sameName));
        Rule one = R("sys?"), many = R("sys*");
        Assert.Null(UiLogic.ShadowedBy(new[] { one, many }, many));
    }

    [Fact]
    public void CountdownMatchesWhenTheConnectionIsDropped()
    {
        var now = new DateTime(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);
        var plain = new Rule { Pattern = "a" };
        Assert.Equal(20, Lifetime.Remaining(plain, now.AddMinutes(-5), now.AddSeconds(-10), 0, false, now)!.Value.TotalSeconds);
        Assert.Null(Lifetime.Remaining(plain, now, now, 0, true, now));
        Assert.Null(Lifetime.Remaining(plain, now, now, 1, false, now));
        var timed = new Rule { Pattern = "a", Mount = MountMode.Timed, TimedMinutes = 30, IdleMinutes = 10 };
        Assert.Equal(25, Lifetime.Remaining(timed, now.AddMinutes(-5), now, 0, false, now)!.Value.TotalMinutes);
        Assert.Equal(7, Lifetime.Remaining(timed, now.AddMinutes(-60), now.AddMinutes(-3), 0, false, now)!.Value.TotalMinutes);
        Assert.Null(Lifetime.Remaining(new Rule { Pattern = "a", Mount = MountMode.Permanent }, now, now, 0, false, now));
    }
}
