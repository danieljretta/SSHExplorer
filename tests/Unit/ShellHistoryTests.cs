namespace Unit;

public class ShellHistoryTests
{
    static PastConnections Find(string[] lines, string config = "", string knownHosts = "")
    {
        using var t = new TempDir();
        var ssh = SshConfig.Load(t.File("config", config), t.Path);
        var known = new KnownHosts(Path.Combine(t.Path, "own"), t.File("known_hosts", knownHosts));
        return ShellHistory.Find(lines, ssh, known, "me");
    }

    static string Names(PastConnections found) => string.Join(" ", found.Found.Select(f => f.Name).OrderBy(n => n, StringComparer.Ordinal));

    [Theory]
    [InlineData("ssh root@box", "root@box")]
    [InlineData("ssh box", "me@box")]
    [InlineData("ssh -p 2222 admin@box uptime", "admin@box:2222")]
    [InlineData("ssh -vp2222 box", "me@box:2222")]
    [InlineData("ssh box -p 2200 -l bob ls -l /tmp", "bob@box:2200")]
    [InlineData("ssh.exe -o Port=2022 -o User=eve box", "eve@box:2022")]
    [InlineData("C:\\Windows\\System32\\OpenSSH\\ssh.exe a@box", "a@box")]
    [InlineData("ssh ssh://a@box:2022", "a@box:2022")]
    [InlineData("ssh -L 8080:other:80 a@box", "a@box")]
    [InlineData("cd /tmp; ssh a@one && ssh b@two | tee log", "a@one b@two")]
    [InlineData("scp -P 2022 file.txt root@box:/etc/", "root@box:2022")]
    [InlineData("scp C:\\a\\b.txt box:", "me@box")]
    [InlineData("scp -r \"root@box:/a dir\" .", "root@box")]
    [InlineData("sftp -P 2022 a@box:/srv", "a@box:2022")]
    [InlineData(": 1700000000:0;ssh a@box", "a@box")]
    [InlineData("ssh a@box # ssh b@other", "a@box")]
    public void Reads(string line, string expected) => Assert.Equal(expected, Names(Find([line])));

    [Theory]
    [InlineData("ssh")]
    [InlineData("ssh-keygen -t ed25519")]
    [InlineData("ssh-add key")]
    [InlineData("echo ssh a@box")]
    [InlineData("ssh $server")]
    [InlineData("ssh -V")]
    [InlineData("scp a.txt b.txt")]
    [InlineData("scp C:\\a.txt D:\\b.txt")]
    [InlineData("ssh -T git@github.com")]
    [InlineData("ssh git@myserver")]
    [InlineData("scp x gitlab.com:repo")]
    [InlineData("git remote add o ssh://git@host/x")]
    public void Ignores(string line)
    {
        var found = Find([line]);
        Assert.Empty(found.Found);
        Assert.Empty(found.NeedJump);
    }

    [Fact]
    public void JumpHostsAreListedNotImported()
    {
        var found = Find(["ssh -J gate a@inner", "ssh -o ProxyCommand=\"nc %h %p\" a@other", "scp -J gate f a@third:", "ssh -J gate a@direct", "ssh a@direct"]);
        Assert.Equal("a@direct", Names(found));
        Assert.Equal(new[] { "a@inner", "a@other", "a@third" }, found.NeedJump);
    }

    [Fact]
    public void AliasesKnownHostsAndRepeats()
    {
        var found = Find(["ssh web", "ssh a@never", "sshpass -p secret ssh a@pw", "ssh a@seen", "ssh a@seen"],
            config: "Host web\n  HostName 10.0.0.5\n  User deploy\n  Port 2200\n",
            knownHosts: "seen ssh-ed25519 AAAA\n[10.0.0.5]:2200 ssh-ed25519 AAAA\n");
        Assert.Equal("a@never a@seen deploy@web:2200", Names(found));
        Assert.Equal(new[] { "seen", "web" }, found.Found.Where(f => f.Confirmed).Select(f => f.Host));
    }

    [Fact]
    public void KeyFilesAreKeptOnlyWhenTheyCanBeFound()
    {
        using var t = new TempDir();
        var key = t.File("id key", "k");
        var found = Find([$"ssh -i \"{key}\" a@full", "ssh a@full", "ssh -i relative_key a@rel", $"ssh -i {key}.missing a@gone"]);
        Assert.Equal(key, found.Found.Single(f => f.Host == "full").KeyFile);
        Assert.All(found.Found.Where(f => f.Host != "full"), f => Assert.Null(f.KeyFile));
    }

    [Fact]
    public void FindsAndReadsHistoryFiles()
    {
        using var t = new TempDir();
        var folder = Directory.CreateDirectory(Path.Combine(t.Path, "Microsoft", "Windows", "PowerShell", "PSReadLine")).FullName;
        File.WriteAllText(Path.Combine(folder, "ConsoleHost_history.txt"), "ssh a@ps\n");
        t.File(".bash_history", "ssh a@bash\n");
        var files = ShellHistory.Files(t.Path, t.Path);
        Assert.Equal(2, files.Count);
        using var writing = new FileStream(files[0], FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
        Assert.Equal(new[] { "ssh a@ps", "ssh a@bash" }, ShellHistory.Lines(files));
    }
}
