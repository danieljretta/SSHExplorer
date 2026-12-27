using Renci.SshNet;

namespace Integration;

// The remote tools behind the command line, against the test server.
[Collection("vm")]
public class RemoteToolsTests(Vm vm) : IClassFixture<Vm>, IDisposable
{
    readonly string data = Directory.CreateDirectory(Path.Combine(vm.Temp, Guid.NewGuid().ToString("N"))).FullName;
    readonly Prompter prompter = new();
    public void Dispose() { }

    Target Target()
    {
        var r = new Rule { Pattern = "127.0.0.1", User = "test", UseAgent = false, KeyFile = vm.Key("plain"), HostKeyPolicy = HostKeyPolicy.TrustOnFirstUse };
        return Resolver.Resolve(SshAddress.Parse($"sshe://127.0.0.1:{Vm.Port}"), new AppConfig { Rules = { r } },
            SshConfig.Load(Path.Combine(data, "none"), data), data, "nobody");
    }

    Connector.Connection Connect() => new Connector(new Store(data, data), prompter, null, new AgentOptions(null, false)).Connect(Target(), record: false);

    [Fact]
    public void PathsStartInTheHomeFolder()
    {
        using var c = Connect();
        Assert.Equal("/home/test", RemoteTools.Resolve(c, ""));
        Assert.Equal("/home/test", RemoteTools.Resolve(c, "~"));
        Assert.Equal("/home/test/a/b", RemoteTools.Resolve(c, "~/a/b"));
        Assert.Equal("/home/test/a", RemoteTools.Resolve(c, "a"));
        Assert.Equal("/etc", RemoteTools.Resolve(c, "/etc"));
    }

    [Fact]
    public void ListingShowsFoldersFirstWithKindSizeAndMode()
    {
        using var c = Connect();
        var entries = RemoteTools.List(c, "testdata");
        Assert.NotEmpty(entries);
        var firstFile = entries.FindIndex(e => !e.IsDirectory);
        Assert.True(firstFile < 0 || entries.Take(firstFile).All(e => e.IsDirectory) && entries.Skip(firstFile).All(e => !e.IsDirectory));
        Assert.All(entries, e => Assert.Matches("^[r-][w-][x-][r-][w-][x-][r-][w-][x-]$", e.Mode));
        Assert.DoesNotContain(entries, e => e.Name is "." or "..");
        // A file lists as itself.
        var one = RemoteTools.List(c, "/etc/hostname");
        Assert.Single(one);
        Assert.Equal("hostname", one[0].Name);
        Assert.Throws<Renci.SshNet.Common.SftpPathNotFoundException>(() => RemoteTools.List(c, "/no/such/folder"));
    }

    [Fact]
    public void FilesGoUpAndDownWithoutBeingReplacedByAccident()
    {
        using var c = Connect();
        var local = Path.Combine(data, "a.bin");
        File.WriteAllBytes(local, Enumerable.Range(0, 70000).Select(i => (byte)(i * 7)).ToArray());
        var remote = $"/tmp/rt-{Guid.NewGuid():N}.bin";
        try
        {
            Assert.Equal(70000, RemoteTools.Upload(c, local, remote, overwrite: false));
            Assert.Throws<RemoteTools.AlreadyExistsException>(() => RemoteTools.Upload(c, local, remote, overwrite: false));
            Assert.Equal(70000, RemoteTools.Upload(c, local, remote, overwrite: true));

            var back = Path.Combine(data, "b.bin");
            Assert.Equal(70000, RemoteTools.Download(c, remote, back, overwrite: false));
            Assert.Equal(File.ReadAllBytes(local), File.ReadAllBytes(back));
            Assert.Throws<RemoteTools.AlreadyExistsException>(() => RemoteTools.Download(c, remote, back, overwrite: false));
            // No half-written leftovers.
            Assert.Empty(Directory.GetFiles(data, "*.part-*"));
            // Into a folder keeps the name.
            var folder = Directory.CreateDirectory(Path.Combine(data, "into")).FullName;
            RemoteTools.Download(c, remote, folder, overwrite: false);
            Assert.True(File.Exists(Path.Combine(folder, Path.GetFileName(remote))));
            // A failed download leaves nothing, and does not touch an existing file.
            Assert.ThrowsAny<Exception>(() => RemoteTools.Download(c, "/no/such/file", Path.Combine(data, "c.bin"), overwrite: false));
            Assert.False(File.Exists(Path.Combine(data, "c.bin")));
            Assert.Throws<FileNotFoundException>(() => RemoteTools.Upload(c, Path.Combine(data, "missing"), remote, overwrite: true));
            // A folder is not a file.
            Assert.Throws<IOException>(() => RemoteTools.Read(c, "/etc", new MemoryStream()));
        }
        finally { try { c.Client.DeleteFile(remote); } catch (Exception) { } }
    }

    [Fact]
    public void CommandsReturnOutputErrorsAndTheirOwnExitCode()
    {
        using var c = Connect();
        using var shell = new Connector(new Store(data, data), prompter, null, new AgentOptions(null, false)).ConnectShell(Target());
        var ok = RemoteTools.Exec(shell, "echo out; echo err 1>&2; exit 3", TimeSpan.FromSeconds(20));
        Assert.Equal((3, "out\n", "err\n"), (ok.ExitCode, ok.Output, ok.Error));
        Assert.Equal(0, RemoteTools.Exec(shell, "true", TimeSpan.FromSeconds(20)).ExitCode);
        Assert.Throws<Renci.SshNet.Common.SshOperationTimeoutException>(() => RemoteTools.Exec(shell, "sleep 20", TimeSpan.FromSeconds(1)));
    }
}
