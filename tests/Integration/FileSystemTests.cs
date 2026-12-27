using System.Runtime.InteropServices;
using Renci.SshNet;
using SSHExplorer.FileSystem;

namespace Integration;

/// <summary>One mounted share and a scratch folder on the VM.</summary>
public sealed class Share : IDisposable
{
    public Vm Vm { get; } = new();
    public string Remote { get; } = "/home/test/fs-" + Guid.NewGuid().ToString("N").Substring(0, 8);
    public SshClient Ssh { get; }
    public RemoteSession Session { get; }
    public List<string> Log { get; } = new();
    public string Unc { get; }
    readonly IDisposable mount;

    public Share()
    {
        WinFspRuntime.Register();
        Ssh = new SshClient(Vm.Info("root", Vm.AdminKey));
        Ssh.Connect();
        Run($"""
            set -e; mkdir -p {Remote} && cd {Remote}
            mkdir names perms links links/real locked
            echo lower > names/readme.txt; echo upper > names/README.txt
            echo colon > 'names/a:b.txt'; echo q > 'names/what?.txt'; echo dot > names/trailingdot.; echo u > 'names/é-日本.txt'
            echo x > perms/private; chmod 600 perms/private; echo old > perms/script.sh; chmod 755 perms/script.sh
            echo x > perms/readonly; chmod 444 perms/readonly
            echo keep > links/real/inside.txt; echo target > links/target.txt
            ln -s real links/dirlink; ln -s target.txt links/filelink; ln -s /nonexistent links/broken
            echo secret > locked/secret; chmod 700 locked
            chown -R test:test .; chown -R root:root locked
            dd if=/dev/urandom of=big.bin bs=1M count=8 2>/dev/null; chown test:test big.bin
            """.Replace("\r", ""));
        (Session, mount, Unc) = Mounting.Create(Vm, Remote, Log);
    }

    public string Run(string command)
    {
        using var c = Ssh.RunCommand(command);
        if (c.ExitStatus != 0) throw new InvalidOperationException(c.Error);
        return c.Result.TrimEnd('\n');
    }

    public string P(string relative) => Unc + "\\" + relative.Replace('/', '\\');

    public void Dispose()
    {
        mount.Dispose();
        try { Run("rm -rf " + Remote); } finally { Ssh.Dispose(); Vm.Dispose(); }
    }
}

/// <summary>Kept apart so WinFsp types are only loaded after its runtime is registered.</summary>
static class Mounting
{
    public static (RemoteSession, IDisposable, string) Create(Vm vm, string remote, List<string> log)
    {
        var data = Directory.CreateDirectory(Path.Combine(vm.Temp, "fsdata")).FullName;
        var store = new Store(data, data);
        var target = Resolver.Resolve(SshAddress.Parse($"sshe://test@127.0.0.1:{Vm.Port}"),
            new AppConfig { Rules = { new Rule { Pattern = "127.0.0.1", KeyFile = vm.Key("plain"), UseAgent = false, HostKeyPolicy = HostKeyPolicy.TrustOnFirstUse } } },
            SshConfig.Load(Path.Combine(data, "none"), data), data, "nobody");
        var connector = new Connector(store, new Prompter(), null, new AgentOptions(null, false));
        var session = new RemoteSession(() => connector.Connect(target));
        session.Client();
        var mount = new Mount(session, "it-" + Guid.NewGuid().ToString("N").Substring(0, 8), false, m => { lock (log) log.Add(m); });
        var unc = mount.Root + remote.Replace('/', '\\');
        for (var i = 0; i < 100 && !Directory.Exists(unc); i++) System.Threading.Thread.Sleep(100);
        return (session, mount, unc);
    }
}

// One collection: the reconnect test kills every test-user session on the VM.
[Collection("vm")]
public class FileSystemTests(Share s) : IClassFixture<Share>
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct SHFILEOPSTRUCT
    {
        public IntPtr hwnd; public uint wFunc; public string pFrom; public string? pTo; public ushort fFlags;
        public bool fAnyOperationsAborted; public IntPtr hNameMappings; public string? lpszProgressTitle;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    static extern int SHFileOperation(ref SHFILEOPSTRUCT op);

    const uint Copy = 2, Delete = 3;

    /// <summary>The engine Explorer uses, with all UI turned off.</summary>
    static void Shell(uint function, string from, string? to = null)
    {
        var op = new SHFILEOPSTRUCT { wFunc = function, pFrom = from + "\0\0", pTo = to == null ? null : to + "\0\0", fFlags = 0x0004 | 0x0010 | 0x0200 | 0x0400 };
        var result = SHFileOperation(ref op);
        Assert.True(result == 0 && !op.fAnyOperationsAborted, $"shell operation failed: 0x{result:X}");
    }

    static string[] Names(string dir) => Directory.GetFileSystemEntries(dir).Select(Path.GetFileName).OrderBy(n => n, StringComparer.Ordinal).ToArray()!;

    [Fact]
    public void NamesAndCase()
    {
        var names = Names(s.P("names")).Select(PathMap.FromWindowsName).ToList();
        Assert.Equal(new[] { "README.txt", "a:b.txt", "readme.txt", "trailingdot.", "what?.txt", "é-日本.txt" }.OrderBy(n => n), names.OrderBy(n => n));
        Assert.Equal("lower\n", File.ReadAllText(s.P("names/readme.txt")));
        Assert.Equal("upper\n", File.ReadAllText(s.P("names/README.txt")));
        Assert.Equal("colon\n", File.ReadAllText(s.P("names/" + PathMap.ToWindowsName("a:b.txt"))));
        Assert.Equal("dot\n", File.ReadAllText(s.P("names/" + PathMap.ToWindowsName("trailingdot."))));
    }

    [Fact]
    public void ReadAndWriteKeepContents()
    {
        var local = Path.Combine(s.Vm.Temp, "big.bin");
        File.Copy(s.P("big.bin"), local, true);
        Assert.Equal(s.Run($"sha256sum {s.Remote}/big.bin").Split(' ')[0], Compat.Hex(Compat.Sha256(File.ReadAllBytes(local))).ToLowerInvariant());
        File.Copy(local, s.P("up.bin"), true);
        Assert.Equal(s.Run($"sha256sum < {s.Remote}/big.bin"), s.Run($"sha256sum < {s.Remote}/up.bin"));
        using (var f = new FileStream(s.P("up.bin"), FileMode.Open, FileAccess.ReadWrite))
        {
            f.Position = 100;
            f.Write(new byte[] { 1, 2, 3 }, 0, 3);
            f.SetLength(200);
        }
        Assert.Equal("200", s.Run($"stat -c %s {s.Remote}/up.bin"));
        Assert.Equal("1 2 3", s.Run($"od -An -j100 -N3 -tu1 {s.Remote}/up.bin | xargs"));
        File.AppendAllText(s.P("up.bin"), "tail");
        Assert.Equal("204", s.Run($"stat -c %s {s.Remote}/up.bin"));
        File.WriteAllText(s.P("up.bin"), "short");
        Assert.Equal("short", s.Run($"cat {s.Remote}/up.bin"));
    }

    [Fact]
    public void FoldersRenameAndDelete()
    {
        var dir = s.P("work");
        Directory.CreateDirectory(dir + @"\sub");
        File.WriteAllText(dir + @"\sub\a.txt", "1");
        File.Move(dir + @"\sub\a.txt", dir + @"\b.txt");
        Directory.Move(dir + @"\sub", dir + @"\renamed");
        Assert.Equal(new[] { "b.txt", "renamed" }, Names(dir));
        Assert.Throws<IOException>(() => Directory.Delete(dir));
        File.WriteAllText(dir + @"\c.txt", "2");
        Assert.Throws<IOException>(() => File.Move(dir + @"\c.txt", dir + @"\b.txt"));
        Assert.Equal("1", s.Run($"cat {s.Remote}/work/b.txt"));
        Shell(Delete, dir);
        Assert.Equal("gone", s.Run($"test -e {s.Remote}/work || echo gone"));
    }

    [Fact]
    public void EditorStyleReplaceKeepsPermissions()
    {
        var target = s.P("perms/script.sh");
        File.WriteAllText(target + ".tmp", "new");
        File.Replace(target + ".tmp", target, null);
        Assert.True("755 new" == s.Run($"stat -c %a {s.Remote}/perms/script.sh") + " " + s.Run($"cat {s.Remote}/perms/script.sh"), string.Join("\n", s.Log));
        File.WriteAllText(target, "edited in place");
        Assert.Equal("755", s.Run($"stat -c %a {s.Remote}/perms/script.sh"));
    }

    [Fact]
    public void ReadOnlyAttributeAndTimes()
    {
        var path = s.P("perms/readonly");
        Assert.True((File.GetAttributes(path) & FileAttributes.ReadOnly) != 0);
        File.SetAttributes(path, FileAttributes.Normal);
        Assert.True("644" == s.Run($"stat -c %a {s.Remote}/perms/readonly"), string.Join("\n", s.Log));
        var when = new DateTime(2020, 5, 4, 3, 2, 1, DateTimeKind.Utc);
        File.SetLastWriteTimeUtc(path, when);
        Assert.Equal(((long)(when - new DateTime(1970, 1, 1)).TotalSeconds).ToString(), s.Run($"stat -c %Y {s.Remote}/perms/readonly"));
        File.SetAttributes(path, FileAttributes.ReadOnly);
        Assert.Equal("444", s.Run($"stat -c %a {s.Remote}/perms/readonly"));
    }

    [Fact]
    public void LinksAreFollowedAndDeletingOneNeverTouchesItsTarget()
    {
        string Server() => s.Run($"cd {s.Remote}/links && find . | sort | xargs");
        Assert.Equal(new[] { "broken", "dirlink", "filelink", "real", "target.txt" }, Names(s.P("links")));
        Assert.Equal("target\n", File.ReadAllText(s.P("links/filelink")));
        Assert.Equal("keep\n", File.ReadAllText(s.P("links/dirlink/inside.txt")));
        Assert.True((File.GetAttributes(s.P("links/dirlink")) & FileAttributes.ReparsePoint) != 0);

        // Copying follows links.
        var copy = Path.Combine(s.Vm.Temp, "copy-of-dirlink");
        Shell(Copy, s.P("links/dirlink"), copy);
        Assert.Equal("keep\n", File.ReadAllText(Path.Combine(copy, "inside.txt")));

        // Deleting a folder that contains links, with Explorer's engine, .NET and cmd.
        foreach (var (name, delete) in new (string, Action<string>)[]
                 {
                     ("shell", p => Shell(Delete, p)),
                     ("dotnet", p => Directory.Delete(p, true)),
                     ("cmd", p =>
                     {
                         using var c = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c rmdir /s /q \"{p}\"")
                             { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = s.Vm.Temp })!;
                         c.WaitForExit();
                     }),
                 })
        {
            s.Run($"cd {s.Remote} && mkdir holder-{name} && ln -s ../links/real holder-{name}/d && ln -s ../links/target.txt holder-{name}/f && chown -R -h test:test holder-{name}");
            delete(s.P("holder-" + name));
            Assert.Equal("gone", s.Run($"test -e {s.Remote}/holder-{name} || echo gone"));
            Assert.Equal("keep target", s.Run($"cd {s.Remote}/links && cat real/inside.txt target.txt | xargs"));
        }

        // Deleting the links themselves.
        Shell(Delete, s.P("links/dirlink"));
        File.Delete(s.P("links/filelink"));
        File.Delete(s.P("links/broken"));
        Assert.Equal(". ./real ./real/inside.txt ./target.txt", Server());
    }

    [Fact]
    public void RenamingALinkRenamesTheLink()
    {
        s.Run($"cd {s.Remote} && echo t > rt && ln -s rt rl && chown -h test:test rt rl");
        File.Move(s.P("rl"), s.P("rl2"));
        Assert.Equal("rt t", s.Run($"cd {s.Remote} && readlink rl2 && cat rt").Replace("\n", " "));
    }

    [Fact]
    public void ServerRefusalsAreAccessDenied()
    {
        Assert.Throws<UnauthorizedAccessException>(() => File.ReadAllText(s.P("locked/secret")));
        Assert.Throws<UnauthorizedAccessException>(() => File.WriteAllText(s.P("locked/new"), "x"));
        Assert.Throws<FileNotFoundException>(() => File.ReadAllText(s.P("nope")));
    }

    [Fact]
    public void ReconnectsAfterTheServerDropsAndAfterExpiry()
    {
        File.WriteAllText(s.P("r.txt"), "before");
        var generation = s.Session.Generation;
        using (var open = new FileStream(s.P("r.txt"), FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1))
        {
            s.Run("pkill -f 'sshd-session.*: [t]est' ; true");
            System.Threading.Thread.Sleep(2500);
            s.Run($"echo -n after > {s.Remote}/r.txt");
            Assert.True(Names(s.Unc).Contains("r.txt"), string.Join("; ", s.Log));
        }
        Assert.Equal("after", File.ReadAllText(s.P("r.txt")));
        Assert.True(s.Session.Generation > generation);

        s.Session.Disconnect();
        Assert.False(s.Session.Connected);
        System.Threading.Thread.Sleep(2500);
        Assert.Contains("r.txt", Names(s.Unc));
        Assert.True(s.Session.Connected);
    }

    [Fact]
    public void HandlesAreCounted()
    {
        using (File.Create(s.P("held")))
            Assert.True(s.Session.OpenHandles > 0);
        for (var i = 0; i < 50 && s.Session.OpenHandles > 0; i++) System.Threading.Thread.Sleep(100);
        Assert.Equal(0, s.Session.OpenHandles);
    }
}
