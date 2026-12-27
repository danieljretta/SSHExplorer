using System.Diagnostics;
using Renci.SshNet;
using SSHExplorer.FileSystem;

namespace Integration;

[Collection("vm")]
public class OptionTests
{
    static Target Resolve(Vm vm, string data, Rule rule) => Resolver.Resolve(SshAddress.Parse($"sshe://test@127.0.0.1:{Vm.Port}"),
        new AppConfig { Rules = { rule } }, SshConfig.Load(Path.Combine(data, "none"), data), data, "nobody");

    static Rule Rule(Vm vm) => new() { Pattern = "127.0.0.1", KeyFile = vm.Key("plain"), UseAgent = false, HostKeyPolicy = HostKeyPolicy.TrustOnFirstUse };

    static void Admin(Vm vm, string command)
    {
        using var ssh = new SshClient(vm.Info("root", vm.AdminKey));
        ssh.Connect();
        using var c = ssh.RunCommand(command);
        Assert.True(c.ExitStatus == 0, c.Error);
    }

    [Fact]
    public void ReadOnlyHiddenFilesAndDriveLetter()
    {
        using var vm = new Vm();
        var remote = "/home/test/opt-" + Guid.NewGuid().ToString("N").Substring(0, 8);
        Admin(vm, $"mkdir {remote} && cd {remote} && echo keep > file && echo h > .hidden && mkdir sub && chown -R test:test .");
        try { Mounted.Check(vm, remote); }
        finally { Admin(vm, "rm -rf " + remote); }
    }

    /// <summary>Kept apart so WinFsp types are only loaded after its runtime is registered.</summary>
    static class Mounted
    {
        public static void Check(Vm vm, string remote)
        {
            WinFspRuntime.Register();
            Run(vm, remote);
        }

        static void Run(Vm vm, string remote)
        {
            var data = Directory.CreateDirectory(Path.Combine(vm.Temp, "optdata")).FullName;
            var connector = new Connector(new Store(data, data), new Prompter(), null, new AgentOptions(null, false));
            var target = Resolve(vm, data, Rule(vm));
            var session = new RemoteSession(() => connector.Connect(target));
            session.Client();
            var letter = "DEFHIJKLMNOPQRSTUVWXYZ".First(c => !Environment.GetLogicalDrives().Contains(c + ":\\")).ToString();
            var options = new ShareOptions { ReadOnly = true, HideDotFiles = true };
            var notes = new List<string>();
            using var mount = new Mount(session, "opt-" + Guid.NewGuid().ToString("N").Substring(0, 8), false, null, notes.Add, options, letter);
            var unc = mount.Root + remote.Replace('/', '\\');
            for (var i = 0; i < 100 && !Directory.Exists(unc); i++) System.Threading.Thread.Sleep(100);

            Assert.Equal(letter + ":", mount.Drive);
            Assert.Equal("keep\n", File.ReadAllText(letter + ":" + remote.Replace('/', '\\') + @"\file"));
            Assert.Equal("keep\n", File.ReadAllText(unc + @"\file"));

            Assert.True((File.GetAttributes(unc + @"\.hidden") & FileAttributes.Hidden) != 0);
            Assert.True((File.GetAttributes(unc + @"\file") & FileAttributes.Hidden) == 0);

            // Every way of changing something is refused.
            Assert.ThrowsAny<Exception>(() => File.WriteAllText(unc + @"\new", "x"));
            Assert.ThrowsAny<Exception>(() => File.WriteAllText(unc + @"\file", "changed"));
            Assert.ThrowsAny<Exception>(() => File.AppendAllText(unc + @"\file", "more"));
            Assert.ThrowsAny<Exception>(() => File.Delete(unc + @"\file"));
            Assert.ThrowsAny<Exception>(() => File.Move(unc + @"\file", unc + @"\moved"));
            Assert.ThrowsAny<Exception>(() => Directory.CreateDirectory(unc + @"\newdir"));
            Assert.ThrowsAny<Exception>(() => Directory.Delete(unc + @"\sub"));
            Assert.ThrowsAny<Exception>(() => File.SetLastWriteTimeUtc(unc + @"\file", new DateTime(2001, 1, 1)));
            Assert.ThrowsAny<Exception>(() => File.SetAttributes(unc + @"\file", FileAttributes.ReadOnly));
            var names = session.Run(c => c.ListDirectory(remote).Select(f => f.Name).Where(n => n is not "." and not "..").OrderBy(n => n).ToArray());
            Assert.Equal(new[] { ".hidden", "file", "sub" }, names);
            Assert.Equal("keep\n", session.Run(c => c.ReadAllText(remote + "/file")));

            // Turning it off again takes effect on the open share.
            options.ReadOnly = false;
            File.WriteAllText(unc + @"\new", "x");
            Assert.Equal("x", session.Run(c => c.ReadAllText(remote + "/new")));
        }
    }
}
