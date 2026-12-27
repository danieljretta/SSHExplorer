// Installer and Windows integration, redirected to a temporary folder and a temporary registry key.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Microsoft.Win32;
using SSHExplorer.App;
using SSHExplorer.Core;

namespace Setup;

public sealed class SetupTests : IDisposable
{
    readonly string temp = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "sshe-setup-" + Guid.NewGuid().ToString("N"))).FullName;
    readonly string keyName = @"Software\SSHExplorerTest-" + Guid.NewGuid().ToString("N");
    readonly RegistryKey root;
    readonly Layout layout;

    public SetupTests()
    {
        root = Registry.CurrentUser.CreateSubKey(keyName)!;
        layout = new Layout
        {
            InstallDir = Path.Combine(temp, "Program Files", "SSHExplorer"),
            StartMenu = Path.Combine(temp, "Start Menu"),
            HostsFolder = Path.Combine(temp, "Hosts"),
            Machine = root.CreateSubKey("Machine")!,
            User = root.CreateSubKey("User")!,
        };
    }

    public void Dispose()
    {
        layout.Machine.Dispose();
        layout.User.Dispose();
        root.Dispose();
        Registry.CurrentUser.DeleteSubKeyTree(keyName, false);
        Directory.Delete(temp, true);
    }

    static object? Value(RegistryKey under, string path, string name = "")
    {
        using var key = under.OpenSubKey(path);
        return key?.GetValue(name);
    }

    string Source()
    {
        var path = Path.Combine(temp, "setup.exe");
        File.WriteAllText(path, "program");
        return path;
    }

    static int ValueCount(RegistryKey key) => key.ValueCount + key.GetSubKeyNames().Sum(n => { using var s = key.OpenSubKey(n)!; return ValueCount(s); });

    [Fact]
    public void DeployAndRemove()
    {
        Installer.Deploy(layout, Source());
        Assert.True(File.Exists(Path.Combine(layout.InstallDir, "sshe.exe")));
        Assert.Equal("program", File.ReadAllText(layout.Exe));
        Assert.Equal($"\"{layout.Exe}\" --link \"%1\"", Value(layout.Machine, @"Classes\sshe\shell\open\command"));
        Assert.Equal("", Value(layout.Machine, @"Classes\sshe", "URL Protocol"));
        Assert.Equal("SSHExplorer.ssh", Value(layout.Machine, @"SSHExplorer\Capabilities\URLAssociations", "ssh"));
        Assert.Equal($"\"{layout.Exe}\" --copy-url \"%V\"", Value(layout.Machine, @"Classes\Directory\Background\shell\SSHExplorer.CopyLink\command"));
        Assert.Equal("System.ItemPathDisplay:~<\"\\\\sshe\\\"", Value(layout.Machine, @"Classes\*\shell\SSHExplorer.CopyLink", "AppliesTo"));
        Assert.Equal($"\"{layout.Exe}\" --uninstall", Value(layout.Machine, @"Microsoft\Windows\CurrentVersion\Uninstall\SSHExplorer", "UninstallString"));
        Assert.True(File.Exists(Path.Combine(layout.StartMenu, "SSHExplorer.lnk")));
        var dll = Directory.GetFiles(layout.InstallDir, "*.dll").SingleOrDefault();
        if (dll != null) Assert.Equal(dll, Value(layout.Machine, $@"Classes\CLSID\{Layout.PropertyPageId}\InprocServer32"));

        var earlier = Path.Combine(layout.InstallDir, "SSHExplorer.Shell-0.0.1.dll");
        File.WriteAllText(earlier, "old");
        var leftover = layout.Exe + ".old-0a1b2c3d";
        File.WriteAllText(leftover, "old");
        Installer.Deploy(layout, Source()); // upgrading in place works
        if (dll != null) Assert.False(File.Exists(earlier));
        Assert.False(File.Exists(leftover));
        Assert.Empty(Directory.GetFiles(layout.InstallDir, "*.old-*"));

        var stray = Path.Combine(layout.InstallDir, "not-ours.txt");
        File.WriteAllText(stray, "keep");
        Installer.Remove(layout);
        Assert.Equal(new[] { stray }, Directory.GetFiles(layout.InstallDir));
        Assert.Equal(0, ValueCount(layout.Machine));
        Assert.False(File.Exists(Path.Combine(layout.StartMenu, "SSHExplorer.lnk")));
    }

    [Theory]
    [InlineData("0.2.0", "0.2.0", 0)]
    [InlineData("0.2.0", "0.2.1", 1)]
    [InlineData("0.2.10", "0.2.9", -1)]
    [InlineData("0.2.9", "0.3.0", 1)]
    [InlineData("0.1.0+28ba38525e35b89e", "0.1.0", 0)] // earlier builds carried the commit
    [InlineData(null, "0.2.0", 1)]
    public void TellsNewerFromInstalled(string? installed, string mine, int expected) =>
        Assert.Equal(expected, Math.Sign(Installer.Compare(installed, mine)));

    [Fact]
    public void TheVersionIsThreeNumbers()
    {
        var version = System.Diagnostics.FileVersionInfo.GetVersionInfo(typeof(Installer).Assembly.Location).ProductVersion;
        Assert.Matches(@"^\d+\.\d+\.\d+$", version);
    }

    [Fact]
    public void ReleaseBuildCarriesItsPayload()
    {
        var names = typeof(Installer).Assembly.GetManifestResourceNames();
        Assert.Contains("winfsp.msi", names);
        Assert.Contains("SSHExplorer.Shell.x64.dll", names);
        Assert.Contains("SSHExplorer.Shell.arm64.dll", names);
    }

    [Fact]
    public void UserSettingsAreAppliedAndRemoved()
    {
        const string zone = @"Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\sshe";
        const string run = @"Microsoft\Windows\CurrentVersion\Run";
        const string sshCommand = @"Classes\ssh\shell\open\command";
        var history = new List<HistoryEntry> { new() { Host = "box", User = "root", Port = 22 }, new() { Host = "fe80::1", User = "me", Port = 2222 } };
        var config = new AppConfig { HandleSshScheme = true, Permanent = { "sshe://root@box" } };

        Integration.ApplyUser(layout, config, history);
        Assert.Equal(3, Value(layout.User, zone, "file"));
        Assert.Equal($"\"{layout.Exe}\" --agent", Value(layout.User, run, "SSHExplorer"));
        Assert.Equal($"\"{layout.Exe}\" --link \"%1\"", Value(layout.User, sshCommand));
        Assert.Equal(layout.HostsFolder, Value(layout.User, $@"Classes\CLSID\{Layout.SidebarId}\Instance\InitPropertyBag", "TargetFolderPath"));
        var links = Directory.GetFiles(layout.HostsFolder).Select(Path.GetFileName).OrderBy(n => n).ToArray();
        Assert.Equal(new[] { "me@ipv6~fe80~~1!2222.url", "root@box.url" }, links);
        Assert.Contains("URL=sshe://me@[fe80::1]:2222", File.ReadAllText(Path.Combine(layout.HostsFolder, "me@ipv6~fe80~~1!2222.url")));

        var mine = Path.Combine(layout.HostsFolder, "my own.url");
        File.WriteAllText(mine, "[InternetShortcut]\r\nURL=https://example.com\r\n");
        config = new AppConfig { UntrustedZone = false };
        Integration.ApplyUser(layout, config, history.Take(1).ToList());
        Assert.Null(Value(layout.User, zone, "file"));
        Assert.Null(Value(layout.User, run, "SSHExplorer"));
        Assert.Null(Value(layout.User, sshCommand));
        Assert.Equal(2, Directory.GetFiles(layout.HostsFolder).Length);

        Integration.RemoveUser(layout);
        Assert.Equal(new[] { mine }, Directory.GetFiles(layout.HostsFolder));
        Assert.Null(Value(layout.User, $@"Classes\CLSID\{Layout.SidebarId}"));
        Assert.Null(Value(layout.User, $@"Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace\{Layout.SidebarId}"));
    }

    [Fact]
    public void CopyLinkMenuAndSignInStartFollowTheSettings()
    {
        var key = @"Classes\Directory\shell\SSHExplorer.CopyLink";
        var run = @"Microsoft\Windows\CurrentVersion\Run";
        Integration.ApplyUser(layout, new AppConfig { CopyLinkMenu = false, StartAtSignIn = true }, new List<HistoryEntry>(), sidebar: false);
        Assert.Equal("", Value(layout.User, key, "ProgrammaticAccessOnly"));
        Assert.Equal($"\"{layout.Exe}\" --agent", Value(layout.User, run, "SSHExplorer"));
        Integration.ApplyUser(layout, new AppConfig(), new List<HistoryEntry>(), sidebar: false);
        Assert.Null(Value(layout.User, key, "ProgrammaticAccessOnly"));
        Assert.Null(Value(layout.User, run, "SSHExplorer"));
    }

    [Fact]
    public void TheTerminalEntryIsForFoldersInOurShares()
    {
        Installer.Deploy(layout, Source());
        Assert.Equal($"\"{layout.Exe}\" --terminal \"%V\"", Value(layout.Machine, @"Classes\Directory\Background\shell\SSHExplorer.Terminal\command"));
        Assert.Null(Value(layout.Machine, @"Classes\*\shell\SSHExplorer.Terminal", "MUIVerb"));

        var data = Path.Combine(temp, "data");
        var store = new Store(data, data);
        var (target, folder) = Program.TerminalFor(@"\\sshe\root@box!2222\var\www", store)!.Value;
        Assert.Equal(("root", "box", 2222, "/var/www"), (target.User, target.Host, target.Port, folder));
        Assert.Equal("box", Program.TerminalFor("\\\\sshe\\root@box\"", store)!.Value.Target.Host);
        Assert.Null(Program.TerminalFor(@"C:\Windows", store));
        Installer.Remove(layout);
        Assert.Null(Value(layout.Machine, @"Classes\Directory\Background\shell\SSHExplorer.Terminal", "MUIVerb"));
    }

    [Fact]
    public void SidebarFolderCanBeTurnedOff()
    {
        var history = new List<HistoryEntry> { new() { Host = "box", User = "root", Port = 22 } };
        var name = $@"Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace\{Layout.SidebarId}";
        Assert.True(new AppConfig().SidebarFolder); // on unless turned off
        Integration.ApplyUser(layout, new AppConfig(), history);
        var mine = Path.Combine(layout.HostsFolder, "my own.url");
        File.WriteAllText(mine, "[InternetShortcut]\r\nURL=https://example.com\r\n");

        Integration.ApplyUser(layout, new AppConfig { SidebarFolder = false }, history);
        Assert.Null(Value(layout.User, name));
        Assert.Null(Value(layout.User, $@"Classes\CLSID\{Layout.SidebarId}"));
        Assert.Equal(new[] { mine }, Directory.GetFiles(layout.HostsFolder));

        Integration.ApplyUser(layout, new AppConfig(), history);
        Assert.Equal("SSH Hosts", Value(layout.User, name));
        Assert.Equal(2, Directory.GetFiles(layout.HostsFolder).Length);
    }

    [Fact]
    public void AnotherProgramsSshHandlerIsLeftAlone()
    {
        using (var key = layout.User.CreateSubKey(@"Classes\ssh\shell\open\command")!) key.SetValue("", "putty.exe \"%1\"");
        Integration.ApplyUser(layout, new AppConfig { HandleSshScheme = true }, new List<HistoryEntry>(), sidebar: false);
        Integration.RemoveUser(layout);
        Assert.Equal("putty.exe \"%1\"", Value(layout.User, @"Classes\ssh\shell\open\command"));
    }
}
