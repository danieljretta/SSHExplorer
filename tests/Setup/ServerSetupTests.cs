// The server setup, writing into temporary folders instead of ProgramData. Nothing is installed or started.
using System;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using SSHExplorer.App;
using SSHExplorer.Core;
using Xunit;

namespace Setup;

public sealed class ServerSetupTests : IDisposable
{
    const string Ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEbhn2M0QuFQG0JzoonElKk4GOvKpCBV696o3xfKCLbE laptop";

    readonly string temp = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "sshe-server-" + Guid.NewGuid().ToString("N"))).FullName;
    readonly ServerPaths paths;
    readonly string profile;
    readonly string sid = WindowsIdentity.GetCurrent().User!.Value;

    public ServerSetupTests()
    {
        paths = new ServerPaths(Path.Combine(temp, "ProgramData", "ssh"), Path.Combine(temp, "System32", "OpenSSH"), Path.Combine(temp, "ProgramData", "SSHExplorer"));
        profile = Directory.CreateDirectory(Path.Combine(temp, "Users", "me")).FullName;
        Directory.CreateDirectory(paths.OpenSshDir);
        File.WriteAllText(paths.DefaultConfig, "Subsystem\tsftp\tsftp-server.exe\r\nMatch Group administrators\r\n       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys\r\n");
    }

    public void Dispose()
    {
        // The owner can always give itself back the right to delete a file it locked itself out of.
        foreach (var file in Directory.Exists(temp) ? Directory.GetFiles(temp, "*", SearchOption.AllDirectories) : new string[0])
        {
            try
            {
                var security = new FileSecurity();
                security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), FileSystemRights.FullControl, AccessControlType.Allow));
                File.SetAccessControl(file, security);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
        try { Directory.Delete(temp, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    ServerRequest Request(bool password = false) => new()
    {
        Nonce = "n1", User = "me", Sid = sid, Profile = profile,
        PasswordLogin = password, PasswordChecked = password ? DateTime.UtcNow : null, LimitTries = true, MaxTries = 3, ResetMinutes = 10,
    };

    string Apply(ServerRequest r, bool admin) =>
        ServerSetup.Apply(paths, r, "unused.exe", restart: false, isAdministrator: _ => admin, checkSettings: false, manageGuard: false, manageFirewall: false);

    string OwnKeys => Path.Combine(profile, ".ssh", "authorized_keys");

    [Fact]
    public void ANewConfigStartsFromTheDefaultsAndKeepsThem()
    {
        Apply(Request(), admin: false);
        var config = File.ReadAllText(paths.Config);
        Assert.Contains("Subsystem\tsftp", config);
        Assert.Contains("Match Group administrators", config);
        Assert.Contains("PasswordAuthentication no", config);
        // Someone who is not an administrator leaves Windows' arrangement for administrators as it is.
        Assert.DoesNotContain("#SSHE#", config);
        // The first version is kept once, untouched.
        var backup = File.ReadAllText(paths.Config + ".sshexplorer-backup");
        Assert.DoesNotContain("SSHExplorer", backup);
        Apply(Request(true), admin: false);
        Assert.Contains("PasswordAuthentication yes", File.ReadAllText(paths.Config));
        Assert.Equal(backup, File.ReadAllText(paths.Config + ".sshexplorer-backup"));
    }

    [Fact]
    public void UninstallingTakesAwayOurSettingsAndKeepsTheRest()
    {
        Directory.CreateDirectory(paths.SshDir);
        File.WriteAllText(paths.AdminKeys, Ed + "\r\n");
        Apply(Request(true), admin: true);
        File.AppendAllText(paths.Config, "\r\nMaxAuthTries 9\r\n");
        ServerSetup.WriteKeys(OwnKeys, Ed + "\r\n");
        File.WriteAllText(paths.GuardConfig, "{}");
        Assert.True(File.Exists(paths.Banner));

        var said = ServerSetup.Uninstall(paths, system: false);
        Assert.Contains("Uninstalled", said);
        var config = File.ReadAllText(paths.Config);
        Assert.DoesNotContain("SSHExplorer", config);
        Assert.DoesNotContain("#SSHE#", config);
        Assert.Contains("Match Group administrators", config);
        Assert.DoesNotContain("#SSHE# Match", config);
        // What was changed by hand since stays, and the user's keys are not touched.
        Assert.Contains("MaxAuthTries 9", config);
        Assert.Equal(Ed + "\r\n", File.ReadAllText(OwnKeys));
        Assert.False(File.Exists(paths.Banner));
        Assert.False(File.Exists(paths.GuardConfig));
        // Doing it again is harmless.
        Assert.Contains("Uninstalled", ServerSetup.Uninstall(paths, system: false));
    }

    [Fact]
    public void AServerWithAPasswordAnnouncesTheAccount()
    {
        Apply(Request(true), admin: false);
        Assert.Equal(PasswordBanner.Text("me"), File.ReadAllText(paths.Banner));
        Assert.Contains("Banner ", File.ReadAllText(paths.Config));
        Apply(Request(false), admin: false);
        Assert.False(File.Exists(paths.Banner));
        Assert.DoesNotContain("Banner ", File.ReadAllText(paths.Config));
    }

    [Fact]
    public void AnAdministratorSignsInWithTheKeysInTheirOwnFolder()
    {
        Apply(Request(), admin: true);
        var config = File.ReadAllText(paths.Config);
        Assert.Contains("#SSHE# Match Group administrators", config);
        Assert.Contains("#SSHE#        AuthorizedKeysFile __PROGRAMDATA__", config);
        // Applying again changes nothing.
        Apply(Request(), admin: true);
        Assert.Equal(config, File.ReadAllText(paths.Config));
    }

    [Fact]
    public void KeysFromTheSharedFileAreCopiedOverOnce()
    {
        Directory.CreateDirectory(paths.SshDir);
        File.WriteAllText(paths.AdminKeys, "# shared\r\n" + Ed + "\r\nssh-ed25519 NOTAKEY junk\r\n");
        Directory.CreateDirectory(Path.GetDirectoryName(OwnKeys)!);
        File.WriteAllText(OwnKeys, "# mine\r\n");
        var said = Apply(Request(), admin: true);
        Assert.Contains("1 keys moved", said);
        Assert.Equal("# mine\r\n" + Ed + "\r\n", File.ReadAllText(OwnKeys));
        // The shared file is left as it was, and a second run copies nothing more.
        Assert.Contains("# shared", File.ReadAllText(paths.AdminKeys));
        Assert.DoesNotContain("moved", Apply(Request(), admin: true));
        Assert.Equal("# mine\r\n" + Ed + "\r\n", File.ReadAllText(OwnKeys));
    }

    [Fact]
    public void SomeoneWhoIsNotAnAdministratorHasNothingCopied()
    {
        Directory.CreateDirectory(paths.SshDir);
        File.WriteAllText(paths.AdminKeys, Ed + "\r\n");
        Apply(Request(), admin: false);
        Assert.False(File.Exists(OwnKeys));
    }

    [Fact]
    public void TheCopiedKeyFileCanOnlyBeChangedByTheRightAccounts()
    {
        Directory.CreateDirectory(paths.SshDir);
        File.WriteAllText(paths.AdminKeys, Ed + "\r\n");
        Apply(Request(), admin: true);
        var security = new FileInfo(OwnKeys).GetAccessControl();
        var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
        // Nothing is passed down from the folder above.
        Assert.True(security.AreAccessRulesProtected);
        var who = rules.Select(r => r.IdentityReference.Value).ToList();
        Assert.Contains(sid, who);
        Assert.Contains("S-1-5-18", who);
        Assert.Contains("S-1-5-32-544", who);
        // Nobody else, such as Users or Everyone.
        Assert.DoesNotContain("S-1-1-0", who);
        Assert.DoesNotContain("S-1-5-32-545", who);
        Assert.DoesNotContain("S-1-5-11", who);
        Assert.All(rules, r => Assert.Equal(AccessControlType.Allow, r.AccessControlType));
    }

    [Fact]
    public void TheUsersOwnWritesAreRestrictedToo()
    {
        ServerSetup.WriteKeys(OwnKeys, Ed + "\r\n");
        var security = new FileInfo(OwnKeys).GetAccessControl();
        Assert.True(security.AreAccessRulesProtected);
        var who = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().Select(r => r.IdentityReference.Value).ToList();
        Assert.DoesNotContain("S-1-1-0", who);
        Assert.Contains(sid, who);
        // Written again, it is still theirs to read and change.
        ServerSetup.WriteKeys(OwnKeys, "# empty\r\n");
        Assert.Equal("# empty\r\n", File.ReadAllText(OwnKeys));
    }
    [Fact]
    public void ARealRunNeedsTheServerInstalled()
    {
        var request = Request();
        var e = Assert.Throws<InvalidOperationException>(() =>
            ServerSetup.Apply(paths, request, "unused.exe", restart: false, isAdministrator: _ => false, checkSettings: true, manageGuard: false));
        Assert.Contains("not installed", e.Message);
        // Nothing was written.
        Assert.False(File.Exists(paths.Config));
    }

    [Fact]
    public void AnInvalidRequestWritesNothing()
    {
        var request = Request(); request.MaxTries = 999;
        Assert.Throws<ArgumentException>(() => Apply(request, admin: false));
        Assert.False(File.Exists(paths.Config));
        Assert.False(Directory.Exists(Path.Combine(profile, ".ssh")));
    }

    [Fact]
    public void TheGuardOnlyRunsFromTheInstalledCopy()
    {
        var request = Request(true);
        // A copy in the user's own folders could be swapped for anything, and the guard runs as the system.
        var e = Assert.Throws<InvalidOperationException>(() =>
            ServerSetup.Apply(paths, request, Path.Combine(temp, "Desktop", "SSHExplorer.exe"), restart: false,
                isAdministrator: _ => false, checkSettings: false, manageGuard: true, manageFirewall: false));
        Assert.Contains("installed copy", e.Message);
        Assert.False(File.Exists(paths.GuardConfig));
    }

    [Fact]
    public void StatusSaysNotInstalledWhereThereIsNoServer()
    {
        var none = ServerSetup.Status(paths);
        Assert.False(none.Installed);
        Assert.False(none.Running);
        File.WriteAllText(paths.Sshd, "");
        Assert.True(ServerSetup.Status(paths).Installed);
    }
}
