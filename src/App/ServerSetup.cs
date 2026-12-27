using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Threading;
using Microsoft.Win32;
using SSHExplorer.Core;

namespace SSHExplorer.App;

/// <summary>Where Windows keeps OpenSSH's files. Tests point these somewhere else.</summary>
sealed record ServerPaths(string SshDir, string OpenSshDir, string ResultDir)
{
    public static ServerPaths Machine()
    {
        var data = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var system = Environment.GetFolderPath(Environment.SpecialFolder.System);
        // A 32-bit program is shown a different System32.
        if (!Environment.Is64BitProcess && Environment.Is64BitOperatingSystem)
            system = Path.Combine(Environment.GetEnvironmentVariable("windir")!, "Sysnative");
        return new ServerPaths(Path.Combine(data, "ssh"), Path.Combine(system, "OpenSSH"), Path.Combine(data, "SSHExplorer"));
    }

    public string Config => Path.Combine(SshDir, "sshd_config");
    public string DefaultConfig => Path.Combine(OpenSshDir, "sshd_config_default");
    public string Sshd => Path.Combine(OpenSshDir, "sshd.exe");
    public string AdminKeys => Path.Combine(SshDir, "administrators_authorized_keys");
    public string Banner => Path.Combine(SshDir, "sshexplorer-banner.txt");
    public string GuardConfig => Path.Combine(SshDir, "sshexplorer-guard.json");
    public string Result => Path.Combine(ResultDir, "server-result.txt");
    public string Log => Path.Combine(ResultDir, "server.log");
    /// <summary>Touched by the guard every few seconds, so anyone can see it is alive.</summary>
    public string GuardAlive => Path.Combine(ResultDir, "guard.alive");
}

sealed record ServerStatus(bool Installed, ServiceControllerStatus? Service)
{
    public bool Running => Service == ServiceControllerStatus.Running;
}

/// <summary>
/// Installing and configuring OpenSSH Server. The settings window asks; a copy of this program started
/// with administrator rights (--server) does the work, and a second one (--guard) watches for guessing.
/// </summary>
static class ServerSetup
{
    const string FirewallRule = "SSHExplorer-SSH-LAN";
    const string GuardTask = "SSHExplorer guard";
    const string BlockPrefix = "SSHExplorer block ";

    public static ServerStatus Status(ServerPaths? paths = null)
    {
        paths ??= ServerPaths.Machine();
        var installed = File.Exists(paths.Sshd);
        ServiceControllerStatus? service = null;
        if (installed)
        {
            try { using var c = new ServiceController("sshd"); service = c.Status; }
            catch (InvalidOperationException) { }
        }
        return new ServerStatus(installed, service);
    }

    static bool Elevated => new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
    /// <summary>The windowed program. The console copy (sshe.exe) stands in for it on the command line, but anything that
    /// starts the program again, shows windows or runs elevated must use the windowed one.</summary>
    internal static string Self
    {
        get
        {
            var path = typeof(ServerSetup).Assembly.Location;
            if (Path.GetFileName(path).Equals(Installer.ConsoleName, StringComparison.OrdinalIgnoreCase))
            {
                var windowed = Path.Combine(Path.GetDirectoryName(path)!, "SSHExplorer.exe");
                if (File.Exists(windowed)) return windowed;
            }
            return path;
        }
    }

    // ---- the side that asks (no rights needed) ----

    /// <summary>Runs one action with administrator rights. Windows asks the user first.</summary>
    public static (bool Ok, string Message) Elevate(string verb, string? argument, string nonce, ServerPaths? paths = null)
    {
        paths ??= ServerPaths.Machine();
        try
        {
            var arguments = "--server " + verb + " " + (argument ?? nonce);
            using var p = Process.Start(new ProcessStartInfo(Self, arguments)
            { UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden })!;
            p.WaitForExit();
        }
        catch (Win32Exception) { return (false, "Cancelled."); }
        try
        {
            var lines = File.ReadAllLines(paths.Result);
            if (lines.Length >= 2 && lines[0] == nonce) return (lines[1] == "OK", lines.Length > 2 ? lines[2] : "");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        return (false, "Nothing was done. Try again.");
    }

    public static string NewNonce() => Compat.Hex(Compat.Random(8));

    /// <summary>This PC's address on the local network: the one on the connection that has a gateway.</summary>
    public static string? LocalAddress()
    {
        try
        {
            foreach (var nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up
                    || nic.NetworkInterfaceType is System.Net.NetworkInformation.NetworkInterfaceType.Loopback or System.Net.NetworkInformation.NetworkInterfaceType.Tunnel) continue;
                var ip = nic.GetIPProperties();
                if (!ip.GatewayAddresses.Any(g => g.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any))) continue;
                foreach (var u in ip.UnicastAddresses)
                    if (u.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && !u.Address.ToString().StartsWith("169.254.")) return u.Address.ToString();
            }
        }
        catch (System.Net.NetworkInformation.NetworkInformationException) { }
        return null;
    }

    /// <summary>"192.168.1.0/24" for an address and its mask.</summary>
    internal static string Subnet(IPAddress address, IPAddress mask)
    {
        var a = address.GetAddressBytes();
        var m = mask.GetAddressBytes();
        var prefix = 0;
        foreach (var b in m) for (var bit = 7; bit >= 0 && (b & (1 << bit)) != 0; bit--) prefix++;
        return string.Join(".", a.Select((x, i) => x & m[i])) + "/" + prefix;
    }

    /// <summary>The address ranges of this PC's networks: what the firewall means by "the local subnet".</summary>
    public static IReadOnlyList<string> LocalSubnets()
    {
        var found = new List<string>();
        try
        {
            foreach (var nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up
                    || nic.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback) continue;
                foreach (var u in nic.GetIPProperties().UnicastAddresses)
                {
                    if (u.Address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || u.IPv4Mask == null
                        || u.Address.ToString().StartsWith("169.254.")) continue;
                    var subnet = Subnet(u.Address, u.IPv4Mask);
                    if (!found.Contains(subnet)) found.Add(subnet);
                }
            }
        }
        catch (System.Net.NetworkInformation.NetworkInformationException) { }
        return found;
    }

    /// <summary>The network types Windows gives this PC's connections; "Public" blocks the server.</summary>
    public static string NetworkKinds()
    {
        try
        {
            var (code, output) = PowerShell("(Get-NetConnectionProfile | ForEach-Object { [string]$_.NetworkCategory }) -join ','", TimeSpan.FromSeconds(20));
            return code == 0 ? output : "";
        }
        catch (Exception e) when (e is Win32Exception or System.TimeoutException or InvalidOperationException) { return ""; }
    }

    // ---- the side that works (needs rights) ----

    internal static int Run(string[] args)
    {
        var paths = ServerPaths.Machine();
        var nonce = "";
        try
        {
            if (args.Length != 2) return 2;
            nonce = args[0] is "apply" or "install" ? ServerRequest.Decode(args[1]).Nonce : args[1];
            if (!Elevated) throw new InvalidOperationException("This needs administrator rights.");
            Directory.CreateDirectory(paths.ResultDir);
            string message;
            switch (args[0])
            {
                case "install":
                    // One permission prompt for both: the settings go in as soon as the server is there.
                    message = Install(paths);
                    message += " " + Apply(paths, ServerRequest.Decode(args[1]), Self);
                    break;
                case "uninstall": message = Uninstall(paths); break;
                case "start": message = Start(paths); break;
                case "stop": message = Stop(paths); break;
                case "apply": message = Apply(paths, ServerRequest.Decode(args[1]), Self); break;
                default: return 2;
            }
            Finish(paths, nonce, true, message);
            return 0;
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            Log(paths, e.ToString());
            Finish(paths, nonce, false, One(e.Message));
            return 1;
        }
    }

    static string One(string text) => text.Replace("\r", " ").Replace("\n", " ").Trim();

    static void Finish(ServerPaths paths, string nonce, bool ok, string message)
    {
        try
        {
            Directory.CreateDirectory(paths.ResultDir);
            File.WriteAllLines(paths.Result, new[] { nonce, ok ? "OK" : "ERROR", message });
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    static void Log(ServerPaths paths, string text)
    {
        try
        {
            Directory.CreateDirectory(paths.ResultDir);
            if (new FileInfo(paths.Log) is { Exists: true, Length: > 500_000 }) File.Delete(paths.Log);
            File.AppendAllText(paths.Log, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {text}{Environment.NewLine}");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    internal static string Install(ServerPaths paths)
    {
        var fresh = !File.Exists(paths.Sshd);
        if (fresh)
        {
            var (code, output) = PowerShell(
                "$ErrorActionPreference='Stop'; $c = Get-WindowsCapability -Online | Where-Object Name -like 'OpenSSH.Server*' | Select-Object -First 1; " +
                "if (-not $c) { throw 'This version of Windows has no OpenSSH Server.' }; " +
                "if ($c.State -ne 'Installed') { Add-WindowsCapability -Online -Name $c.Name | Out-Null }", TimeSpan.FromMinutes(25));
            if (code != 0 || !File.Exists(paths.Sshd))
                throw new InvalidOperationException("OpenSSH Server could not be installed. " + Tail(output));
        }
        EnsureConfig(paths);
        if (fresh)
        {
            // Only this network, not every network the PC ever joins.
            var (code, output) = PowerShell(
                "$ErrorActionPreference='Stop'; Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Disable-NetFirewallRule; " +
                $"if (-not (Get-NetFirewallRule -Name '{FirewallRule}' -ErrorAction SilentlyContinue)) {{ " +
                $"New-NetFirewallRule -Name '{FirewallRule}' -DisplayName 'SSH from this local network (SSHExplorer)' -Direction Inbound -Protocol TCP " +
                "-LocalPort 22 -Action Allow -Profile Private -RemoteAddress LocalSubnet | Out-Null }", TimeSpan.FromMinutes(2));
            if (code != 0) throw new InvalidOperationException("The firewall could not be set. " + Tail(output));
        }
        // The event log the guard reads.
        Exec("wevtutil.exe", "sl OpenSSH/Operational /e:true", TimeSpan.FromSeconds(20));
        return Start(paths);
    }

    /// <summary>
    /// Takes away what this put there and the Windows feature. Keys in the user's own folder are theirs and stay.
    /// With system false only the files are handled, which is what the tests use.
    /// </summary>
    internal static string Uninstall(ServerPaths paths, bool system = true)
    {
        if (system)
        {
            StopGuard();
            try
            {
                using var service = new ServiceController("sshd");
                Exec("sc.exe", "config sshd start= demand", TimeSpan.FromSeconds(20));
                if (service.Status != ServiceControllerStatus.Stopped)
                {
                    service.Stop();
                    service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(40));
                }
            }
            catch (InvalidOperationException) { } // no such service: already gone
        }
        // The server's settings go back to what they were, not to the first copy: anything changed by hand since stays.
        if (File.Exists(paths.Config))
        {
            var before = File.ReadAllText(paths.Config);
            var after = SshdConfig.Remove(before);
            if (after != before) File.WriteAllText(paths.Config, after, new UTF8Encoding(false));
        }
        foreach (var file in new[] { paths.Banner, paths.GuardConfig })
            if (File.Exists(file)) File.Delete(file);
        if (system)
        {
            var (code, output) = PowerShell(
                "$ErrorActionPreference='Stop'; " +
                $"Get-NetFirewallRule -Name '{FirewallRule}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule; " +
                "$c = Get-WindowsCapability -Online | Where-Object Name -like 'OpenSSH.Server*' | Select-Object -First 1; " +
                "if ($c -and $c.State -eq 'Installed') { Remove-WindowsCapability -Online -Name $c.Name | Out-Null }", TimeSpan.FromMinutes(25));
            if (code != 0) throw new InvalidOperationException("OpenSSH Server could not be removed. " + Tail(output));
        }
        return "Uninstalled. Your keys were left alone.";
    }

    /// <summary>The rule that lets the local network in: private networks, and public ones if asked.</summary>
    internal static void SetFirewall(bool publicToo, IReadOnlyList<string> extra, bool anyAddress = false)
    {
        var profile = publicToo ? "Private,Public" : "Private";
        // Checked addresses only (digits, dots and a slash), so nothing else can reach the script.
        var remote = anyAddress ? "Any" : "@('LocalSubnet'" + string.Concat(extra.Select(r => ",'" + r + "'")) + ")";
        var name = ServerNotice.RuleName(anyAddress);
        var (code, output) = PowerShell(
            "$ErrorActionPreference='Stop'; " +
            $"if (Get-NetFirewallRule -Name '{FirewallRule}' -ErrorAction SilentlyContinue) {{ Set-NetFirewallRule -Name '{FirewallRule}' -NewDisplayName '{name}' -Profile {profile} -RemoteAddress {remote} }} else {{ " +
            $"New-NetFirewallRule -Name '{FirewallRule}' -DisplayName '{name}' -Direction Inbound -Protocol TCP " +
            $"-LocalPort 22 -Action Allow -Profile {profile} -RemoteAddress {remote} | Out-Null }}", TimeSpan.FromMinutes(2));
        if (code != 0) throw new InvalidOperationException("The firewall could not be set. " + Tail(output));
    }

    internal static string Start(ServerPaths paths)
    {
        if (!File.Exists(paths.Sshd)) throw new InvalidOperationException("OpenSSH Server is not installed.");
        EnsureConfig(paths);
        Exec("sc.exe", "config sshd start= auto", TimeSpan.FromSeconds(20));
        using var service = new ServiceController("sshd");
        if (service.Status != ServiceControllerStatus.Running)
        {
            service.Start();
            service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(40));
        }
        return "Running.";
    }

    internal static string Stop(ServerPaths paths)
    {
        using var service = new ServiceController("sshd");
        Exec("sc.exe", "config sshd start= demand", TimeSpan.FromSeconds(20));
        if (service.Status != ServiceControllerStatus.Stopped)
        {
            service.Stop();
            service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(40));
        }
        return "Stopped.";
    }

    /// <summary>The settings file exists once the server has started or this has copied the default.</summary>
    internal static void EnsureConfig(ServerPaths paths)
    {
        Directory.CreateDirectory(paths.SshDir);
        if (File.Exists(paths.Config)) return;
        if (File.Exists(paths.DefaultConfig)) File.Copy(paths.DefaultConfig, paths.Config);
        else File.WriteAllText(paths.Config, "");
    }

    /// <summary>
    /// Writes the server's settings and allowed keys, and sets up or removes the guard. The server is only
    /// restarted if its settings file changed.
    /// </summary>
    internal static string Apply(ServerPaths paths, ServerRequest request, string exe, bool restart = true,
        Func<string, bool>? isAdministrator = null, bool checkSettings = true, bool manageGuard = true, bool manageFirewall = true)
    {
        var settings = request.Settings();
        // Without the server's own files, our settings would stand in for all of its defaults.
        if (checkSettings && !File.Exists(paths.Sshd)) throw new InvalidOperationException("OpenSSH Server is not installed.");
        var sid = new SecurityIdentifier(request.Sid);
        if (!Directory.Exists(request.Profile)) throw new InvalidOperationException("That user's folder does not exist.");
        // The folder must be the one Windows lists for this account.
        if (checkSettings && !ProfileOf(sid).Equals(Path.GetFullPath(request.Profile), StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("That folder does not belong to that user.");

        EnsureConfig(paths);

        // 1. The server's own settings.
        var before = File.ReadAllText(paths.Config);
        var backup = paths.Config + ".sshexplorer-backup";
        if (!File.Exists(backup)) File.Copy(paths.Config, backup);
        var admin = (isAdministrator ?? IsAdministrator)(request.Sid);
        // An administrator signs in with the keys in their own folder, like anyone else.
        // With a password the server says whose account it is, so other PCs can fill it in.
        if (settings.PasswordLogin)
        {
            if (!SshAddress.IsValidUser(request.User)) throw new InvalidOperationException("That user name cannot be announced.");
            File.WriteAllText(paths.Banner, PasswordBanner.Text(request.User), new UTF8Encoding(false));
        }
        var after = SshdConfig.Apply(before, settings.PasswordLogin, ownKeyFiles: admin, bannerFile: settings.PasswordLogin ? paths.Banner : null);
        var changed = after != before;
        if (changed)
        {
            File.WriteAllText(paths.Config, after, new UTF8Encoding(false));
            if (checkSettings)
            {
                var (code, output) = Exec(paths.Sshd, $"-t -f \"{paths.Config}\"", TimeSpan.FromSeconds(30));
                if (code != 0)
                {
                    File.WriteAllText(paths.Config, before, new UTF8Encoding(false));
                    throw new InvalidOperationException("The server did not accept the settings. " + Tail(output));
                }
            }
        }

        if (!settings.PasswordLogin && File.Exists(paths.Banner)) File.Delete(paths.Banner);

        // 2. The keys stay where they always are. Keys that an administrator had put in Windows' shared file
        // are copied over, so that switching files does not shut anyone out.
        var keysPath = Path.Combine(request.Profile, ".ssh", "authorized_keys");
        var moved = 0;
        if (admin && File.Exists(paths.AdminKeys))
        {
            var text = File.Exists(keysPath) ? File.ReadAllText(keysPath) : "";
            foreach (var key in AuthorizedKeysFile.Keys(File.ReadAllText(paths.AdminKeys)))
            {
                var next = AuthorizedKeysFile.Add(text, key);
                if (next != text) { text = next; moved++; }
            }
            if (moved > 0)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(keysPath)!);
                File.WriteAllText(keysPath, text, new UTF8Encoding(false));
                RestrictToUser(keysPath, sid);
            }
        }

        // The port is open on private networks; public ones only when asked.
        if (manageFirewall) SetFirewall(settings.PublicNetworks, settings.Ranges(), settings.AnyAddress);

        // 3. The guard.
        var guard = "";
        if (manageGuard)
        {
            if (settings.PasswordLogin && settings.LimitTries)
            {
                EnsureInstalledCopy(exe);
                File.WriteAllText(paths.GuardConfig, JsonSerializer.Serialize(new GuardSettings { Tries = settings.MaxTries, Minutes = settings.ResetMinutes }));
                Restrict(paths.GuardConfig, new[] { new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null) });
                StartGuard(exe);
                guard = $" Blocking after {settings.MaxTries} wrong passwords for {settings.ResetMinutes} min.";
            }
            else StopGuard();
        }

        if (restart && changed)
        {
            using var service = new ServiceController("sshd");
            if (service.Status == ServiceControllerStatus.Running)
            {
                service.Stop();
                service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(40));
                service.Start();
                service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(40));
            }
        }
        return $"Applied: passwords {(settings.PasswordLogin ? "on" : "off")}.{guard}" + (moved > 0 ? $" {moved} keys moved to your own key file." : "");
    }

    static string ProfileOf(SecurityIdentifier sid)
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + sid.Value);
        var path = key?.GetValue("ProfileImagePath") as string;
        return path is null ? "" : Path.GetFullPath(Environment.ExpandEnvironmentVariables(path));
    }

    /// <summary>The guard runs with the highest rights, so it only ever runs a copy a normal user cannot change.</summary>
    static void EnsureInstalledCopy(string exe)
    {
        var installed = Path.GetFullPath(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SSHExplorer")) + Path.DirectorySeparatorChar;
        if (!Path.GetFullPath(exe).StartsWith(installed, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Limiting password tries needs the installed copy of SSHExplorer. Install it first.");
    }

    static void StartGuard(string exe)
    {
        var script =
            "$ErrorActionPreference='Stop'; " +
            $"$a = New-ScheduledTaskAction -Execute '{exe}' -Argument '--guard'; " +
            // At startup, and every 5 minutes after: a second copy exits at once, a guard that died is back soon.
            "$t = @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5))); " +
            "$s = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries; " +
            "$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest; " +
            $"Register-ScheduledTask -TaskName '{GuardTask}' -Action $a -Trigger $t -Settings $s -Principal $p -Force | Out-Null; " +
            // Stopping takes a moment, and a start while it is still stopping is ignored: wait until it is Ready.
            $"Stop-ScheduledTask -TaskName '{GuardTask}' -ErrorAction SilentlyContinue; {WaitUntilReady}; Start-ScheduledTask -TaskName '{GuardTask}'";
        var (code, output) = PowerShell(script, TimeSpan.FromMinutes(2));
        if (code != 0) throw new InvalidOperationException("The guard could not be started. " + Tail(output));
    }

    /// <summary>Stops a running guard (before its program is replaced) without removing it.</summary>
    internal static void PauseGuard() => PowerShell($"Stop-ScheduledTask -TaskName '{GuardTask}' -ErrorAction SilentlyContinue; {WaitUntilReady}", TimeSpan.FromMinutes(1));

    static string WaitUntilReady => $"for ($i = 0; $i -lt 40 -and (Get-ScheduledTask -TaskName '{GuardTask}' -ErrorAction SilentlyContinue).State -eq 'Running'; $i++) {{ Start-Sleep -Milliseconds 500 }}";

    /// <summary>Starts the guard again after an upgrade, if there is one.</summary>
    internal static void ResumeGuard() => PowerShell($"if (Get-ScheduledTask -TaskName '{GuardTask}' -ErrorAction SilentlyContinue) {{ Start-ScheduledTask -TaskName '{GuardTask}' }}", TimeSpan.FromMinutes(1));

    /// <summary>Whether the guard has checked in lately.</summary>
    internal static bool GuardIsAlive(ServerPaths? paths = null)
    {
        try { return DateTime.UtcNow - File.GetLastWriteTimeUtc((paths ?? ServerPaths.Machine()).GuardAlive) < TimeSpan.FromMinutes(2); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
    }

    static void StopGuard() => PowerShell(
        $"Stop-ScheduledTask -TaskName '{GuardTask}' -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName '{GuardTask}' -Confirm:$false -ErrorAction SilentlyContinue; " +
        $"Get-NetFirewallRule -DisplayName '{BlockPrefix}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule", TimeSpan.FromMinutes(2));

    /// <summary>Saves the user's own key file the way sshd wants it.</summary>
    public static void WriteKeys(string path, string text)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text, new UTF8Encoding(false));
        RestrictToUser(path, WindowsIdentity.GetCurrent().User!);
    }

    /// <summary>sshd refuses a key file that others can change: only this user, the system and administrators may.</summary>
    internal static void RestrictToUser(string path, SecurityIdentifier user) => Restrict(path, new[]
    {
        new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), user,
    });

    /// <summary>Only the listed accounts may touch the file.</summary>
    internal static void Restrict(string path, SecurityIdentifier[] accounts)
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(true, false);
        foreach (var account in accounts.Distinct())
            security.AddAccessRule(new FileSystemAccessRule(account, FileSystemRights.FullControl, AccessControlType.Allow));
        File.SetAccessControl(path, security);
    }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    static extern int NetUserGetLocalGroups(string? server, string user, int level, int flags, out IntPtr buffer, int max, out int read, out int total);

    [DllImport("netapi32.dll")]
    static extern int NetApiBufferFree(IntPtr buffer);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct GroupInfo { public string Name; }

    static bool IsAdministrator(string sid)
    {
        var account = ((NTAccount)new SecurityIdentifier(sid).Translate(typeof(NTAccount))).Value;
        var name = account.IndexOf('\\') >= 0 ? account.Substring(account.IndexOf('\\') + 1) : account;
        if (NetUserGetLocalGroups(null, name, 0, 1, out var buffer, -1, out var read, out _) != 0) return false;
        try
        {
            for (var i = 0; i < read; i++)
            {
                var item = Marshal.PtrToStructure<GroupInfo>(buffer + i * IntPtr.Size);
                try
                {
                    if (((SecurityIdentifier)new NTAccount(item.Name).Translate(typeof(SecurityIdentifier))).IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
                        return true;
                }
                catch (IdentityNotMappedException) { }
            }
            return false;
        }
        finally { NetApiBufferFree(buffer); }
    }

    // ---- the guard ----

    sealed class GuardSettings
    {
        public int Tries { get; set; } = 3;
        public int Minutes { get; set; } = 10;
    }

    /// <summary>Runs as the system, without a window: blocks a PC that keeps getting the password wrong.</summary>
    internal static int Guard()
    {
        var paths = ServerPaths.Machine();
        // One guard at a time. A new one waits a little: the old one may be on its way out (a restart after an apply or upgrade).
        using var mutex = new Mutex(false, @"Global\SSHExplorer-guard");
        try { if (!mutex.WaitOne(TimeSpan.FromSeconds(20))) return 0; }
        catch (AbandonedMutexException) { } // the old one was ended: the lock is ours now
        GuardSettings settings;
        try { settings = JsonSerializer.Deserialize<GuardSettings>(File.ReadAllText(paths.GuardConfig)) ?? new GuardSettings(); }
        catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException)
        {
            Log(paths, "guard: no settings: " + e.Message);
            return 1;
        }
        settings.Tries = Compat.Clamp(settings.Tries, 1, 20);
        settings.Minutes = Compat.Clamp(settings.Minutes, 1, 1440);
        // A restart pardons everyone.
        RemoveBlocks();
        var counter = new AttemptCounter(settings.Tries, TimeSpan.FromMinutes(settings.Minutes));
        long last = -1;
        Log(paths, $"guard: started, {settings.Tries} tries, {settings.Minutes} minutes");
        while (true)
        {
            try
            {
                if (last < 0) last = NewestRecord();
                else last = Handle(paths, counter, last);
            }
            catch (Exception e)
            {
                // Whatever went wrong, a guard that stops guarding is worse than one that tries again.
                Log(paths, "guard: " + e.GetType().Name + ": " + One(e.Message));
                Thread.Sleep(30000);
            }
            try
            {
                foreach (var address in counter.Release(DateTime.UtcNow)) Unblock(paths, address);
                File.WriteAllText(paths.GuardAlive, DateTime.UtcNow.ToString("o"));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            Thread.Sleep(1000); // short, so a fast script gets few guesses in before the block
        }
    }

    const string SshLog = "OpenSSH/Operational";

    static long NewestRecord()
    {
        using var reader = new EventLogReader(new EventLogQuery(SshLog, PathType.LogName) { ReverseDirection = true });
        using var newest = reader.ReadEvent();
        return newest?.RecordId ?? 0;
    }

    static long Handle(ServerPaths paths, AttemptCounter counter, long last)
    {
        using var reader = new EventLogReader(new EventLogQuery(SshLog, PathType.LogName,
            $"*[System[(EventRecordID > {last})]]"));
        for (var e = reader.ReadEvent(); e != null; e = reader.ReadEvent())
        {
            using (e)
            {
                last = Math.Max(last, e.RecordId ?? 0);
                var text = string.Join(" ", e.Properties.Select(p => p.Value?.ToString() ?? ""));
                if (FailedLogin.Parse(text) is not { } address)
                {
                    // The wording is OpenSSH's, so keep a trace of anything that looks like a failure and was not understood.
                    if (text.IndexOf("Failed", StringComparison.OrdinalIgnoreCase) >= 0 && text.IndexOf("password", StringComparison.OrdinalIgnoreCase) >= 0)
                        Log(paths, "guard: not understood: " + One(text.Length > 160 ? text.Substring(0, 160) : text));
                    continue;
                }
                if (counter.Fail(address, DateTime.UtcNow)) Block(paths, address, counter.Reset);
            }
        }
        return last;
    }

    static void Block(ServerPaths paths, IPAddress address, TimeSpan time)
    {
        // The text comes from a parsed address, never from the log line itself.
        var ip = address.ToString();
        var (code, output) = Exec("netsh.exe", $"advfirewall firewall add rule name=\"{BlockPrefix}{ip}\" dir=in action=block protocol=TCP localport=22 remoteip={ip}", TimeSpan.FromSeconds(30));
        Log(paths, code == 0 ? $"guard: blocked {ip} for {time.TotalMinutes:0} min" : $"guard: could not block {ip}: {output}");
    }

    static void Unblock(ServerPaths paths, IPAddress address)
    {
        var ip = address.ToString();
        Exec("netsh.exe", $"advfirewall firewall delete rule name=\"{BlockPrefix}{ip}\"", TimeSpan.FromSeconds(30));
        Log(paths, $"guard: released {ip}");
    }

    static void RemoveBlocks() => PowerShell($"Get-NetFirewallRule -DisplayName '{BlockPrefix}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule", TimeSpan.FromMinutes(1));

    // ---- running programs without a window ----

    static string Tail(string output) => output.Length > 300 ? One(output.Substring(output.Length - 300)) : One(output);

    internal static (int Code, string Output) PowerShell(string script, TimeSpan timeout) =>
        Exec("powershell.exe", "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " +
             Convert.ToBase64String(Encoding.Unicode.GetBytes(script)), timeout);

    static (int Code, string Output) Exec(string file, string arguments, TimeSpan timeout)
    {
        using var p = Process.Start(new ProcessStartInfo(file, arguments)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
        })!;
        var output = p.StandardOutput.ReadToEndAsync();
        var errors = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit((int)timeout.TotalMilliseconds))
        {
            try { p.Kill(); } catch (InvalidOperationException) { }
            throw new System.TimeoutException($"{Path.GetFileName(file)} took too long.");
        }
        return (p.ExitCode, (output.Result + errors.Result).Trim());
    }
}
