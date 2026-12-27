using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using System.Windows;
using Microsoft.Win32;
using SSHExplorer.Core;
using SSHExplorer.FileSystem;

namespace SSHExplorer.App;

static class Installer
{
    const string UninstallKey = @"Microsoft\Windows\CurrentVersion\Uninstall\SSHExplorer";
    const string MsiResource = "winfsp.msi";
    static string DllResource => RuntimeInformation.ProcessArchitecture == Architecture.Arm64
        ? "SSHExplorer.Shell.arm64.dll" : "SSHExplorer.Shell.x64.dll";

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool MoveFileEx(string existing, string? replacement, int flags);
    const int DelayUntilReboot = 4;

    static bool Elevated => new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
    static string Self => ServerSetup.Self;
    /// <summary>The same program flagged as a console program, for terminals, scripts and AI: it waits and its output reaches the caller.</summary>
    internal const string ConsoleName = "sshe.exe";

    /// <summary>Copies the program and marks the copy as a console program (PE subsystem 3). Anything that is not a program is just copied.</summary>
    internal static void MakeConsoleCopy(string source, string target)
    {
        var bytes = File.ReadAllBytes(source);
        if (bytes.Length > 0x100 && bytes[0] == (byte)'M' && bytes[1] == (byte)'Z')
        {
            var pe = BitConverter.ToInt32(bytes, 0x3C);
            // "PE\0\0", then 20 bytes of file header, then the optional header whose subsystem field is at offset 68.
            if (pe > 0 && pe + 24 + 70 < bytes.Length && bytes[pe] == (byte)'P' && bytes[pe + 1] == (byte)'E')
            {
                var subsystem = pe + 24 + 68;
                if (bytes[subsystem] == 2) bytes[subsystem] = 3;
            }
        }
        File.WriteAllBytes(target, bytes);
    }
    internal static string Version => typeof(Installer).Assembly.GetName().Version!.ToString(3);

    static Stream? Resource(string name) => typeof(Installer).Assembly.GetManifestResourceStream(name);

    /// <summary>Only a build that carries its payload can install itself.</summary>
    public static bool ShouldOffer() =>
        Resource(MsiResource) != null &&
        !string.Equals(Self, Layout.Real().Exe, StringComparison.OrdinalIgnoreCase);

    public static int Offer()
    {
        var installed = Layout.Real().Exe;
        if (!File.Exists(installed))
        {
            var answer = MessageBox.Show("Install SSHExplorer for this PC?", "SSHExplorer", MessageBoxButton.OKCancel, MessageBoxImage.Question);
            return answer == MessageBoxResult.OK ? Install(false) : 0;
        }

        var there = FileVersionInfo.GetVersionInfo(installed).ProductVersion;
        _ = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        ThemeManager.Apply(new Store().LoadConfig().Theme);
        switch (AlreadyInstalled(there, FileVersionInfo.GetVersionInfo(Self).ProductVersion).Show())
        {
            case Choice.Upgrade: return Install(false);
            case Choice.Uninstall: return Uninstall(false);
            case Choice.Open:
                Process.Start(new ProcessStartInfo(installed, "--settings") { UseShellExecute = true });
                return 0;
            default: return 0;
        }
    }

    public enum Choice { Cancel, Upgrade, Open, Uninstall }

    /// <summary>Reads "0.2.1", ignoring anything after a "+"; unreadable counts as oldest.</summary>
    static Version Parse(string? productVersion) =>
        System.Version.TryParse((productVersion ?? "").Split('+')[0], out var number) ? number : new Version(0, 0);

    /// <summary>Positive if this copy is newer than the installed one, negative if older, 0 if the same.</summary>
    internal static int Compare(string? installed, string? mine) => Parse(mine).CompareTo(Parse(installed));

    /// <summary>What to do when a copy of the installer finds the program installed already.</summary>
    internal static (Dialog Window, Func<Choice> Show) AlreadyInstalled(string? installed, string? mine)
    {
        var order = Compare(installed, mine);
        var (there, here) = (Parse(installed), Parse(mine));
        var d = new Dialog("SSHExplorer");
        d.Text(order == 0 ? $"SSHExplorer {there} is already installed."
            : order < 0 ? $"SSHExplorer {there} is installed, which is newer than this copy."
            : $"SSHExplorer {there} is installed. This is version {here}.");
        if (order > 0) d.Text("Upgrading keeps your rules and history.", dim: true);
        var choice = Choice.Cancel;
        void Add(string text, Choice value, bool isDefault = false) =>
            d.Button(text, () => { choice = value; d.Close(); }, isDefault);
        if (order > 0) Add("Upgrade", Choice.Upgrade, isDefault: true);
        Add("Open", Choice.Open, isDefault: order <= 0);
        Add("Uninstall", Choice.Uninstall);
        d.Button("Cancel", () => d.Close(), cancel: true);
        return (d, () => { d.ShowDialog(); return choice; });
    }

    static int Elevate(string arguments)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo(Self, arguments) { UseShellExecute = true, Verb = "runas" })!;
            p.WaitForExit();
            return p.ExitCode;
        }
        catch (Win32Exception) { return 1223; } // the user declined
    }

    /// <summary>Copies the program and registers it. Separate from <see cref="Install"/> so it can be tested.</summary>
    public static void Deploy(Layout l, string sourceExe)
    {
        Directory.CreateDirectory(l.InstallDir);
        // Left by an earlier update that could not delete the running program; gone now unless still in use.
        foreach (var stale in Directory.GetFiles(l.InstallDir, "*.old-*")) Discard(stale);
        Replace(l.Exe, target => File.Copy(sourceExe, target));
        // For terminals, scripts and AI: the same program as a console program, so it waits and its output and exit code reach the caller.
        Replace(Path.Combine(l.InstallDir, ConsoleName), target => MakeConsoleCopy(sourceExe, target));
        Discard(Path.Combine(l.InstallDir, "sshe.cmd")); // an earlier try

        string? dll = null;
        using (var payload = Resource(DllResource))
            if (payload != null)
            {
                // Versioned name: Explorer may still have an older one loaded.
                dll = Path.Combine(l.InstallDir, $"SSHExplorer.Shell-{Version}.dll");
                Replace(dll, target => { using var file = File.Create(target); payload.CopyTo(file); });
            }

        Integration.RegisterMachine(l, dll);
        // Earlier versions of the property page; one Explorer still holds goes at the next restart.
        foreach (var old in Directory.GetFiles(l.InstallDir, "SSHExplorer.Shell-*.dll"))
            if (dll != null && !old.Equals(dll, StringComparison.OrdinalIgnoreCase)) Discard(old);
        Shortcut(Path.Combine(l.StartMenu, "SSHExplorer.lnk"), l.Exe, "--settings");
        using var key = l.Machine.CreateSubKey(UninstallKey)!;
        key.SetValue("DisplayName", "SSHExplorer");
        key.SetValue("DisplayVersion", Version);
        key.SetValue("Publisher", "SSHExplorer");
        key.SetValue("DisplayIcon", l.Exe);
        key.SetValue("InstallLocation", l.InstallDir);
        key.SetValue("UninstallString", $"\"{l.Exe}\" --uninstall");
        key.SetValue("QuietUninstallString", $"\"{l.Exe}\" --uninstall --quiet");
        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
    }

    // A file in use cannot be overwritten, but it can be renamed out of the way and removed at restart.
    static void Replace(string target, Action<string> write)
    {
        if (File.Exists(target))
        {
            var old = target + ".old-" + Guid.NewGuid().ToString("N").Substring(0, 8);
            File.Move(target, old);
            Discard(old);
        }
        write(target);
    }

    /// <summary>Deletes a file. A program that just ended, or a scanner, can hold it for a moment, so it tries for a few seconds before leaving it for the next restart.</summary>
    static void Discard(string file)
    {
        for (var tries = 0; ; tries++)
        {
            try { File.Delete(file); return; }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                if (tries < 10) { Thread.Sleep(200); continue; }
                MoveFileEx(file, null, DelayUntilReboot);
                return;
            }
        }
    }

    static void Shortcut(string path, string target, string arguments)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")!)!;
        var link = shell.CreateShortcut(path);
        link.TargetPath = target;
        link.Arguments = arguments;
        link.Description = "SSHExplorer settings";
        link.Save();
        Marshal.FinalReleaseComObject(shell);
    }

    /// <summary>Removes what <see cref="Deploy"/> created, and nothing else in the folders involved.</summary>
    public static void Remove(Layout l)
    {
        Integration.UnregisterMachine(l);
        File.Delete(Path.Combine(l.StartMenu, "SSHExplorer.lnk"));
        l.Machine.DeleteSubKeyTree(UninstallKey, false);
        if (!Directory.Exists(l.InstallDir)) return;
        var ours = Directory.GetFiles(l.InstallDir).Where(f => Path.GetFileName(f).StartsWith("SSHExplorer", StringComparison.OrdinalIgnoreCase)
                                                                || Path.GetFileName(f).StartsWith("sshe.", StringComparison.OrdinalIgnoreCase));
        foreach (var file in ours)
        {
            try { File.Delete(file); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { MoveFileEx(file, null, DelayUntilReboot); }
        }
        if (!Directory.EnumerateFileSystemEntries(l.InstallDir).Any()) Directory.Delete(l.InstallDir);
        else MoveFileEx(l.InstallDir, null, DelayUntilReboot); // only goes if it is empty by then
    }

    static bool InstallWinFsp(bool quiet)
    {
        if (WinFspRuntime.InstallDirectory != null) return true;
        using var payload = Resource(MsiResource);
        if (payload == null) return false;
        // Under Program Files, so that nobody without admin rights can swap the file before it runs.
        var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SSHExplorer", "setup");
        Directory.CreateDirectory(folder);
        var msi = Path.Combine(folder, "winfsp.msi");
        try
        {
            using (var file = File.Create(msi)) payload.CopyTo(file);
            using var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "msiexec.exe"),
                $"/i \"{msi}\" {(quiet ? "/qn" : "/qb")} /norestart") { UseShellExecute = false })!;
            p.WaitForExit();
            return p.ExitCode is 0 or 3010 && WinFspRuntime.InstallDirectory != null;
        }
        finally
        {
            File.Delete(msi);
            if (!Directory.EnumerateFileSystemEntries(folder).Any()) Directory.Delete(folder);
        }
    }

    static void Tell(bool quiet, string message)
    {
        if (!quiet) MessageBox.Show(message, "SSHExplorer");
    }

    public static int Install(bool quiet)
    {
        if (!Elevated)
        {
            var code = Elevate(quiet ? "--install --quiet" : "--install");
            // Start the program without admin rights, so links and mounts belong to the normal session.
            if (code == 0 && !quiet) Process.Start(new ProcessStartInfo(Layout.Real().Exe, "--settings") { UseShellExecute = true });
            return code;
        }
        try
        {
            if (!InstallWinFsp(quiet)) { Tell(quiet, "WinFsp could not be installed."); return 1; }
            var windowWasOpen = StopRunning();
            ServerSetup.PauseGuard(); // it runs the program that is about to be replaced
            Deploy(Layout.Real(), Self);
            ServerSetup.ResumeGuard();
            Integration.NotifyShell();
            if (windowWasOpen) ReopenWindow(Layout.Real());
            return 0;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or COMException)
        {
            Tell(quiet, "Installation failed: " + e.Message);
            return 1;
        }
    }

    /// <summary>Quits the running program. True if its window was open.</summary>
    static bool StopRunning()
    {
        var reply = Ipc.Send(2000, "QUIT");
        foreach (var p in Process.GetProcessesByName("SSHExplorer").Concat(Process.GetProcessesByName("sshe")).Where(p => p.Id != Process.GetCurrentProcess().Id))
            using (p) p.WaitForExit(5000);
        return reply == Agent.WindowOpen;
    }

    /// <summary>Opens the window again. Explorer runs the Start menu entry, so the program starts without admin rights.</summary>
    static void ReopenWindow(Layout l)
    {
        var link = Path.Combine(l.StartMenu, "SSHExplorer.lnk");
        if (File.Exists(link)) Process.Start(new ProcessStartInfo("explorer.exe", "\"" + link + "\"") { UseShellExecute = false });
    }

    public static int Uninstall(bool quiet)
    {
        if (!Elevated)
        {
            if (!quiet && MessageBox.Show("Remove SSHExplorer? Your rules and history are kept.", "SSHExplorer",
                    MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK)
                return 0;
            // Per-user entries are removed here, as the user who asked.
            StopRunning();
            Integration.RemoveUser(Layout.Real());
            var code = Elevate("--uninstall --quiet");
            if (code == 0) Tell(quiet, "SSHExplorer was removed. Restart to delete the last files. WinFsp was left installed; remove it from Installed apps if nothing else needs it.");
            return code;
        }
        try
        {
            StopRunning();
            var layout = Layout.Real();
            Integration.RemoveUser(layout);
            Remove(layout);
            Integration.NotifyShell();
            return 0;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Tell(quiet, "Removal failed: " + e.Message);
            return 1;
        }
    }
}
