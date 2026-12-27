using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using SSHExplorer.Core;

namespace SSHExplorer.App;

/// <summary>
/// Everything SSHExplorer adds to Windows. The registry roots and folders are parameters, so tests can
/// point them somewhere harmless.
/// </summary>
sealed class Layout
{
    public const string SidebarId = "{6C1F4B2E-5E0B-4B7D-9D0C-3A8E5F2B7A11}";
    public const string PropertyPageId = "{6C1F4B2E-5E0B-4B7D-9D0C-3A8E5F2B7A12}";

    public string InstallDir { get; set; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SSHExplorer");
    public string StartMenu { get; set; } = Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
    public string HostsFolder { get; set; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SSHExplorer", "Hosts");
    /// <summary>The "Software" key under HKLM.</summary>
    public required RegistryKey Machine { get; init; }
    /// <summary>The "Software" key under HKCU.</summary>
    public required RegistryKey User { get; init; }

    public string Exe => Path.Combine(InstallDir, "SSHExplorer.exe");

    public static Layout Real() => new()
    {
        Machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey("Software",
            new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent())
                .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator))!,
        User = Registry.CurrentUser.OpenSubKey("Software", true)!,
    };
}

static class Integration
{
    const string ZoneKey = @"Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\sshe";
    const string RunKey = @"Microsoft\Windows\CurrentVersion\Run";
    const string Explorer = @"Microsoft\Windows\CurrentVersion\Explorer";

    [DllImport("shell32.dll")]
    static extern void SHChangeNotify(int eventId, int flags, IntPtr item1, IntPtr item2);

    public static void NotifyShell() => SHChangeNotify(0x08000000, 0, IntPtr.Zero, IntPtr.Zero);

    static void Set(RegistryKey root, string path, string? name, object value, RegistryValueKind kind = RegistryValueKind.String)
    {
        using var key = root.CreateSubKey(path)!;
        key.SetValue(name ?? "", value, kind);
    }

    static void DeleteTree(RegistryKey root, string path) => root.DeleteSubKeyTree(path, false);

    // ---- machine-wide, written by the installer ----

    static readonly string[] VerbRoots = { @"Classes\*\shell", @"Classes\Directory\shell", @"Classes\Directory\Background\shell" };

    static readonly string[] FolderVerbRoots = { @"Classes\Directory\shell", @"Classes\Directory\Background\shell" };

    static void Protocol(RegistryKey software, string name, string description, string exe)
    {
        Set(software, $@"Classes\{name}", null, "URL:" + description);
        Set(software, $@"Classes\{name}", "URL Protocol", "");
        Set(software, $@"Classes\{name}\DefaultIcon", null, $"\"{exe}\",0");
        // --link takes exactly one argument; anything smuggled in after it makes the program refuse.
        Set(software, $@"Classes\{name}\shell\open\command", null, $"\"{exe}\" --link \"%1\"");
    }

    public static void RegisterMachine(Layout l, string? shellDll)
    {
        Protocol(l.Machine, "sshe", "SSHExplorer link", l.Exe);
        Protocol(l.Machine, "SSHExplorer.ssh", "SSH link", l.Exe);
        Set(l.Machine, @"SSHExplorer\Capabilities", "ApplicationName", "SSHExplorer");
        Set(l.Machine, @"SSHExplorer\Capabilities", "ApplicationDescription", "Browse SSH servers in File Explorer");
        Set(l.Machine, @"SSHExplorer\Capabilities\URLAssociations", "sshe", "sshe");
        Set(l.Machine, @"SSHExplorer\Capabilities\URLAssociations", "ssh", "SSHExplorer.ssh");
        Set(l.Machine, "RegisteredApplications", "SSHExplorer", @"Software\SSHExplorer\Capabilities");

        foreach (var root in FolderVerbRoots)
        {
            var key = root + @"\SSHExplorer.Terminal";
            Set(l.Machine, key, "MUIVerb", "Open terminal here");
            Set(l.Machine, key, "Icon", $"\"{l.Exe}\",0");
            Set(l.Machine, key, "AppliesTo", "System.ItemPathDisplay:~<\"\\\\sshe\\\"");
            Set(l.Machine, key + @"\command", null, $"\"{l.Exe}\" --terminal \"{(root.Contains("Background") ? "%V" : "%1")}\"");
        }

        foreach (var root in VerbRoots)
        {
            var key = root + @"\SSHExplorer.CopyLink";
            Set(l.Machine, key, "MUIVerb", "Copy SSH link");
            Set(l.Machine, key, "Icon", $"\"{l.Exe}\",0");
            // Only offered inside \\sshe shares.
            Set(l.Machine, key, "AppliesTo", "System.ItemPathDisplay:~<\"\\\\sshe\\\"");
            Set(l.Machine, key + @"\command", null, $"\"{l.Exe}\" --copy-url \"{(root.Contains("Background") ? "%V" : "%1")}\"");
        }

        if (shellDll != null)
        {
            Set(l.Machine, $@"Classes\CLSID\{Layout.PropertyPageId}", null, "SSHExplorer permissions page");
            Set(l.Machine, $@"Classes\CLSID\{Layout.PropertyPageId}\InprocServer32", null, shellDll);
            Set(l.Machine, $@"Classes\CLSID\{Layout.PropertyPageId}\InprocServer32", "ThreadingModel", "Apartment");
            foreach (var type in new[] { "*", "Directory" })
                Set(l.Machine, $@"Classes\{type}\shellex\PropertySheetHandlers\SSHExplorer", null, Layout.PropertyPageId);
            Set(l.Machine, @"Microsoft\Windows\CurrentVersion\Shell Extensions\Approved", Layout.PropertyPageId, "SSHExplorer permissions page");
        }
    }

    public static void UnregisterMachine(Layout l)
    {
        DeleteTree(l.Machine, @"Classes\sshe");
        DeleteTree(l.Machine, @"Classes\SSHExplorer.ssh");
        DeleteTree(l.Machine, "SSHExplorer");
        using (var apps = l.Machine.OpenSubKey("RegisteredApplications", true)) apps?.DeleteValue("SSHExplorer", false);
        foreach (var root in VerbRoots) DeleteTree(l.Machine, root + @"\SSHExplorer.CopyLink");
        foreach (var root in FolderVerbRoots) DeleteTree(l.Machine, root + @"\SSHExplorer.Terminal");
        DeleteTree(l.Machine, $@"Classes\CLSID\{Layout.PropertyPageId}");
        foreach (var type in new[] { "*", "Directory" })
            DeleteTree(l.Machine, $@"Classes\{type}\shellex\PropertySheetHandlers\SSHExplorer");
        using var approved = l.Machine.OpenSubKey(@"Microsoft\Windows\CurrentVersion\Shell Extensions\Approved", true);
        approved?.DeleteValue(Layout.PropertyPageId, false);
    }

    // ---- per user, kept in step with the settings ----

    public static void ApplyUser(Layout l, AppConfig config, IReadOnlyList<HistoryEntry> history, bool sidebar = true)
    {
        // Files from any server are treated as coming from the Internet (Settings can turn this off).
        if (config.UntrustedZone) Set(l.User, ZoneKey, "file", 3, RegistryValueKind.DWord);
        else DeleteTree(l.User, ZoneKey);

        using (var run = l.User.CreateSubKey(RunKey)!)
        {
            if (config.Permanent.Count > 0 || config.StartAtSignIn) run.SetValue("SSHExplorer", $"\"{l.Exe}\" --agent");
            else run.DeleteValue("SSHExplorer", false);
        }

        // ssh:// is taken over only if nothing else handles it here; otherwise Windows' Default Apps decides.
        using (var ssh = l.User.OpenSubKey(@"Classes\ssh\shell\open\command"))
        {
            var current = ssh?.GetValue(null) as string;
            var ours = current != null && current.Contains("SSHExplorer.exe");
            if (config.HandleSshScheme && (current == null || ours)) Protocol(l.User, "ssh", "SSH link", l.Exe);
            else if (!config.HandleSshScheme && ours) DeleteTree(l.User, @"Classes\ssh");
        }

        // The menu entry is installed for everyone; this user's own key hides it.
        foreach (var root in VerbRoots)
        {
            var key = root + @"\SSHExplorer.CopyLink";
            if (config.CopyLinkMenu) DeleteTree(l.User, key);
            else Set(l.User, key, "ProgrammaticAccessOnly", "");
        }

        if (!sidebar) return;
        if (config.SidebarFolder) ApplySidebar(l, history);
        else RemoveSidebar(l);
    }

    static void ApplySidebar(Layout l, IReadOnlyList<HistoryEntry> history)
    {
        var id = Layout.SidebarId;
        var clsid = $@"Classes\CLSID\{id}";
        Set(l.User, clsid, null, "SSH Hosts");
        Set(l.User, clsid, "System.IsPinnedToNameSpaceTree", 1, RegistryValueKind.DWord);
        Set(l.User, clsid, "SortOrderIndex", 0x42, RegistryValueKind.DWord);
        Set(l.User, clsid + @"\DefaultIcon", null, $"\"{l.Exe}\",0");
        Set(l.User, clsid + @"\InProcServer32", null, @"%SystemRoot%\system32\shell32.dll", RegistryValueKind.ExpandString);
        // A registry-only "folder shortcut": Explorer shows our folder of links, no code of ours involved.
        Set(l.User, clsid + @"\Instance", "CLSID", "{0E5AAE11-A475-4c5b-AB00-C66DE400274E}");
        Set(l.User, clsid + @"\Instance\InitPropertyBag", "Attributes", 0x11, RegistryValueKind.DWord);
        Set(l.User, clsid + @"\Instance\InitPropertyBag", "TargetFolderPath", l.HostsFolder, RegistryValueKind.ExpandString);
        Set(l.User, clsid + @"\ShellFolder", "FolderValueFlags", 0x28, RegistryValueKind.DWord);
        Set(l.User, clsid + @"\ShellFolder", "Attributes", unchecked((int)0xF080004D), RegistryValueKind.DWord);
        Set(l.User, $@"{Explorer}\Desktop\NameSpace\{id}", null, "SSH Hosts");
        Set(l.User, $@"{Explorer}\HideDesktopIcons\NewStartPanel", id, 1, RegistryValueKind.DWord);
        WriteHostLinks(l.HostsFolder, history);
    }

    const string Marker = "ManagedBy=SSHExplorer";

    public static void WriteHostLinks(string folder, IReadOnlyList<HistoryEntry> history)
    {
        Directory.CreateDirectory(folder);
        var wanted = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in history.Where(Backup.IsValid))
        {
            var name = UncPath.ShareName(h.User, h.Host, h.Port);
            foreach (var c in Path.GetInvalidFileNameChars()) name = name.Replace(c, '_');
            var url = new SshAddress(h.Host, h.User, h.Port == 22 ? null : h.Port, "").ToUrl();
            wanted[name + ".url"] = $"[InternetShortcut]\r\nURL={url}\r\n{Marker}\r\n";
        }
        foreach (var file in Directory.GetFiles(folder, "*.url"))
            if (!wanted.ContainsKey(Path.GetFileName(file)) && File.ReadAllText(file).Contains(Marker)) File.Delete(file);
        foreach (var item in wanted)
        {
            var path = Path.Combine(folder, item.Key);
            if (!File.Exists(path) || File.ReadAllText(path) != item.Value) File.WriteAllText(path, item.Value);
        }
    }

    public static void RemoveUser(Layout l)
    {
        DeleteTree(l.User, ZoneKey);
        foreach (var root in VerbRoots) DeleteTree(l.User, root + @"\SSHExplorer.CopyLink");
        using (var run = l.User.OpenSubKey(RunKey, true)) run?.DeleteValue("SSHExplorer", false);
        using (var ssh = l.User.OpenSubKey(@"Classes\ssh\shell\open\command"))
            if (ssh?.GetValue(null) is string c && c.Contains("SSHExplorer.exe")) DeleteTree(l.User, @"Classes\ssh");
        RemoveSidebar(l);
    }

    /// <summary>Takes the folder out of the sidebar; files the user put in it stay.</summary>
    static void RemoveSidebar(Layout l)
    {
        DeleteTree(l.User, $@"Classes\CLSID\{Layout.SidebarId}");
        DeleteTree(l.User, $@"{Explorer}\Desktop\NameSpace\{Layout.SidebarId}");
        using (var hide = l.User.OpenSubKey($@"{Explorer}\HideDesktopIcons\NewStartPanel", true))
            hide?.DeleteValue(Layout.SidebarId, false);
        if (Directory.Exists(l.HostsFolder)) WriteHostLinks(l.HostsFolder, Array.Empty<HistoryEntry>());
        if (Directory.Exists(l.HostsFolder) && !Directory.EnumerateFileSystemEntries(l.HostsFolder).Any()) Directory.Delete(l.HostsFolder);
    }

    /// <summary>Re-applies the user's settings, but only for the installed program.</summary>
    public static void Refresh(Store store)
    {
        if (Env.Sandbox) return;
        try
        {
            var layout = Layout.Real();
            if (!string.Equals(typeof(Integration).Assembly.Location, layout.Exe, StringComparison.OrdinalIgnoreCase)) return;
            ApplyUser(layout, store.LoadConfig(), store.LoadHistory());
            NotifyShell();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            Env.Log("shell integration: " + e.Message);
        }
    }
}
