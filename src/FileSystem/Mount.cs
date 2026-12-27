using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using Fsp;
using Microsoft.Win32;
using SSHExplorer.Core;

namespace SSHExplorer.FileSystem;

/// <summary>Finds the installed WinFsp. Call <see cref="Register"/> before any type that uses it is loaded.</summary>
public static class WinFspRuntime
{
    static bool registered;

    public static string? InstallDirectory
    {
        get
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32);
            using var key = hklm.OpenSubKey(@"SOFTWARE\WinFsp");
            var dir = key?.GetValue("InstallDir") as string;
            return dir != null && File.Exists(Path.Combine(dir, "bin", "winfsp-msil.dll")) ? dir : null;
        }
    }

    public static void Register()
    {
        if (registered) return;
        registered = true;
        AppDomain.CurrentDomain.AssemblyResolve += (_, e) =>
        {
            if (new AssemblyName(e.Name).Name != "winfsp-msil" || InstallDirectory is not { } dir) return null;
            return Assembly.LoadFrom(Path.Combine(dir, "bin", "winfsp-msil.dll"));
        };
    }
}

/// <summary>Settings a mounted share follows as they change.</summary>
public sealed class ShareOptions
{
    volatile bool readOnly, hideDotFiles;
    public bool ReadOnly { get => readOnly; set => readOnly = value; }
    public bool HideDotFiles { get => hideDotFiles; set => hideDotFiles = value; }
}

/// <summary>A live \\sshe\... share.</summary>
public sealed class Mount : IDisposable
{
    [DllImport("winfsp-x64.dll", EntryPoint = "FspFileSystemRemoveMountPoint")]
    static extern void RemoveMountPointX64(IntPtr fileSystem);

    [DllImport("winfsp-a64.dll", EntryPoint = "FspFileSystemRemoveMountPoint")]
    static extern void RemoveMountPointArm64(IntPtr fileSystem);

    readonly FileSystemHost host;

    public RemoteSession Session { get; }
    public string Share { get; }
    public string Root => UncPath.Root(Share);
    public ShareOptions Options { get; }
    /// <summary>The drive ("S:") the share also has, if it was asked for and could be given.</summary>
    public string? Drive { get; }

    public Mount(RemoteSession session, string share, bool windowsRemote, Action<string>? log = null,
        Action<string>? refused = null, ShareOptions? options = null, string? driveLetter = null)
    {
        Options = options ?? new ShareOptions();
        Session = session;
        Share = share;
        var drive = driveLetter is { Length: 1 } ? char.ToUpperInvariant(driveLetter[0]) + ":" : null;
        // A letter in use is left alone; the share still works by its \\sshe path.
        if (drive != null && Array.IndexOf(Environment.GetLogicalDrives(), drive + "\\") >= 0)
        {
            refused?.Invoke($"Drive {drive} is in use, so {Root} has no drive letter.");
            drive = null;
        }
        host = new FileSystemHost(new SftpFs(session, windowsRemote, log, refused, Options))
        {
            SectorSize = 4096,
            SectorsPerAllocationUnit = 1,
            MaxComponentLength = 255,
            FileInfoTimeout = 1000,
            CaseSensitiveSearch = true,
            CasePreservedNames = true,
            UnicodeOnDisk = true,
            PersistentAcls = false,
            PostCleanupWhenModifiedOnly = false,
            Prefix = $@"\{UncPath.Server}\{share}",
            FileSystemName = "SSHE",
        };
        var status = host.Mount(drive);
        if (status < 0 && drive != null)
        {
            refused?.Invoke($"Drive {drive} could not be used for {Root}.");
            drive = null;
            status = host.Mount(null);
        }
        if (status < 0)
        {
            host.Dispose();
            throw new IOException($"WinFsp could not mount {Root} (0x{status:X8}).");
        }
        Drive = drive;
        if (drive != null) return;
        // The .NET host always assigns a mount point; drop the drive letter and keep the UNC path.
        if (RuntimeInformation.ProcessArchitecture == Architecture.Arm64) RemoveMountPointArm64(host.FileSystemHandle());
        else RemoveMountPointX64(host.FileSystemHandle());
    }

    public void Dispose()
    {
        host.Unmount();
        host.Dispose();
        Session.Dispose();
    }
}
