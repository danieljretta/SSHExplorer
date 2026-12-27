using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using SSHExplorer.FileSystem;

namespace SSHExplorer.App;

/// <summary>What "Copy details" puts on the clipboard for a bug report: versions only, nothing about servers, accounts, files or this PC's name.</summary>
static class AboutDetails
{
    public static string Build(string appVersion, bool installedCopy, string windows, string framework, string? winfsp,
        IEnumerable<(string Name, string? Version)> libraries)
    {
        var lines = new List<string>
        {
            $"SSHExplorer {appVersion} ({(installedCopy ? "installed copy" : "not the installed copy")})",
            windows,
            framework,
            winfsp != null ? $"WinFsp {winfsp}" : "WinFsp not installed",
        };
        lines.AddRange(libraries.Select(l => $"{l.Name} {l.Version ?? "not found"}"));
        return string.Join("\n", lines);
    }

    public static string Current(string appVersion)
    {
        var here = Process.GetCurrentProcess().MainModule?.FileName;
        var installed = here != null && string.Equals(Path.GetFullPath(here), Path.GetFullPath(Layout.Real().Exe), StringComparison.OrdinalIgnoreCase);
        var os = Environment.OSVersion.Version;
        var windows = $"Windows {os}, {RuntimeInformation.OSArchitecture}";
        return Build(appVersion, installed, windows, RuntimeInformation.FrameworkDescription, WinFspVersion(),
            new[] { ("SSH.NET", "Renci.SshNet"), ("SshNet.Agent", "SshNet.Agent"), ("BouncyCastle.Cryptography", "BouncyCastle.Cryptography"), ("System.Text.Json", "System.Text.Json") }
                .Select(l => (l.Item1, VersionOf(l.Item2))));
    }

    static string? WinFspVersion()
    {
        try
        {
            if (WinFspRuntime.InstallDirectory is not { } dir) return null;
            var file = new[] { "winfsp-x64.dll", "winfsp-a64.dll", "winfsp-x86.dll" }.Select(n => Path.Combine(dir, "bin", n)).FirstOrDefault(File.Exists);
            return file == null ? "installed" : FileVersionInfo.GetVersionInfo(file).ProductVersion;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return "installed"; }
    }

    /// <summary>The version a library was built as, without the commit that newer ones add after a "+".</summary>
    internal static string? VersionOf(string assemblyName)
    {
        try
        {
            var assembly = Assembly.Load(assemblyName);
            var info = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
            return (info ?? assembly.GetName().Version?.ToString())?.Split('+')[0];
        }
        catch (Exception e) when (e is FileNotFoundException or FileLoadException or BadImageFormatException) { return null; }
    }
}
