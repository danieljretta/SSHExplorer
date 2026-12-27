using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using SSHExplorer.Core;

[assembly: System.Runtime.CompilerServices.InternalsVisibleTo("Ui")]
[assembly: System.Runtime.CompilerServices.InternalsVisibleTo("Setup")]
[assembly: System.Runtime.CompilerServices.InternalsVisibleTo("TerminalHost")]

namespace SSHExplorer.App;

static class Env
{
    static bool Flag(string name) => Environment.GetEnvironmentVariable(name) is { Length: > 0 };

    /// <summary>Set when a separate data folder is in use (tests): leave the registry and the shell alone.</summary>
    public static bool Sandbox => Flag("SSHE_DATA_DIR");
    public static bool NoUi => Sandbox && Flag("SSHE_NO_UI");

    public static readonly string Sid = WindowsIdentity.GetCurrent().User!.Value;

    /// <summary>
    /// Names the pipe and mutex. One per user; a separate data folder (tests) gets its own.
    /// src/Shell/shell.cpp builds the same per-user name.
    /// </summary>
    public static string Instance =>
        "SSHExplorer-" + Sid + (Sandbox
            ? "-" + Compat.Hex(Compat.Sha256(Encoding.UTF8.GetBytes(Store.DefaultFolder.ToUpperInvariant()))).Substring(0, 8)
            : "");

    public static void Log(string message)
    {
        try
        {
            var path = Path.Combine(Store.DefaultFolder, "log.txt");
            Directory.CreateDirectory(Store.DefaultFolder);
            if (new FileInfo(path) is { Exists: true, Length: > 1_000_000 }) File.Delete(path);
            File.AppendAllText(path, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {message.Replace('\r', ' ').Replace('\n', ' ')}{Environment.NewLine}");
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
