using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using Renci.SshNet;

namespace Integration;

/// <summary>
/// The terminal end to end: the program's own code in a hidden pseudo console, signing in to the VM with
/// secrets saved in the vault.
/// </summary>
[Collection("vm")]
public class TerminalTests
{
    static void Admin(Vm vm, string command)
    {
        using var ssh = new SshClient(vm.Info("root", vm.AdminKey));
        ssh.Connect();
        using var c = ssh.RunCommand(command);
        Assert.True(c.ExitStatus == 0, c.Error);
    }

    [Theory]
    [InlineData("password", "plain folder")]
    [InlineData("passphrase", "it's $(touch pwned); & \"odd\" `x` é日")]
    public void StartsInTheFolderWithSavedSecrets(string secret, string name)
    {
        using var vm = new Vm();
        var parent = "/home/test/term-" + Guid.NewGuid().ToString("N").Substring(0, 8);
        Admin(vm, $"mkdir -p {parent} && cd {parent} && mkdir -- '{name.Replace("'", "'\\''")}' && chown -R test:test .");
        try
        {
            using var terminal = Open(vm, secret, parent + "/" + name);
            // Typed in pieces so that the answer cannot be mistaken for the echo of the question.
            terminal.Type("echo \"a\"t:$(pwd):\r");
            terminal.Expect("at:" + parent + "/" + name + ":");

            terminal.Type("echo \"si\"ze:$(stty size):\r");
            terminal.Expect("size:30 100:");
            terminal.Resize(120, 40);
            Thread.Sleep(700);
            terminal.Type("echo \"no\"w:$(stty size):\r");
            terminal.Expect("now:40 120:");

            // Ctrl+C reaches the server and leaves the terminal running.
            terminal.Type("sleep 60\r");
            Thread.Sleep(500);
            terminal.Type("\u0003");
            // Nothing in the folder's name was run: no file of that name here or beside it.
            terminal.Type("echo \"st\"ill:$(ls -A . .. | grep -cx pwned):\r");
            terminal.Expect("still:0:");

            terminal.Type("exit\r");
            Assert.Equal(0, terminal.WaitForExit());
        }
        finally { Admin(vm, "rm -rf " + parent); }
    }

    [Fact]
    public void ALostConnectionSaysSoAndWaits()
    {
        using var vm = new Vm();
        using var terminal = Open(vm, "password", "/tmp");
        terminal.Expect(":/tmp$"); // in the folder without a key having been pressed
        terminal.Type("echo \"rea\"dy\r");
        terminal.Expect("ready");
        terminal.Type("kill -9 $PPID\r");
        terminal.Expect("Press Enter to close");
        Assert.Contains("Connection lost", terminal.Screen);
        terminal.Type("\r");
        Assert.Equal(1, terminal.WaitForExit());
    }

    /// <summary>A separate data folder whose only way in is the saved secret.</summary>
    static PseudoConsole Open(Vm vm, string secret, string folder)
    {
        var data = Directory.CreateDirectory(Path.Combine(vm.Temp, "term-" + secret)).FullName;
        var store = new Store(data, data);
        var key = vm.Key(secret == "passphrase" ? "locked" : "stranger"); // the stranger's key is refused
        store.UpdateConfig(c => c.Rules.Add(new Rule
        {
            Pattern = "127.0.0.1", KeyFile = key, UseAgent = false, UsePassword = secret == "password",
            HostKeyPolicy = HostKeyPolicy.TrustOnFirstUse,
        }));
        if (secret == "password") store.SaveSecret(Store.SecretKind.Password, Store.PasswordSubject("test", "127.0.0.1", Vm.Port), vm.Password);
        else store.SaveSecret(Store.SecretKind.Passphrase, key, Vm.Passphrase);

        var host = Directory.GetFiles(Path.Combine(vm.Root, "tests", "TerminalHost", "bin"), "TerminalHost.exe", SearchOption.AllDirectories)
            .OrderByDescending(File.GetLastWriteTimeUtc).First();
        var unc = $@"\\sshe\test@127.0.0.1!{Vm.Port}" + folder.Replace('/', '\\');
        Environment.SetEnvironmentVariable("SSHE_DATA_DIR", data);
        Environment.SetEnvironmentVariable("SSHE_NO_UI", "1");
        try
        {
            // Windows program argument quoting; a folder name here holds quotes but no trailing backslash.
            return new PseudoConsole($"\"{host}\" \"{unc.Replace("\"", "\\\"")}\"", 100, 30);
        }
        finally
        {
            Environment.SetEnvironmentVariable("SSHE_DATA_DIR", null);
            Environment.SetEnvironmentVariable("SSHE_NO_UI", null);
        }
    }
}

/// <summary>A program running in a Windows pseudo console: a real console with no window.</summary>
sealed class PseudoConsole : IDisposable
{
    [StructLayout(LayoutKind.Sequential)] struct Coord { public short X, Y; }

    [StructLayout(LayoutKind.Sequential)]
    struct StartupInfoEx
    {
        public int cb;
        public IntPtr reserved, desktop, title;
        public int x, y, width, height, columns, rows, fill, flags;
        public short show, reserved2Size;
        public IntPtr reserved2, input, output, error, attributes;
    }

    [StructLayout(LayoutKind.Sequential)] struct ProcessInfo { public IntPtr Process, Thread; public int ProcessId, ThreadId; }

    [DllImport("kernel32.dll")] static extern bool CreatePipe(out SafeFileHandle read, out SafeFileHandle write, IntPtr security, int size);
    [DllImport("kernel32.dll")] static extern int CreatePseudoConsole(Coord size, SafeFileHandle input, SafeFileHandle output, uint flags, out IntPtr console);
    [DllImport("kernel32.dll")] static extern int ResizePseudoConsole(IntPtr console, Coord size);
    [DllImport("kernel32.dll")] static extern void ClosePseudoConsole(IntPtr console);
    [DllImport("kernel32.dll")] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
    [DllImport("kernel32.dll")]
    static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attribute, IntPtr value, IntPtr size, IntPtr previous, IntPtr returned);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcessW(string? application, StringBuilder command, IntPtr process, IntPtr thread, bool inherit,
        uint flags, IntPtr environment, string? directory, ref StartupInfoEx startup, out ProcessInfo info);

    readonly IntPtr console;
    readonly Process process;
    readonly FileStream input;
    readonly StringBuilder seen = new();

    public PseudoConsole(string command, short columns, short rows)
    {
        CreatePipe(out var inputRead, out var inputWrite, IntPtr.Zero, 0);
        CreatePipe(out var outputRead, out var outputWrite, IntPtr.Zero, 0);
        Assert.Equal(0, CreatePseudoConsole(new Coord { X = columns, Y = rows }, inputRead, outputWrite, 0, out console));
        inputRead.Dispose();
        outputWrite.Dispose();

        var size = IntPtr.Zero;
        InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
        var list = Marshal.AllocHGlobal(size);
        InitializeProcThreadAttributeList(list, 1, 0, ref size);
        UpdateProcThreadAttribute(list, 0, (IntPtr)0x20016, console, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero);
        // "Use these handles", all empty: otherwise the test runner's redirected output is inherited.
        var startup = new StartupInfoEx { cb = Marshal.SizeOf<StartupInfoEx>(), attributes = list, flags = 0x100 };
        var started = CreateProcessW(null, new StringBuilder(command), IntPtr.Zero, IntPtr.Zero, false, 0x80000, IntPtr.Zero, null, ref startup, out var info);
        Marshal.FreeHGlobal(list);
        Assert.True(started, "could not start: " + Marshal.GetLastWin32Error());
        process = Process.GetProcessById(info.ProcessId);
        _ = process.Handle; // keeps the exit code readable

        input = new FileStream(inputWrite, FileAccess.Write);
        var output = new FileStream(outputRead, FileAccess.Read);
        new Thread(() =>
        {
            var buffer = new byte[4096];
            var chars = new char[4100];
            var decoder = Encoding.UTF8.GetDecoder();
            try
            {
                int n;
                while ((n = output.Read(buffer, 0, buffer.Length)) > 0)
                    lock (seen) seen.Append(chars, 0, decoder.GetChars(buffer, 0, n, chars, 0));
            }
            catch (Exception e) when (e is IOException or ObjectDisposedException) { }
        }) { IsBackground = true }.Start();
    }

    /// <summary>What has been written, without the escape sequences that move the cursor and set colours.</summary>
    public string Screen
    {
        get
        {
            string raw;
            lock (seen) raw = seen.ToString();
            return Regex.Replace(raw, @"\x1b(\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)|.)|\r|\n", "");
        }
    }

    public void Type(string text)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        input.Write(bytes, 0, bytes.Length);
        input.Flush();
    }

    public void Resize(short columns, short rows) => ResizePseudoConsole(console, new Coord { X = columns, Y = rows });

    public void Expect(string text)
    {
        for (var i = 0; i < 300 && !Screen.Contains(text) && !process.HasExited; i++) Thread.Sleep(100);
        Thread.Sleep(100);
        Assert.True(Screen.Contains(text), $"did not see \"{text}\" in: {Screen}");
    }

    public int WaitForExit()
    {
        Assert.True(process.WaitForExit(20000), "did not exit; screen: " + Screen);
        return process.ExitCode;
    }

    public void Dispose()
    {
        // Only the program started here.
        if (!process.HasExited) process.Kill();
        ClosePseudoConsole(console);
        input.Dispose();
        process.Dispose();
    }
}
