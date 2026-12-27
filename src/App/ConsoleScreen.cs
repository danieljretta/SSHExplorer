using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using SSHExplorer.Core;

namespace SSHExplorer.App;

/// <summary>A console window as the local end of a terminal (conhost or Windows Terminal draws it).</summary>
sealed class ConsoleScreen : IScreen, IDisposable
{
    const uint ProcessedInput = 0x1, LineInput = 0x2, EchoInput = 0x4, WindowInput = 0x8, MouseInput = 0x10, VirtualTerminalInput = 0x200;
    const uint ProcessedOutput = 0x1, WrapAtEnd = 0x2, VirtualTerminalOutput = 0x4, NoAutoReturn = 0x8;

    [StructLayout(LayoutKind.Sequential)]
    struct Info
    {
        public short Width, Height, CursorX, CursorY;
        public ushort Attributes;
        public short Left, Top, Right, Bottom, MaxWidth, MaxHeight;
    }

    [DllImport("kernel32.dll")] static extern bool AllocConsole();
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetConsoleMode(SafeFileHandle console, out uint mode);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetConsoleMode(SafeFileHandle console, uint mode);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern bool ReadConsoleW(SafeFileHandle console, [Out] char[] buffer, uint length, out uint read, IntPtr control);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern bool WriteConsoleW(SafeFileHandle console, ref char buffer, uint length, out uint written, IntPtr reserved);
    [DllImport("kernel32.dll")] static extern bool GetConsoleScreenBufferInfo(SafeFileHandle console, out Info info);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool SetConsoleTitleW(string title);

    readonly SafeFileHandle input, output;

    public ConsoleScreen(string title)
    {
        AllocConsole(); // does nothing when there is a console already
        input = Open("CONIN$");
        output = Open("CONOUT$");
        if (GetConsoleMode(output, out var mode)) SetConsoleMode(output, mode | ProcessedOutput | WrapAtEnd | VirtualTerminalOutput);
        SetConsoleTitleW(title);
    }

    static SafeFileHandle Open(string name)
    {
        var handle = CreateFileW(name, 0xC0000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        return handle.IsInvalid ? throw new Win32Exception() : handle;
    }

    /// <summary>Hands every key, Ctrl+C included, to the server. Until then Ctrl+C closes the window.</summary>
    public void Raw()
    {
        if (GetConsoleMode(input, out var mode))
            SetConsoleMode(input, (mode & ~(ProcessedInput | LineInput | EchoInput | WindowInput | MouseInput)) | VirtualTerminalInput);
        if (GetConsoleMode(output, out mode)) SetConsoleMode(output, mode | NoAutoReturn);
    }

    public (uint Columns, uint Rows) Size => GetConsoleScreenBufferInfo(output, out var i)
        ? ((uint)Math.Max(1, i.Right - i.Left + 1), (uint)Math.Max(1, i.Bottom - i.Top + 1))
        : (80u, 24u);

    public int Read(char[] buffer) => ReadConsoleW(input, buffer, (uint)buffer.Length, out var n, IntPtr.Zero) ? (int)n : 0;

    public void Write(char[] buffer, int count)
    {
        for (var at = 0; at < count;)
        {
            if (!WriteConsoleW(output, ref buffer[at], (uint)(count - at), out var n, IntPtr.Zero) || n == 0) return;
            at += (int)n;
        }
    }

    public void Say(string text) => Write(text.ToCharArray(), text.Length);

    public void Dispose()
    {
        input.Dispose();
        output.Dispose();
    }
}
