// usage: TerminalHost <\\sshe path>. Only run from a console: it must not open one of its own.
using System;
using SSHExplorer.App;

static class Host
{
    [STAThread]
    static int Main(string[] args) =>
        args.Length == 1 && Environment.GetEnvironmentVariable("SSHE_NO_UI") is { Length: > 0 } ? Program.OpenTerminal(args[0]) : 2;
}
