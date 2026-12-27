using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using SSHExplorer.Core;
using SSHExplorer.FileSystem;

namespace SSHExplorer.App;

static class Program
{
    [STAThread]
    static int Main(string[] args)
    {
        // Must happen before any method that touches WinFsp types is compiled.
        WinFspRuntime.Register();
        return Run(args);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    static int Run(string[] args)
    {
        // Plain words are commands for a terminal, a script or an AI; the --options below are what the system itself runs.
        if (Cli.IsCli(args))
        {
            ConsoleHost.Attach();
            var (stdin, stdout, stderr) = ConsoleHost.Streams();
            return Cli.Execute(args, stdin, stdout, stderr, new Store());
        }
        var verb = args.FirstOrDefault() ?? "";
        switch (verb.ToLowerInvariant())
        {
            case "--install": return Installer.Install(args.Contains("--quiet"));
            case "--uninstall": return Installer.Uninstall(args.Contains("--quiet"));
            case "--copy-url" when args.Length == 2: return CopyUrl(args[1]);
            case "--terminal" when args.Length == 2: return OpenTerminal(args[1]);
            case "--server" when args.Length == 3: return ServerSetup.Run(args.Skip(1).ToArray());
            case "--guard" when args.Length == 1: return ServerSetup.Guard();
            case "--terminal-home" when args.Length == 2: return OpenTerminal(args[1], home: true);
            case "--link" when args.Length == 2: return Start("LINK", args[1]);
            case "--agent" when args.Length == 1: return Start("AGENT", null);
            case "--quit" when args.Length == 1: Ipc.Send(3000, "QUIT"); return 0;
            case "--settings" when args.Length == 1: return Start("SETTINGS", null);
            case "":
                // Double-clicked outside the install folder: offer to install.
                if (!Env.Sandbox && Installer.ShouldOffer()) return Installer.Offer();
                return Start("SETTINGS", null);
            default:
                Env.Log("refused command line");
                return 2;
        }
    }

    static int CopyUrl(string path)
    {
        if (Links.FromUnc(path) is not { } url) return 1;
        Clipboard.SetDataObject(url, true);
        return 0;
    }

    /// <summary>Who to sign in as and where to start for a folder in a \\sshe share; null for any other path.</summary>
    internal static (Target Target, string Folder)? TerminalFor(string path, Store store)
    {
        // A drive or share root arrives with its closing quote eaten by the backslash before it.
        path = path.TrimEnd('"');
        if (Links.SplitUnc(path) is not { } unc || !UncPath.TryParseShare(unc.Share, out var user, out var host, out var port)) return null;
        var target = Resolver.Resolve(new SshAddress(host, user, port, ""), store.LoadConfig(),
            SshConfig.Load(Path.Combine(store.UserSshFolder, "config")), store.UserSshFolder, Environment.UserName);
        return (target, Links.RemotePath(unc.Tail));
    }

    /// <summary>A terminal in this process's own console window, signed in the way the share is.</summary>
    internal static int OpenTerminal(string path, bool home = false)
    {
        var store = new Store();
        (Target Target, string Folder)? found;
        try { found = TerminalFor(path, store); }
        catch (Exception e) when (e is ArgumentException or IOException)
        {
            Env.Log("terminal: " + e.Message);
            return 1;
        }
        if (found is not { } session) return 1;

        // This thread only shows sign-in questions; the terminal runs beside it.
        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        ThemeManager.Apply(store.LoadConfig().Theme);
        var prompter = new UiPrompter(app.Dispatcher);
        var code = 1;
        var thread = new Thread(() =>
        {
            try { code = RunTerminal(store, prompter, session.Target, home ? "" : session.Folder); }
            catch (Exception e) { Env.Log("terminal: " + e); }
            app.Dispatcher.BeginInvoke((Action)app.Shutdown);
        }) { IsBackground = true };
        thread.Start();
        app.Run();
        return code;
    }

    static int RunTerminal(Store store, IPrompter prompter, Target target, string folder)
    {
        using var screen = new ConsoleScreen($"{target.User}@{target.Host} - SSHExplorer");
        string problem;
        try
        {
            screen.Say($"Connecting to {target.User}@{target.Host}...\r\n");
            var connector = new Connector(store, prompter, null, Env.NoUi ? new AgentOptions(null, false) : new AgentOptions());
            using var client = connector.ConnectShell(target);
            screen.Raw();
            return Terminal.Run(client, folder, screen) ? 0 : 1;
        }
        catch (Exception e)
        {
            Env.Log("terminal: " + e.Message);
            problem = e.Message;
        }
        // Some of this text can come from the server.
        screen.Say("\r\n" + new string(problem.Where(c => !char.IsControl(c) || c == '\n').ToArray()).Replace("\n", "\r\n")
                   + "\r\nPress Enter to close.\r\n");
        screen.Raw();
        var key = new char[16];
        int n;
        while ((n = screen.Read(key)) > 0 && Array.IndexOf(key, '\r', 0, n) < 0) { }
        return 1;
    }

    static int Start(string request, string? argument)
    {
        if (request == "LINK" && !SshAddress.TryParse(argument!, out _, out var error))
        {
            if (!Env.NoUi) MessageBox.Show(error, "SSHExplorer", MessageBoxButton.OK, MessageBoxImage.Warning);
            return 2;
        }
        using var mutex = new Mutex(true, @"Local\" + Env.Instance, out var first);
        if (!first)
        {
            if (request == "AGENT") return 0;
            var reply = argument == null ? Ipc.Send(10000, request) : Ipc.Send(10000, request, argument);
            return reply?.StartsWith("OK") == true ? 0 : 1;
        }
        return Agent.Run(request, argument);
    }
}
