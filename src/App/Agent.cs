using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;
using Microsoft.Win32;
using SSHExplorer.Core;
using SSHExplorer.FileSystem;
using Forms = System.Windows.Forms;

namespace SSHExplorer.App;

/// <summary>The one running process: tray icon, mounts, settings window and the local request pipe.</summary>
sealed class Agent
{
    readonly Store store = new();
    readonly Application app = new() { ShutdownMode = ShutdownMode.OnExplicitShutdown };
    readonly CancellationTokenSource stop = new();
    MountManager manager = null!;
    SettingsWindow? settings;
    int opening;

    public static int Run(string request, string? argument) => new Agent().Start(request, argument);

    int Start(string request, string? argument)
    {
        app.DispatcherUnhandledException += (_, e) => { Env.Log(e.Exception.ToString()); e.Handled = true; };
        ThemeManager.Apply(store.LoadConfig().Theme);
        if (!Env.NoUi && WinFspRuntime.InstallDirectory == null)
        {
            Dialog.Message("SSHExplorer", "WinFsp is not installed. Run SSHExplorer's installer again.");
            return 3;
        }
        manager = new MountManager(store, new UiPrompter(app.Dispatcher));
        using var tray = Env.NoUi ? null : Tray();
        manager.Refused += message => app.Dispatcher.BeginInvoke((Action)(() =>
        {
            if (store.LoadConfig().Notifications) tray?.ShowBalloonTip(8000, "SSHExplorer", message, Forms.ToolTipIcon.Warning);
        }));
        manager.Changed += () => app.Dispatcher.BeginInvoke((Action)(() =>
        {
            settings?.ReloadMounts();
            settings?.ReloadHistory();
            var live = manager.Mounts.Count(m => m.Mount.Session.Connected);
            if (tray != null) tray.Text = live == 0 ? "SSHExplorer" : $"SSHExplorer - {live} connected";
        }));
        Ipc.Serve(Handle, stop.Token);
        Integration.Refresh(store);

        if (request == "LINK") OpenLink(argument!);
        else if (request == "SETTINGS") app.Dispatcher.BeginInvoke((Action)ShowSettings);
        Task.Run(manager.Restore);
        store.PruneHistory(store.LoadConfig().HistoryDays, DateTime.UtcNow);
        WatchLocking();

        app.Run();
        stop.Cancel();
        SystemEvents.SessionSwitch -= OnSessionSwitch;
        SystemEvents.PowerModeChanged -= OnPowerMode;
        manager.Dispose();
        return 0;
    }

    Forms.NotifyIcon Tray()
    {
        var menu = new Forms.ContextMenuStrip();
        // Built as it opens, so it lists what is connected now.
        void Fill() => FillTray(menu,
            manager.Mounts.Select(m => (m.Mount.Root, m.Url, m.Mount.Session.Connected)).ToList(),
            store.LoadHistory(), OpenLink, ShowSettings,
            () => Task.Run(() => { foreach (var m in manager.Mounts) manager.Remove(m); }),
            app.Shutdown);
        Fill();
        menu.Opening += (_, e) => { Fill(); e.Cancel = false; };
        var icon = new Forms.NotifyIcon
        {
            Icon = System.Drawing.Icon.ExtractAssociatedIcon(typeof(Agent).Assembly.Location),
            Text = "SSHExplorer",
            ContextMenuStrip = menu,
            Visible = true,
        };
        icon.DoubleClick += (_, _) => ShowSettings();
        return icon;
    }

    internal static void FillTray(Forms.ContextMenuStrip menu, IReadOnlyList<(string Root, string Url, bool Connected)> mounts,
        IReadOnlyList<HistoryEntry> history, Action<string> open, Action settings, Action removeAll, Action exit)
    {
        menu.Items.Clear();
        // "&" would be read as an access key.
        Forms.ToolStripMenuItem Item(string text, Action? click = null) =>
            new(text.Replace("&", "&&"), null, click == null ? null : (_, _) => click());

        foreach (var (root, url, connected) in mounts)
            menu.Items.Add(Item((connected ? "\u25CF " : "\u25CB ") + root, () => open(url)));
        if (mounts.Count > 0) menu.Items.Add(new Forms.ToolStripSeparator());

        if (history.Count > 0)
        {
            var recent = Item("Recent");
            foreach (var h in history.OrderByDescending(h => h.LastConnectedUtc).Take(8))
            {
                var url = new SshAddress(h.Host, h.User, h.Port == 22 ? null : h.Port, "").ToUrl();
                recent.DropDownItems.Add(Item($"{h.User}@{h.Host}" + (h.Port == 22 ? "" : $":{h.Port}"), () => open(url)));
            }
            menu.Items.Add(recent);
        }
        menu.Items.Add(Item("Settings", settings));
        var drop = Item("Disconnect all", removeAll);
        drop.Enabled = mounts.Count > 0;
        menu.Items.Add(drop);
        menu.Items.Add(Item("Exit", exit));
    }

    void ShowSettings()
    {
        if (Env.NoUi) return;
        if (settings == null)
        {
            settings = new SettingsWindow(store, manager, OpenLink);
            settings.Closed += (_, _) => { settings = null; ExitIfIdle(); };
            settings.Show();
        }
        if (settings.WindowState == WindowState.Minimized) settings.WindowState = WindowState.Normal;
        settings.Activate();
    }

    void ExitIfIdle()
    {
        var config = store.LoadConfig();
        if (settings == null && opening == 0 && manager.Mounts.Count == 0 && config.Permanent.Count == 0 && !config.StartAtSignIn) app.Shutdown();
    }

    void WatchLocking()
    {
        SystemEvents.SessionSwitch += OnSessionSwitch;
        SystemEvents.PowerModeChanged += OnPowerMode;
    }

    void OnSessionSwitch(object sender, SessionSwitchEventArgs e)
    {
        if (e.Reason == SessionSwitchReason.SessionUnlock) manager.Paused = false;
        else if (e.Reason == SessionSwitchReason.SessionLock) Lock();
    }

    void OnPowerMode(object sender, PowerModeChangedEventArgs e)
    {
        if (e.Mode == PowerModes.Suspend) Lock();
        // A PC that was locked as well waits for the unlock.
        else if (e.Mode == PowerModes.Resume && !store.LoadConfig().DisconnectOnLock) manager.Paused = false;
    }

    void Lock()
    {
        if (!store.LoadConfig().DisconnectOnLock) return;
        manager.Paused = true;
        Task.Run(manager.DisconnectAll);
    }

    void OpenLink(string url)
    {
        Interlocked.Increment(ref opening);
        var host = SshAddress.TryParse(url, out var address, out _) ? address!.Host : "server";
        // Say something if it takes a moment, without taking the keyboard away from anything.
        Window? waiting = null;
        var slow = new DispatcherTimer(DispatcherPriority.Normal, app.Dispatcher) { Interval = TimeSpan.FromMilliseconds(1200) };
        slow.Tick += (_, _) =>
        {
            slow.Stop();
            waiting = Dialog.Waiting($"Connecting to {host}\u2026");
        };
        if (!Env.NoUi) app.Dispatcher.BeginInvoke((Action)slow.Start);
        void Done() => app.Dispatcher.BeginInvoke((Action)(() => { slow.Stop(); waiting?.Close(); waiting = null; }));
        Task.Run(() =>
        {
            try { manager.Open(url); }
            catch (SignInCancelledException) { }
            catch (NoSftpException e)
            {
                Env.Log($"open failed: {e.GetType().Name}: {e.Message}");
                Done();
                if (!Env.NoUi) app.Dispatcher.BeginInvoke((Action)(() => NoFiles(host, e)));
            }
            catch (Exception e)
            {
                Env.Log($"open failed: {e.GetType().Name}: {e.Message}");
                Done();
                if (!Env.NoUi) app.Dispatcher.BeginInvoke((Action)(() => Failed(url, host, e.Message)));
            }
            finally
            {
                Done();
                Interlocked.Decrement(ref opening);
                app.Dispatcher.BeginInvoke((Action)ExitIfIdle, DispatcherPriority.ApplicationIdle);
            }
        });
    }

    void NoFiles(string host, NoSftpException e)
    {
        Interlocked.Increment(ref opening);
        try
        {
            if (Dialog.NoFiles(host, e.Message).Show() != Dialog.Choice.Terminal) return;
            // Its own process, with its own console window, like "Open terminal here".
            var exe = System.Diagnostics.Process.GetCurrentProcess().MainModule!.FileName;
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(exe,
                $"--terminal-home \"\\\\{UncPath.Server}\\{e.Target.Share}\"") { UseShellExecute = false })?.Dispose();
        }
        finally
        {
            Interlocked.Decrement(ref opening);
            app.Dispatcher.BeginInvoke((Action)ExitIfIdle, DispatcherPriority.ApplicationIdle);
        }
    }

    void Failed(string url, string host, string message)
    {
        // Counted as busy, so the program stays while the message is up.
        Interlocked.Increment(ref opening);
        try
        {
            var choice = Dialog.Failed(host, message).Show();
            if (choice == Dialog.Choice.Retry) OpenLink(url);
            else if (choice == Dialog.Choice.EditRule && SshAddress.TryParse(url, out var address, out _))
            {
                var port = address!.Port ?? 22;
                var rule = store.LoadConfig().Match(address.Host, port)
                           ?? new Rule { Pattern = address.Host, Port = port, User = address.User, UsePassword = true };
                if (RuleDialog.Edit(null, rule, store) is not { } edited) return;
                store.UpdateConfig(c =>
                {
                    var i = c.Rules.FindIndex(x => x.Id == edited.Id);
                    if (i >= 0) c.Rules[i] = edited;
                    else c.Add(edited);
                });
                manager.ApplyRules();
                settings?.ReloadRules();
                OpenLink(url);
            }
        }
        finally
        {
            Interlocked.Decrement(ref opening);
            app.Dispatcher.BeginInvoke((Action)ExitIfIdle, DispatcherPriority.ApplicationIdle);
        }
    }

    internal const string WindowOpen = "OK\tWINDOW";

    internal static string QuitReply(bool windowOpen) => windowOpen ? WindowOpen : "OK";

    /// <summary>A request from a second copy of the program or from the property page.</summary>
    string Handle(string[] request)
    {
        switch (request[0])
        {
            case "LINK" when request.Length == 2:
                OpenLink(request[1]);
                return "OK";
            case "SETTINGS":
                app.Dispatcher.BeginInvoke((Action)ShowSettings);
                return "OK";
            case "QUIT":
            {
                // Says if the window was open, so a reinstall can open it again.
                var reply = QuitReply(settings != null);
                app.Dispatcher.BeginInvoke((Action)app.Shutdown);
                return reply;
            }
            case "MOUNTS":
                return "OK\t" + string.Join("\t", manager.Mounts.Select(m => $"{m.Name}|{m.State}|{m.Kept}|{(m.Mount.Options.ReadOnly ? 1 : 0)}"));
            case "UNMOUNT" when request.Length == 2:
            {
                if (manager.Find(request[1]) is not { } gone) return "ERR\tNo such share.";
                app.Dispatcher.BeginInvoke((Action)(() => manager.Remove(gone)));
                return "OK";
            }
            case "RULES":
                app.Dispatcher.BeginInvoke((Action)(() => { manager.ApplyRules(); settings?.ReloadRules(); }));
                return "OK";
            case "STAT" when request.Length == 2:
            {
                var (mount, path) = Locate(request[1]);
                var p = Permissions.Read(mount.Mount.Session, path);
                return $"OK\t{Convert.ToString(p.Mode, 8)}\t{p.Uid}\t{p.Gid}\t{(p.IsDirectory ? 1 : 0)}";
            }
            case "CHMOD" when request.Length == 4:
            {
                var (mount, path) = Locate(request[1]);
                if (mount.Mount.Options.ReadOnly) return "ERR\tThis server is read-only (see its rule).";
                var (changed, failed) = Permissions.Change(mount.Mount.Session, path, Convert.ToInt32(request[2], 8), request[3] == "1");
                return $"OK\t{changed}\t{failed}";
            }
            default:
                return "ERR\tUnknown request.";
        }
    }

    (ActiveMount, string) Locate(string unc)
    {
        if (Links.SplitUnc(unc) is { } parts && manager.Find(parts.Share) is { } mount)
        {
            var remote = Links.RemotePath(parts.Tail);
            return (mount, remote);
        }
        throw new InvalidOperationException("This location is not mounted by SSHExplorer.");
    }
}
