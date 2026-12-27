using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using Microsoft.Win32;
using SSHExplorer.Core;
using SSHExplorer.FileSystem;

namespace SSHExplorer.App;

sealed partial class SettingsWindow
{
    // ---- general ----

    UIElement GeneralPage()
    {
        var config = store.LoadConfig();
        var panel = new StackPanel();
        void Save(Action<AppConfig> change, string said)
        {
            Guarded(() =>
            {
                store.UpdateConfig(change);
                Integration.Refresh(store);
                manager.ApplyRules();
                Say(said);
            });
        }

        var policy = Form.Choice(config.DefaultHostKeyPolicy == HostKeyPolicy.TrustOnFirstUse ? 1 : 0, "Ask", "Trust on first use");
        policy.SelectionChanged += (_, _) => Save(c => c.DefaultHostKeyPolicy = (HostKeyPolicy)policy.SelectedIndex,
            policy.SelectedIndex == 0 ? "New servers will be shown for you to check." : "New servers will be trusted without asking.");
        Form.Tip(policy, "What to do the first time you connect to a server whose key is not known yet. Ask: show its fingerprint for you to check. Trust on first use: accept and remember it without asking. A changed key is always refused unless a rule for that host says otherwise.");
        panel.Children.Add(Form.Row("New server keys", policy));

        var theme = Form.Choice((int)config.Theme, "Follow Windows", "Light", "Dark");
        theme.SelectionChanged += (_, _) =>
        {
            Save(c => c.Theme = (Theme)theme.SelectedIndex, "Appearance changed.");
            ThemeManager.Apply((Theme)theme.SelectedIndex);
        };
        Form.Tip(theme, "The colors of SSHExplorer windows. Follow Windows uses the system light or dark setting.");
        panel.Children.Add(Form.Row("Appearance", theme));

        var zone = new CheckBox { Content = "Treat server files as untrusted", IsChecked = config.UntrustedZone };
        zone.Click += (_, _) => Save(c => c.UntrustedZone = zone.IsChecked == true, "Saved. Reopen server folders to see the change.");
        Form.Tip(zone, "Marks files from servers as coming from an untrusted source, so Windows warns before you run a program from one. Turn off to open them without the warning. Reopen server folders to apply.");
        panel.Children.Add(Form.Row("Security", zone));

        var ssh = new CheckBox { Content = "Also open ssh:// links", IsChecked = config.HandleSshScheme };
        ssh.Click += (_, _) =>
        {
            Save(c => c.HandleSshScheme = ssh.IsChecked == true, "Saved.");
            if (ssh.IsChecked == true && !Env.Sandbox) Guarded(() => Launch("ms-settings:defaultapps"));
        };
        Form.Tip(ssh, "Open ssh:// links in SSHExplorer as well. sshe:// links always open here. If another app owns ssh://, choose SSHExplorer in Windows Default apps, which opens when you tick this.");
        panel.Children.Add(Form.Row("Links", ssh));

        CheckBox Toggle(string text, bool value, Action<AppConfig, bool> set, string tip)
        {
            var box = Form.Tip(new CheckBox { Content = text, IsChecked = value }, tip);
            box.Click += (_, _) => Save(c => set(c, box.IsChecked == true), "Saved.");
            return box;
        }
        static StackPanel Stack(params UIElement[] items)
        {
            var stack = new StackPanel();
            foreach (var item in items) stack.Children.Add(item);
            return stack;
        }
        panel.Children.Add(Form.Row("Explorer", Stack(
            Toggle("Show \"SSH Hosts\" in the sidebar", config.SidebarFolder, (c, on) => c.SidebarFolder = on,
                "Adds an SSH Hosts entry to File Explorer's navigation pane, listing your servers. Reopen Explorer windows to see the change."),
            Toggle("\"Copy SSH link\" in the right-click menu", config.CopyLinkMenu, (c, on) => c.CopyLinkMenu = on,
                "Adds Copy SSH link to the right-click menu of files and folders on a server, for sharing a link to that place. Reopen Explorer windows to see the change."),
            Toggle("Hide files starting with a dot", config.HideDotFiles, (c, on) => c.HideDotFiles = on,
                "Hides files and folders whose names start with a dot, such as .ssh, in server folders. Reopen Explorer windows to see the change."))));

        panel.Children.Add(Form.Row("Background", Stack(
            Toggle("Start at sign-in", config.StartAtSignIn, (c, on) => c.StartAtSignIn = on,
                "Runs SSHExplorer in the background when you sign in to Windows, so server folders and links work straight away."),
            Toggle("Show notifications", config.Notifications, (c, on) => c.Notifications = on,
                "Shows Windows notifications about your connections, such as one that dropped."),
            Toggle("Disconnect when the PC locks or sleeps", config.DisconnectOnLock, (c, on) => c.DisconnectOnLock = on,
                "Closes all server connections when Windows locks or goes to sleep, so none stay open while you are away. Open a server folder again to reconnect."))));

        panel.Children.Add(Form.Row("History", Toggle("Record the hosts you visit", config.RecordHistory, (c, on) => c.RecordHistory = on,
            "Remembers the servers you connect to, for the History tab. Turn off to stop recording; entries already there stay until removed or forgotten.")));
        var days = new[] { 0, 1, 7, 30, 90, 365 };
        var keep = Form.Choice(Math.Max(0, Array.IndexOf(days, config.HistoryDays)), "Never", "After 1 day", "After 7 days", "After 30 days", "After 90 days", "After a year");
        keep.SelectionChanged += (_, _) =>
        {
            var chosen = days[keep.SelectedIndex];
            Save(c => c.HistoryDays = chosen, "Saved.");
            Guarded(() => store.PruneHistory(chosen, DateTime.UtcNow));
            ReloadHistory();
        };
        Form.Tip(keep, "Removes a host from History this long after you last visited it. Never keeps hosts until you remove them. Takes effect as soon as you choose it.");
        panel.Children.Add(Form.Row("Forget hosts", keep));

        var tools = new WrapPanel();
        foreach (var button in new[]
                 {
                     Action("Open data folder", () => Launch(store.Folder), "Opens the folder where SSHExplorer keeps its settings, rules, history and trusted server keys."),
                     Action("Open log", () =>
                     {
                         var log = Path.Combine(store.Folder, "log.txt");
                         if (File.Exists(log)) Launch("notepad.exe", $"\"{log}\"");
                         else Say("Nothing has been logged yet.");
                     }, "Opens the log of errors and events in Notepad, for finding out what went wrong. Passwords are never written to it."),
                     Action("Default apps", () => Launch("ms-settings:defaultapps"), "Opens Windows Default apps, where you choose which app opens ssh:// links."),
                 })
            tools.Children.Add(button);
        panel.Children.Add(Form.Row("Troubleshooting", tools));
        panel.Children.Add(BackupSection());
        return Page("", new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
    }

    // ---- backup (the bottom of the settings page) ----

    internal TextBlock backupSummary = Dim("");
    Button showButton = null!;
    string? lastBackup;

    void ReloadBackupSummary()
    {
        static string N(int n, string one) => n == 1 ? "1 " + one : $"{n} {one}s";
        backupSummary.Text = string.Join(" \u00B7 ",
            N(store.LoadConfig().Rules.Count, "rule"), N(store.LoadHistory().Count, "host"),
            N(store.KnownHosts.OwnEntries().Count, "server key"), N(store.SecretSubjects().Count, "saved password"));
    }

    /// <summary>Built again whenever the page is, so its parts are made new each time.</summary>
    UIElement BackupSection()
    {
        backupSummary = Dim("");
        var body = new StackPanel();
        backupSummary.Margin = new Thickness(0, 0, 0, 6);
        body.Children.Add(backupSummary);
        showButton = Action("Show in folder", () => { if (lastBackup != null) Launch("explorer.exe", $"/select,\"{lastBackup}\""); },
            "Shows the backup file you saved last in File Explorer.");
        showButton.Visibility = lastBackup != null ? Visibility.Visible : Visibility.Collapsed;
        var buttons = new StackPanel { Orientation = Orientation.Horizontal };
        foreach (var b in new[]
                 {
                     Action("Export…", Export, "Saves the settings, rules, library, history and trusted server keys you choose to one file. Saved passwords are included only if you give a passphrase."),
                     Action("Import…", Import, "Adds what is in a backup file to what you have now. Only import files you trust: rules and server keys decide where your passwords and keys go. You can also drop the file on this window."),
                     showButton,
                 }) buttons.Children.Add(b);
        body.Children.Add(buttons);
        ReloadBackupSummary();
        return Form.Row("Backup", body);
    }

    /// <summary>What to say about the passphrase typed twice; null when it can be used.</summary>
    internal static string? PassphraseProblem(string first, string second) =>
        first.Length == 0 && second.Length == 0 ? null
        : first.Length < 8 ? "Use at least 8 characters."
        : first != second ? "The two do not match."
        : null;

    void Export()
    {
        var config = store.LoadConfig();
        var d = new Dialog("Export", 480) { Owner = this, WindowStartupLocation = WindowStartupLocation.CenterOwner };
        var settings = d.Add(new CheckBox { Content = "Settings", IsChecked = true });
        var keys = d.Add(new CheckBox { Content = "Trusted server keys", IsChecked = true });

        List<CheckBox> Group<T>(string title, IEnumerable<T> items, Func<T, string> label)
        {
            d.Text(title).Margin = new Thickness(0, 10, 0, 4);
            var stack = new StackPanel();
            var boxes = items.Select(i => new CheckBox { Content = new TextBlock { Text = label(i) }, IsChecked = true, Tag = i }).ToList();
            foreach (var b in boxes) stack.Children.Add(b);
            if (boxes.Count > 1)
            {
                var all = new CheckBox { Content = "All", IsChecked = true, FontWeight = FontWeights.SemiBold };
                System.Windows.Automation.AutomationProperties.SetName(all, "All " + title.ToLowerInvariant());
                all.Click += (_, _) => boxes.ForEach(b => b.IsChecked = all.IsChecked);
                d.Add(all);
            }
            d.Add(new ScrollViewer { Content = stack, MaxHeight = 120, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
            return boxes;
        }
        var ruleBoxes = Group("Rules", config.Rules, r => Named(r));
        var hostBoxes = Group("History", store.LoadHistory(), h => $"{h.User}@{h.Host}:{h.Port}");
        d.Text("Passphrase, to include saved passwords (optional)").Margin = new Thickness(0, 10, 0, 4);
        var passphrase = d.Add(new SecretBox("Passphrase"));
        d.Text("Again").Margin = new Thickness(0, 6, 0, 4);
        var again = d.Add(new SecretBox("Passphrase again"));
        var problem = d.Text("", dim: true);
        var export = d.Button("Export", isDefault: true);
        d.Button("Cancel", cancel: true);
        void Check()
        {
            var text = PassphraseProblem(passphrase.Password, again.Password);
            problem.Text = text ?? (passphrase.Password.Length == 0 ? "" : "Passwords will be included.");
            export.IsEnabled = text == null;
        }
        passphrase.Changed += Check;
        again.Changed += Check;
        if (d.ShowDialog() != true) return;
        var file = new SaveFileDialog { FileName = $"sshexplorer-backup-{DateTime.Now:yyyy-MM-dd}.json", Filter = "Backup|*.json" };
        if (file.ShowDialog(this) != true) return;
        File.WriteAllText(file.FileName, Backup.Export(store, new BackupChoice(
            settings.IsChecked == true,
            ruleBoxes.Where(b => b.IsChecked == true).Select(b => ((Rule)b.Tag).Id).ToList(),
            hostBoxes.Where(b => b.IsChecked == true).Select(b => (HistoryEntry)b.Tag).ToList(),
            keys.IsChecked == true,
            passphrase.Password)));
        lastBackup = file.FileName;
        showButton.Visibility = Visibility.Visible;
        Say("Saved " + file.FileName);
    }

    static string? DroppedBackup(DragEventArgs e) =>
        e.Data.GetData(DataFormats.FileDrop) is string[] { Length: 1 } files && files[0].EndsWith(".json", StringComparison.OrdinalIgnoreCase)
            ? files[0] : null;

    void Import()
    {
        var file = new OpenFileDialog { Filter = "Backup|*.json|All files|*.*" };
        if (file.ShowDialog(this) == true) ImportFile(file.FileName);
    }

    void ImportFile(string path)
    {
        if (new FileInfo(path).Length > 20_000_000) throw new InvalidDataException("This is not an SSHExplorer backup.");
        var backup = Backup.Parse(File.ReadAllText(path));
        var d = new Dialog("Import") { Owner = this, WindowStartupLocation = WindowStartupLocation.CenterOwner };
        d.Text($"Adds {backup.Rules.Count} rule(s), {backup.History.Count} history entries and {backup.KnownHosts.Count} server key(s). " +
               "Only import files you trust: rules and server keys affect where your passwords and keys go.");
        if (backup.Settings is { UntrustedZone: false } && store.LoadConfig().UntrustedZone)
            d.Text("This file also stops server files being treated as untrusted.").SetResourceReference(TextBlock.ForegroundProperty, "Danger");
        SecretBox? passphrase = null;
        if (backup.Secrets != null)
        {
            d.Text("Passphrase for saved passwords (leave empty to skip them)");
            passphrase = d.Add(new SecretBox("Passphrase"));
        }
        d.Button("Import", isDefault: true);
        d.Button("Cancel", cancel: true);
        if (d.ShowDialog() != true) return;
        var (ruleCount, hostCount, secretCount) = Backup.Import(store, backup, passphrase?.Password);
        ThemeManager.Apply(store.LoadConfig().Theme);
        Integration.Refresh(store);
        // The settings page was built from the old settings.
        ((TabItem)Tabs.Items[4]).Content = GeneralPage();
        manager.ApplyRules();
        ReloadAll();
        Say($"Imported {ruleCount} rules, {hostCount} hosts and {secretCount} passwords.");
    }

    // ---- about ----

    /// <summary>The licence texts that have to travel with the libraries inside the exe.</summary>
    internal static (Dialog Window, string Text) Notices(Window? owner)
    {
        using var stream = typeof(SettingsWindow).Assembly.GetManifestResourceStream("SSHExplorer.App.Notices.md")!;
        using var reader = new StreamReader(stream);
        var text = reader.ReadToEnd();
        var d = new Dialog("Third-party notices", 640);
        if (owner != null) { d.Owner = owner; d.WindowStartupLocation = WindowStartupLocation.CenterOwner; }
        d.Add(new TextBox { Text = text, IsReadOnly = true, BorderThickness = new Thickness(0), TextWrapping = TextWrapping.Wrap, MaxHeight = 420, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        d.Button("Close", isDefault: true, cancel: true);
        return (d, text);
    }

    UIElement AboutPage()
    {
        var version = typeof(SettingsWindow).Assembly.GetName().Version!.ToString(3);
        var panel = new StackPanel();
        panel.Children.Add(new TextBlock { Text = "SSHExplorer " + version, FontSize = 20, Margin = new Thickness(0, 0, 0, 12) });
        // The name, then (if it says what the library is for) a mark to hover, then the rest of the line.
        TextBlock Line(string name, string rest, string? url = null, string? use = null)
        {
            var block = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 6) };
            block.Inlines.Add(new Run(name));
            if (use != null) block.Inlines.Add(new InlineUIContainer(Form.Info(name, use)) { BaselineAlignment = BaselineAlignment.Center });
            block.Inlines.Add(new Run(rest));
            if (url != null)
            {
                var link = new Hyperlink(new Run(url));
                link.SetResourceReference(TextElement.ForegroundProperty, "Accent");
                link.Click += (_, _) => Guarded(() => Launch(url));
                block.Inlines.Add(new LineBreak());
                block.Inlines.Add(link);
            }
            panel.Children.Add(block);
            return block;
        }
        Line("SSHExplorer", " - (C) 2026 Daniel Retta. Apache License 2.0", "https://github.com/danieljretta/SSHExplorer");
        Line("WinFsp", " - Windows File System Proxy, Copyright (C) Bill Zissimopoulos. GPLv3 with the FLOSS exception", "https://github.com/winfsp/winfsp",
            "Provides the file system driver. It is what makes an SSH server's files appear as an ordinary folder (\\\\sshe\\user@host) in File Explorer, for every program. SSHExplorer installs it if it is missing.");
        Line("SSH.NET", " - (C) Renci. MIT License", "https://github.com/sshnet/SSH.NET",
            "The SSH and SFTP client. Every connection goes through it: signing in, checking the server's key, listing and copying files, and running remote commands.");
        Line("SshNet.Agent", " - (C) Stefan Rinkes. MIT License", "https://github.com/darinkes/SshNet.Agent",
            "Lets SSH.NET use keys held by an SSH agent (the OpenSSH agent or Pageant), so you can sign in without typing a passphrase.");
        Line("BouncyCastle", " - (C) The Legion of the Bouncy Castle Inc. MIT License", "https://www.bouncycastle.org",
            "Cryptography that SSH.NET relies on for key exchange, signatures and reading private key files. SSHExplorer does not call it directly.");
        Line("Costura", " - (C) Simon Cropp. MIT License", "https://github.com/Fody/Costura",
            "A build tool. It packs all the libraries into SSHExplorer.exe, so the program is one file that needs nothing installed beside it.");
        Line(".NET libraries", " - (C) .NET Foundation and Contributors. MIT License", "https://github.com/dotnet/runtime",
            "Newer Microsoft libraries that .NET Framework 4.8 does not include, such as JSON reading and writing (settings, library, backups) and the logging interfaces SSH.NET uses.");        var details = Action("Copy details", () =>
        {
            // Versions only: nothing about servers or accounts.
            Copy(AboutDetails.Current(version));
            Say("Version details copied");
        }, "For a bug report");
        Button check = null!;
        check = Action("Check for updates", () =>
        {
            check.IsEnabled = false;
            Say("Checking\u2026");
            var mine = new Version(version);
            System.Threading.Tasks.Task.Run(() => Updates.Check(mine)).ContinueWith(t => Dispatcher.BeginInvoke((Action)(() =>
            {
                check.IsEnabled = true;
                Say(t.Result.Text);
                if (t.Result.Page is { } page && Dialog.Confirm("SSHExplorer", t.Result.Text + " Open the download page?", "Open", this))
                    Guarded(() => Launch(page));
            })));
        }, "Asks GitHub for the newest release");
        return Page("", panel, check, details, Action("Third-party notices", () => Notices(this).Window.ShowDialog()));
    }
}
