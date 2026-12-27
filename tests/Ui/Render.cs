// Renders every screen off-screen to PNG files with made-up data, and checks what the screens do.
// Nothing appears on the desktop and the clipboard is left alone. usage: Ui <output folder> [key file]
// With the key file of the test VM (vm\start-vm.ps1) it also checks a live share.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using SSHExplorer.App;
using SSHExplorer.Core;

static class Render
{
    [STAThread]
    static int Main(string[] args)
    {
        var output = args[0];
        Directory.CreateDirectory(output);
        if (Environment.GetEnvironmentVariable("SSHE_SHOTS") is { Length: > 0 } shots) { Shots.Make(Path.GetFullPath(shots), output); return 0; }
        var data = Path.Combine(output, "data");
        if (Directory.Exists(data)) Directory.Delete(data, true);
        Environment.SetEnvironmentVariable("SSHE_DATA_DIR", data);
        Environment.SetEnvironmentVariable("SSHE_NO_UI", "1");
        SSHExplorer.FileSystem.WinFspRuntime.Register();
        var store = new Store(data, data);
        store.UpdateConfig(c =>
        {
            c.Rules.Clear();
            c.Rules.Add(new Rule { Pattern = "sys*.local", KeyFile = @"C:\Users\me\.ssh\id_ed25519" });
            c.Rules.Add(new Rule { Pattern = "*", Port = 2222, User = "admin", UsePassword = true, Mount = MountMode.Timed });
            c.Rules.Add(new Rule { Pattern = "lab-vm", User = "root", HostKeyPolicy = HostKeyPolicy.AcceptAll, Mount = MountMode.Permanent });
        });
        store.UpdateHistory(h => h.Clear());
        store.RecordConnection("admin", "sys1.local", 22, DateTime.UtcNow.AddDays(-40));
        store.RecordConnection("root", "lab-vm", 2222, DateTime.UtcNow.AddHours(-3));
        store.RecordConnection("sam", "192.0.2.10", 22, DateTime.UtcNow);
        if (store.KnownHosts.OwnLines().Count == 0)
            store.KnownHosts.Add("lab-vm", 2222, new byte[] { 0, 0, 0, 11, 115, 115, 104, 45, 101, 100, 50, 53, 53, 49, 57, 1, 2, 3 });

        // Enough keys that the list has to scroll.
        for (var port = 2001; port <= 2004; port++)
            store.KnownHosts.Add("build-server.example.internal", port, new byte[] { 0, 0, 0, 11, 115, 115, 104, 45, 101, 100, 50, 53, 53, 49, 57, (byte)port });
        store.SaveSecret(Store.SecretKind.Password, "admin@sys1.local:22", "made-up");
        store.SaveSecret(Store.SecretKind.Passphrase, @"C:\Users\me\.ssh\id_ed25519", "made-up");
        store.UpdateConfig(c => c.Rules.Add(new Rule { Pattern = "sys1.local", User = "never" }));

        store.UpdateLibrary(l =>
        {
            l.Hosts.Add(new LibraryHost { Name = "Router", Host = "router.lan", User = "admin", Category = "Home", Notes = "ASUS, port 1111" });
            l.Hosts.Add(new LibraryHost { Name = "Web 1", Host = "web1.example.com", User = "deploy", Category = "Work/Servers/Web" });
            l.Hosts.Add(new LibraryHost { Name = "Web 2", Host = "web2.example.com", User = "deploy", Category = "Work/Servers/Web", Port = 2222 });
            l.Hosts.Add(new LibraryHost { Name = "Database", Host = "db.example.com", User = "postgres", Category = "Work/Servers" });
            l.Hosts.Add(new LibraryHost { Host = "lab-vm", User = "me", Port = 2222, Category = "Lab" });
            Library.AddCategory(l, "Work/Clients/Acme/Staging");
        });

        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        var manager = new MountManager(store, new UiPrompter(app.Dispatcher));
        foreach (var theme in new[] { Theme.Light, Theme.Dark })
        {
            ThemeManager.Apply(theme);
            var name = theme.ToString().ToLowerInvariant();
            var window = new SettingsWindow(store, manager, _ => { })
            {
                ServerState = () => new ServerStatus(false, null), NetworkKinds = () => "",
            };
            OffScreen(window);
            window.Show();
            foreach (var tab in window.Tabs.Items.Cast<TabItem>())
            {
                window.Tabs.SelectedItem = tab;
                Save(window, Path.Combine(output, $"{name}-{tab.Header}.png"));
            }
            window.Close();

            var failed = Dialog.Failed("lab-vm", "No connection could be made because the target machine actively refused it.").Window;
            Snap(failed, Path.Combine(output, $"{name}-Failed.png"));
            Snap(Dialog.NoFiles("router", "File browsing isn't available: this server has no SFTP. A terminal still works.").Window,
                Path.Combine(output, $"{name}-NoFiles.png"));
            var key = UiPrompter.HostKey(Resolver.Resolve(SshAddress.Parse("sshe://root@lab-vm:2222"), new AppConfig(), SshConfig.Load(Path.Combine(data, "none")), data, "me"), "ssh-ed25519", "SHA256:Xq3mDkQ0m1r2s3t4u5v6w7x8y9z0AbCdEfGhIjKlMnO", true);
            Snap(key, Path.Combine(output, $"{name}-HostKey.png"));

            Snap(new PasswordPrompt(null, _ => (false, "That is not this account's password.")).Window, Path.Combine(output, $"{name}-PasswordPrompt.png"));
            Snap(SettingsWindow.Notices(null).Window, Path.Combine(output, $"{name}-Notices.png"));

            const string before = "0.2.0", after = "0.3.0";
            Snap(Installer.AlreadyInstalled(before, after).Window, Path.Combine(output, $"{name}-Upgrade.png"));
            Snap(Installer.AlreadyInstalled(before, before).Window, Path.Combine(output, $"{name}-Installed.png"));

            var (dialog, _) = RuleDialog.Build(null, new Rule { Pattern = "lab-vm", HostKeyPolicy = HostKeyPolicy.AcceptAll, Mount = MountMode.Timed, UserFromBanner = true }, store);
            OffScreen(dialog);
            dialog.Show();
            Save(dialog, Path.Combine(output, $"{name}-RuleDialog.png"));
            dialog.Close();
        }
        var failures = MinimumSize(store, manager) + Behaviour(store, manager, output);
        if (args.Length > 1) failures += Live(store, manager, args[1], output);
        manager.Dispose();
        Console.WriteLine(failures == 0 ? "All screen checks passed." : $"{failures} screen check(s) FAILED.");
        return failures;
    }

    // At the smallest size the window allows, no page may need its own scroll bar.
    static int MinimumSize(Store store, MountManager manager)
    {
        var failures = 0;
        // The longest the notice at the top of the Server tab can get.
        var saved = store.LoadServer();
        store.UpdateServer(s =>
        {
            s.PasswordLogin = true; s.PasswordChecked = DateTime.UtcNow; s.LimitTries = true; s.PublicNetworks = true; s.AnyAddress = true;
            s.ExtraAddresses = "10.6.0.0/24, 192.168.50.0/24"; s.Applied = null;
        });
        // With passwords off the password check is shown; with them on, the notice is longer. Both must fit.
        foreach (var (theme, installed, passwordsOn) in new[] { (Theme.Light, false, true), (Theme.Dark, false, false), (Theme.Light, true, true), (Theme.Dark, true, false), (Theme.Light, true, false) })
        {
            store.UpdateServer(s => { s.PasswordLogin = passwordsOn; s.PasswordChecked = passwordsOn ? DateTime.UtcNow : null; });
            ThemeManager.Apply(theme);
            var window = new SettingsWindow(store, manager, _ => { })
            {
                ServerState = () => new ServerStatus(installed, installed ? System.ServiceProcess.ServiceControllerStatus.Running : null),
                NetworkKinds = () => "",
            };
            window.ReloadServer();
            OffScreen(window);
            window.Width = window.MinWidth;
            window.Height = window.MinHeight;
            window.Show();
            Console.WriteLine($"  {theme}{(installed ? " installed" : "")}: minimum height {window.MinHeight}");
            foreach (var tab in window.Tabs.Items.Cast<TabItem>())
            {
                window.Tabs.SelectedItem = tab;
                window.Dispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
                window.UpdateLayout();
                foreach (var scroll in Descendants<ScrollViewer>(tab.Content as DependencyObject ?? window))
                {
                    if (scroll.TemplatedParent != null || scroll.ViewportHeight <= 0) continue;
                    var over = scroll.ExtentHeight - scroll.ViewportHeight;
                    var wide = scroll.ExtentWidth - scroll.ViewportWidth;
                    Console.WriteLine($"  {theme}{(installed ? " installed" : "")} {tab.Header}: needs {Math.Ceiling(over)} more height, {Math.Ceiling(wide)} more width");
                    if (over > 0.5 || wide > 0.5) { failures++; Console.WriteLine($"FAIL {theme}{(installed ? " installed" : "")} {tab.Header} scrolls at minimum size"); }
                }
            }
            window.Close();
        }
        store.UpdateServer(s =>
        {
            s.PasswordLogin = saved.PasswordLogin; s.PasswordChecked = saved.PasswordChecked; s.AnyAddress = saved.AnyAddress; s.LimitTries = saved.LimitTries; s.PublicNetworks = saved.PublicNetworks;
            s.ExtraAddresses = saved.ExtraAddresses; s.Applied = saved.Applied;
        });
        return failures;
    }

    static bool IsInside(DependencyObject child, DependencyObject page)
    {
        for (var e = child; e != null; e = System.Windows.Media.VisualTreeHelper.GetParent(e) ?? LogicalTreeHelper.GetParent(e))
            if (ReferenceEquals(e, page)) return true;
        return false;
    }

    static string? ItemText(object item) => item as string ?? (item as ComboBoxItem)?.Content as string ?? item.ToString();

    static void Snap(Window w, string path)
    {
        OffScreen(w);
        w.Show();
        Save(w, path);
        w.Close();
    }

    static TreeViewItem? Node(ItemsControl parent, string path)
    {
        foreach (TreeViewItem item in parent.Items)
        {
            if ((string)item.Tag == path) return item;
            if (Node(item, path) is { } found) return found;
        }
        return null;
    }

    static void LibraryChecks(SettingsWindow window, Store store, string output, Action<string, bool> Check)
    {
        window.Tabs.SelectedIndex = 0;
        Check("the library is the first tab", ((TabItem)window.Tabs.Items[0]).Header as string == "Library");
        Check("an empty library says so", window.libraryEmpty.Text.StartsWith("No saved hosts") && window.libraryGrid.Items.Count == 0);

        // Everything is in the right-click menus; the page has no button bar.
        Check("the library page has no buttons", !Descendants<Button>((DependencyObject)((TabItem)window.Tabs.Items[0]).Content).Any(b => b.IsVisible && b.Content is string));
        string[] Entries(ContextMenu m) => m.Items.OfType<MenuItem>().Select(i => (string)i.Header).ToArray();
        MenuItem Entry(ContextMenu m, string header) => m.Items.OfType<MenuItem>().First(i => (string)i.Header == header);
        var tail = new[] { "Add host\u2026", "Import\u2026", "Export\u2026" };
        Check("the host menu has every host action and the library actions",
            new[] { "Open", "Copy link", "Edit\u2026", "Move to\u2026", "Remove" }.Concat(tail).SequenceEqual(Entries(window.libraryGrid.ContextMenu)));
        Check("the category menu has every category action and the library actions",
            new[] { "New category\u2026", "Rename\u2026", "Delete category" }.Concat(tail).SequenceEqual(Entries(window.libraryTree.ContextMenu)));
        window.UpdateLibraryMenus();
        Check("with nothing chosen, host actions and the top level's rename and delete are greyed out",
            !Entry(window.libraryGrid.ContextMenu, "Open").IsEnabled && !Entry(window.libraryGrid.ContextMenu, "Remove").IsEnabled
            && !Entry(window.libraryTree.ContextMenu, "Rename\u2026").IsEnabled && !Entry(window.libraryTree.ContextMenu, "Delete category").IsEnabled
            && Entry(window.libraryGrid.ContextMenu, "Add host\u2026").IsEnabled && Entry(window.libraryTree.ContextMenu, "New category\u2026").IsEnabled);

        var next = new LibraryHost { Name = "Web 1", Host = "web1", User = "me", Category = "Work/Servers" };
        window.HostAsker = (_, _) => next;
        window.AddLibraryHost();
        Check("adding a host saves it with its category", store.LoadLibrary().Hosts.Single().Category == "Work/Servers");
        Check("the tree shows the category and its parent", Node(window.libraryTree, "Work") != null && Node(window.libraryTree, "Work/Servers") != null);
        Check("the first load shows everything", window.libraryGrid.Items.Count == 1);
        next = new LibraryHost { Host = "nas", User = "me", Category = "Home" };
        window.AddLibraryHost();
        Check("all hosts lists every category", window.libraryGrid.Items.Count == 2);

        Node(window.libraryTree, "Work")!.IsSelected = true;
        Check("choosing a category lists it and what is below", window.LibraryCategoryPath == "Work" && window.libraryGrid.Items.Count == 1);
        Node(window.libraryTree, "Home")!.IsSelected = true;
        Check("another category lists its own", window.libraryGrid.Items.Cast<LibraryRow>().Single().Host.Host == "nas");
        Check("the count is in the tree", ((string)Node(window.libraryTree, "Home")!.Header).Contains("(1)"));

        window.librarySearch.Text = "zzz";
        Check("a search with no match says so", window.libraryEmpty.Text == "No match." && window.libraryGrid.Items.Count == 0);
        window.librarySearch.Text = "";

        // Moving, by what drag and drop calls.
        Node(window.libraryTree, "")!.IsSelected = true;
        var web = store.LoadLibrary().Hosts.First(h => h.Host == "web1").Id;
        window.MoveLibraryHosts(new[] { web }, "Work/Servers/Web/Prod/Blue");
        Check("hosts move to a category five levels deep", store.LoadLibrary().Hosts.First(h => h.Id == web).Category == "Work/Servers/Web/Prod/Blue");
        var refused = false;
        try { window.MoveLibraryHosts(new[] { web }, "1/2/3/4/5/6"); } catch (ArgumentException) { refused = true; }
        Check("a sixth level is refused and nothing moves", refused && store.LoadLibrary().Hosts.First(h => h.Id == web).Category == "Work/Servers/Web/Prod/Blue");
        window.Undo();
        Check("a move can be undone", store.LoadLibrary().Hosts.First(h => h.Id == web).Category == "Work/Servers");

        window.MoveLibraryCategoryInto("Home", "Work");
        Check("a category dropped on another goes inside it", store.LoadLibrary().Hosts.First(h => h.Host == "nas").Category == "Work/Home");
        window.Undo();

        // Files.
        var file = Path.Combine(output, "library-work.json");
        File.WriteAllText(file, Library.Export(store.LoadLibrary(), "Work"));
        var before = store.LoadLibrary().Hosts.Count;
        window.ImportLibraryFile(file);
        Check("importing what is already there repeats nothing", store.LoadLibrary().Hosts.Count == before && window.Status.Contains("1 updated"));
        Node(window.libraryTree, "Home")!.IsSelected = true;
        window.ImportLibraryFile(file, inside: true);
        Check("a file can go inside the selected category", store.LoadLibrary().Hosts.Any(h => h.Category == "Home/Work/Servers"));
        window.Undo();
        var bad = Path.Combine(output, "not-a-library.json");
        File.WriteAllText(bad, "{ \"Format\": \"SSHExplorer backup\" }");
        var threw = false;
        try { window.ImportLibraryFile(bad); } catch (InvalidDataException) { threw = true; }
        Check("another kind of file is refused", threw && store.LoadLibrary().Hosts.Count == before);

        // Removing, renaming, deleting.
        Node(window.libraryTree, "")!.IsSelected = true;
        window.libraryGrid.SelectedIndex = 0;
        window.RemoveLibrarySelected();
        Check("remove takes the selected host", store.LoadLibrary().Hosts.Count == before - 1);
        window.Undo();
        Check("remove can be undone", store.LoadLibrary().Hosts.Count == before);
        window.libraryGrid.SelectedIndex = 0;
        window.UpdateLibraryMenus();
        Check("a chosen host enables its actions",
            Entry(window.libraryGrid.ContextMenu, "Open").IsEnabled && Entry(window.libraryGrid.ContextMenu, "Edit\u2026").IsEnabled
            && Entry(window.libraryGrid.ContextMenu, "Move to\u2026").IsEnabled && Entry(window.libraryGrid.ContextMenu, "Remove").IsEnabled);

        Node(window.libraryTree, "Home")!.IsSelected = true;
        window.DeleteLibraryCategory(removeHosts: false);
        Check("deleting a category moves its hosts up", store.LoadLibrary().Hosts.First(h => h.Host == "nas").Category == "" && Node(window.libraryTree, "Home") == null);
        window.Undo();
        Check("deleting a category can be undone", Node(window.libraryTree, "Home") != null);

        window.AddToLibrary(new[] { new HistoryEntry { Host = "from-history", User = "me", Port = 22 } });
        Check("history hosts can be added", store.LoadLibrary().Hosts.Any(h => h.Host == "from-history"));

        Node(window.libraryTree, "")!.IsSelected = true;
        window.libraryGrid.UnselectAll();
        Save(window, Path.Combine(output, "library-behaviour.png"));

        store.UpdateLibrary(l => { l.Hosts.Clear(); l.Categories.Clear(); });
        window.HostAsker = null;
        window.ReloadLibrary();
    }

    static int Behaviour(Store store, MountManager manager, string output)
    {
        var failures = 0;
        void Check(string what, bool ok)
        {
            Console.WriteLine((ok ? "PASS " : "FAIL ") + what);
            if (!ok) failures++;
        }
        var opened = new System.Collections.Generic.List<string>();
        var copied = "";
        var window = new SettingsWindow(store, manager, opened.Add) { Copy = t => copied = t };
        OffScreen(window);
        window.Show();
        store.UpdateLibrary(l => { l.Hosts.Clear(); l.Categories.Clear(); });
        window.ReloadLibrary();
        LibraryChecks(window, store, output, Check);
        window.Tabs.SelectedIndex = 1;

        // ---- the rule dialog: a key or a password, never both ----
        {
            var start = new Rule { Pattern = "pw-host", User = "me", UsePassword = true, KeyFile = @"C:\keys\old", UseAgent = true };
            var (dlg, show) = RuleDialog.Build(null, start, store);
            OffScreen(dlg);
            Rule? saved = null;
            dlg.Dispatcher.BeginInvoke((Action)(() =>
            {
                dlg.UpdateLayout();
                var method = Descendants<ComboBox>(dlg).First(c => c.Items.Cast<object>().Any(i => ItemText(i) == "A password"));
                var pw = Descendants<PasswordBox>(dlg).First();
                bool Shown(Func<FrameworkElement?> find) => find() is { IsVisible: true };
                FrameworkElement? KeyBox() => Descendants<TextBox>(dlg).FirstOrDefault(b => b.Text == @"C:\keys\old");
                FrameworkElement? Agent() => Descendants<CheckBox>(dlg).FirstOrDefault(b => (b.Content as string)?.StartsWith("Use keys") == true);
                Check("a rule with a password opens on the password choice", method.SelectedIndex == 1);
                Check("so the password shows and the key settings do not", pw.IsVisible && !Shown(KeyBox) && !Shown(Agent));
                method.SelectedIndex = 0;
                dlg.UpdateLayout();
                Check("choosing a key shows the key settings and hides the password", !pw.IsVisible && Shown(KeyBox) && Shown(Agent));
                method.SelectedIndex = 1;
                dlg.UpdateLayout();
                Check("choosing the password again hides the keys", pw.IsVisible && !Shown(KeyBox));
                Check("the password waits for a host and a user name", pw.IsEnabled);
                pw.Password = "s3cret";
                Descendants<Button>(dlg).First(b => (b.Content as string) == "Save").RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
            }), DispatcherPriority.ApplicationIdle);
            saved = show();
            Check("saving keeps only the password settings", saved is { UsePassword: true, KeyFile: null, UseAgent: false });
            Check("and the typed password is stored for that user and host",
                  store.LoadSecret(Store.SecretKind.Password, Store.PasswordSubject("me", "pw-host", 22)) == "s3cret");
            store.DeleteSecret(Store.SecretKind.Password, Store.PasswordSubject("me", "pw-host", 22));

            var (dlg2, show2) = RuleDialog.Build(null, new Rule { Pattern = "key-host", User = "me", KeyFile = @"C:\keys\mine", UseAgent = true }, store);
            OffScreen(dlg2);
            dlg2.Dispatcher.BeginInvoke((Action)(() =>
            {
                dlg2.UpdateLayout();
                Check("a key rule opens on the key choice with no password field", !Descendants<PasswordBox>(dlg2).First().IsVisible
                      && Descendants<ComboBox>(dlg2).First(c => c.Items.Cast<object>().Any(i => ItemText(i) == "A key")).SelectedIndex == 0);
                Descendants<Button>(dlg2).First(b => (b.Content as string) == "Save").RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
            }), DispatcherPriority.ApplicationIdle);
            var keptRule = show2();
            Check("saving a key rule keeps the key and no password", keptRule is { UsePassword: false, KeyFile: @"C:\keys\mine", UseAgent: true });
        }
        string Typed(string text)
        {
            opened.Clear();
            window.search.Text = text;
            window.Go();
            return opened.Count == 1 ? opened[0] : $"({opened.Count} opened)";
        }
        Check("Enter on a part of a name opens the match", Typed("lab") == "sshe://root@lab-vm:2222");
        Check("Enter on user@host opens that account", Typed("sam@192.0.2.10") == "sshe://sam@192.0.2.10");
        Check("an unknown address is connected to", Typed("me@new-box:2200/var") == "sshe://me@new-box:2200/var");
        Check("an unknown bare name is connected to", Typed("fresh-host") == "sshe://fresh-host");
        Check("words that are no address open nothing", Typed("no such thing") == "(0 opened)");
        window.search.Text = "zzz qqq";
        Check("an empty search says so", window.historyEmpty.Text == "No match.");
        window.search.Clear();
        Check("clearing the search lists everything", window.history.Items.Count == 3 && window.historyEmpty.Text == "");

        window.history.SelectedIndex = 1;
        var row = (HistoryRow)window.history.SelectedItem;
        window.ReloadHistory();
        Check("reloading keeps the selection", window.history.SelectedItems.Count == 1 && ((HistoryRow)window.history.SelectedItem).Id == row.Id);
        Invoke(window.history.ContextMenu, "Copy link");
        Check("copy link copies the sshe link", copied == row.Url);
        Invoke(window.history.ContextMenu, "Remove");
        Check("remove takes the host out", store.LoadHistory().Count == 2 && window.Status.StartsWith("Removed"));
        window.Undo();
        Check("undo brings it back", store.LoadHistory().Count == 3 && window.history.Items.Count == 3);

        window.Tabs.SelectedIndex = 2;
        var names = () => string.Join(",", store.LoadConfig().Rules.Select(r => r.Pattern));
        var before = names();
        window.probe.Text = "sys7.local";
        Check("the rule finder names the rule", window.probeResult.Text == "Uses the rule for sys*.local" && window.rules.SelectedIndex == 0);
        window.probe.Text = "other:2222";
        Check("the rule finder honours the port", window.probeResult.Text == "Uses the rule for *:2222" && window.rules.SelectedIndex == 1);
        window.probe.Text = "other";
        Check("the rule finder says when none applies", window.probeResult.Text == "No rule: defaults apply.");
        window.probe.Clear();
        window.rules.SelectedIndex = 0;
        window.MoveRule(1);
        Check("move down reorders and keeps the selection", names() == "*,sys*.local,lab-vm,sys1.local" && window.rules.SelectedIndex == 1);
        window.MoveRule(-1);
        Check("move up reorders back", names() == before);
        window.DuplicateRule();
        Check("duplicate adds a copy above", store.LoadConfig().Rules.Count == 5 && store.LoadConfig().Rules.Select(r => r.Id).Distinct().Count() == 5);
        window.RemoveRule();
        window.Undo();
        Check("removing a rule can be undone", store.LoadConfig().Rules.Count == 5);

        window.Tabs.SelectedIndex = 3;
        Check("saved secrets and keys are listed", window.secrets.Items.Count == 2 && window.knownHosts.Items.Count == 5 && window.mountsEmpty.Text == "Nothing open.");
        window.secrets.SelectedIndex = 0;
        window.ForgetSecrets();
        Check("a saved secret can be forgotten", store.SecretSubjects().Count == 1 && window.secrets.Items.Count == 1);

        window.Tabs.SelectedIndex = 4;
        window.UpdateLayout();
        var box = Descendants<CheckBox>(window).FirstOrDefault(c => (c.Content as string)?.Contains("SSH Hosts") == true);
        void Click() { box!.IsChecked = box.IsChecked != true; box.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent)); }
        var was = box?.IsChecked == true;
        if (box != null) Click();
        var off = !store.LoadConfig().SidebarFolder;
        if (box != null) Click();
        Check("the sidebar checkbox saves the setting", was && off && store.LoadConfig().SidebarFolder);

        window.Tabs.SelectedIndex = 4;
        window.UpdateLayout();
        var switches = new[] { "Copy SSH link", "starting with a dot", "Start at sign-in", "notifications", "locks or sleeps", "Record the hosts" };
        void Press(string text)
        {
            var b = Descendants<CheckBox>(window).First(c => (c.Content as string)?.Contains(text) == true);
            b.IsChecked = b.IsChecked != true;
            b.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        }
        foreach (var text in switches) Press(text);
        var set = store.LoadConfig();
        Check("every new setting is saved", !set.CopyLinkMenu && set.HideDotFiles && set.StartAtSignIn && !set.Notifications && set.DisconnectOnLock && !set.RecordHistory);
        foreach (var text in switches) Press(text);

        window.Tabs.SelectedIndex = 1;
        window.ClearHistory();
        Check("clear all empties the history", store.LoadHistory().Count == 0);
        window.Undo();
        Check("clear all can be undone", store.LoadHistory().Count == 3);

        var (editor, _) = RuleDialog.Build(null, new Rule { Pattern = "srv", ReadOnly = true, StartFolder = "/var/www", DriveLetter = "S" }, store);
        OffScreen(editor);
        editor.Show();
        editor.UpdateLayout();
        Check("a rule using the extra options opens unfolded", Descendants<Button>(editor).Any(b => (b.Content as string) == "Fewer options"));
        editor.Close();

        window.Tabs.SelectedIndex = 1;
        var past = Path.Combine(output, "past_history.txt");
        File.WriteAllLines(past, new[] { "ssh newuser@imported-one", "ssh -J gate a@hidden" });
        var found = window.ReadShellHistory(new[] { past });
        var (chooser, chosen) = SettingsWindow.ChooseImport(found);
        OffScreen(chooser);
        chooser.Show();
        chooser.UpdateLayout();
        Save(chooser, Path.Combine(output, "import.png"));
        var boxes = Descendants<CheckBox>(chooser).ToList();
        Check("a server never confirmed starts unticked", boxes.Count == 1 && boxes[0].IsChecked == false && chosen().Count == 0);
        boxes[0].IsChecked = true;
        window.Import(chosen());
        chooser.Close();
        Check("import adds to the history", store.LoadHistory().Count == 4 && window.ReadShellHistory(new[] { past }).Found.Count == 0);
        window.Undo();
        Check("an import can be undone", store.LoadHistory().Count == 3);
        File.Delete(past);

        // ---- the Server tab, with nothing really installed or asked of Windows ----
        const string ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEbhn2M0QuFQG0JzoonElKk4GOvKpCBV696o3xfKCLbE laptop";
        const string rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCoG30/a3PWA3abn2lAZK0Sa08nGtvP562ImEj/06C21dSJlg9De/RV8+B/rslfVj9F/Zg0NMjbb0nqoNpc9qxcbdSPxF6ZumR5LhCtajpDnYPOiWrh2jKKyVODW/ObNQVoD7sIGVtUeQQvhXMytFP0PMPczdktbvEn6O0D4R0h28iqH/KE2IRgQcAy3IQdhhlCiWmuMa0pOnO2EGp1dzwAz4ZUhWC0qCjSbBUDs0UX02DKDp+5RsSbf+7wda0HfxtLa2NaFRRzOmggIwmzxRPebIrDtpNVi6wUFgOQmI/Gwp6cIfHb9ysMla3G8AR64egM7ZFTxJGtKrtCaPi0gfmN old rsa";
        var present = false;
        var running = false;
        var asked = new System.Collections.Generic.List<string>();
        ServerRequest? sent = null;
        window.ServerState = () => new ServerStatus(present, !present ? null : running
            ? System.ServiceProcess.ServiceControllerStatus.Running : System.ServiceProcess.ServiceControllerStatus.Stopped);
        window.ElevateServer = (verb, arg, nonce) =>
        {
            asked.Add(verb);
            if (verb == "install") present = running = true;
            else if (verb == "start") running = true;
            else if (verb == "stop") running = false;
            else if (verb == "uninstall") present = running = false;
            if (verb is "apply" or "install") sent = ServerRequest.Decode(arg!);
            return (true, verb == "apply" ? "Applied: test." : "");
        };
        window.NetworkKinds = () => "Public";
        bool Pump(Func<bool> done)
        {
            for (var i = 0; i < 100 && !done(); i++)
            {
                System.Threading.Thread.Sleep(30);
                window.Dispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
            }
            return done();
        }
        Button ServerButton(string text) => Descendants<Button>(window).First(b => (b.Content as string) == text);
        window.Tabs.SelectedIndex = 5;
        window.ReloadServer();
        window.UpdateLayout();
        Check("the server tab starts with nothing installed", window.serverState.Text == "Not installed" && ServerButton("Install OpenSSH Server").IsVisible);
        Check("the top says it is not reachable, and why", window.Notice!.Value("Status") == "Not reachable (not installed)"
              && window.Notice.Value("Networks") == "Private only" && window.Notice.Value("Firewall rule") == "None yet");
        Check("the address is this PC's link", System.Text.RegularExpressions.Regex.IsMatch(window.Address, @"^sshe://[^@]+@\d+\.\d+\.\d+\.\d+$"));

        window.AddKeys(ed);
        Check("adding a key lists it with its name and fingerprint", window.serverKeys.Items.Count == 1
              && ((KeyRow)window.serverKeys.Items[0]).Fingerprint == "SHA256:AmToC0Nq6oQJNpUN6owyGI9m4Fb+g+J8OdTJ3ZeRPsU");
        var keyFile = Path.Combine(store.UserSshFolder, "authorized_keys");
        Check("the key goes into the usual key file", File.ReadAllText(keyFile).Contains("AAAAC3NzaC1lZDI1NTE5AAAAIEbhn2M0QuFQG0JzoonElKk4GOvKpCBV696o3xfKCLbE"));
        File.AppendAllText(keyFile, "# added by hand\r\ncommand=\"calc\" " + rsa + "\r\n" + rsa + "\r\n");
        window.ReloadServer();
        Check("keys added to the file elsewhere show up, and other lines are noted", window.serverKeys.Items.Count == 2 && window.keysNote.Text.Contains("1 other line is"));
        window.serverKeys.SelectedIndex = 1;
        window.RemoveKeys();
        Check("removing one leaves the other lines alone", window.serverKeys.Items.Count == 1 && File.ReadAllText(keyFile).Contains("# added by hand") && File.ReadAllText(keyFile).Contains("command=\"calc\""));
        window.Undo();
        Check("and that can be undone", window.serverKeys.Items.Count == 2);
        File.WriteAllText(keyFile, "");
        window.ReloadServer();
        window.AddKeys(ed);
        string Refused(string text) { try { window.AddKeys(text); return ""; } catch (FormatException e) { return e.Message; } }
        Check("the same key twice is refused", Refused(ed).Contains("already"));
        Check("nonsense is refused with a reason", Refused("hello").Contains("not a public key") && Refused("").Contains("Paste"));
        Check("a private key is refused", Refused("-----BEGIN OPENSSH PRIVATE KEY-----").Contains("private"));
        window.AddKeys(rsa + "\r\n# a comment\r\n" + ed, null);
        Check("several keys can be pasted at once, repeats left out", window.serverKeys.Items.Count == 2);
        window.Undo();
        Check("adding can be undone", window.serverKeys.Items.Count == 1);
        window.serverKeys.SelectedIndex = 0;
        window.RemoveKeys();
        Check("a key can be removed", window.serverKeys.Items.Count == 0 && window.serverKeysEmpty.Text.Length > 0);
        window.Undo();
        Check("and brought back", window.serverKeys.Items.Count == 1);

        window.publicBox.IsChecked = true;
        window.publicBox.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        Check("public networks can be allowed, and it is remembered", store.LoadServer().PublicNetworks && window.publicBox.IsChecked == true);
        Check("which asks to apply", ServerButton("Apply").IsEnabled || window.applyNote.Text == "");
        Check("the top says it is open on public networks too", window.Notice!.Value("Networks") == "Private and Public");
        window.publicBox.IsChecked = false;
        window.publicBox.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        Check("and turned off again", !store.LoadServer().PublicNetworks && window.Notice!.Value("Networks") == "Private only");

        window.extraBox.Text = "10.6.0.9/24";
        window.extraBox.RaiseEvent(new RoutedEventArgs(UIElement.LostFocusEvent));
        Check("a VPN range is cleaned and saved", store.LoadServer().ExtraAddresses == "10.6.0.0/24" && window.extraBox.Text == "10.6.0.0/24");
        window.extraBox.Text = "8.8.8.0/24";
        window.extraBox.RaiseEvent(new RoutedEventArgs(UIElement.LostFocusEvent));
        Check("a public range is refused and the old one stays", store.LoadServer().ExtraAddresses == "10.6.0.0/24" && window.extraBox.Text == "10.6.0.0/24");
        window.extraBox.Text = "";
        window.extraBox.RaiseEvent(new RoutedEventArgs(UIElement.LostFocusEvent));
        Check("and it can be emptied", store.LoadServer().ExtraAddresses == "");

        Check("limits are off until passwords are on", !window.limitBox.IsEnabled);
        // Not before the Windows password has been typed, and found strong and real, in a popup.
        var verified = new List<string>();
        window.VerifyPassword = p => { verified.Add(p); return (p == "Str0ng!pass", "That is not this account's password."); };
        System.Windows.Point Spot() => window.limitBox.TranslatePoint(new System.Windows.Point(), window);
        var spotBefore = Spot();
        string rulesWeak = "", rulesPartial = "", refusedWeak = "", refusedWrong = "";
        bool clearedAfterWeak = false, stillOffAfterRefusals = false, pageStill = true;
        window.RunPrompt = p =>
        {
            p.Field.Password = "weak"; rulesWeak = p.Rules.Text;
            p.Field.Password = "Abcdefg1"; rulesPartial = p.Rules.Text;
            p.Submit();
            refusedWeak = p.Result.Text; clearedAfterWeak = p.Field.Password == "" && verified.Count == 0;
            p.Field.Password = "Wr0ng!pass"; p.Submit();
            refusedWrong = p.Result.Text;
            stillOffAfterRefusals = !store.LoadServer().PasswordLogin && store.LoadServer().PasswordChecked == null && verified.Count == 1;
            window.UpdateLayout();
            pageStill = Spot() == spotBefore;
            return false;   // closed with Cancel
        };
        window.passwordBox.IsChecked = true;
        window.passwordBox.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        Check("ticking passwords opens a popup, and passwords stay off until the password is checked", !store.LoadServer().PasswordLogin && window.passwordBox.IsChecked == false && stillOffAfterRefusals);
        Check("the rules tick off as it is typed", rulesWeak == "\u2717 8 characters   \u2717 a capital   \u2717 a number   \u2717 a symbol"
              && rulesPartial == "\u2713 8 characters   \u2713 a capital   \u2713 a number   \u2717 a symbol");
        Check("a password missing a rule is refused, Windows is not asked, and the field is emptied", refusedWeak.Contains("a symbol") && clearedAfterWeak);
        Check("a strong password that is not the account's is refused", refusedWrong.Contains("not this account"));
        Check("the page behind the popup does not move", pageStill && Spot() == spotBefore);
        window.RunPrompt = p => { p.Field.Password = "Str0ng!pass"; p.Submit(); return p.Succeeded; };
        window.passwordBox.IsChecked = true;
        window.passwordBox.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        Check("the right strong password turns passwords on", store.LoadServer().PasswordLogin && store.LoadServer().PasswordChecked != null
              && window.passwordBox.IsChecked == true && window.limitBox.IsEnabled);
        Check("the password is not kept anywhere", !File.ReadAllText(Path.Combine(store.Folder, "server.json")).Contains("Str0ng"));
        Check("and the page is still where it was", Spot() == spotBefore);
        window.passwordBox.IsChecked = false;
        window.passwordBox.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        Check("turning them off forgets the check", !store.LoadServer().PasswordLogin && store.LoadServer().PasswordChecked == null);
        window.passwordBox.IsChecked = true;
        window.passwordBox.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        Check("passwords can be turned on", store.LoadServer().PasswordLogin && window.limitBox.IsEnabled);
        // Any address.
        var sureAny = false;
        window.ConfirmAnyAddress = () => sureAny;
        window.anyBox.IsChecked = true;
        window.anyBox.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        Check("any address asks first, and stays off if declined", !store.LoadServer().AnyAddress && window.anyBox.IsChecked == false);
        sureAny = true;
        window.anyBox.IsChecked = true;
        window.anyBox.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        Check("any address can be allowed, and the list says so", store.LoadServer().AnyAddress && window.Notice!.Value("Who").StartsWith("Any PC")
              && window.Notice.Value("Allows") == "TCP port 22 from any address" && !window.extraBox.IsEnabled);
        Check("with any address, the wrong-password limit cannot be switched off", store.LoadServer().LimitTries && !window.limitBox.IsEnabled);
        window.anyBox.IsChecked = false;
        window.anyBox.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        Check("and it can be turned off again", !store.LoadServer().AnyAddress && window.extraBox.IsEnabled && !window.Notice!.Value("Allows").Contains("any address"));
        window.triesBox.Text = "5";
        window.minutesBox.Text = "30";
        Check("tries and minutes are saved", store.LoadServer() is { MaxTries: 5, ResetMinutes: 30 });
        window.triesBox.Text = "99";
        window.minutesBox.Text = "x";
        Check("a wild number is not saved", store.LoadServer() is { MaxTries: 5, ResetMinutes: 30 });
        window.ReloadServer();
        Check("and the boxes show what is kept", window.triesBox.Text == "5" && window.minutesBox.Text == "30");
        Check("nothing can be applied before installing", !ServerButton("Apply").IsEnabled && window.applyNote.Text == "");

        ServerButton("Install OpenSSH Server").RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        Check("install asks once and shows the server running", Pump(() => window.serverState.Text == "Running") && asked.SequenceEqual(new[] { "install" }));
        Check("install carries the settings", sent is { PasswordLogin: true, LimitTries: true, MaxTries: 5, ResetMinutes: 30 });
        Check("so nothing is left to apply", Pump(() => window.applyNote.Text == "Applied.") && store.LoadServer().IsApplied && !ServerButton("Apply").IsEnabled);
        Save(window, Path.Combine(output, "server-ready.png"));
        window.triesBox.Text = "4";
        Check("changing a limit asks to apply again", store.LoadServer().MaxTries == 4 && ServerButton("Apply").IsEnabled && window.applyNote.Text == "Not applied yet.");
        ServerButton("Apply").RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        Check("apply sends the new limit", Pump(() => window.applyNote.Text == "Applied.") && sent!.MaxTries == 4 && asked.SequenceEqual(new[] { "install", "apply" }));
        Check("changing keys never asks Windows for anything", asked.Count == 2);
        window.AddKeys(rsa);
        Check("a key added after that asks for nothing", asked.Count == 2 && window.applyNote.Text == "Applied.");
        window.Undo();
        ServerButton("Stop").RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        Check("stop and start work", Pump(() => window.serverState.Text == "Installed, stopped") && ServerButton("Start").IsVisible);
        Save(window, Path.Combine(output, "server-stopped.png"));
        ServerButton("Start").RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        Check("start brings it back", Pump(() => window.serverState.Text == "Running") && asked.SequenceEqual(new[] { "install", "apply", "stop", "start" }));
        copied = "";
        ServerButton("Copy link").RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        Check("the address is copied", copied == window.Address && copied.StartsWith("sshe://"));
        Check("there is no drive link button", !Descendants<Button>(window).Any(b => (b.Content as string) == "Copy C: link"));
        var sure = false;
        window.ConfirmUninstall = () => sure;
        ServerButton("Uninstall").RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        Check("uninstall asks first, and nothing happens on no", !asked.Contains("uninstall") && window.serverState.Text == "Running");
        sure = true;
        ServerButton("Uninstall").RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        Check("uninstall removes the server and forgets what was applied", Pump(() => window.serverState.Text == "Not installed")
              && asked[asked.Count - 1] == "uninstall" && store.LoadServer().Applied == null && ServerButton("Install OpenSSH Server").IsVisible);
        Check("the keys file is left alone by uninstall", File.Exists(keyFile));
        File.Delete(keyFile);
        store.UpdateServer(s => { s.PasswordLogin = false; s.MaxTries = 3; s.ResetMinutes = 10; s.Applied = null; });
        window.ReloadServer();

        window.Tabs.SelectedIndex = 4;
        Check("the backup section counts what there is", window.backupSummary.Text == "5 rules \u00B7 3 hosts \u00B7 5 server keys \u00B7 1 saved password");
        window.Width = 900;
        window.Height = window.MinHeight + 1;
        window.UpdateLayout();
        window.Close();
        var again = new SettingsWindow(store, manager, _ => { });
        Check("size and tab are remembered", again.Tabs.SelectedIndex == 4 && Math.Abs(again.Width - 900) < 2 && Math.Abs(again.Height - (window.MinHeight + 1)) < 2);
        again.Close();

        Check("passphrases must match", SettingsWindow.PassphraseProblem("longenough", "longenougH") != null
            && SettingsWindow.PassphraseProblem("short", "short") != null && SettingsWindow.PassphraseProblem("longenough", "longenough") == null);
        var secret = new SecretBox();
        var changes = 0;
        secret.Changed += () => changes++;
        secret.Password = "abc";
        secret.Revealed = true;
        var kept = secret.Password;
        secret.Revealed = false;
        Check("showing a password keeps it", kept == "abc" && secret.Password == "abc" && changes == 1);
        Check("the third-party notices are inside the program", SettingsWindow.Notices(null).Text.Contains("Bill Zissimopoulos"));
        string Offered(string installed, string mine)
        {
            var w = Installer.AlreadyInstalled(installed, mine).Window;
            OffScreen(w);
            w.Show();
            w.UpdateLayout();
            var buttons = string.Join("|", Descendants<Button>(w).Select(b => (b.IsDefault ? "*" : "") + b.Content));
            w.Close();
            return buttons;
        }
        Check("an installed copy offers open or uninstall", Offered("0.2.0", "0.2.0") == "*Open|Uninstall|Cancel");
        Check("a newer copy offers an upgrade too", Offered("0.2.0", "0.2.1") == "*Upgrade|Open|Uninstall|Cancel");
        Check("an older copy offers no downgrade", Offered("0.3.0", "0.2.0") == "*Open|Uninstall|Cancel");
        Check("the fingerprint command matches the key type",
            UiPrompter.FingerprintCommand("rsa-sha2-256").EndsWith("ssh_host_rsa_key.pub") && UiPrompter.FingerprintCommand("ssh-ed25519").Contains("ed25519"));

        var tried = RuleDialog.TryRule(new Rule { Pattern = "127.0.0.1", Port = 1, User = "nobody" }, store, new UiPrompter(window.Dispatcher));
        Check("testing an unreachable rule reports it", !tried.Ok && tried.Text.StartsWith("Could not sign in"));
        Check("a test is not recorded as a visit", store.LoadHistory().Count == 3);

        var went = "";
        var menu = new System.Windows.Forms.ContextMenuStrip();
        Agent.FillTray(menu, new[] { (@"\\sshe\root@lab-vm", "sshe://root@lab-vm", true) }, store.LoadHistory(), u => went = u, () => { }, () => { }, () => { });
        var items = menu.Items.OfType<System.Windows.Forms.ToolStripMenuItem>().ToList();
        Check("the tray lists shares, recent hosts and commands",
            string.Join("|", items.Select(i => i.Text)) == "\u25CF \\\\sshe\\root@lab-vm|Recent|Settings|Disconnect all|Exit" && items[1].DropDownItems.Count == 3);
        items[1].DropDownItems[0].PerformClick();
        Check("a recent host opens", went == "sshe://sam@192.0.2.10");

        // The window comes back where it was for each arrangement of monitors, for the last five.
        SettingsWindow.Desktop = () => (-30000, -30000, 60000, 60000);
        var screens = "A";
        SettingsWindow.ScreenKey = () => screens;
        void Move(string key, double left, double top, double width)
        {
            screens = key;
            var w = new SettingsWindow(store, manager, _ => { });
            OffScreen(w);
            w.Show();
            w.Left = left; w.Top = top; w.Width = width; w.Height = w.MinHeight + 10;
            w.UpdateLayout();
            w.Close();
        }
        SettingsWindow Reopen(string key) { screens = key; return new SettingsWindow(store, manager, _ => { }); }
        Move("A", -19000, -19500, 1000);
        Move("B", -18000, -18500, 900);
        var backOnA = Reopen("A");
        Check("one arrangement brings back its own place and size", backOnA.Left == -19000 && backOnA.Top == -19500 && Math.Abs(backOnA.Width - 1000) < 1);
        backOnA.Close();
        var backOnB = Reopen("B");
        Check("and another its own", backOnB.Left == -18000 && backOnB.Top == -18500 && Math.Abs(backOnB.Width - 900) < 1);
        backOnB.Close();
        var fresh = Reopen("Z");
        Check("an arrangement not seen before gets the last size, centred", fresh.WindowStartupLocation == WindowStartupLocation.CenterScreen
              && Math.Abs(fresh.Width - 900) < 1);
        fresh.Close();
        for (var i = 1; i <= 6; i++) Move("K" + i, -10000 - i, -10000 - i, 800 + i);
        var savedPlaces = System.Text.Json.JsonSerializer.Deserialize<WindowPlaces>(File.ReadAllText(Path.Combine(store.Folder, "window.json")))!;
        Check("only the last five arrangements are kept, newest first", string.Join(",", savedPlaces.Setups.Select(s => s.Key)) == "K6,K5,K4,K3,K2");
        var forgotten = Reopen("A");
        Check("an old one is forgotten", forgotten.Left != -19000);
        forgotten.Close();
        var remembered = Reopen("K4");
        Check("a kept one still comes back", remembered.Left == -10004 && remembered.Top == -10004);
        remembered.Close();
        // A position on a monitor that is not there any more is not used.
        SettingsWindow.Desktop = () => (0, 0, 1920, 1080);
        var gone = Reopen("K4");
        Check("a place off every screen is ignored", gone.Left != -10004 && gone.WindowStartupLocation == WindowStartupLocation.CenterScreen);
        gone.Close();
        SettingsWindow.ScreenKey = WindowMemory.CurrentKey;
        SettingsWindow.Desktop = () => (SystemParameters.VirtualScreenLeft, SystemParameters.VirtualScreenTop, SystemParameters.VirtualScreenWidth, SystemParameters.VirtualScreenHeight);

        // Every setting's control explains itself in a popup.
        {
            var tips = new SettingsWindow(store, manager, _ => { });
            OffScreen(tips);
            tips.Show();
            foreach (var index in new[] { 4, 5 })
            {
                var page = (UIElement)((TabItem)tips.Tabs.Items[index]).Content;
                var bare = Descendants<Control>(tips).Concat(Descendants<Control>(page)).Distinct()
                    .Where(c => (c is CheckBox || c is ComboBox || (c is Button b && b.GetType() == typeof(Button) && b.Content != null)) && c.ToolTip == null
                                && System.Windows.Media.VisualTreeHelper.GetParent(c) != null && IsInside(c, page))
                    .Select(c => (c as ContentControl)?.Content?.ToString() ?? c.GetType().Name).ToList();
                Check($"every setting on page {index} has a popup" + (bare.Count > 0 ? " (missing: " + string.Join(", ", bare) + ")" : ""), bare.Count == 0);
            }
            tips.Close();
        }
        // The about page explains each library.
        var about = new SettingsWindow(store, manager, _ => { });
        OffScreen(about);
        about.Show();
        about.Tabs.SelectedIndex = 6;
        about.UpdateLayout();
        var marks = Descendants<Border>(about).Where(b => (b.Tag as string) == "info").ToList();
        Check("each of the six libraries has an info mark with an explanation", marks.Count == 6
              && marks.All(m => m.ToolTip is ToolTip { Content: TextBlock { Text.Length: > 40 } }));
        Check("the mark sits right after the name, and WinFsp's notice reads whole around it", Descendants<TextBlock>(about).Any(t =>
            t.Inlines.Count > 2 && t.Inlines.ElementAt(1) is System.Windows.Documents.InlineUIContainer
            && string.Concat(t.Inlines.OfType<System.Windows.Documents.Run>().Select(r => r.Text)).StartsWith("WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos")));
        about.Close();

        // Last, because choosing a time to forget hosts removes the older ones.
        var forget = new SettingsWindow(store, manager, _ => { });
        OffScreen(forget);
        forget.Show();
        forget.Tabs.SelectedIndex = 4;
        forget.UpdateLayout();
        var keep = Descendants<ComboBox>(forget).First(c => c.Items.Cast<object>().Any(i => ItemText(i) == "After 7 days"));
        Check("forgetting hosts offers 1 day and 7 days", string.Join("|", keep.Items.Cast<object>().Select(i => ItemText(i)))
              == "Never|After 1 day|After 7 days|After 30 days|After 90 days|After a year");
        keep.SelectedIndex = 2;
        Check("7 days is saved", store.LoadConfig().HistoryDays == 7);
        keep.SelectedIndex = 1;
        Check("1 day is saved", store.LoadConfig().HistoryDays == 1);
        keep.SelectedIndex = 0;
        Check("never is saved", store.LoadConfig().HistoryDays == 0);
        forget.Close();
        return failures;
    }

    static int Live(Store store, MountManager manager, string keyFile, string output)
    {
        var failures = 0;
        void Check(string what, bool ok, string detail = "")
        {
            Console.WriteLine((ok ? "PASS " : "FAIL ") + what + (ok ? "" : ": " + detail));
            if (!ok) failures++;
        }
        Environment.SetEnvironmentVariable("SSHE_NO_EXPLORER", "1");
        var rule = new Rule
        {
            Pattern = "127.0.0.1", Port = 2222, User = "test", KeyFile = keyFile, UseAgent = false,
            HostKeyPolicy = HostKeyPolicy.TrustOnFirstUse, Mount = MountMode.Timed,
        };
        store.UpdateConfig(c => c.Rules.Insert(0, rule));

        var tried = RuleDialog.TryRule(rule.Clone(), store, new UiPrompter(Dispatcher.CurrentDispatcher));
        Check("testing a good rule signs in", tried.Ok && tried.Text.StartsWith("Signed in as test"), tried.Text);

        manager.Open("sshe://test@127.0.0.1:2222");
        var opened = "";
        var copied = "";
        var window = new SettingsWindow(store, manager, u => opened = u) { Copy = t => copied = t };
        OffScreen(window);
        window.Show();
        window.Tabs.SelectedIndex = 3;
        string Shown() => window.mounts.Items.Count == 0 ? ""
            : System.Windows.Automation.AutomationProperties.GetName((ListBoxItem)window.mounts.Items[0]);
        bool Wait(Func<bool> done)
        {
            for (var i = 0; i < 100 && !done(); i++)
            {
                System.Threading.Thread.Sleep(100);
                window.Dispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
                window.ReloadMounts();
            }
            return done();
        }
        Check("an open share shows its state and countdown", Shown().Contains("Connected") && Shown().Contains("disconnects in 30 min"), Shown());
        window.mounts.SelectedIndex = 0;
        window.ReloadMounts();
        Check("the timed refresh keeps the selection", window.mounts.SelectedIndex == 0);
        Invoke(window.mounts.ContextMenu, "Copy link");
        Check("copy link on a share", copied == "sshe://test@127.0.0.1:2222", copied);
        Invoke(window.mounts.ContextMenu, "Open folder");
        Check("open folder on a share", opened == copied, opened);
        Save(window, Path.Combine(output, "live-Connections.png"));

        window.Tabs.SelectedIndex = 1;
        var row = window.history.Items.Cast<HistoryRow>().FirstOrDefault(r => r.Host == "127.0.0.1");
        Check("history marks the connected host", row != null && row.Dot.Length == 1);
        Save(window, Path.Combine(output, "live-History.png"));

        // Saving a rule reaches the share that is already open.
        var share = manager.Mounts.Single().Mount.Root;
        var probe = share + @"\home\test\ui-probe-" + Guid.NewGuid().ToString("N");
        var edited = store.LoadConfig().Rules[0].Clone();
        edited.ReadOnly = true;
        window.SaveRule(edited);
        var refused = false;
        try { File.WriteAllText(probe, "x"); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { refused = true; }
        Check("making a rule read-only applies at once", refused && !File.Exists(probe));
        edited.ReadOnly = false;
        window.SaveRule(edited);
        File.WriteAllText(probe, "x");
        Check("and can be undone", File.Exists(probe));
        File.Delete(probe);

        window.Tabs.SelectedIndex = 3;
        window.mounts.SelectedIndex = 0;
        manager.DisconnectAll();
        Check("disconnecting everything keeps the folders", Wait(() => Shown().Contains("Not connected")) && manager.Mounts.Count == 1, Shown());
        window.mounts.SelectedIndex = 0;
        Invoke(window.mounts.ContextMenu, "Disconnect now");
        Check("disconnect keeps the folder", Wait(() => Shown().Contains("Not connected")), Shown());
        window.mounts.SelectedIndex = 0;
        Invoke(window.mounts.ContextMenu, "Remove");
        Check("remove takes the share away", Wait(() => window.mounts.Items.Count == 0 && manager.Mounts.Count == 0), Shown());
        window.Close();
        return failures;
    }

    static System.Collections.Generic.IEnumerable<T> Descendants<T>(DependencyObject under) where T : DependencyObject
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(under); i++)
        {
            var child = VisualTreeHelper.GetChild(under, i);
            if (child is T found) yield return found;
            foreach (var deeper in Descendants<T>(child)) yield return deeper;
        }
    }

    static void Invoke(ContextMenu menu, string header) =>
        menu.Items.OfType<MenuItem>().First(i => (string)i.Header == header).RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));

    static void OffScreen(Window w)
    {
        w.WindowStartupLocation = WindowStartupLocation.Manual;
        w.Left = w.Top = -20000;
        w.ShowInTaskbar = false;
        w.ShowActivated = false;
    }

    static void Save(Window window, string path)
    {
        window.Dispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
        window.UpdateLayout();
        // The window's client area: the root visual below the window chrome.
        var root = (FrameworkElement)VisualTreeHelper.GetChild(window, 0);
        var size = new Size(root.ActualWidth, root.ActualHeight);
        var visual = new DrawingVisual();
        using (var dc = visual.RenderOpen())
        {
            dc.DrawRectangle(window.Background, null, new Rect(size));
            dc.DrawRectangle(new VisualBrush(root), null, new Rect(size));
        }
        var bitmap = new RenderTargetBitmap((int)size.Width, (int)size.Height, 96, 96, PixelFormats.Pbgra32);
        bitmap.Render(visual);
        var png = new PngBitmapEncoder();
        png.Frames.Add(BitmapFrame.Create(bitmap));
        using var file = File.Create(path);
        png.Save(file);
    }
}
