// Makes the pictures in docs/images for the README: the real windows, filled with made-up example content,
// at the smallest size the window allows. Runs only when SSHE_SHOTS names a folder.
using System;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using SSHExplorer.App;
using SSHExplorer.Core;
using SSHExplorer.FileSystem;

static class Shots
{
    const double Scale = 2;   // sharper than the screen, for the README

    public static void Make(string folder, string scratch)
    {
        Directory.CreateDirectory(folder);
        var data = Path.Combine(scratch, "shots-data");
        if (Directory.Exists(data)) Directory.Delete(data, true);
        var previous = Environment.GetEnvironmentVariable("SSHE_DATA_DIR");
        Environment.SetEnvironmentVariable("SSHE_DATA_DIR", data);
        var store = new Store(data, data);
        Fill(store);
        var app = Application.Current ?? new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        var manager = new MountManager(store, new UiPrompter(app.Dispatcher));
        try
        {
            foreach (var theme in new[] { Theme.Dark })
            {
                ThemeManager.Apply(theme);
                var window = new SettingsWindow(store, manager, _ => { })
                {
                    ServerState = () => new ServerStatus(true, System.ServiceProcess.ServiceControllerStatus.Running),
                    NetworkKinds = () => "",
                    Subnets = () => new[] { "192.168.1.0/24" },
                };
                Off(window);
                window.Show();
                window.Width = window.MinWidth;
                window.Height = window.MinHeight;
                window.ExampleAddress = "sshe://me@192.168.1.20";
                window.ReloadServer();
                Pick(window, "Work/Servers");
                string[] names = { "library", "history", "rules", "connections", "settings", "server", "about" };
                var skip = new[] { "connections" };
                for (var i = 0; i < names.Length; i++)
                {
                    if (skip.Contains(names[i])) continue;
                    window.Tabs.SelectedIndex = i;
                    // The note names the real folder; the picture shows an example one.
                    window.keysNote.Text = System.Text.RegularExpressions.Regex.Replace(window.keysNote.Text, @": .*authorized_keys", @": C:\Users\me\.ssh\authorized_keys");
                    Save(window, Path.Combine(folder, $"window-{names[i]}.png"));
                }
                window.Close();

                var (rule, _) = RuleDialog.Build(null, new Rule { Pattern = "*.example.com", User = "deploy", KeyFile = @"C:\Users\me\.ssh\id_ed25519", Mount = MountMode.Timed }, store);
                Snap(rule, Path.Combine(folder, "window-rule.png"));
            }
        }
        finally
        {
            manager.Dispose();
            Environment.SetEnvironmentVariable("SSHE_DATA_DIR", previous);
        }
        Console.WriteLine("Pictures written to " + folder);
    }

    static void Fill(Store store)
    {
        store.UpdateConfig(c =>
        {
            c.Rules.Clear();
            c.Rules.Add(new Rule { Pattern = "*.example.com", User = "deploy", KeyFile = @"C:\Users\me\.ssh\id_ed25519" });
            c.Rules.Add(new Rule { Pattern = "nas.lan", Port = 2222, User = "admin", UsePassword = true, Mount = MountMode.Permanent });
            c.Rules.Add(new Rule { Pattern = "build.example.com", User = "ci", ReadOnly = true });
            c.Rules.Add(new Rule { Pattern = "lab-*", User = "root", Mount = MountMode.Timed });
        });
        store.UpdateHistory(h => h.Clear());
        store.RecordConnection("deploy", "web1.example.com", 22, DateTime.UtcNow.AddMinutes(-20));
        store.RecordConnection("admin", "nas.lan", 2222, DateTime.UtcNow.AddHours(-5));
        store.RecordConnection("postgres", "db.example.com", 22, DateTime.UtcNow.AddDays(-1));
        store.RecordConnection("ci", "build.example.com", 22, DateTime.UtcNow.AddDays(-3));
        store.RecordConnection("root", "lab-vm", 2222, DateTime.UtcNow.AddDays(-9));
        foreach (var (host, port) in new[] { ("web1.example.com", 22), ("web2.example.com", 2222), ("nas.lan", 2222), ("db.example.com", 22) })
            store.KnownHosts.Add(host, port, new byte[] { 0, 0, 0, 11, 115, 115, 104, 45, 101, 100, 50, 53, 53, 49, 57, (byte)port, (byte)host.Length });
        store.SaveSecret(Store.SecretKind.Password, "admin@nas.lan:2222", "example");
        store.SaveSecret(Store.SecretKind.Passphrase, @"C:\Users\me\.ssh\id_ed25519", "example");
        store.UpdateLibrary(l =>
        {
            l.Hosts.Add(new LibraryHost { Name = "Router", Host = "router.lan", User = "admin", Category = "Home", Notes = "Port 2222" });
            l.Hosts.Add(new LibraryHost { Name = "NAS", Host = "nas.lan", User = "admin", Port = 2222, Category = "Home" });
            l.Hosts.Add(new LibraryHost { Name = "Web 1", Host = "web1.example.com", User = "deploy", Category = "Work/Servers/Web" });
            l.Hosts.Add(new LibraryHost { Name = "Web 2", Host = "web2.example.com", User = "deploy", Category = "Work/Servers/Web", Port = 2222 });
            l.Hosts.Add(new LibraryHost { Name = "Database", Host = "db.example.com", User = "postgres", Category = "Work/Servers", Notes = "Read replica" });
            l.Hosts.Add(new LibraryHost { Name = "Build", Host = "build.example.com", User = "ci", Category = "Work/Servers" });
            l.Hosts.Add(new LibraryHost { Name = "Lab VM", Host = "lab-vm", User = "root", Port = 2222, Category = "Lab" });
            Library.AddCategory(l, "Work/Clients/Acme/Staging");
        });
        // Two keys for the Server tab: made-up bytes, in the real format.
        string Key(string name, byte seed)
        {
            var blob = new byte[] { 0, 0, 0, 11, 115, 115, 104, 45, 101, 100, 50, 53, 53, 49, 57, 0, 0, 0, 32 }.Concat(Enumerable.Range(0, 32).Select(i => (byte)(seed + i * 7))).ToArray();
            return $"ssh-ed25519 {Convert.ToBase64String(blob)} {name}";
        }
        Directory.CreateDirectory(store.UserSshFolder);
        File.WriteAllLines(Path.Combine(store.UserSshFolder, "authorized_keys"), new[] { Key("laptop", 11), Key("desktop", 47) });
        store.UpdateServer(s => { s.Applied = s.Signature(); });
    }

    static void Pick(SettingsWindow window, string path)
    {
        window.Tabs.SelectedIndex = 0;
        window.UpdateLayout();
        foreach (var node in Walk(window.libraryTree.Items)) if ((string?)node.Tag == path) { node.IsSelected = true; node.BringIntoView(); return; }
    }

    static System.Collections.Generic.IEnumerable<TreeViewItem> Walk(ItemCollection items)
    {
        foreach (TreeViewItem item in items)
        {
            yield return item;
            foreach (var inner in Walk(item.Items)) yield return inner;
        }
    }

    static void Off(Window w)
    {
        w.WindowStartupLocation = WindowStartupLocation.Manual;
        w.Left = w.Top = -20000;
        w.ShowInTaskbar = false;
        w.ShowActivated = false;
    }

    static void Snap(Window w, string path)
    {
        Off(w);
        w.Show();
        Save(w, path);
        w.Close();
    }

    static void Save(Window window, string path)
    {
        window.Dispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
        window.UpdateLayout();
        var root = (FrameworkElement)VisualTreeHelper.GetChild(window, 0);
        var size = new Size(root.ActualWidth, root.ActualHeight);
        var visual = new DrawingVisual();
        using (var dc = visual.RenderOpen())
        {
            dc.DrawRectangle(window.Background, null, new Rect(size));
            dc.DrawRectangle(new VisualBrush(root), null, new Rect(size));
        }
        var bitmap = new RenderTargetBitmap((int)(size.Width * Scale), (int)(size.Height * Scale), 96 * Scale, 96 * Scale, PixelFormats.Pbgra32);
        bitmap.Render(visual);
        var png = new PngBitmapEncoder();
        png.Frames.Add(BitmapFrame.Create(bitmap));
        using var file = File.Create(path);
        png.Save(file);
    }
}
