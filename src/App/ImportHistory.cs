using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using SSHExplorer.Core;

namespace SSHExplorer.App;

sealed partial class SettingsWindow
{
    /// <summary>What the shell history holds that the history list does not have yet.</summary>
    internal PastConnections ReadShellHistory(IEnumerable<string> files)
    {
        var ssh = SshConfig.Load(Path.Combine(store.UserSshFolder, "config"));
        var found = ShellHistory.Find(ShellHistory.Lines(files), ssh, store.KnownHosts, Environment.UserName);
        var have = store.LoadHistory();
        return found with
        {
            Found = found.Found.Where(f => !have.Any(h => h.Port == f.Port && h.User == f.User
                                                          && h.Host.Equals(f.Host, StringComparison.OrdinalIgnoreCase))).ToList(),
        };
    }

    void ImportShellHistory()
    {
        var found = ReadShellHistory(ShellHistory.Files(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)));
        if (found.Found.Count == 0 && found.NeedJump.Count == 0)
        {
            Say("No new servers in your command history.");
            return;
        }
        var (dialog, chosen) = ChooseImport(found);
        dialog.Owner = this;
        dialog.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        if (dialog.ShowDialog() == true) Guarded(() => Import(chosen()));
    }

    /// <summary>The checklist. Ticked to begin with are the servers whose key was once accepted.</summary>
    internal static (Dialog Window, Func<List<PastConnection>> Chosen) ChooseImport(PastConnections found)
    {
        var d = new Dialog("Import from command history");
        var boxes = new List<CheckBox>();
        if (found.Found.Count > 0)
        {
            d.Text("Add to History:");
            var list = new StackPanel();
            foreach (var item in found.Found)
            {
                var text = new StackPanel();
                text.Children.Add(new TextBlock { Text = item.Name });
                var detail = item.Confirmed ? "Connected before" : "Not in known_hosts: may never have worked";
                if (item.KeyFile != null) detail += " \u00B7 key " + Path.GetFileName(item.KeyFile);
                text.Children.Add(Dim(detail, 12));
                var box = new CheckBox { Content = text, IsChecked = item.Confirmed, Tag = item, Margin = new Thickness(0, 0, 0, 8) };
                System.Windows.Automation.AutomationProperties.SetName(box, item.Name);
                boxes.Add(box);
                list.Children.Add(box);
            }
            d.Add(new ScrollViewer { Content = list, MaxHeight = 320, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        }
        if (found.NeedJump.Count > 0)
            d.Text("Not imported, as they need a jump host: " + string.Join(", ", found.NeedJump.Take(8))
                   + (found.NeedJump.Count > 8 ? $" and {found.NeedJump.Count - 8} more" : ""), dim: true);
        if (boxes.Count > 0) d.Button("Import", isDefault: true);
        d.Button(boxes.Count > 0 ? "Cancel" : "Close", cancel: true);
        return (d, () => boxes.Where(b => b.IsChecked == true).Select(b => (PastConnection)b.Tag).ToList());
    }

    internal void Import(List<PastConnection> chosen)
    {
        if (chosen.Count == 0) return;
        var now = DateTime.UtcNow; // dated today, so "Forget hosts" does not drop them at once
        store.UpdateHistory(list => list.AddRange(chosen.Select(c =>
            new HistoryEntry { User = c.User, Host = c.Host, Port = c.Port, FirstConnectedUtc = now, LastConnectedUtc = now })));
        // A rule only where a command named a key, and never over a rule that already covers the server.
        var rules = new List<Guid>();
        store.UpdateConfig(config =>
        {
            foreach (var c in chosen.Where(c => c.KeyFile != null))
            {
                if (config.Match(c.Host, c.Port) != null) continue;
                var rule = new Rule { Pattern = c.Host, Port = c.Port, KeyFile = c.KeyFile, UsePassword = true };
                rules.Add(rule.Id);
                config.Add(rule);
            }
        });
        Integration.Refresh(store);
        ReloadAll();
        var said = chosen.Count == 1 ? "Imported 1 host" : $"Imported {chosen.Count} hosts";
        if (rules.Count > 0) said += rules.Count == 1 ? " and 1 rule" : $" and {rules.Count} rules";
        Say(said, () =>
        {
            store.UpdateHistory(list => list.RemoveAll(h => h.FirstConnectedUtc == now && h.LastConnectedUtc == now));
            store.UpdateConfig(config => config.Rules.RemoveAll(r => rules.Contains(r.Id)));
            Integration.Refresh(store);
        });
    }
}
