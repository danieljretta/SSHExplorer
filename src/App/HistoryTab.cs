using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using Microsoft.Win32;
using SSHExplorer.Core;

namespace SSHExplorer.App;

sealed class HistoryRow(HistoryEntry entry, bool connected)
{
    public HistoryEntry Entry { get; } = entry;
    public string Host => Entry.Host;
    public string User => Entry.User;
    public int Port => Entry.Port;
    public string Dot => connected ? "\u25CF" : "";
    public DateTime First => Entry.FirstConnectedUtc.ToLocalTime();
    public DateTime Last => Entry.LastConnectedUtc.ToLocalTime();
    public string LastText => UiLogic.Ago(Entry.LastConnectedUtc, DateTime.UtcNow);
    public string Id => $"{User}@{Host}:{Port}";
    public string Url => new SshAddress(Host, User, Port == 22 ? null : Port, "").ToUrl();
}

sealed partial class SettingsWindow
{
    internal readonly DataGrid history = new() { SelectionMode = DataGridSelectionMode.Extended };
    internal readonly TextBox search = new();
    internal readonly TextBlock historyEmpty = Dim("");
    Button openButton = null!, ruleButton = null!, removeButton = null!;

    IEnumerable<HistoryRow> Selected => history.SelectedItems.Cast<HistoryRow>();

    UIElement HistoryPage()
    {
        DataGridTextColumn Column(string header, string path, double width, string? sort = null, string? format = null)
        {
            var column = new DataGridTextColumn
            {
                Header = header, Binding = new Binding(path) { StringFormat = format }, SortMemberPath = sort ?? path,
                Width = width < 0 ? new DataGridLength(1, DataGridLengthUnitType.Star) : new DataGridLength(width),
            };
            history.Columns.Add(column);
            return column;
        }
        var dot = Column("", "Dot", 26);
        dot.ElementStyle = new Style(typeof(TextBlock))
        {
            Setters =
            {
                new Setter(TextBlock.ForegroundProperty, new DynamicResourceExtension("Good")),
                new Setter(FrameworkElement.ToolTipProperty, "Connected"),
            },
        };
        Column("Host", "Host", -1);
        Column("User", "User", 110);
        Column("Port", "Port", 60);
        var last = Column("Last connected", "LastText", 130, "Last");
        last.ElementStyle = new Style(typeof(TextBlock))
        {
            Setters = { new Setter(FrameworkElement.ToolTipProperty, new Binding("Last") { StringFormat = "yyyy-MM-dd HH:mm" }) },
        };
        Column("First connected", "First", 115, format: "yyyy-MM-dd");

        history.ContextMenu = new ContextMenu();
        foreach (var item in new object[]
                 {
                     Item("Open", OpenSelected, "Enter"),
                     Item("Copy link", () => CopyFromHistory(r => r.Url), "Ctrl+C"),
                     Item("Copy host name", () => CopyFromHistory(r => r.Host)),
                     Item("Rule for this host…", RuleForSelected),
                     Item("Add to library", () => AddToLibrary(Selected.Select(r => r.Entry))),
                     new Separator(),
                     Item("Remove", RemoveHistory, "Del"),
                 })
            history.ContextMenu.Items.Add(item);
        history.MouseDoubleClick += (_, e) => { if (RowAt(e.OriginalSource)) OpenSelected(); };
        history.SelectionChanged += (_, _) => UpdateHistoryButtons();
        history.PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter) OpenSelected();
            else if (e.Key == Key.Delete) RemoveHistory();
            else if (e.Key == Key.C && Keyboard.Modifiers == ModifierKeys.Control) CopyFromHistory(r => r.Url);
            else return;
            e.Handled = true;
        };

        search.TextChanged += (_, _) => ReloadHistory();
        search.PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter) Go();
            else if (e.Key == Key.Escape && search.Text.Length > 0) search.Clear();
            else if (e.Key == Key.Down && history.Items.Count > 0)
            {
                history.SelectedIndex = 0;
                history.Focus();
            }
            else return;
            e.Handled = true;
        };

        var top = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
        var go = Action("Go", Go, "Open what is typed (Enter)");
        go.Margin = new Thickness(8, 0, 0, 0);
        go.MinWidth = 60;
        DockPanel.SetDock(go, Dock.Right);
        top.Children.Add(go);
        top.Children.Add(WithPrompt(search, "Search, or type user@host and press Enter"));
        var body = new DockPanel();
        DockPanel.SetDock(top, Dock.Top);
        body.Children.Add(top);
        body.Children.Add(WithEmpty(history, historyEmpty));

        openButton = Action("Open", OpenSelected);
        ruleButton = Action("Add rule…", RuleForSelected);
        removeButton = Action("Remove", RemoveHistory);
        return Page("", body, openButton, ruleButton, removeButton,
            Action("Import…", ImportShellHistory, "Add servers from past ssh commands"),
            Action("Export CSV…", ExportCsv, "The selected rows, or everything listed"),
            Action("Clear all", ClearHistory, "Remove every host from the history (can be undone)"));
    }

    static bool RowAt(object source)
    {
        var element = source as DependencyObject;
        while (element != null && element is not DataGridRow)
            element = element is System.Windows.Media.Visual ? System.Windows.Media.VisualTreeHelper.GetParent(element) : LogicalTreeHelper.GetParent(element);
        return element != null;
    }

    /// <summary>Opens the best match for what is typed, or connects to it as an address.</summary>
    internal void Go()
    {
        var typed = search.Text.Trim();
        var rows = history.Items.Cast<HistoryRow>().ToList();
        var address = UiLogic.QuickAddress(typed);
        // "me@box" means that account, even when the search also turns up "me@box2".
        var exact = rows.FirstOrDefault(r => typed.Equals($"{r.User}@{r.Host}", StringComparison.OrdinalIgnoreCase)
                                             || typed.Equals(r.Host, StringComparison.OrdinalIgnoreCase));
        var explicitAddress = typed.Contains("@") || typed.Contains("/") || typed.Contains(":");
        if (exact != null) Visit(exact.Url);
        else if (explicitAddress && address != null) Visit(address);
        else if (rows.Count > 0) Visit(rows[0].Url);
        else if (address != null) Visit(address);
        else if (typed.Length > 0) Say("That is not an address. Try user@host.");
    }

    void Visit(string url)
    {
        Say("Opening " + url);
        open(url);
    }

    void OpenSelected()
    {
        foreach (var row in Selected.Take(5).ToList()) Visit(row.Url);
    }

    void CopyFromHistory(Func<HistoryRow, string> what)
    {
        var text = string.Join(Environment.NewLine, Selected.Select(what));
        if (text.Length == 0) return;
        Copy(text);
        Say("Copied " + (history.SelectedItems.Count == 1 ? text : $"{history.SelectedItems.Count} lines"));
    }

    /// <summary>The rule that names exactly this host, if there is one.</summary>
    Rule? OwnRule(HistoryRow row) => store.LoadConfig().Rules.FirstOrDefault(r =>
        r.Pattern.Equals(row.Host, StringComparison.OrdinalIgnoreCase) && (r.Port is null || r.Port == row.Port));

    void RuleForSelected()
    {
        if (Selected.FirstOrDefault() is not { } row) return;
        var existing = OwnRule(row);
        EditRule(existing, existing == null ? new Rule { Pattern = row.Host, Port = row.Port, User = row.User, UsePassword = true } : null);
    }

    void UpdateHistoryButtons()
    {
        var any = history.SelectedItems.Count > 0;
        openButton.IsEnabled = ruleButton.IsEnabled = removeButton.IsEnabled = any;
        ruleButton.Content = history.SelectedItems.Count == 1 && OwnRule((HistoryRow)history.SelectedItems[0]!) != null ? "Edit rule…" : "Add rule…";
    }

    internal void ReloadHistory()
    {
        // Coming back to the window reloads the lists; what was selected stays selected.
        var chosen = Selected.Select(r => r.Id).ToList();
        var term = search.Text.Trim();
        var sort = history.Items.SortDescriptions.ToList();
        var live = manager.Mounts.Where(m => m.Mount.Session.Connected)
            .Select(m => $"{m.Target.User}@{m.Target.Host}:{m.Target.Port}").ToList();
        var all = store.LoadHistory();
        history.ItemsSource = all
            .Where(h => term.Length == 0 || $"{h.User}@{h.Host}:{h.Port}".IndexOf(term, StringComparison.OrdinalIgnoreCase) >= 0)
            .OrderByDescending(h => h.LastConnectedUtc)
            .Select(h => new HistoryRow(h, live.Contains($"{h.User}@{h.Host}:{h.Port}", StringComparer.OrdinalIgnoreCase)))
            .ToList();
        foreach (var s in sort) history.Items.SortDescriptions.Add(s);
        foreach (var row in history.Items.Cast<HistoryRow>().Where(r => chosen.Contains(r.Id))) history.SelectedItems.Add(row);
        historyEmpty.Text = history.Items.Count > 0 ? ""
            : all.Count == 0 ? "Nothing yet. Type user@host above, or click an sshe:// link."
            : UiLogic.QuickAddress(term) != null ? $"No match. Press Enter to connect to {term}." : "No match.";
        UpdateHistoryButtons();
    }

    void RemoveHistory()
    {
        var gone = Selected.Select(r => r.Entry).ToList();
        if (gone.Count == 0) return;
        bool Same(HistoryEntry a, HistoryEntry b) => a.Host == b.Host && a.User == b.User && a.Port == b.Port;
        store.UpdateHistory(list => list.RemoveAll(h => gone.Any(g => Same(g, h))));
        Integration.Refresh(store);
        history.UnselectAll();
        ReloadHistory();
        Say(gone.Count == 1 ? $"Removed {gone[0].User}@{gone[0].Host}" : $"Removed {gone.Count} hosts", () =>
        {
            store.UpdateHistory(list => list.AddRange(gone.Where(g => !list.Any(h => Same(g, h)))));
            Integration.Refresh(store);
        });
    }

    internal void ClearHistory()
    {
        var gone = store.LoadHistory();
        if (gone.Count == 0) return;
        store.UpdateHistory(list => list.Clear());
        Integration.Refresh(store);
        history.UnselectAll();
        ReloadHistory();
        Say($"Cleared {gone.Count} hosts", () =>
        {
            store.UpdateHistory(list => list.AddRange(gone.Where(g => !list.Any(h => h.Host == g.Host && h.User == g.User && h.Port == g.Port))));
            Integration.Refresh(store);
        });
    }

    void ExportCsv()
    {
        var dialog = new SaveFileDialog { FileName = "ssh-history.csv", Filter = "CSV|*.csv" };
        if (dialog.ShowDialog(this) != true) return;
        var rows = history.SelectedItems.Count > 1 ? Selected.ToList() : history.Items.Cast<HistoryRow>().ToList();
        File.WriteAllText(dialog.FileName, Store.HistoryCsv(rows.Select(r => r.Entry)), new UTF8Encoding(true));
        Say($"Saved {rows.Count} hosts to {dialog.FileName}");
    }
}
