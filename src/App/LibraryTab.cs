using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using Microsoft.Win32;
using SSHExplorer.Core;

namespace SSHExplorer.App;

sealed class LibraryRow(LibraryHost host)
{
    public LibraryHost Host { get; } = host;
    public Guid Id => Host.Id;
    public string Name => Host.Name;
    public string Server => Host.Host;
    public string User => Host.User;
    public int Port => Host.Port;
    public string Category => Host.Category.Replace("/", " \u203A ");
    public string Notes => Host.Notes.Replace("\r", " ").Replace("\n", " ");
}

/// <summary>The library: saved hosts filed in categories up to five levels deep.</summary>
sealed partial class SettingsWindow
{
    const string HostsFormat = "SSHExplorer.library.hosts";
    const string CategoryFormat = "SSHExplorer.library.category";

    internal readonly TreeView libraryTree = new() { AllowDrop = true };
    internal readonly DataGrid libraryGrid = new() { SelectionMode = DataGridSelectionMode.Extended };
    internal readonly TextBox librarySearch = new();
    internal readonly TextBlock libraryEmpty = Dim("");
    readonly TextBlock libraryPath = new() { FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 6), TextTrimming = TextTrimming.CharacterEllipsis };
    readonly HashSet<string> libraryOpen = new(StringComparer.OrdinalIgnoreCase);
    LibraryData libraryData = new();
    bool libraryLoading, libraryFirstLoad = true;
    Point? hostDrag, categoryDrag;
    readonly List<(MenuItem Item, Func<bool> Enabled)> libraryMenuState = new();

    /// <summary>The category whose hosts are listed; "" is all of them.</summary>
    internal string LibraryCategoryPath => libraryCategory;
    string libraryCategory = "";

    IEnumerable<LibraryRow> LibrarySelected => libraryGrid.SelectedItems.Cast<LibraryRow>();

    UIElement LibraryPage()
    {
        // Columns share the width, so none is squeezed out in a narrow window.
        DataGridTextColumn Column(string header, string path, double width, string? sort = null)
        {
            var column = new DataGridTextColumn
            {
                Header = header, Binding = new Binding(path), SortMemberPath = sort ?? path, MinWidth = 50,
                Width = width < 0 ? new DataGridLength(-width, DataGridLengthUnitType.Star) : new DataGridLength(width),
            };
            libraryGrid.Columns.Add(column);
            return column;
        }
        Column("Name", "Name", -1.2);
        Column("Host", "Server", -1.5);
        Column("User", "User", -0.8);
        Column("Port", "Port", 52);
        Column("Category", "Category", -1.6);
        Column("Notes", "Notes", -1.2);
        libraryGrid.IsReadOnly = true;

        libraryGrid.ContextMenu = new ContextMenu();
        foreach (var item in new object[]
                 {
                     LibraryItem("Open", OpenLibrarySelected, () => libraryGrid.SelectedItems.Count > 0, "Enter"),
                     LibraryItem("Copy link", CopyLibraryLink, () => libraryGrid.SelectedItems.Count > 0, "Ctrl+C"),
                     LibraryItem("Edit\u2026", EditLibraryHost, () => libraryGrid.SelectedItems.Count == 1, "F2"),
                     LibraryItem("Move to\u2026", MoveLibrarySelected, () => libraryGrid.SelectedItems.Count > 0),
                     LibraryItem("Remove", RemoveLibrarySelected, () => libraryGrid.SelectedItems.Count > 0, "Del"),
                     new Separator(),
                     LibraryItem("Add host\u2026", AddLibraryHost),
                     LibraryItem("Import\u2026", ImportLibrary),
                     LibraryItem("Export\u2026", ExportLibrary),
                 })
            libraryGrid.ContextMenu.Items.Add(item);
        libraryGrid.ContextMenuOpening += (_, _) => UpdateLibraryMenus();
        libraryGrid.MouseDoubleClick += (_, e) => { if (RowAt(e.OriginalSource)) OpenLibrarySelected(); };
        libraryGrid.PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter) OpenLibrarySelected();
            else if (e.Key == Key.Delete) RemoveLibrarySelected();
            else if (e.Key == Key.F2) EditLibraryHost();
            else if (e.Key == Key.C && Keyboard.Modifiers == ModifierKeys.Control) CopyLibraryLink();
            else return;
            e.Handled = true;
        };
        // Drag hosts onto a category to file them there.
        libraryGrid.PreviewMouseLeftButtonDown += (_, e) => hostDrag = RowAt(e.OriginalSource) ? e.GetPosition(null) : null;
        libraryGrid.PreviewMouseMove += (_, e) =>
        {
            if (e.LeftButton != MouseButtonState.Pressed || hostDrag is not { } start || !FarEnough(start, e.GetPosition(null))) return;
            hostDrag = null;
            var ids = LibrarySelected.Select(r => r.Id.ToString()).ToList();
            if (ids.Count > 0) DragDrop.DoDragDrop(libraryGrid, new DataObject(HostsFormat, string.Join(",", ids)), DragDropEffects.Move);
        };

        libraryTree.SelectedItemChanged += (_, e) =>
        {
            if (libraryLoading || e.NewValue is not TreeViewItem node) return;
            libraryCategory = (string)node.Tag;
            ReloadLibraryGrid();
        };
        libraryTree.PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.F2) RenameLibraryCategory();
            else if (e.Key == Key.Delete) DeleteLibraryCategory(null);
            else return;
            e.Handled = true;
        };
        libraryTree.ContextMenu = new ContextMenu();
        foreach (var item in new object[]
                 {
                     LibraryItem("New category\u2026", NewLibraryCategory, () => LibraryCategory.Depth(libraryCategory) < LibraryCategory.MaxDepth),
                     LibraryItem("Rename\u2026", RenameLibraryCategory, () => libraryCategory.Length > 0, "F2"),
                     LibraryItem("Delete category", () => DeleteLibraryCategory(null), () => libraryCategory.Length > 0, "Del"),
                     new Separator(),
                     LibraryItem("Add host\u2026", AddLibraryHost),
                     LibraryItem("Import\u2026", ImportLibrary),
                     LibraryItem("Export\u2026", ExportLibrary),
                 })
            libraryTree.ContextMenu.Items.Add(item);
        libraryTree.ContextMenuOpening += (_, _) => UpdateLibraryMenus();
        libraryTree.PreviewMouseLeftButtonDown += (_, e) => categoryDrag = NodeAt(e.OriginalSource) is { } n && ((string)n.Tag).Length > 0 ? e.GetPosition(null) : null;
        libraryTree.PreviewMouseRightButtonDown += (_, e) => { if (NodeAt(e.OriginalSource) is { } n) n.IsSelected = true; };
        libraryTree.PreviewMouseMove += (_, e) =>
        {
            if (e.LeftButton != MouseButtonState.Pressed || categoryDrag is not { } start || !FarEnough(start, e.GetPosition(null))) return;
            categoryDrag = null;
            if (NodeAt(e.OriginalSource) is { } node && ((string)node.Tag).Length > 0)
                DragDrop.DoDragDrop(libraryTree, new DataObject(CategoryFormat, (string)node.Tag), DragDropEffects.Move);
        };

        librarySearch.TextChanged += (_, _) => ReloadLibraryGrid();
        librarySearch.PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape && librarySearch.Text.Length > 0) librarySearch.Clear();
            else if ((e.Key == Key.Down || e.Key == Key.Enter) && libraryGrid.Items.Count > 0)
            {
                libraryGrid.SelectedIndex = 0;
                libraryGrid.Focus();
                if (e.Key == Key.Enter) OpenLibrarySelected();
            }
            else return;
            e.Handled = true;
        };

        var right = new DockPanel { Margin = new Thickness(10, 0, 0, 0) };
        var top = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
        DockPanel.SetDock(top, Dock.Top);
        top.Children.Add(WithPrompt(librarySearch, "Search this category and below"));
        DockPanel.SetDock(libraryPath, Dock.Top);
        right.Children.Add(top);
        right.Children.Add(libraryPath);
        right.Children.Add(WithEmpty(libraryGrid, libraryEmpty));

        var split = new Grid();
        split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(210), MinWidth = 120 });
        split.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 260 });
        var splitter = new GridSplitter { Width = 6, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Stretch, Background = System.Windows.Media.Brushes.Transparent };
        Grid.SetColumn(splitter, 1);
        Grid.SetColumn(right, 2);
        split.Children.Add(libraryTree);
        split.Children.Add(splitter);
        split.Children.Add(right);
        System.Windows.Automation.AutomationProperties.SetName(libraryTree, "Categories");
        System.Windows.Automation.AutomationProperties.SetName(libraryGrid, "Saved hosts");

        // Dropping on the empty part of the tree files things at the top level.
        libraryTree.DragOver += (_, e) => AcceptDrop(e);
        libraryTree.Drop += (_, e) => DropOnCategory("", e);

        return Page("", split);
    }

    static bool FarEnough(Point start, Point now) =>
        Math.Abs(now.X - start.X) >= SystemParameters.MinimumHorizontalDragDistance || Math.Abs(now.Y - start.Y) >= SystemParameters.MinimumVerticalDragDistance;

    static TreeViewItem? NodeAt(object source)
    {
        var element = source as DependencyObject;
        while (element != null && element is not TreeViewItem)
            element = element is System.Windows.Media.Visual ? System.Windows.Media.VisualTreeHelper.GetParent(element) : LogicalTreeHelper.GetParent(element);
        return element as TreeViewItem;
    }

    static void AcceptDrop(DragEventArgs e)
    {
        e.Effects = e.Data.GetDataPresent(HostsFormat) || e.Data.GetDataPresent(CategoryFormat) ? DragDropEffects.Move : DragDropEffects.None;
        e.Handled = true;
    }

    void DropOnCategory(string category, DragEventArgs e)
    {
        e.Handled = true;
        if (e.Data.GetData(HostsFormat) is string ids)
            Guarded(() => MoveLibraryHosts(ids.Split(',').Select(s => Guid.TryParse(s, out var id) ? id : Guid.Empty).Where(id => id != Guid.Empty), category));
        else if (e.Data.GetData(CategoryFormat) is string from)
            Guarded(() => MoveLibraryCategoryInto(from, category));
    }

    // ---- showing it ----

    internal void ReloadLibrary()
    {
        libraryData = store.LoadLibrary();
        var all = libraryData.AllCategories();
        if (libraryCategory.Length > 0 && !all.Contains(libraryCategory, StringComparer.OrdinalIgnoreCase)) libraryCategory = "";
        if (libraryFirstLoad)
        {
            libraryFirstLoad = false;
            foreach (var c in all) libraryOpen.Add(c);
        }
        libraryLoading = true;
        try
        {
            libraryTree.Items.Clear();
            var nodes = new Dictionary<string, TreeViewItem>(StringComparer.OrdinalIgnoreCase);
            TreeViewItem Make(string path)
            {
                var node = new TreeViewItem
                {
                    Tag = path, AllowDrop = true,
                    Header = (path.Length == 0 ? "All hosts" : LibraryCategory.Leaf(path)) + $"  ({libraryData.In(path).Count})",
                    IsExpanded = path.Length == 0 || libraryOpen.Contains(path),
                };
                node.Expanded += (_, e) => { if (e.OriginalSource == node && path.Length > 0) libraryOpen.Add(path); };
                node.Collapsed += (_, e) => { if (e.OriginalSource == node && path.Length > 0) libraryOpen.Remove(path); };
                node.DragOver += (_, e) => AcceptDrop(e);
                node.Drop += (_, e) => DropOnCategory(path, e);
                nodes[path] = node;
                return node;
            }
            libraryTree.Items.Add(Make(""));
            foreach (var path in all)
                nodes[LibraryCategory.Parent(path)].Items.Add(Make(path));
            nodes[libraryCategory.Length == 0 ? "" : nodes.Keys.First(k => LibraryCategory.Same(k, libraryCategory))].IsSelected = true;
        }
        finally { libraryLoading = false; }
        ReloadLibraryGrid();
    }

    void ReloadLibraryGrid()
    {
        var chosen = LibrarySelected.Select(r => r.Id).ToHashSet();
        var term = librarySearch.Text.Trim();
        var sort = libraryGrid.Items.SortDescriptions.ToList();
        var inCategory = libraryData.In(libraryCategory);
        var shown = inCategory
            .Where(h => term.Length == 0 || $"{h.Name} {h.Address} {h.Category} {h.Notes}".IndexOf(term, StringComparison.OrdinalIgnoreCase) >= 0)
            .OrderBy(h => h.Category, StringComparer.OrdinalIgnoreCase).ThenBy(h => h.Title, StringComparer.OrdinalIgnoreCase)
            .Select(h => new LibraryRow(h)).ToList();
        libraryGrid.ItemsSource = shown;
        foreach (var s in sort) libraryGrid.Items.SortDescriptions.Add(s);
        foreach (var row in libraryGrid.Items.Cast<LibraryRow>().Where(r => chosen.Contains(r.Id))) libraryGrid.SelectedItems.Add(row);
        libraryPath.Text = (libraryCategory.Length == 0 ? "All hosts" : string.Join(" \u203A ", LibraryCategory.Split(libraryCategory)))
                           + $"  \u00B7  {inCategory.Count} host{(inCategory.Count == 1 ? "" : "s")}";
        libraryEmpty.Text = shown.Count > 0 ? ""
            : libraryData.Hosts.Count == 0 ? "No saved hosts yet. Right-click to add one, or to add the ones you have visited."
            : term.Length > 0 ? "No match."
            : "Nothing in this category. Right-click to add a host, or drag hosts here.";
    }

    /// <summary>A context-menu entry that is greyed out unless <paramref name="enabled"/> holds when the menu opens.</summary>
    MenuItem LibraryItem(string header, Action click, Func<bool>? enabled = null, string? gesture = null)
    {
        var item = Item(header, click, gesture);
        if (enabled != null) libraryMenuState.Add((item, enabled));
        return item;
    }

    internal void UpdateLibraryMenus()
    {
        foreach (var (item, enabled) in libraryMenuState) item.IsEnabled = enabled();
    }

    // ---- hosts ----

    void OpenLibrarySelected()
    {
        foreach (var row in LibrarySelected.Take(5).ToList()) Visit(row.Host.Url);
    }

    void CopyLibraryLink()
    {
        var text = string.Join(Environment.NewLine, LibrarySelected.Select(r => r.Host.Url));
        if (text.Length == 0) return;
        Copy(text);
        Say("Copied " + (libraryGrid.SelectedItems.Count == 1 ? text : $"{libraryGrid.SelectedItems.Count} links"));
    }

    /// <summary>Changes the library, shows what happened, and lets the user take it back.</summary>
    void ChangeLibrary(Func<LibraryData, string> change)
    {
        var before = JsonSerializer.Serialize(store.LoadLibrary(), Json.Options);
        var message = "";
        store.UpdateLibrary(l => message = change(l));
        ReloadLibrary();
        Say(message, () => store.UpdateLibrary(l =>
        {
            var old = JsonSerializer.Deserialize<LibraryData>(before, Json.Options)!;
            l.Categories = old.Categories;
            l.Hosts = old.Hosts;
        }));
    }

    internal void AddLibraryHost()
    {
        if (AskHost(null, libraryCategory) is not { } host) return;
        ChangeLibrary(l =>
        {
            l.Hosts.Add(host);
            Library.AddCategory(l, host.Category);
            return $"Saved {host.Title}";
        });
        SelectLibraryHost(host.Id);
    }

    internal void EditLibraryHost()
    {
        if (libraryGrid.SelectedItems.Count != 1) return;
        var current = LibrarySelected.First().Host;
        if (AskHost(current, current.Category) is not { } edited) return;
        ChangeLibrary(l =>
        {
            var host = l.Hosts.First(h => h.Id == current.Id);
            host.Name = edited.Name; host.Host = edited.Host; host.User = edited.User; host.Port = edited.Port;
            host.Category = edited.Category; host.Notes = edited.Notes;
            Library.AddCategory(l, host.Category);
            return $"Saved {host.Title}";
        });
        SelectLibraryHost(current.Id);
    }

    void SelectLibraryHost(Guid id)
    {
        libraryGrid.UnselectAll();
        if (libraryGrid.Items.Cast<LibraryRow>().FirstOrDefault(r => r.Id == id) is { } row)
        {
            libraryGrid.SelectedItem = row;
            libraryGrid.ScrollIntoView(row);
        }
    }

    internal void RemoveLibrarySelected()
    {
        var gone = LibrarySelected.Select(r => r.Id).ToHashSet();
        if (gone.Count == 0) return;
        ChangeLibrary(l =>
        {
            var names = l.Hosts.Where(h => gone.Contains(h.Id)).Select(h => h.Title).ToList();
            l.Hosts.RemoveAll(h => gone.Contains(h.Id));
            return names.Count == 1 ? $"Removed {names[0]}" : $"Removed {names.Count} hosts";
        });
    }

    void MoveLibrarySelected()
    {
        var ids = LibrarySelected.Select(r => r.Id).ToList();
        if (ids.Count == 0) return;
        var first = LibrarySelected.First().Host.Category;
        if (Ask("Move to", "Category (leave empty for the top level)", first, libraryData.AllCategories(),
                text => LibraryCategory.TryNormalize(text, out _, out var problem) ? null : problem) is not { } target) return;
        MoveLibraryHosts(ids, target);
    }

    internal void MoveLibraryHosts(IEnumerable<Guid> ids, string category)
    {
        if (!LibraryCategory.TryNormalize(category, out category, out var problem)) throw new ArgumentException(problem);
        var set = ids.ToHashSet();
        ChangeLibrary(l =>
        {
            var moving = l.Hosts.Where(h => set.Contains(h.Id) && !LibraryCategory.Same(h.Category, category)).ToList();
            foreach (var h in moving) h.Category = category;
            Library.AddCategory(l, category);
            var where = category.Length == 0 ? "the top level" : string.Join(" \u203A ", LibraryCategory.Split(category));
            return moving.Count == 0 ? "Already there" : moving.Count == 1 ? $"Moved {moving[0].Title} to {where}" : $"Moved {moving.Count} hosts to {where}";
        });
    }

    /// <summary>Used by the History tab.</summary>
    internal void AddToLibrary(IEnumerable<HistoryEntry> entries)
    {
        var list = entries.ToList();
        ChangeLibrary(l =>
        {
            var added = Library.AddFromHistory(l, list, libraryCategory);
            return added == 0 ? "Already in the library" : $"Added {added} to the library";
        });
    }

    // ---- categories ----

    void NewLibraryCategory()
    {
        if (LibraryCategory.Depth(libraryCategory) >= LibraryCategory.MaxDepth) return;
        if (Ask("New category", libraryCategory.Length == 0 ? "Name" : "Name, inside " + string.Join(" \u203A ", LibraryCategory.Split(libraryCategory)), "", null, CheckName) is not { } name) return;
        var path = LibraryCategory.Join(LibraryCategory.Split(libraryCategory).Concat(new[] { name }));
        ChangeLibrary(l => Library.AddCategory(l, path) ? $"Added category {name}" : "That category exists already");
        foreach (var step in LibraryCategory.Steps(path)) libraryOpen.Add(step);
        libraryCategory = path;
        ReloadLibrary();
    }

    static string? CheckName(string text)
    {
        text = text.Trim();
        if (text.Length == 0) return "Enter a name.";
        if (text.Contains("/")) return "A name cannot contain /. Use New category inside another one.";
        return LibraryCategory.TryNormalize(text, out _, out var problem) ? null : problem;
    }

    internal void RenameLibraryCategory()
    {
        if (libraryCategory.Length == 0) return;
        var from = libraryCategory;
        if (Ask("Rename category", "New name", LibraryCategory.Leaf(from), null, CheckName) is not { } name) return;
        var to = LibraryCategory.Join(LibraryCategory.Split(LibraryCategory.Parent(from)).Concat(new[] { name.Trim() }));
        if (LibraryCategory.Same(from, to) && from == to) return;
        MoveLibraryCategory(from, to);
    }

    void MoveLibraryCategory(string from, string to)
    {
        ChangeLibrary(l => { Library.MoveCategory(l, from, to); return $"Moved {LibraryCategory.Leaf(from)} to {string.Join(" \u203A ", LibraryCategory.Split(to))}"; });
        libraryCategory = LibraryCategory.IsWithin(libraryCategory, from) ? LibraryCategory.Rebase(libraryCategory, from, to) : libraryCategory;
        foreach (var step in LibraryCategory.Steps(to)) libraryOpen.Add(step);
        ReloadLibrary();
    }

    /// <summary>Drag and drop: a category becomes a child of the one it is dropped on.</summary>
    internal void MoveLibraryCategoryInto(string from, string parent)
    {
        var to = LibraryCategory.Join(LibraryCategory.Split(parent).Concat(new[] { LibraryCategory.Leaf(from) }));
        if (LibraryCategory.Same(from, to)) return;
        MoveLibraryCategory(from, to);
    }

    /// <summary>With removeHosts null, asks what to do with the hosts in it; tests say it up front.</summary>
    internal void DeleteLibraryCategory(bool? removeHosts)
    {
        if (libraryCategory.Length == 0) return;
        var category = libraryCategory;
        var inside = libraryData.In(category).Count;
        var remove = removeHosts == true;
        if (inside > 0 && removeHosts == null)
        {
            var d = new Dialog("Delete category") { Owner = this, WindowStartupLocation = WindowStartupLocation.CenterOwner };
            d.Text($"{LibraryCategory.Leaf(category)} has {inside} host{(inside == 1 ? "" : "s")} in it and below it.");
            var choice = 0;
            d.Button("Keep the hosts", () => { choice = 1; d.Close(); }, isDefault: true);
            d.Button("Remove them too", () => { choice = 2; d.Close(); });
            d.Button("Cancel", cancel: true);
            d.ShowDialog();
            if (choice == 0) return;
            remove = choice == 2;
        }
        libraryCategory = LibraryCategory.Parent(category);
        ChangeLibrary(l =>
        {
            var (moved, removed) = Library.RemoveCategory(l, category, remove);
            return removed > 0 ? $"Deleted {LibraryCategory.Leaf(category)} and {removed} host{(removed == 1 ? "" : "s")}"
                : moved > 0 ? $"Deleted {LibraryCategory.Leaf(category)}; its hosts moved up" : $"Deleted {LibraryCategory.Leaf(category)}";
        });
    }

    // ---- files ----

    internal void ExportLibrary()
    {
        var data = store.LoadLibrary();
        var count = data.In(libraryCategory).Count;
        if (count == 0) { Say("Nothing to export in this category."); return; }
        var leaf = libraryCategory.Length == 0 ? "library" : "library-" + string.Concat(LibraryCategory.Leaf(libraryCategory).Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c));
        var dialog = new SaveFileDialog { FileName = leaf + ".json", Filter = "SSHExplorer library|*.json" };
        if (dialog.ShowDialog(this) != true) return;
        File.WriteAllText(dialog.FileName, Library.Export(data, libraryCategory), new UTF8Encoding(false));
        Say($"Saved {count} host{(count == 1 ? "" : "s")} to {dialog.FileName}");
    }

    void ImportLibrary()
    {
        var dialog = new OpenFileDialog { Filter = "SSHExplorer library|*.json|All files|*.*" };
        if (dialog.ShowDialog(this) != true) return;
        ImportLibraryFile(dialog.FileName);
    }

    internal void ImportLibraryFile(string file, bool? inside = null)
    {
        var text = File.ReadAllText(file);
        // Look before changing anything: this raises the error for a file that is not a library.
        Library.Import(new LibraryData(), text);
        var under = "";
        if (libraryCategory.Length > 0)
        {
            var keep = inside;
            if (keep == null)
            {
                var d = new Dialog("Import") { Owner = this, WindowStartupLocation = WindowStartupLocation.CenterOwner };
                d.Text("Where should the file's categories go?");
                var choice = 0;
                d.Button("Keep them as they are", () => { choice = 1; d.Close(); }, isDefault: true);
                d.Button("Inside " + LibraryCategory.Leaf(libraryCategory), () => { choice = 2; d.Close(); });
                d.Button("Cancel", cancel: true);
                d.ShowDialog();
                if (choice == 0) return;
                keep = choice == 2;
            }
            if (keep == true) under = libraryCategory;
        }
        ChangeLibrary(l =>
        {
            var r = Library.Import(l, text, under);
            var parts = new List<string> { $"Imported {r.Added} host{(r.Added == 1 ? "" : "s")}" };
            if (r.Updated > 0) parts.Add($"{r.Updated} updated");
            if (r.Skipped > 0) parts.Add($"{r.Skipped} skipped");
            return string.Join(", ", parts);
        });
    }

    // ---- dialogs ----

    /// <summary>One line of text, or a choice of existing values that can also be typed over. Null when cancelled.</summary>
    string? Ask(string title, string label, string initial, IReadOnlyList<string>? choices, Func<string, string?> check)
    {
        var d = new Dialog(title) { Owner = this, WindowStartupLocation = WindowStartupLocation.CenterOwner };
        d.Text(label);
        FrameworkElement input;
        Func<string> read;
        if (choices != null)
        {
            var combo = new ComboBox { IsEditable = true, ItemsSource = choices, Text = initial };
            input = combo; read = () => combo.Text;
        }
        else
        {
            var box = new TextBox { Text = initial };
            input = box; read = () => box.Text;
        }
        System.Windows.Automation.AutomationProperties.SetName(input, label);
        d.Add(input);
        var error = d.Text("");
        error.SetResourceReference(TextBlock.ForegroundProperty, "Danger");
        error.Margin = new Thickness(0, 6, 0, 0);
        string? result = null;
        d.Button("OK", () =>
        {
            var text = read().Trim();
            if (check(text) is { } problem) { error.Text = problem; return; }
            result = text;
            d.DialogResult = true;
        }, isDefault: true);
        d.Button("Cancel", cancel: true);
        d.Loaded += (_, _) => { input.Focus(); if (input is TextBox t) t.SelectAll(); };
        return d.ShowDialog() == true ? result : null;
    }

    /// <summary>Replaced by tests, which cannot click through a dialog.</summary>
    internal Func<LibraryHost?, string, LibraryHost?>? HostAsker;

    LibraryHost? AskHost(LibraryHost? existing, string category)
    {
        if (HostAsker != null) return HostAsker(existing, category);
        var d = new Dialog(existing == null ? "Add host" : "Edit host", 460) { Owner = this, WindowStartupLocation = WindowStartupLocation.CenterOwner };
        TextBox Field(string label, string value, double width = double.NaN)
        {
            d.Text(label, dim: true).Margin = new Thickness(0, 0, 0, 2);
            var box = new TextBox { Text = value, Margin = new Thickness(0, 0, 0, 8) };
            if (!double.IsNaN(width)) { box.Width = width; box.HorizontalAlignment = HorizontalAlignment.Left; }
            System.Windows.Automation.AutomationProperties.SetName(box, label);
            d.Add(box);
            return box;
        }
        var name = Field("Name (optional)", existing?.Name ?? "");
        var host = Field("Host", existing?.Host ?? "");
        var user = Field("User (optional)", existing?.User ?? "");
        var port = Field("Port", (existing?.Port ?? 22).ToString(), 90);
        d.Text("Category", dim: true).Margin = new Thickness(0, 0, 0, 2);
        var combo = d.Add(new ComboBox { IsEditable = true, ItemsSource = libraryData.AllCategories(), Text = existing?.Category ?? category, Margin = new Thickness(0, 0, 0, 8) });
        System.Windows.Automation.AutomationProperties.SetName(combo, "Category");
        var notes = Field("Notes (optional)", existing?.Notes ?? "");
        notes.AcceptsReturn = true;
        notes.Height = 60;
        notes.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        notes.TextWrapping = TextWrapping.Wrap;
        // "user@host:port" pasted into the host box is split up.
        host.LostFocus += (_, _) =>
        {
            var typed = host.Text.Trim();
            if (typed.Length == 0 || !(typed.Contains("@") || typed.Contains(":") || typed.Contains("/"))) return;
            if (UiLogic.QuickAddress(typed) is { } url && SshAddress.TryParse(url, out var a, out _) && a != null)
            {
                host.Text = a.Host;
                if (a.User != null) user.Text = a.User;
                if (a.Port != null) port.Text = a.Port.Value.ToString();
            }
        };
        var error = d.Text("");
        error.SetResourceReference(TextBlock.ForegroundProperty, "Danger");
        LibraryHost? result = null;
        d.Button("Save", () =>
        {
            if (!int.TryParse(port.Text.Trim(), out var p)) { error.Text = "Port must be a number."; return; }
            var made = new LibraryHost
            {
                Id = existing?.Id ?? Guid.NewGuid(), Name = name.Text.Trim(), Host = host.Text.Trim(), User = user.Text.Trim(), Port = p,
                Notes = notes.Text.Trim(),
            };
            LibraryCategory.TryNormalize(combo.Text, out var cleaned, out _);
            made.Category = cleaned;
            if (made.Validate() is { } problem) { error.Text = problem; return; }
            result = made;
            d.DialogResult = true;
        }, isDefault: true);
        d.Button("Cancel", cancel: true);
        d.Loaded += (_, _) => (existing == null ? host : name).Focus();
        return d.ShowDialog() == true ? result : null;
    }
}