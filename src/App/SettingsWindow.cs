using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;
using SSHExplorer.Core;

namespace SSHExplorer.App;

/// <summary>The window's frame and what the tabs share. Each tab is in its own file.</summary>
sealed partial class SettingsWindow : Window
{
    readonly Store store;
    readonly MountManager manager;
    readonly Action<string> open;
    public TabControl Tabs { get; } = new();

    readonly TextBlock status = new() { VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };
    readonly Button undo = new() { Content = "Undo", Margin = new Thickness(10, 0, 0, 0) };
    readonly DockPanel statusBar = new() { Margin = new Thickness(14, 0, 14, 10), Visibility = Visibility.Collapsed };
    readonly DispatcherTimer statusTimer = new() { Interval = TimeSpan.FromSeconds(9) };
    readonly DispatcherTimer refresh = new() { Interval = TimeSpan.FromSeconds(2) };
    Action? undoAction;

    /// <summary>Replaced by tests, so they leave the clipboard alone.</summary>
    internal Action<string> Copy = text =>
    {
        // Another program can be holding the clipboard.
        try { Clipboard.SetDataObject(text, true); }
        catch (ExternalException) { }
    };

    internal string Status => status.Text;

    public SettingsWindow(Store store, MountManager manager, Action<string> open)
    {
        this.store = store;
        this.manager = manager;
        this.open = open;
        Title = "SSHExplorer";
        Width = 820;
        // MinHeight is worked out from the pages themselves (FitHeight), once they exist.
        Height = Math.Min(940, SystemParameters.WorkArea.Height);
        MinWidth = 660;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        ThemeManager.Attach(this);

        AddTab("Library", LibraryPage());
        AddTab("History", HistoryPage());
        AddTab("Rules", RulesPage());
        AddTab("Connections", ConnectionsPage());
        AddTab("Settings", GeneralPage());
        AddTab("Server", ServerPage());
        AddTab("About", AboutPage());

        DockPanel.SetDock(undo, Dock.Right);
        statusBar.Children.Add(undo);
        statusBar.Children.Add(status);
        undo.Click += (_, _) => Undo();
        statusTimer.Tick += (_, _) => Say("");
        var root = new DockPanel();
        DockPanel.SetDock(statusBar, Dock.Bottom);
        root.Children.Add(statusBar);
        root.Children.Add(Tabs);
        Content = root;

        AllowDrop = true;
        DragOver += (_, e) => { if (DroppedBackup(e) != null) { e.Effects = DragDropEffects.Copy; e.Handled = true; } };
        Drop += (_, e) => { if (DroppedBackup(e) is { } file) Guarded(() => ImportFile(file)); };
        PreviewKeyDown += Shortcuts;

        // Connections change on their own: countdowns, open files, drops.
        refresh.Tick += (_, _) => { if (IsVisible && Tabs.SelectedIndex == 3) ReloadMounts(); };
        refresh.Start();
        Activated += (_, _) => ReloadAll();
        Tabs.SelectionChanged += (_, e) => { if (e.OriginalSource == Tabs) { ReloadAll(); QueueFit(); } };
        FitHeight();
        Loaded += (_, _) => FitHeight();
        LayoutUpdated += (_, _) => QueueFit();
        RestorePlace();
        Closing += (_, _) => SavePlace();
        Closed += (_, _) => { refresh.Stop(); statusTimer.Stop(); placeTimer.Stop(); };
        ReloadAll();
    }

    void AddTab(string header, UIElement page) => Tabs.Items.Add(new TabItem { Header = header, Content = page });

    void ReloadAll()
    {
        ReloadLibrary();
        ReloadHistory();
        ReloadRules();
        ReloadMounts();
        ReloadBackupSummary();
        ReloadServer();
    }

    void Shortcuts(object sender, KeyEventArgs e)
    {
        if (Keyboard.Modifiers != ModifierKeys.Control) return;
        if (e.Key >= Key.D1 && e.Key < Key.D1 + Tabs.Items.Count) Tabs.SelectedIndex = e.Key - Key.D1;
        else if (e.Key == Key.F && Tabs.SelectedIndex == 0) { librarySearch.Focus(); librarySearch.SelectAll(); }
        else if (e.Key == Key.F) { Tabs.SelectedIndex = 1; search.Focus(); search.SelectAll(); }
        else if (e.Key == Key.Z && undoAction != null) Undo();
        else if (e.Key == Key.W) Close();
        else return;
        e.Handled = true;
    }

    // ---- shared pieces ----

    /// <summary>A line at the bottom saying what just happened, optionally with a way back.</summary>
    void Say(string message, Action? back = null)
    {
        statusTimer.Stop();
        status.Text = message;
        undoAction = back;
        undo.Visibility = back == null ? Visibility.Collapsed : Visibility.Visible;
        statusBar.Visibility = message.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        if (message.Length > 0) statusTimer.Start();
    }

    internal void Undo()
    {
        if (undoAction is not { } back) return;
        Say("");
        Guarded(back);
        manager.ApplyRules();
        ReloadAll();
    }

    void Guarded(Action action)
    {
        try { action(); }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or FormatException
                                      or ArgumentException or System.ComponentModel.Win32Exception)
        {
            Dialog.Message("SSHExplorer", e.Message, this);
        }
    }

    static DockPanel Page(string hint, UIElement body, params UIElement[] bar)
    {
        var page = new DockPanel { Margin = new Thickness(14) };
        if (hint.Length > 0)
        {
            var note = new TextBlock { Text = hint, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) };
            note.SetResourceReference(TextBlock.ForegroundProperty, "Dim");
            DockPanel.SetDock(note, Dock.Top);
            page.Children.Add(note);
        }
        if (bar.Length > 0)
        {
            var panel = new WrapPanel { Margin = new Thickness(0, 10, 0, 0) };
            foreach (var b in bar) panel.Children.Add(b);
            DockPanel.SetDock(panel, Dock.Bottom);
            page.Children.Add(panel);
        }
        page.Children.Add(body);
        return page;
    }

    Button Action(string text, Action click, string? tip = null)
    {
        var b = new Button { Content = text, ToolTip = tip };
        b.Click += (_, _) => Guarded(click);
        return b;
    }

    MenuItem Item(string header, Action click, string? gesture = null)
    {
        var item = new MenuItem { Header = header, InputGestureText = gesture ?? "" };
        item.Click += (_, _) => Guarded(click);
        return item;
    }

    static TextBlock Dim(string text, double size = 13)
    {
        var block = new TextBlock { Text = text, FontSize = size, TextWrapping = TextWrapping.Wrap };
        block.SetResourceReference(TextBlock.ForegroundProperty, "Dim");
        return block;
    }

    /// <summary>A list with a line in its middle for when there is nothing in it.</summary>
    static Grid WithEmpty(Control list, TextBlock empty)
    {
        empty.HorizontalAlignment = HorizontalAlignment.Center;
        empty.VerticalAlignment = VerticalAlignment.Center;
        empty.TextAlignment = TextAlignment.Center;
        empty.Margin = new Thickness(20);
        empty.IsHitTestVisible = false;
        var grid = new Grid();
        grid.Children.Add(list);
        grid.Children.Add(empty);
        return grid;
    }

    /// <summary>A text box with grey prompt text while it is empty.</summary>
    static Grid WithPrompt(TextBox box, string prompt)
    {
        var label = Dim(prompt);
        label.TextWrapping = TextWrapping.NoWrap;
        label.Margin = new Thickness(8, 0, 0, 0);
        label.VerticalAlignment = VerticalAlignment.Center;
        label.IsHitTestVisible = false;
        box.TextChanged += (_, _) => label.Visibility = box.Text.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        System.Windows.Automation.AutomationProperties.SetName(box, prompt);
        var grid = new Grid();
        grid.Children.Add(box);
        grid.Children.Add(label);
        return grid;
    }

    static void Launch(string target, string? arguments = null)
    {
        var start = new ProcessStartInfo(target) { UseShellExecute = true };
        if (arguments != null) start.Arguments = arguments;
        Process.Start(start)?.Dispose();
    }

    // ---- where the window was ----

    string PlaceFile => Path.Combine(store.Folder, "window.json");

    /// <summary>Names the arrangement of monitors. Replaced by tests.</summary>
    internal static Func<string> ScreenKey = WindowMemory.CurrentKey;
    /// <summary>The box around all monitors, in the units the window's position uses. Replaced by tests.</summary>
    internal static Func<(double Left, double Top, double Width, double Height)> Desktop = () =>
        (SystemParameters.VirtualScreenLeft, SystemParameters.VirtualScreenTop, SystemParameters.VirtualScreenWidth, SystemParameters.VirtualScreenHeight);

    readonly DispatcherTimer placeTimer = new() { Interval = TimeSpan.FromMilliseconds(800) };
    bool placing;

    WindowPlaces LoadPlaces()
    {
        try
        {
            if (File.Exists(PlaceFile) && JsonSerializer.Deserialize<WindowPlaces>(File.ReadAllText(PlaceFile)) is { } places)
            {
                places.Setups ??= new List<WindowSetup>();
                return places;
            }
        }
        catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException) { }
        return new WindowPlaces();
    }

    void RestorePlace()
    {
        var places = LoadPlaces();
        if (places.Tab >= 0 && places.Tab < Tabs.Items.Count) Tabs.SelectedIndex = places.Tab;
        ApplyPlace(places, startup: true);

        // Positions are noted a moment after the window stops moving, under the monitors it is moving on.
        placeTimer.Tick += (_, _) => { placeTimer.Stop(); SavePlace(); };
        LocationChanged += (_, _) => NotePlace();
        SizeChanged += (_, _) => NotePlace();
        StateChanged += (_, _) => NotePlace();
        // Plugging or unplugging a monitor: Windows moves the window; put it where it was on that arrangement.
        void Changed(object? s, EventArgs e) => Dispatcher.BeginInvoke((Action)(() =>
        {
            placeTimer.Stop();
            ApplyPlace(LoadPlaces(), startup: false);
        }));
        Microsoft.Win32.SystemEvents.DisplaySettingsChanged += Changed;
        Closed += (_, _) => Microsoft.Win32.SystemEvents.DisplaySettingsChanged -= Changed;
    }

    void NotePlace()
    {
        if (placing || !IsLoaded) return;
        placeTimer.Stop();
        placeTimer.Start();
    }

    /// <summary>Puts the window where it was last time on these monitors. With none remembered it keeps the size and stays where it is.</summary>
    internal void ApplyPlace(WindowPlaces places, bool startup)
    {
        placing = true;
        try
        {
            var key = ScreenKey();
            var setup = WindowMemory.Find(places, key);
            var desktop = Desktop();
            var basis = setup ?? places.Setups.FirstOrDefault();
            var (w, h) = basis != null ? (basis.Width, basis.Height) : (places.Width, places.Height);
            if (w > 0 && h > 0)
            {
                Width = Math.Max(MinWidth, Math.Min(w, desktop.Width));
                Height = Math.Max(MinHeight, Math.Min(h, desktop.Height));
            }
            if (setup != null && WindowMemory.Reachable(setup, desktop.Left, desktop.Top, desktop.Width, desktop.Height))
            {
                WindowStartupLocation = WindowStartupLocation.Manual;
                Left = setup.Left;
                Top = setup.Top;
                if (setup.Maximized) WindowState = WindowState.Maximized;
            }
        }
        finally { placing = false; }
    }

    void SavePlace()
    {
        try
        {
            var places = LoadPlaces();
            places.Tab = Tabs.SelectedIndex;
            places.Width = places.Height = 0;
            var normal = WindowState == WindowState.Normal;
            var bounds = normal ? new Rect(Left, Top, ActualWidth, ActualHeight) : RestoreBounds;
            if (bounds.Width > 0 && bounds.Height > 0 && !double.IsNaN(bounds.Left) && !double.IsNaN(bounds.Top))
                WindowMemory.Remember(places, new WindowSetup
                {
                    Key = ScreenKey(), Left = bounds.Left, Top = bounds.Top, Width = bounds.Width, Height = bounds.Height,
                    Maximized = WindowState == WindowState.Maximized,
                });
            File.WriteAllText(PlaceFile, JsonSerializer.Serialize(places));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }
}