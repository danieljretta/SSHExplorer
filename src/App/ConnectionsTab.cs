using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using SSHExplorer.Core;

namespace SSHExplorer.App;

sealed partial class SettingsWindow
{
    internal readonly ListBox mounts = new();
    internal readonly ListBox knownHosts = new() { SelectionMode = SelectionMode.Extended };
    internal readonly ListBox secrets = new() { SelectionMode = SelectionMode.Extended };
    internal readonly TextBlock mountsEmpty = Dim("");
    readonly TextBlock keysEmpty = Dim("");
    readonly TextBlock secretsEmpty = Dim("");
    Button folderButton = null!, linkButton = null!, dropButton = null!, unmountButton = null!;

    ActiveMount? SelectedMount => (mounts.SelectedItem as ListBoxItem)?.Tag as ActiveMount;

    /// <summary>One line under a share: its state and what happens next.</summary>
    static string StateOf(ActiveMount m)
    {
        var session = m.Mount.Session;
        if (!session.Connected) return "Not connected. Reconnects when you use it.";
        var rule = m.Target.Rule;
        var parts = new List<string> { "Connected" };
        var files = session.OpenHandles;
        if (files > 0) parts.Add(files == 1 ? "1 item in use" : $"{files} items in use");
        if (rule.Mount == MountMode.Permanent) parts.Add("stays connected");
        else if (Lifetime.Remaining(rule, m.ConnectedUtc, session.LastUsedUtc, files, m.WindowOpen, DateTime.UtcNow) is { } left)
            parts.Add("disconnects in " + (left.TotalMinutes >= 2 ? $"{(int)Math.Ceiling(left.TotalMinutes)} min" : $"{(int)Math.Ceiling(left.TotalSeconds)} s") + " if unused");
        else if (rule.Mount == MountMode.None && m.WindowOpen) parts.Add("window open");
        return string.Join(" \u00B7 ", parts);
    }

    /// <summary>Rebuilds a list, keeping what was selected.</summary>
    static void Fill(ListBox list, IEnumerable<(string Id, string Title, string Detail, object Tag)> rows)
    {
        var chosen = list.SelectedItems.Cast<ListBoxItem>().Select(i => i.Uid).ToList();
        var focused = list.IsKeyboardFocusWithin;
        list.Items.Clear();
        foreach (var row in rows)
        {
            var panel = new StackPanel();
            panel.Children.Add(new TextBlock { Text = row.Title, TextTrimming = TextTrimming.CharacterEllipsis });
            panel.Children.Add(Dim(row.Detail, 12));
            var item = new ListBoxItem { Uid = row.Id, Content = panel, Tag = row.Tag };
            System.Windows.Automation.AutomationProperties.SetName(item, row.Title + ", " + row.Detail);
            list.Items.Add(item);
            if (!chosen.Contains(row.Id)) continue;
            if (list.SelectionMode == SelectionMode.Single) list.SelectedItem = item;
            else list.SelectedItems.Add(item);
            if (focused) item.Focus();
        }
    }

    internal void ReloadMounts()
    {
        // Rebuilding under an open menu would pull its target away.
        if (mounts.ContextMenu is { IsOpen: true } || knownHosts.ContextMenu is { IsOpen: true } || secrets.ContextMenu is { IsOpen: true }) return;
        Fill(mounts, manager.Mounts.Select(m => (m.Name,
            (m.Mount.Session.Connected ? "\u25CF  " : "\u25CB  ") + m.Mount.Root, StateOf(m), (object)m)));
        Fill(knownHosts, store.KnownHosts.OwnEntries().Select(k =>
            (k.Host + " " + k.Fingerprint, k.Host, $"{k.Type}  {k.Fingerprint}", (object)k)));
        Fill(secrets, store.SecretSubjects().Select(s => (s.Kind + " " + s.Subject, s.Subject,
            s.Kind == Store.SecretKind.Password ? "password" : "key passphrase", (object)s)));
        mountsEmpty.Text = mounts.Items.Count == 0 ? "Nothing open." : "";
        keysEmpty.Text = knownHosts.Items.Count == 0 ? "None yet." : "";
        secretsEmpty.Text = secrets.Items.Count == 0 ? "None saved." : "";
        UpdateMountButtons();
    }

    void UpdateMountButtons()
    {
        var m = SelectedMount;
        folderButton.IsEnabled = linkButton.IsEnabled = unmountButton.IsEnabled = m != null;
        dropButton.IsEnabled = m?.Mount.Session.Connected == true;
    }

    static string LinkOf(ActiveMount m) => m.Url;

    void OpenMount() { if (SelectedMount is { } m) Visit(LinkOf(m)); }

    void CopyMount()
    {
        if (SelectedMount is not { } m) return;
        Copy(LinkOf(m));
        Say("Copied " + LinkOf(m));
    }

    void DropMount()
    {
        if (SelectedMount is not { } m) return;
        Task.Run(m.Mount.Session.Disconnect).ContinueWith(_ => Dispatcher.BeginInvoke((Action)ReloadMounts));
        Say("Disconnected. It reconnects when you use it.");
    }

    void Unmount()
    {
        if (SelectedMount is not { } m) return;
        var inUse = m.Mount.Session.OpenHandles;
        if (inUse > 0 && !Dialog.Confirm("Remove", $"Something is using {m.Mount.Root}. Unsaved changes there may be lost.", "Remove anyway", this)) return;
        Task.Run(() => manager.Remove(m)).ContinueWith(_ => Dispatcher.BeginInvoke((Action)ReloadMounts));
        Say("Removed " + m.Mount.Root);
    }

    void CopyFingerprint()
    {
        var picked = knownHosts.SelectedItems.Cast<ListBoxItem>().Select(i => ((ValueTuple<string, string, string>)i.Tag).Item3).ToList();
        if (picked.Count == 0) return;
        Copy(string.Join(Environment.NewLine, picked));
        Say("Fingerprint copied");
    }

    void ForgetKeys()
    {
        var tokens = knownHosts.SelectedItems.Cast<ListBoxItem>().Select(i => ((ValueTuple<string, string, string>)i.Tag).Item1).Distinct().ToList();
        if (tokens.Count == 0 || !Dialog.Confirm("Forget key", $"Forget the key of {string.Join(", ", tokens)}?\nOnly do this if the server really changed.", "Forget", this)) return;
        foreach (var token in tokens)
        {
            var bracket = token.StartsWith("[") ? token.IndexOf("]:", StringComparison.Ordinal) : -1;
            if (bracket > 0) store.KnownHosts.Forget(token.Substring(1, bracket - 1), int.Parse(token.Substring(bracket + 2)));
            else store.KnownHosts.Forget(token, 22);
        }
        knownHosts.UnselectAll();
        ReloadMounts();
        Say("Forgotten. The next connection asks again.");
    }

    internal void ForgetSecrets()
    {
        var picked = secrets.SelectedItems.Cast<ListBoxItem>().Select(i => (ValueTuple<Store.SecretKind, string>)i.Tag).ToList();
        if (picked.Count == 0) return;
        foreach (var (kind, subject) in picked) store.DeleteSecret(kind, subject);
        secrets.UnselectAll();
        ReloadMounts();
        Say(picked.Count == 1 ? $"Forgot the saved secret for {picked[0].Item2}" : $"Forgot {picked.Count} saved secrets");
    }

    static ContextMenu Menu(params MenuItem[] items)
    {
        var menu = new ContextMenu();
        foreach (var item in items) menu.Items.Add(item);
        return menu;
    }

    static void OnDelete(ListBox list, Action action) => list.PreviewKeyDown += (_, e) =>
    {
        if (e.Key != Key.Delete) return;
        action();
        e.Handled = true;
    };

    UIElement ConnectionsPage()
    {
        // Long names and fingerprints wrap; they never scroll sideways.
        foreach (var list in new[] { mounts, knownHosts, secrets }) ScrollViewer.SetHorizontalScrollBarVisibility(list, ScrollBarVisibility.Disabled);
        mounts.ContextMenu = Menu(Item("Open folder", OpenMount, "Enter"), Item("Copy link", CopyMount),
            Item("Disconnect now", DropMount), Item("Remove", Unmount, "Del"));
        knownHosts.ContextMenu = Menu(Item("Copy fingerprint", CopyFingerprint), Item("Forget", ForgetKeys, "Del"));
        secrets.ContextMenu = Menu(Item("Forget", ForgetSecrets, "Del"));
        mounts.SelectionChanged += (_, _) => UpdateMountButtons();
        mounts.MouseDoubleClick += (_, e) => { if (ItemAt(e.OriginalSource) != null) OpenMount(); };
        mounts.PreviewKeyDown += (_, e) => { if (e.Key == Key.Enter) { OpenMount(); e.Handled = true; } };
        OnDelete(mounts, () => Guarded(Unmount));
        OnDelete(knownHosts, () => Guarded(ForgetKeys));
        OnDelete(secrets, () => Guarded(ForgetSecrets));

        var body = new Grid();
        foreach (var height in new[] { new GridLength(3, GridUnitType.Star), GridLength.Auto, GridLength.Auto, new GridLength(2, GridUnitType.Star) })
            body.RowDefinitions.Add(new RowDefinition { Height = height });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(3, GridUnitType.Star) });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });

        void Put(UIElement element, int row, int column, int span = 1)
        {
            Grid.SetRow(element, row);
            Grid.SetColumn(element, column);
            Grid.SetColumnSpan(element, span);
            body.Children.Add(element);
        }

        Put(WithEmpty(mounts, mountsEmpty), 0, 0, 2);
        folderButton = Action("Open folder", OpenMount);
        linkButton = Action("Copy link", CopyMount);
        dropButton = Action("Disconnect", DropMount, "Close the connection; the folder stays and reconnects when used");
        unmountButton = Action("Remove", Unmount, "Take the folder away until the link is opened again");
        var bar = new WrapPanel { Margin = new Thickness(0, 8, 0, 4) };
        foreach (var b in new[] { folderButton, linkButton, dropButton, unmountButton }) bar.Children.Add(b);
        Put(bar, 1, 0, 2);
        Put(new TextBlock { Text = "Trusted server keys", Margin = new Thickness(0, 6, 0, 6) }, 2, 0);
        Put(new TextBlock { Text = "Saved passwords", Margin = new Thickness(10, 6, 0, 6) }, 2, 1);
        Put(WithEmpty(knownHosts, keysEmpty), 3, 0);
        var saved = WithEmpty(secrets, secretsEmpty);
        saved.Margin = new Thickness(10, 0, 0, 0);
        Put(saved, 3, 1);
        return Page("", body);
    }
}
