using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using SSHExplorer.Core;

namespace SSHExplorer.App;

sealed partial class SettingsWindow
{
    internal readonly ListBox rules = new() { AllowDrop = true };
    internal readonly TextBox probe = new();
    internal readonly TextBlock probeResult = Dim("");
    internal readonly TextBlock rulesEmpty = Dim("");
    Button editButton = null!, duplicateButton = null!, deleteButton = null!, upButton = null!, downButton = null!;

    Rule? SelectedRule => (rules.SelectedItem as ListBoxItem)?.Tag as Rule;

    static string Describe(Rule r)
    {
        var parts = new List<string>();
        if (r.User != null) parts.Add("user " + r.User);
        if (r.KeyFile != null) parts.Add("key " + Path.GetFileName(r.KeyFile));
        if (r.UsePassword) parts.Add("password");
        if (r.HostKeyPolicy == HostKeyPolicy.AcceptAll) parts.Add("accepts any server key");
        else if (r.HostKeyPolicy == HostKeyPolicy.TrustOnFirstUse) parts.Add("trusts first key");
        if (r.Mount != MountMode.None)
            parts.Add(r.Mount == MountMode.Permanent ? "always connected" : $"kept {r.TimedMinutes} min");
        if (r.ReadOnly) parts.Add("read-only");
        if (r.DriveLetter is { Length: > 0 }) parts.Add($"drive {r.DriveLetter}:");
        if (r.StartFolder is { Length: > 0 }) parts.Add("starts in " + r.StartFolder);
        return parts.Count == 0 ? "default sign-in" : string.Join(", ", parts);
    }

    static string Named(Rule r) => r.Pattern + (r.Port is { } p ? ":" + p : "");

    ListBoxItem RuleItem(Rule r, AppConfig config, List<HistoryEntry> hosts)
    {
        var panel = new DockPanel();
        var enabled = new CheckBox { IsChecked = r.Enabled, Margin = new Thickness(0, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center, ToolTip = "Use this rule" };
        enabled.Click += (_, _) => Guarded(() => Change(c => c.Rules.First(x => x.Id == r.Id).Enabled = enabled.IsChecked == true));
        DockPanel.SetDock(enabled, Dock.Left);
        panel.Children.Add(enabled);

        var used = UiLogic.UsedFor(config, r, hosts);
        if (used.Count > 0)
        {
            var count = Dim(used.Count == 1 ? "1 host" : $"{used.Count} hosts", 12);
            count.VerticalAlignment = VerticalAlignment.Center;
            count.ToolTip = "In your history:\n" + string.Join("\n", used.Take(15));
            DockPanel.SetDock(count, Dock.Right);
            panel.Children.Add(count);
        }

        var text = new StackPanel { Opacity = r.Enabled ? 1 : 0.55 };
        text.Children.Add(new TextBlock { Text = Named(r), FontWeight = FontWeights.SemiBold });
        var detail = Dim(Describe(r), 12);
        if (r.HostKeyPolicy == HostKeyPolicy.AcceptAll) detail.SetResourceReference(TextBlock.ForegroundProperty, "Danger");
        text.Children.Add(detail);
        if (r.Enabled && UiLogic.ShadowedBy(config.Rules, r) is { } earlier)
        {
            var never = new TextBlock { Text = $"Never used: the rule for {Named(earlier)} comes first. Move this one above it.", FontSize = 12, TextWrapping = TextWrapping.Wrap };
            never.SetResourceReference(TextBlock.ForegroundProperty, "Warn");
            text.Children.Add(never);
        }
        panel.Children.Add(text);
        // The border is where a dragged rule will land.
        var marker = new Border { Child = panel, BorderThickness = new Thickness(0, 2, 0, 2), BorderBrush = Brushes.Transparent };
        var item = new ListBoxItem { Content = marker, Tag = r, HorizontalContentAlignment = HorizontalAlignment.Stretch };
        System.Windows.Automation.AutomationProperties.SetName(item, Named(r));
        return item;
    }

    internal void ReloadRules()
    {
        var selected = SelectedRule?.Id ?? Guid.Empty;
        var config = store.LoadConfig();
        var hosts = store.LoadHistory();
        rules.Items.Clear();
        foreach (var rule in config.Rules)
        {
            var item = RuleItem(rule, config, hosts);
            rules.Items.Add(item);
            if (rule.Id == selected) rules.SelectedItem = item;
        }
        rulesEmpty.Text = config.Rules.Count > 0 ? "" : "No rules.\nSSHExplorer uses ~/.ssh/config, your agent and default keys, then asks.";
        Probe();
        UpdateRuleButtons();
    }

    void UpdateRuleButtons()
    {
        var at = rules.SelectedIndex;
        editButton.IsEnabled = duplicateButton.IsEnabled = deleteButton.IsEnabled = at >= 0;
        upButton.IsEnabled = at > 0;
        downButton.IsEnabled = at >= 0 && at < rules.Items.Count - 1;
    }

    /// <summary>Answers "which rule would this host get?" and points at it.</summary>
    void Probe()
    {
        var typed = probe.Text.Trim();
        if (typed.Length == 0) { probeResult.Text = ""; return; }
        if (UiLogic.QuickAddress(typed) is not { } url || !SshAddress.TryParse(url, out var address, out _))
        {
            probeResult.Text = "Not a host name.";
            return;
        }
        var port = address!.Port ?? 22;
        var match = store.LoadConfig().Match(address.Host, port);
        probeResult.Text = match == null ? "No rule: defaults apply." : "Uses the rule for " + Named(match);
        rules.SelectedItem = match == null ? null : rules.Items.Cast<ListBoxItem>().FirstOrDefault(i => ((Rule)i.Tag).Id == match.Id);
        if (rules.SelectedItem != null) rules.ScrollIntoView(rules.SelectedItem);
    }

    void Change(Action<AppConfig> change)
    {
        store.UpdateConfig(change);
        manager.ApplyRules();
        ReloadRules();
    }

    internal void EditRule(Rule? existing, Rule? template = null)
    {
        var edited = RuleDialog.Edit(this, existing ?? template ?? new Rule { UsePassword = true }, store);
        if (edited != null) SaveRule(edited);
    }

    internal void SaveRule(Rule edited)
    {
        Change(c =>
        {
            var i = c.Rules.FindIndex(x => x.Id == edited.Id);
            if (i >= 0) c.Rules[i] = edited;
            else c.Add(edited);
        });
        ReloadHistory();
        Say("Saved the rule for " + Named(edited));
    }

    internal void MoveRule(int by)
    {
        if (SelectedRule is not { } rule) return;
        Change(c =>
        {
            var i = c.Rules.FindIndex(x => x.Id == rule.Id);
            if (i >= 0) c.Move(i, i + by);
        });
        (rules.SelectedItem as ListBoxItem)?.Focus();
    }

    internal void DuplicateRule()
    {
        if (SelectedRule is not { } rule) return;
        var copy = rule.Clone();
        copy.Id = Guid.NewGuid();
        var edited = Env.NoUi ? copy : RuleDialog.Edit(this, copy, store);
        if (edited == null) return;
        Change(c => c.Rules.Insert(Math.Max(0, c.Rules.FindIndex(x => x.Id == rule.Id)), edited));
    }

    internal void RemoveRule()
    {
        if (SelectedRule is not { } rule) return;
        var at = rules.SelectedIndex;
        Change(c => c.Rules.RemoveAll(x => x.Id == rule.Id));
        Say("Removed the rule for " + Named(rule), () => store.UpdateConfig(c => c.Rules.Insert(Math.Min(at, c.Rules.Count), rule)));
    }

    void ImportSshConfig()
    {
        var ssh = SshConfig.Load(Path.Combine(store.UserSshFolder, "config"));
        var existing = store.LoadConfig().Rules.Select(r => r.Pattern).ToList();
        var found = ssh.Aliases.Where(a => !existing.Contains(a, StringComparer.OrdinalIgnoreCase)).ToList();
        if (found.Count == 0) { Say("No new hosts in your SSH config."); return; }
        if (!Dialog.Confirm("Import", $"Add rules for: {string.Join(", ", found)}?", "Add", this)) return;
        var added = new List<Guid>();
        Change(c =>
        {
            foreach (var alias in found)
            {
                var h = ssh.Lookup(alias);
                var rule = new Rule
                {
                    Pattern = alias.ToLowerInvariant(), User = h.User, UsePassword = h.IdentityFiles.Count == 0,
                    KeyFile = h.IdentityFiles.FirstOrDefault(File.Exists),
                };
                added.Add(rule.Id);
                c.Add(rule);
            }
        });
        Say($"Added {found.Count} rules", () => store.UpdateConfig(c => c.Rules.RemoveAll(r => added.Contains(r.Id))));
    }

    UIElement RulesPage()
    {
        Point start = default;
        Rule? dragged = null;
        Border? marked = null;
        void Unmark() { if (marked != null) marked.BorderBrush = Brushes.Transparent; marked = null; }

        rules.PreviewMouseLeftButtonDown += (_, e) => { start = e.GetPosition(rules); dragged = ItemAt(e.OriginalSource)?.Tag as Rule; };
        rules.PreviewMouseMove += (_, e) =>
        {
            if (dragged == null || e.LeftButton != MouseButtonState.Pressed) return;
            if (Math.Abs(e.GetPosition(rules).Y - start.Y) < SystemParameters.MinimumVerticalDragDistance) return;
            var data = dragged;
            dragged = null;
            DragDrop.DoDragDrop(rules, data, DragDropEffects.Move);
            Unmark();
        };
        rules.DragOver += (_, e) =>
        {
            if (e.Data.GetData(typeof(Rule)) is not Rule moving) return;
            Unmark();
            if (ItemAt(e.OriginalSource) is not { } item || item.Content is not Border border) return;
            var from = rules.Items.Cast<ListBoxItem>().ToList().FindIndex(i => ((Rule)i.Tag).Id == moving.Id);
            var to = rules.Items.IndexOf(item);
            if (from == to) return;
            // Moving down it lands below the one under the pointer, moving up above it.
            border.BorderThickness = new Thickness(0, to < from ? 2 : 0, 0, to > from ? 2 : 0);
            border.SetResourceReference(Border.BorderBrushProperty, "Accent");
            marked = border;
        };
        rules.DragLeave += (_, _) => Unmark();
        rules.Drop += (_, e) =>
        {
            if (e.Data.GetData(typeof(Rule)) is not Rule moving) return;
            e.Handled = true;
            var target = ItemAt(e.OriginalSource)?.Tag as Rule;
            Change(c =>
            {
                var from = c.Rules.FindIndex(x => x.Id == moving.Id);
                var to = target == null ? c.Rules.Count - 1 : c.Rules.FindIndex(x => x.Id == target.Id);
                if (from >= 0 && to >= 0) c.Move(from, to);
            });
        };
        rules.MouseDoubleClick += (_, e) => { if (ItemAt(e.OriginalSource)?.Tag is Rule r) Guarded(() => EditRule(r)); };
        rules.SelectionChanged += (_, _) => UpdateRuleButtons();
        rules.PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter && SelectedRule is { } r) Guarded(() => EditRule(r));
            else if (e.Key == Key.Delete) Guarded(RemoveRule);
            else if (e.Key == Key.Up && Keyboard.Modifiers == ModifierKeys.Control) Guarded(() => MoveRule(-1));
            else if (e.Key == Key.Down && Keyboard.Modifiers == ModifierKeys.Control) Guarded(() => MoveRule(1));
            else return;
            e.Handled = true;
        };

        rules.ContextMenu = new ContextMenu();
        foreach (var entry in new object[]
                 {
                     Item("Edit…", () => { if (SelectedRule is { } r) EditRule(r); }, "Enter"),
                     Item("Duplicate…", DuplicateRule),
                     Item("Move up", () => MoveRule(-1), "Ctrl+Up"),
                     Item("Move down", () => MoveRule(1), "Ctrl+Down"),
                     new Separator(),
                     Item("Remove", RemoveRule, "Del"),
                 })
            rules.ContextMenu.Items.Add(entry);

        probe.TextChanged += (_, _) => Probe();
        probe.PreviewKeyDown += (_, e) => { if (e.Key == Key.Escape && probe.Text.Length > 0) { probe.Clear(); e.Handled = true; } };
        var top = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
        var box = WithPrompt(probe, "Which rule applies? Type a host");
        box.Width = 260;
        DockPanel.SetDock(box, Dock.Left);
        top.Children.Add(box);
        // The explanation sits at the right end of the same line.
        var hint = Dim("The first matching rule is used. Drag to reorder.", 12);
        hint.Margin = new Thickness(10, 0, 0, 0);
        hint.VerticalAlignment = VerticalAlignment.Center;
        hint.TextAlignment = TextAlignment.Right;
        hint.MaxWidth = 300;
        DockPanel.SetDock(hint, Dock.Right);
        top.Children.Add(hint);
        probeResult.Margin = new Thickness(10, 0, 0, 0);
        probeResult.VerticalAlignment = VerticalAlignment.Center;
        probeResult.TextTrimming = TextTrimming.CharacterEllipsis;
        top.Children.Add(probeResult);
        var body = new DockPanel();
        DockPanel.SetDock(top, Dock.Top);
        body.Children.Add(top);
        body.Children.Add(WithEmpty(rules, rulesEmpty));

        editButton = Action("Edit…", () => { if (SelectedRule is { } r) EditRule(r); });
        duplicateButton = Action("Duplicate…", DuplicateRule);
        deleteButton = Action("Remove", RemoveRule);
        upButton = Action("\u25B2", () => MoveRule(-1), "Move up (Ctrl+Up)");
        downButton = Action("\u25BC", () => MoveRule(1), "Move down (Ctrl+Down)");
        upButton.MinWidth = downButton.MinWidth = 36;
        System.Windows.Automation.AutomationProperties.SetName(upButton, "Move up");
        System.Windows.Automation.AutomationProperties.SetName(downButton, "Move down");
        return Page("", body,
            Action("Add…", () => EditRule(null)), editButton, duplicateButton, deleteButton, upButton, downButton,
            Action("Import SSH config…", ImportSshConfig, "Make rules from the hosts in ~/.ssh/config"));
    }

    static ListBoxItem? ItemAt(object source)
    {
        var element = source as DependencyObject;
        while (element != null && element is not ListBoxItem)
            element = element is Visual ? VisualTreeHelper.GetParent(element) : LogicalTreeHelper.GetParent(element);
        return element as ListBoxItem;
    }
}
