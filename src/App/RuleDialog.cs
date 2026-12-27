using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using Microsoft.Win32;
using SSHExplorer.Core;

namespace SSHExplorer.App;

static class Form
{
    /// <summary>A label beside a control, with an optional explanation under it.</summary>
    public static Grid Row(string label, FrameworkElement control, string? hint = null)
    {
        var grid = new Grid { Margin = new Thickness(0, 0, 0, 8) };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(130) });
        grid.ColumnDefinitions.Add(new ColumnDefinition());
        grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var text = new Label { Content = label, Target = control, VerticalAlignment = VerticalAlignment.Center };
        System.Windows.Automation.AutomationProperties.SetName(control, label.Replace("_", ""));
        grid.Children.Add(text);
        if (hint != null)
        {
            // The explanation is a popup on the label and on the control itself (a control with its own popup keeps it).
            foreach (FrameworkElement e in new FrameworkElement[] { text, control })
            {
                if (e.ToolTip != null) continue;
                e.ToolTip = new ToolTip { Content = new TextBlock { Text = hint, TextWrapping = TextWrapping.Wrap, MaxWidth = 340 } };
                ToolTipService.SetShowOnDisabled(e, true);
                ToolTipService.SetInitialShowDelay(e, 400);
                ToolTipService.SetShowDuration(e, 30000);
            }
            System.Windows.Automation.AutomationProperties.SetHelpText(control, hint);
        }
        Grid.SetColumn(control, 1);
        grid.Children.Add(control);
        return grid;
    }

    /// <summary>The popup that explains one control. It also shows while the control is disabled.</summary>
    public static T Tip<T>(T control, string text) where T : FrameworkElement
    {
        control.ToolTip = new ToolTip { Content = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, MaxWidth = 340 } };
        ToolTipService.SetShowOnDisabled(control, true);
        ToolTipService.SetInitialShowDelay(control, 400);
        ToolTipService.SetShowDuration(control, 60000);
        System.Windows.Automation.AutomationProperties.SetHelpText(control, text);
        return control;
    }

    /// <summary>A small circled "i"; hovering it shows an explanation.</summary>
    public static FrameworkElement Info(string name, string text)
    {
        var letter = new TextBlock { Text = "i", FontSize = 10, FontWeight = FontWeights.Bold, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
        letter.SetResourceReference(TextBlock.ForegroundProperty, "Accent");
        var mark = new Border
        {
            Width = 14, Height = 14, CornerRadius = new CornerRadius(7), BorderThickness = new Thickness(1.2),
            Margin = new Thickness(5, 0, 0, 0), Child = letter, Cursor = System.Windows.Input.Cursors.Help, Tag = "info",
            VerticalAlignment = VerticalAlignment.Center,
            ToolTip = new ToolTip { Content = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, MaxWidth = 340 } },
        };
        mark.SetResourceReference(Border.BorderBrushProperty, "Accent");
        ToolTipService.SetInitialShowDelay(mark, 150);
        ToolTipService.SetShowDuration(mark, 30000);
        System.Windows.Automation.AutomationProperties.SetName(mark, $"About {name}: {text}");
        return mark;
    }

    public static ComboBox Choice(int selected, params string[] items)
    {
        var box = new ComboBox();
        foreach (var item in items) box.Items.Add(new ComboBoxItem { Content = item });
        box.SelectedIndex = selected;
        return box;
    }
}

static class RuleDialog
{
    /// <summary>Edits a copy; returns it, or null if cancelled.</summary>
    public static Rule? Edit(Window? owner, Rule source, Store store) => Build(owner, source, store).Show();

    public static (Dialog Window, Func<Rule?> Show) Build(Window? owner, Rule source, Store store)
    {
        var rule = source.Clone();
        var d = new Dialog("Rule", 520);
        if (owner != null) { d.Owner = owner; d.WindowStartupLocation = WindowStartupLocation.CenterOwner; }

        var pattern = new TextBox { Text = rule.Pattern };
        var port = new TextBox { Text = rule.Port?.ToString() ?? "" };
        var user = new TextBox { Text = rule.User ?? "" };
        var key = new TextBox { Text = rule.KeyFile ?? "" };
        var browse = new Button { Content = "Browse\u2026", Margin = new Thickness(8, 0, 0, 0) };
        var keyRow = new DockPanel();
        DockPanel.SetDock(browse, Dock.Right);
        keyRow.Children.Add(browse);
        keyRow.Children.Add(key);
        browse.Click += (_, _) =>
        {
            var dialog = new OpenFileDialog { Title = "Private key", Filter = "All files|*.*|PuTTY keys|*.ppk" };
            var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh");
            if (Directory.Exists(folder)) dialog.InitialDirectory = folder;
            if (dialog.ShowDialog(d) == true) key.Text = dialog.FileName;
        };
        var agent = new CheckBox { Content = "Use keys from an SSH agent or Pageant", IsChecked = rule.UseAgent };
        // Keys or a password, not both: one choice decides which settings show.
        var method = Form.Choice(rule.UsePassword ? 1 : 0, "A key", "A password");
        // A password to use without asking, kept the way saved passwords always are.
        var typedPassword = new PasswordBox();
        var forget = new Button { Content = "Forget", Margin = new Thickness(8, 0, 0, 0), Visibility = Visibility.Collapsed, ToolTip = "Remove the saved password" };
        var passwordBox = new DockPanel();
        DockPanel.SetDock(forget, Dock.Right);
        passwordBox.Children.Add(forget);
        passwordBox.Children.Add(typedPassword);
        System.Windows.Automation.AutomationProperties.SetName(typedPassword, "Password");
        var policy = Form.Choice(rule.HostKeyPolicy is { } p ? (int)p + 1 : 0,
            "Use the default", "Ask", "Trust on first use", "Accept everything");
        var warning = new TextBlock
        {
            Text = "Accepts a changed server key without telling you. Only for test machines on a network you trust.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(130, -4, 0, 8),
        };
        warning.SetResourceReference(TextBlock.ForegroundProperty, "Danger");
        void ShowWarning() => warning.Visibility = policy.SelectedIndex == 3 ? Visibility.Visible : Visibility.Collapsed;
        policy.SelectionChanged += (_, _) => ShowWarning();
        ShowWarning();
        var banner = new CheckBox { Content = "Take the user name from the server's banner", IsChecked = rule.UserFromBanner };
        var bannerRegex = new TextBox { Text = rule.BannerRegex };
        var mount = Form.Choice((int)rule.Mount, "While a window is open", "For a set time", "Always");
        var minutes = new TextBox { Text = rule.TimedMinutes.ToString() };
        var idle = new TextBox { Text = rule.IdleMinutes.ToString() };
        var minutesRow = Form.Row("At least (minutes)", minutes);
        var idleRow = Form.Row("Then idle (minutes)", idle, "Stays connected while used within this time.");
        var bannerRow = Form.Row("Banner pattern", bannerRegex, "Regular expression; its first group is the user name.");
        void ShowExtra()
        {
            minutesRow.Visibility = idleRow.Visibility = mount.SelectedIndex == 1 ? Visibility.Visible : Visibility.Collapsed;
            bannerRow.Visibility = banner.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        }
        mount.SelectionChanged += (_, _) => ShowExtra();
        banner.Checked += (_, _) => ShowExtra();
        banner.Unchecked += (_, _) => ShowExtra();
        ShowExtra();
        var passphrase = new TextBox { Text = rule.PassphraseMinutes.ToString() };
        var readOnly = new CheckBox { Content = "Read-only", IsChecked = rule.ReadOnly, ToolTip = "Nothing on the server can be changed" };
        var startFolder = new TextBox { Text = rule.StartFolder ?? "" };
        var letters = new[] { "None" }.Concat(Enumerable.Range('D', 23).Select(c => (char)c + ":")).ToArray();
        var drive = Form.Choice(rule.DriveLetter is { Length: 1 } l ? Math.Max(0, Array.IndexOf(letters, l.ToUpperInvariant() + ":")) : 0, letters);
        var connect = new TextBox { Text = rule.ConnectSeconds.ToString() };
        var alive = new TextBox { Text = rule.KeepAliveSeconds.ToString() };
        // The less used settings stay folded away unless the rule already uses one.
        var plain = new Rule();
        var more = new StackPanel();
        var expanded = rule.StartFolder is { Length: > 0 } || rule.DriveLetter is { Length: > 0 } || rule.ConnectSeconds != plain.ConnectSeconds
                       || rule.KeepAliveSeconds != plain.KeepAliveSeconds || rule.PassphraseMinutes != plain.PassphraseMinutes || rule.UserFromBanner;
        var toggle = new Button { HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(130, 0, 0, 8) };
        void Expand(bool on)
        {
            more.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
            toggle.Content = on ? "Fewer options" : "More options\u2026";
        }
        toggle.Click += (_, _) => Expand(more.Visibility != Visibility.Visible);
        Expand(expanded);

        TextBlock Heading(string text)
        {
            var h = new TextBlock { Text = text, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 10, 0, 6) };
            h.SetResourceReference(TextBlock.ForegroundProperty, "Dim");
            return h;
        }
        var agentRow = Form.Row("", agent);
        var keyFileRow = Form.Row("_Key file", keyRow, "If set, only this key is used. A .pub file picks that key from the agent.");
        var passwordRow = Form.Row("Password", passwordBox, "Saved with Windows' protection and used automatically. Empty asks when needed.");
        d.Add(Heading("Applies to"));
        d.Add(Form.Row("_Host", pattern, "A name or address. * matches anything, e.g. sys*.local"));
        d.Add(Form.Row("_Port", port, "Empty matches any port."));
        d.Add(Heading("Security"));
        d.Add(Form.Row("_User name", user, "Empty takes the name a server set up by SSHExplorer announces."));
        d.Add(Form.Row("Sign in with", method));
        d.Add(keyFileRow);
        d.Add(agentRow);
        d.Add(passwordRow);
        d.Add(Form.Row("Server key", policy));
        d.Add(warning);
        d.Add(Heading("Connection"));
        d.Add(Form.Row("Access", readOnly));
        d.Add(Form.Row("Keep connected", mount));
        d.Add(minutesRow);
        d.Add(idleRow);
        d.Add(toggle);
        d.Add(more);
        more.Children.Add(Form.Row("_Start folder", startFolder, "Opened by links without a path, e.g. /var/www"));
        more.Children.Add(Form.Row("Drive letter", drive, "Also appears as this drive."));
        more.Children.Add(Form.Row("Timeout (seconds)", connect, "For connecting and signing in."));
        more.Children.Add(Form.Row("Keep-alive (seconds)", alive, "0 sends none."));
        more.Children.Add(Form.Row("Passphrase", passphrase, "Minutes to keep a typed passphrase in memory."));
        more.Children.Add(Form.Row("", banner));
        more.Children.Add(bannerRow);
        var error = d.Text("");
        error.SetResourceReference(TextBlock.ForegroundProperty, "Danger");
        var tried = d.Text("");
        tried.Visibility = Visibility.Collapsed;

        TextBlock Note()
        {
            var note = new TextBlock { FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(130, -5, 0, 8), Visibility = Visibility.Collapsed };
            note.SetResourceReference(TextBlock.ForegroundProperty, "Dim");
            return note;
        }
        void Set(TextBlock note, string text, string brush = "Dim")
        {
            note.Text = text;
            note.SetResourceReference(TextBlock.ForegroundProperty, brush);
            note.Visibility = text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        }
        var matches = Note();
        var keyState = Note();
        var passwordState = Note();
        d.Body.Children.Insert(d.Body.Children.IndexOf((UIElement)pattern.Parent) + 1, matches);
        d.Body.Children.Insert(d.Body.Children.IndexOf((UIElement)keyRow.Parent) + 1, keyState);
        d.Body.Children.Insert(d.Body.Children.IndexOf(passwordRow) + 1, passwordState);
        foreach (var number in new[] { port, minutes, idle, passphrase, connect, alive })
            number.PreviewTextInput += (_, e) => e.Handled = !e.Text.All(char.IsDigit);

        // Fill in what ~/.ssh/config already says about a named host.
        pattern.LostFocus += (_, _) =>
        {
            var name = pattern.Text.Trim();
            if (name.Length == 0 || name.IndexOfAny(new[] { '*', '?' }) >= 0) return;
            var found = SshConfig.Load(Path.Combine(store.UserSshFolder, "config")).Lookup(name);
            if (user.Text.Length == 0 && found.User != null) user.Text = found.User;
            if (port.Text.Length == 0 && found.Port != null) port.Text = found.Port.ToString();
            if (key.Text.Length == 0 && found.IdentityFiles.Count > 0 && File.Exists(found.IdentityFiles[0])) key.Text = found.IdentityFiles[0];
        };

        var accepted = false;
        bool TryRead()
        {
            int Number(TextBox box) => int.TryParse(box.Text.Trim(), out var n) ? n : -1;
            rule.Pattern = pattern.Text.Trim();
            rule.Port = port.Text.Trim().Length == 0 ? null : Number(port);
            rule.User = user.Text.Trim().Length == 0 ? null : user.Text.Trim();
            rule.KeyFile = key.Text.Trim().Length == 0 ? null : key.Text.Trim().Trim('"');
            rule.UseAgent = agent.IsChecked == true;
            var byPassword = method.SelectedIndex == 1;
            rule.UsePassword = byPassword;
            if (byPassword) { rule.UseAgent = false; rule.KeyFile = null; }
            rule.HostKeyPolicy = policy.SelectedIndex == 0 ? null : (HostKeyPolicy)(policy.SelectedIndex - 1);
            rule.UserFromBanner = banner.IsChecked == true;
            rule.BannerRegex = bannerRegex.Text;
            rule.Mount = (MountMode)mount.SelectedIndex;
            if (rule.Mount == MountMode.Timed) { rule.TimedMinutes = Number(minutes); rule.IdleMinutes = Number(idle); }
            rule.PassphraseMinutes = Math.Max(0, Number(passphrase));
            rule.ReadOnly = readOnly.IsChecked == true;
            rule.StartFolder = startFolder.Text.Trim().Length == 0 ? null : startFolder.Text.Trim();
            rule.DriveLetter = drive.SelectedIndex <= 0 ? null : letters[drive.SelectedIndex].Substring(0, 1);
            rule.ConnectSeconds = Number(connect);
            rule.KeepAliveSeconds = Number(alive);
            var problem = rule.Validate();
            error.Text = problem ?? "";
            return problem == null;
        }
        // The saved password belongs to one user on one host and port, so the rule has to name them.
        string? SecretFor() => rule.IsExact && rule.Pattern.Length > 0 && rule.User is { Length: > 0 }
            ? Store.PasswordSubject(rule.User, rule.Pattern, rule.Port ?? 22) : null;
        bool Saved() => SecretFor() is { } subject && store.LoadSecret(Store.SecretKind.Password, subject) != null;
        void PasswordState()
        {
            if (method.SelectedIndex != 1) { Set(passwordState, ""); return; }
            var can = SecretFor() != null;
            typedPassword.IsEnabled = can;
            forget.Visibility = Saved() ? Visibility.Visible : Visibility.Collapsed;
            Set(passwordState, !can ? "Needs one host name and a user name above."
                : Saved() ? "A password is saved for this host. Type to replace it." : "");
        }
        void KeepPassword()
        {
            if (typedPassword.Password.Length == 0 || SecretFor() is not { } subject) return;
            store.SaveSecret(Store.SecretKind.Password, subject, typedPassword.Password);
            rule.UsePassword = true;
        }
        forget.Click += (_, _) =>
        {
            if (SecretFor() is { } subject) store.DeleteSecret(Store.SecretKind.Password, subject);
            PasswordState();
        };
        var testing = false;
        var closed = false;
        // Set once the pieces it updates exist.
        Action update = () => { };
        d.Closed += (_, _) => closed = true;
        var test = d.Button("Test", () =>
        {
            if (testing || !TryRead()) return;
            var typed = typedPassword.Password;
            testing = true;
            var draft = rule.Clone();
            if (typed.Length > 0) draft.UsePassword = true;
            Set(tried, "Connecting\u2026");
            // A password typed here is tried without being saved.
            IPrompter prompter = typed.Length > 0 ? new TypedPassword(new UiPrompter(d.Dispatcher), typed) : new UiPrompter(d.Dispatcher);
            Task.Run(() => TryRule(draft, store, prompter)).ContinueWith(t => d.Dispatcher.BeginInvoke((Action)(() =>
            {
                testing = false;
                if (!closed) Set(tried, t.Result.Text, t.Result.Ok ? "Good" : "Danger");
                update();
            })));
            update();
        });
        var save = d.Button("Save", () => { if (TryRead()) { KeepPassword(); accepted = true; d.Close(); } }, isDefault: true);
        d.Button("Cancel", () => d.Close(), cancel: true);

        // What is wrong, and what the rule will do, shown while typing.
        var edited = source.Pattern.Length > 0;
        var config = store.LoadConfig();
        var history = store.LoadHistory();
        void Refresh()
        {
            var valid = TryRead();
            if (!edited) error.Text = "";
            error.Visibility = error.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
            save.IsEnabled = valid;
            var exact = valid && rule.IsExact;
            test.IsEnabled = exact && !testing;
            // Keys and a password are alternatives: only the chosen one is shown.
            var byPassword = method.SelectedIndex == 1;
            keyFileRow.Visibility = agentRow.Visibility = byPassword ? Visibility.Collapsed : Visibility.Visible;
            passwordRow.Visibility = byPassword ? Visibility.Visible : Visibility.Collapsed;
            CheckKey();
            PasswordState();
            test.ToolTip = exact ? "Sign in with these settings, without saving them" : "Enter one host name, without * or ?, to test";
            System.Windows.Controls.ToolTipService.SetShowOnDisabled(test, true);

            if (rule.Pattern.Length == 0) Set(matches, "");
            else
            {
                var trial = new AppConfig();
                trial.Rules.AddRange(config.Rules);
                var at = trial.Rules.FindIndex(r => r.Id == rule.Id);
                if (at >= 0) trial.Rules[at] = rule;
                else trial.Add(rule);
                if (UiLogic.ShadowedBy(trial.Rules, rule) is { } earlier)
                    Set(matches, $"Would never be used: the rule for {earlier.Pattern} comes first.", "Warn");
                else
                {
                    var used = UiLogic.UsedFor(trial, rule, history);
                    Set(matches, used.Count == 0 ? "No host in your history uses this yet."
                        : "Applies to " + string.Join(", ", used.Take(4)) + (used.Count > 4 ? $" and {used.Count - 4} more" : ""));
                }
            }
        }
        void CheckKey()
        {
            if (method.SelectedIndex == 1) { Set(keyState, ""); return; }
            var (ok, text) = UiLogic.KeyFile(key.Text);
            Set(keyState, text, ok ? "Dim" : "Danger");
        }
        void Changed()
        {
            edited = true;
            tried.Visibility = Visibility.Collapsed;
            Refresh();
        }
        foreach (var box in new[] { pattern, port, user, key, minutes, idle, passphrase, bannerRegex, startFolder, connect, alive })
            box.TextChanged += (_, _) => Changed();
        foreach (var check in new[] { agent, banner, readOnly }) check.Click += (_, _) => Changed();
        typedPassword.PasswordChanged += (_, _) => Changed();
        foreach (var choice in new[] { policy, mount, drive, method }) choice.SelectionChanged += (_, _) => Changed();
        key.TextChanged += (_, _) => CheckKey();
        d.Loaded += (_, _) => { if (pattern.Text.Length == 0) pattern.Focus(); };
        update = Refresh;
        CheckKey();
        Refresh();
        return (d, () => { d.ShowDialog(); return accepted ? rule : null; });
    }

    /// <summary>Signs in once with a rule that may not be saved yet, then hangs up.</summary>
    internal static (bool Ok, string Text) TryRule(Rule draft, Store store, IPrompter prompter)
    {
        try
        {
            var config = store.LoadConfig();
            config.Rules.Clear();
            config.Rules.Add(draft);
            var address = new SshAddress(draft.Pattern, draft.User, draft.Port, "");
            var connector = new Connector(store, prompter, null, Env.NoUi ? new AgentOptions(null, false) : new AgentOptions());
            var target = connector.ApplyBannerUser(Resolver.Resolve(address, config,
                SshConfig.Load(Path.Combine(store.UserSshFolder, "config")), store.UserSshFolder, Environment.UserName), draft.User != null);
            using var connection = connector.Connect(target, record: false);
            return (true, $"Signed in as {target.User}. Home folder: {connection.Home}");
        }
        catch (SignInCancelledException) { return (false, "Sign-in cancelled."); }
        catch (Exception e)
        {
            Env.Log($"test {draft.Pattern}: {e.GetType().Name}: {e.Message}");
            return (false, "Could not sign in: " + e.Message);
        }
    }
}

/// <summary>Answers the password question with what was typed in the rule; everything else goes to the real prompts.</summary>
sealed class TypedPassword(IPrompter inner, string password) : IPrompter
{
    public bool ConfirmHostKey(Target target, string keyType, string fingerprint, bool passwordAtStake) =>
        inner.ConfirmHostKey(target, keyType, fingerprint, passwordAtStake);
    public Secret? AskPassword(Target target) => new Secret(password, false);
    public Secret? AskPassphrase(Target target, string keyFile) => inner.AskPassphrase(target, keyFile);
    public string? AskInteractive(Target target, string instruction, string prompt, bool echo) =>
        inner.AskInteractive(target, instruction, prompt, echo);
}
