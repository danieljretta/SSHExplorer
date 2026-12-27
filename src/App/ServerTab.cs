using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.ServiceProcess;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;
using SSHExplorer.Core;

namespace SSHExplorer.App;

sealed class KeyRow(ServerKey key)
{
    public ServerKey Key { get; } = key;
    public string Name => Key.Name;
    public string Kind => Key.Kind;
    public string Fingerprint => Key.Fingerprint;
}

/// <summary>Turns this PC into an SSH server for other PCs on the network.</summary>
sealed partial class SettingsWindow
{
    internal readonly DataGrid serverKeys = new() { SelectionMode = DataGridSelectionMode.Extended };
    internal readonly TextBlock serverState = new() { VerticalAlignment = VerticalAlignment.Center, FontWeight = FontWeights.SemiBold };
    /// <summary>The list at the top: whether other PCs can get in, who, and the firewall rules.</summary>
    readonly Grid serverNotice = new();
    internal ServerNotice? Notice { get; private set; }
    internal readonly TextBlock serverKeysEmpty = Dim("");
    internal readonly TextBlock keysNote = Dim("", 12);
    internal readonly TextBox extraBox = new();
    internal readonly CheckBox publicBox = new() { Content = "Also open the port on public networks" };
    internal readonly CheckBox anyBox = new() { Content = "Allow any address, the internet included" };
    internal readonly CheckBox passwordBox = new() { Content = "Allow signing in with your Windows password" };
    /// <summary>Where the Windows password is typed, to be checked before password sign-in is allowed. Never kept.</summary>
    internal readonly CheckBox limitBox = new() { Content = "Block a PC after wrong passwords" };
    internal readonly TextBox triesBox = new() { Width = 46 };
    internal readonly TextBox minutesBox = new() { Width = 56 };
    internal readonly TextBlock applyNote = new() { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(10, 0, 0, 0) };
    Button installButton = null!, powerButton = null!, uninstallButton = null!, applyButton = null!, removeKeyButton = null!;
    UIElement limitRow = null!;
    TextBox addressBox = null!;
    bool serverBusy;
    DateTime networkChecked = DateTime.MinValue;

    /// <summary>Replaced by tests, so nothing on the PC is touched.</summary>
    internal Func<ServerStatus> ServerState = () => ServerSetup.Status();
    internal Func<string, string?, string, (bool Ok, string Message)> ElevateServer =
        (verb, argument, nonce) => ServerSetup.Elevate(verb, argument, nonce);
    internal Func<string> NetworkKinds = ServerSetup.NetworkKinds;
    internal Func<IReadOnlyList<string>> Subnets = ServerSetup.LocalSubnets;
    internal Func<bool> ConfirmUninstall = () => true;
    internal Func<bool> ConfirmAnyAddress = () => true;
    /// <summary>Asks Windows whether this is the account's password. Replaced by tests.</summary>
    internal Func<string, (bool Ok, string Message)> VerifyPassword = WindowsAccount.Verify;
    /// <summary>Shows the password popup and says whether it ended well. Replaced by tests.</summary>
    internal Func<PasswordPrompt, bool> RunPrompt = p => p.Window.ShowDialog() == true;

    UIElement ServerPage()
    {
        var panel = new StackPanel();

        // 0. can other PCs get in, who, and why
        serverNotice.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(120) });
        serverNotice.ColumnDefinitions.Add(new ColumnDefinition());
        var noticeBox = new Border { Padding = new Thickness(10, 8, 10, 8), Margin = new Thickness(0, 0, 0, 10), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(4), Child = serverNotice };
        noticeBox.SetResourceReference(Border.BorderBrushProperty, "Line");
        noticeBox.SetResourceReference(Border.BackgroundProperty, "Surface");
        panel.Children.Add(noticeBox);

        // 1. the server
        installButton = Action("Install OpenSSH Server", InstallServer, "Adds the Windows OpenSSH Server feature and starts it, with the settings below applied in the same step. Windows asks for permission and it can take a few minutes.");
        powerButton = Action("Stop", ToggleServer, "Stops or starts the SSH server service right now. Windows asks for permission.");
        ConfirmAnyAddress = () => Dialog.Confirm("Any address", "Anyone on the internet who can reach this PC's port 22 can try to sign in. Only do this if you forwarded the port on purpose. Keys are much safer than passwords here.", "Allow any address", this);
        ConfirmUninstall = () => Dialog.Confirm("Uninstall", "Remove OpenSSH Server from this PC? Other PCs can no longer sign in to it. Your keys stay in your .ssh folder.", "Uninstall", this);
        uninstallButton = Action("Uninstall", UninstallServer, "Removes OpenSSH Server, its firewall rule and the settings this tab added. Your keys in the .ssh folder are kept. Windows asks for permission.");
        addressBox = new TextBox { IsReadOnly = true };
        var state = new DockPanel { Margin = new Thickness(0, 0, 0, 6) };
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(10, 0, 0, 0) };
        buttons.Children.Add(installButton);
        buttons.Children.Add(powerButton);
        buttons.Children.Add(uninstallButton);
        DockPanel.SetDock(buttons, Dock.Right);
        state.Children.Add(buttons);
        state.Children.Add(serverState);
        panel.Children.Add(Form.Row("Server", state));

        var address = new DockPanel();
        var copy = Action("Copy link", CopyAddress, "Copies this link. It opens this PC in SSHExplorer on another PC; other SSH programs need just the address and user name.");
        copy.Margin = new Thickness(6, 0, 0, 0);
        DockPanel.SetDock(copy, Dock.Right);
        address.Children.Add(copy);
        address.Children.Add(addressBox);
        Form.Tip(addressBox, "How other PCs reach this one: your Windows user name and this PC's local address. The address can change unless you reserve it for this PC in your router.");
        panel.Children.Add(Form.Row("Address", address));

        publicBox.Margin = new Thickness(0, 0, 0, 4);
        publicBox.Click += (_, _) => ChangeServer(s => s.PublicNetworks = publicBox.IsChecked == true);
        var networks = new StackPanel();
        networks.Children.Add(publicBox);
        networks.Children.Add(anyBox);
        Form.Tip(publicBox, "Also accept sign-ins on networks Windows calls Public, such as cafes and hotels. Without this only Private networks are allowed. Takes effect when you Apply.");
        Form.Tip(anyBox, "Lets any address, the internet included, reach port 22, instead of only this PC's own networks. Only for a port you forwarded on purpose. With passwords allowed it also turns on the wrong-password block. Takes effect when you Apply.");
        panel.Children.Add(Form.Row("Networks", networks));

        anyBox.Click += (_, _) =>
        {
            var on = anyBox.IsChecked == true;
            if (on && !ConfirmAnyAddress()) { anyBox.IsChecked = false; return; }
            ChangeServer(s => { s.AnyAddress = on; if (on && s.PasswordLogin) s.LimitTries = true; });
        };

        extraBox.LostFocus += (_, _) =>
        {
            try
            {
                var clean = string.Join(", ", ServerSettings.ParseRanges(extraBox.Text));
                if (clean != string.Join(", ", ServerSettings.ParseRanges(store.LoadServer().ExtraAddresses))) ChangeServer(s => s.ExtraAddresses = clean);
                else ReloadServer();
            }
            catch (ArgumentException e) { Say(e.Message); ReloadServer(); }
        };
        System.Windows.Automation.AutomationProperties.SetName(extraBox, "Also allow these addresses");
        Form.Tip(extraBox, "Other address ranges allowed to connect besides this PC's own networks, such as a VPN: 10.6.0.0/24. Separate several with commas. Not used while any address is allowed. Takes effect when you Apply.");
        panel.Children.Add(Form.Row("Also allow", extraBox));

        // 2. who may sign in
        var keyBox = new DockPanel { Height = 84 };
        serverKeys.Columns.Add(new DataGridTextColumn { Header = "Name", Binding = new System.Windows.Data.Binding("Name"), Width = new DataGridLength(1, DataGridLengthUnitType.Star), MinWidth = 90 });
        serverKeys.Columns.Add(new DataGridTextColumn { Header = "Type", Binding = new System.Windows.Data.Binding("Kind"), Width = 90 });
        serverKeys.Columns.Add(new DataGridTextColumn { Header = "Fingerprint", Binding = new System.Windows.Data.Binding("Fingerprint"), Width = 350 });
        serverKeys.SelectionChanged += (_, _) => removeKeyButton.IsEnabled = serverKeys.SelectedItems.Count > 0;
        serverKeys.PreviewKeyDown += (_, e) => { if (e.Key == Key.Delete) { Guarded(RemoveKeys); e.Handled = true; } };
        keyBox.Children.Add(WithEmpty(serverKeys, serverKeysEmpty));
        var keyButtons = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 6, 0, 0) };
        removeKeyButton = Action("Remove", RemoveKeys);
        Form.Tip(serverKeys, "Public keys of the PCs allowed to sign in without a password. Press Delete to remove the selected keys. Changes take effect at once, without Apply.");
        Form.Tip(removeKeyButton, "Stops the selected keys from signing in. Takes effect at once.");
        foreach (var b in new[] { Action("Add key\u2026", AddKeyDialog, "Paste or open another PC's public key (a .pub file) to let that PC sign in without a password. Takes effect at once."), removeKeyButton,
                     Action("Open folder", OpenKeysFolder, "Shows the authorized_keys file, where these keys are kept, in File Explorer.") })
            keyButtons.Children.Add(b);
        var keysColumn = new StackPanel();
        keysColumn.Children.Add(keyBox);
        keysColumn.Children.Add(keyButtons);
        panel.Children.Add(TopLabel(Form.Row("Allowed keys", keysColumn, null)));
        keysNote.Margin = new Thickness(130, -4, 0, 10);
        panel.Children.Add(keysNote);

        // 3. passwords
        passwordBox.Click += (_, _) =>
        {
            if (passwordBox.IsChecked != true) { ChangeServer(s => { s.PasswordLogin = false; s.PasswordChecked = null; }); return; }
            if (store.LoadServer().PasswordChecked != null) { ChangeServer(s => { s.PasswordLogin = true; if (s.AnyAddress) s.LimitTries = true; }); return; }
            // Not until the password has been typed and checked, in a popup.
            passwordBox.IsChecked = false;
            AskPassword();
        };
        Form.Tip(passwordBox, "Lets people sign in with your Windows account password as well as with keys. Ticking it opens a popup to type that password so Windows can confirm it; turning it off forgets the check. Keys are safer. Takes effect when you Apply.");
        Form.Tip(limitBox, "Blocks a PC's address for a while after too many wrong passwords. Always on while passwords are allowed from any address. Takes effect when you Apply.");
        Form.Tip(triesBox, "How many wrong passwords a PC may try before it is blocked (1 to 20).");
        Form.Tip(minutesBox, "How long a blocked PC stays blocked, in minutes (1 to 1440).");
        limitBox.Click += (_, _) => ChangeServer(s => s.LimitTries = limitBox.IsChecked == true);
        triesBox.TextChanged += (_, _) => { if (int.TryParse(triesBox.Text, out var n) && n is >= 1 and <= 20) ChangeServer(s => s.MaxTries = n, false); };
        minutesBox.TextChanged += (_, _) => { if (int.TryParse(minutesBox.Text, out var n) && n is >= 1 and <= 1440) ChangeServer(s => s.ResetMinutes = n, false); };
        triesBox.LostFocus += (_, _) => ReloadServer();
        minutesBox.LostFocus += (_, _) => ReloadServer();
        System.Windows.Automation.AutomationProperties.SetName(triesBox, "Wrong passwords allowed");
        System.Windows.Automation.AutomationProperties.SetName(minutesBox, "Minutes blocked");
        var limit = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(18, 6, 0, 0) };
        limit.Children.Add(limitBox);
        limitRow = new StackPanel { Margin = new Thickness(18, 4, 0, 0), Orientation = Orientation.Horizontal };
        ((StackPanel)limitRow).Children.Add(new TextBlock { Text = "Block after", VerticalAlignment = VerticalAlignment.Center });
        triesBox.Margin = new Thickness(6, 0, 6, 0);
        ((StackPanel)limitRow).Children.Add(triesBox);
        ((StackPanel)limitRow).Children.Add(new TextBlock { Text = "wrong passwords, for", VerticalAlignment = VerticalAlignment.Center });
        minutesBox.Margin = new Thickness(6, 0, 6, 0);
        ((StackPanel)limitRow).Children.Add(minutesBox);
        ((StackPanel)limitRow).Children.Add(new TextBlock { Text = "minutes", VerticalAlignment = VerticalAlignment.Center });
        var passwords = new StackPanel();
        passwords.Children.Add(passwordBox);
        passwords.Children.Add(limit);
        passwords.Children.Add(limitRow);
        panel.Children.Add(TopLabel(Form.Row("Passwords", passwords)));

        // apply
        applyButton = Action("Apply", ApplyServer, "Writes these settings to the server and its firewall rule. Windows asks for permission. Keys are not part of this; they change at once.");


        Tabs.SelectionChanged += (_, e) =>
        {
            if (e.OriginalSource == Tabs && ((TabItem)Tabs.SelectedItem).Header as string == "Server") RefreshNetwork();
        };
        return Page("", new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto }, applyButton, applyNote);
    }

    /// <summary>For a row with something tall in it: the label goes to the top.</summary>
    static Grid TopLabel(Grid row)
    {
        row.Children.OfType<Label>().First().VerticalAlignment = VerticalAlignment.Top;
        return row;
    }

    // ---- what is shown ----

    internal void ReloadServer()
    {
        var s = store.LoadServer();
        // The list is the key file itself, read again each time, so edits made elsewhere show up.
        var text = ReadKeyFile();
        var keys = AuthorizedKeysFile.Keys(text);
        var chosen = serverKeys.SelectedItems.Cast<KeyRow>().Select(r => r.Key.Line).ToList();
        serverKeys.ItemsSource = keys.Select(k => new KeyRow(k)).ToList();
        foreach (var row in serverKeys.Items.Cast<KeyRow>().Where(r => chosen.Contains(r.Key.Line))) serverKeys.SelectedItems.Add(row);
        serverKeysEmpty.Text = keys.Count == 0 ? "No keys yet. Use Add key\u2026" : "";
        var other = AuthorizedKeysFile.Other(text);
        keysNote.Text = $"Keys of PCs that may sign in without a password: {KeyFilePath}. Changes take effect at once."
                        + (other > 0 ? $" {other} other {(other == 1 ? "line is" : "lines are")} in it and left alone." : "");
        removeKeyButton.IsEnabled = serverKeys.SelectedItems.Count > 0;

        publicBox.IsChecked = s.PublicNetworks;
        anyBox.IsChecked = s.AnyAddress;
        extraBox.IsEnabled = !s.AnyAddress;
        if (!extraBox.IsKeyboardFocused) extraBox.Text = s.ExtraAddresses;
        passwordBox.IsChecked = s.PasswordLogin;
        limitBox.IsChecked = s.LimitTries;
        if (!triesBox.IsKeyboardFocused) triesBox.Text = s.MaxTries.ToString();
        if (!minutesBox.IsKeyboardFocused) minutesBox.Text = s.ResetMinutes.ToString();
        // With any address the limit is not optional.
        limitBox.IsEnabled = s.PasswordLogin && !s.AnyAddress;
        limitRow.IsEnabled = s.PasswordLogin && s.LimitTries;

        var status = ServerState();
        installButton.Visibility = status.Installed ? Visibility.Collapsed : Visibility.Visible;
        powerButton.Visibility = uninstallButton.Visibility = status.Installed ? Visibility.Visible : Visibility.Collapsed;
        powerButton.Content = status.Running ? "Stop" : "Start";
        serverState.Text = !status.Installed ? "Not installed"
            : status.Running ? "Running"
            : status.Service is null ? "Installed" : "Installed, stopped";
        serverState.SetResourceReference(TextBlock.ForegroundProperty, status.Running ? "Good" : "Fg");
        addressBox.Text = Address;
        installButton.IsEnabled = powerButton.IsEnabled = uninstallButton.IsEnabled = !serverBusy;

        ShowApply(s, status);
        ShowNotice(s, status);
    }

    void ShowApply(ServerSettings s, ServerStatus status)
    {
        var pending = !s.IsApplied;
        var guardDown = s.IsApplied && s.PasswordLogin && s.LimitTries && !ServerSetup.GuardIsAlive();
        applyButton.IsEnabled = (pending || guardDown) && status.Installed && !serverBusy;
        applyNote.Text = serverBusy ? "Waiting for Windows\u2026"
            : !status.Installed ? ""
            : pending ? "Not applied yet."
            : s.PasswordLogin && s.LimitTries && !ServerSetup.GuardIsAlive() ? "Applied, but the tries limit is not running. Apply again."
            : "Applied.";
    }

    string KeyFilePath => Path.Combine(store.UserSshFolder, "authorized_keys");

    string ReadKeyFile()
    {
        try { return File.Exists(KeyFilePath) ? File.ReadAllText(KeyFilePath) : ""; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return ""; }
    }

    void OpenKeysFolder()
    {
        Directory.CreateDirectory(store.UserSshFolder);
        if (File.Exists(KeyFilePath)) Launch("explorer.exe", $"/select,\"{KeyFilePath}\"");
        else Launch(store.UserSshFolder);
    }

    internal string Address => AddressOf();

    /// <summary>Only the README pictures set this, so they show no real address or user name.</summary>
    internal string? ExampleAddress;

    string AddressOf() => ExampleAddress ?? new SshAddress(ServerSetup.LocalAddress() ?? Environment.MachineName.ToLowerInvariant(), Environment.UserName, null, "").ToUrl();

    void CopyAddress()
    {
        var link = AddressOf();
        Copy(link);
        Say("Copied " + link);
    }

    void RefreshNetwork()
    {
        if (DateTime.UtcNow - networkChecked < TimeSpan.FromSeconds(30) && networkChecked != DateTime.MinValue) return;
        networkChecked = DateTime.UtcNow;
        Task.Run(NetworkKinds).ContinueWith(t => Dispatcher.BeginInvoke((Action)(() =>
        {
            var kinds = t.Status == TaskStatus.RanToCompletion ? t.Result : "";
            var bad = kinds.Split(',').Select(k => k.Trim()).Where(k => k.Length > 0).ToList();
            onlyPublic = bad.Count > 0 && bad.All(k => k.Equals("Public", StringComparison.OrdinalIgnoreCase));
            ShowNotice(store.LoadServer(), ServerState());
        })));
    }

    bool onlyPublic;

    void ShowNotice(ServerSettings s, ServerStatus status)
    {
        ServerNotice notice;
        try { notice = ServerNotice.Build(status, s, onlyPublic, ServerSetup.GuardIsAlive(), Subnets()); }
        catch (ArgumentException) { return; } // the extra addresses are being edited
        Notice = notice;
        serverNotice.Children.Clear();
        serverNotice.RowDefinitions.Clear();
        for (var i = 0; i < notice.Lines.Count; i++)
        {
            serverNotice.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            var item = Dim(notice.Lines[i].Item + ":", 12);
            var value = new TextBlock { Text = notice.Lines[i].Value, FontSize = 12, TextWrapping = TextWrapping.Wrap };
            if (i == 0)
            {
                value.FontWeight = FontWeights.SemiBold;
                value.SetResourceReference(TextBlock.ForegroundProperty, notice.Reachable ? "Good" : "Danger");
            }
            else value.SetResourceReference(TextBlock.ForegroundProperty, "Fg");
            Grid.SetRow(item, i);
            Grid.SetRow(value, i);
            Grid.SetColumn(value, 1);
            serverNotice.Children.Add(item);
            serverNotice.Children.Add(value);
        }
    }

    // ---- the Windows password ----

    /// <summary>Asks, in a popup, for the Windows password; only a strong one that Windows confirms turns password sign-in on.</summary>
    internal void AskPassword()
    {
        var prompt = new PasswordPrompt(this, typed =>
        {
            var result = WindowsAccount.Confirm(store, typed, VerifyPassword);
            if (result.Ok) ChangeServer(s => { s.PasswordLogin = true; if (s.AnyAddress) s.LimitTries = true; });
            return result;
        });
        if (RunPrompt(prompt)) Say("Password accepted. Apply to switch it on.");
        ReloadServer();
    }
    // ---- changes ----

    void ChangeServer(Action<ServerSettings> change, bool reload = true)
    {
        Guarded(() => store.UpdateServer(change));
        if (reload) ReloadServer();
        else UpdateApply();
    }

    void UpdateApply()
    {
        ShowApply(store.LoadServer(), ServerState());
    }

    /// <summary>Adds one or more public keys, one per line. Throws a message the user can act on.</summary>
    internal void AddKeys(string text, string? name = null)
    {
        var lines = text.Replace("\r", "").Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')).ToList();
        if (lines.Count == 0) throw new FormatException("Paste a public key first.");
        var before = ReadKeyFile();
        var text2 = before;
        var added = new List<ServerKey>();
        foreach (var line in lines)
        {
            var key = ServerKey.Parse(line, lines.Count == 1 ? name : null);
            var next = AuthorizedKeysFile.Add(text2, key);
            if (next == text2) continue;
            text2 = next;
            added.Add(key);
        }
        if (added.Count == 0) throw new FormatException(lines.Count == 1 ? "That key is already in the list." : "Those keys are already in the list.");
        SaveKeyFile(text2);
        Say(added.Count == 1 ? $"Added {added[0].Name}" : $"Added {added.Count} keys", () => SaveKeyFile(before));
    }

    void SaveKeyFile(string text)
    {
        ServerSetup.WriteKeys(KeyFilePath, text);
        ReloadServer();
    }

    void AddKeyDialog()
    {
        var d = new Dialog("Add public key", 520) { Owner = this, WindowStartupLocation = WindowStartupLocation.CenterOwner };
        d.Text("Paste the public key of the PC to let in. It is one line, from its .pub file.");
        var box = d.Add(new TextBox
        {
            AcceptsReturn = true, Height = 84, TextWrapping = TextWrapping.Wrap, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            FontFamily = new FontFamily("Consolas"), FontSize = 12, Margin = new Thickness(0, 0, 0, 8),
        });
        System.Windows.Automation.AutomationProperties.SetName(box, "Public key");
        var name = new TextBox();
        d.Add(WithPrompt(name, "Name, such as Laptop (optional)")).Margin = new Thickness(0, 0, 0, 8);
        var problem = d.Text("");
        problem.SetResourceReference(TextBlock.ForegroundProperty, "Danger");
        d.Button("Open file\u2026", () =>
        {
            var open = new OpenFileDialog { Filter = "Public keys|*.pub|All files|*.*" };
            if (open.ShowDialog(d) != true) return;
            try
            {
                var info = new FileInfo(open.FileName);
                if (info.Length > 20000) { problem.Text = "That file is too big to be a public key."; return; }
                box.Text = File.ReadAllText(open.FileName);
                problem.Text = "";
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { problem.Text = e.Message; }
        });
        d.Button("Add", () =>
        {
            try { AddKeys(box.Text, name.Text); d.Close(); }
            catch (FormatException e) { problem.Text = e.Message; }
        }, isDefault: true);
        d.Button("Cancel", cancel: true);
        d.ShowDialog();
    }

    internal void RemoveKeys()
    {
        var gone = serverKeys.SelectedItems.Cast<KeyRow>().Select(r => r.Key).ToList();
        if (gone.Count == 0) return;
        var before = ReadKeyFile();
        var text = before;
        foreach (var key in gone) text = AuthorizedKeysFile.Remove(text, key);
        SaveKeyFile(text);
        Say(gone.Count == 1 ? $"Removed {gone[0].Name}" : $"Removed {gone.Count} keys", () => SaveKeyFile(before));
    }

    // ---- what needs Windows' permission ----

    void Elevated(string verb, Func<string?> argument, string nonce, string busy, Action<bool, string> done)
    {
        if (serverBusy) return;
        serverBusy = true;
        ReloadServer();
        Say(busy);
        var arg = argument();
        Task.Run(() => ElevateServer(verb, arg, nonce)).ContinueWith(t => Dispatcher.BeginInvoke((Action)(() =>
        {
            serverBusy = false;
            var (ok, message) = t.Status == TaskStatus.RanToCompletion ? t.Result : (false, t.Exception?.GetBaseException().Message ?? "Failed.");
            done(ok, message);
            ReloadServer();
        })));
    }

    ServerRequest RequestFor(ServerSettings sent, string nonce)
    {
        sent.Validate();
        return ServerRequest.From(sent, Environment.UserName, System.Security.Principal.WindowsIdentity.GetCurrent().User!.Value,
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), nonce);
    }

    internal void InstallServer()
    {
        var sent = store.LoadServer();
        var nonce = ServerSetup.NewNonce();
        // The settings go in with the install, so Windows asks only once.
        Elevated("install", () => RequestFor(sent, nonce).Encode(), nonce,
            "Installing OpenSSH Server. Windows will ask, and this can take a few minutes.",
            (ok, message) =>
            {
                if (ok) store.UpdateServer(s => s.Applied = sent.Signature());
                Say(ok ? "OpenSSH Server is installed and running." : message.Length > 0 ? message : "Not installed.");
            });
    }

    internal void UninstallServer()
    {
        if (!ConfirmUninstall()) return;
        Elevated("uninstall", () => null, ServerSetup.NewNonce(), "Removing OpenSSH Server. Windows will ask, and this can take a few minutes.",
            (ok, message) =>
            {
                if (ok) store.UpdateServer(s => s.Applied = null);
                Say(ok ? "OpenSSH Server is removed. Your keys were left alone." : message.Length > 0 ? message : "Not removed.");
            });
    }

    internal void ToggleServer()
    {
        var stop = ServerState().Running;
        Elevated(stop ? "stop" : "start", () => null, ServerSetup.NewNonce(), "Windows will ask.",
            (ok, message) => Say(ok ? (stop ? "Server stopped." : "Server running.") : message));
    }

    internal void ApplyServer()
    {
        var sent = store.LoadServer();
        string nonce = ServerSetup.NewNonce();
        Elevated("apply", () => RequestFor(sent, nonce).Encode(), nonce, "Applying. Windows will ask.", (ok, message) =>
        {
            if (ok) store.UpdateServer(s => s.Applied = sent.Signature());
            Say(message.Length > 0 ? message : ok ? "Applied." : "Not applied.");
        });
    }
}
