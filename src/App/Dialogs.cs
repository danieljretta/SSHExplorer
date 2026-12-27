using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;
using SSHExplorer.Core;

namespace SSHExplorer.App;

/// <summary>A small modal dialog built from a few parts.</summary>
sealed class Dialog : Window
{
    public StackPanel Body { get; } = new() { Margin = new Thickness(18) };
    readonly StackPanel buttons = new() { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 14, 0, 0) };

    public Dialog(string title, double width = 440)
    {
        Title = title;
        Width = width;
        SizeToContent = SizeToContent.Height;
        ResizeMode = ResizeMode.NoResize;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        ThemeManager.Attach(this);
        var root = new StackPanel();
        root.Children.Add(Body);
        buttons.Margin = new Thickness(18, 0, 18, 16);
        root.Children.Add(buttons);
        Content = new ScrollViewer { Content = root, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        MaxHeight = SystemParameters.WorkArea.Height - 40;
    }

    public TextBlock Text(string text, bool dim = false)
    {
        var block = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 8) };
        if (dim) block.SetResourceReference(TextBlock.ForegroundProperty, "Dim");
        Body.Children.Add(block);
        return block;
    }

    public T Add<T>(T element) where T : UIElement { Body.Children.Add(element); return element; }

    public Button Button(string text, Action? click = null, bool isDefault = false, bool cancel = false)
    {
        var b = new Button { Content = text, IsDefault = isDefault, IsCancel = cancel };
        b.Click += (_, _) =>
        {
            if (click != null) click();
            else DialogResult = !cancel;
        };
        buttons.Children.Add(b);
        return b;
    }

    /// <summary>A small notice with no buttons, shown without taking focus.</summary>
    public static Window Waiting(string message)
    {
        var d = new Dialog("SSHExplorer", 320) { ShowActivated = false };
        d.Text(message);
        d.Body.Children.Add(new ProgressBar { IsIndeterminate = true, Height = 6 });
        d.buttons.Visibility = Visibility.Collapsed;
        var seconds = 1;
        var elapsed = d.Text("", dim: true);
        elapsed.Margin = new Thickness(0, 8, 0, 0);
        var clock = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        clock.Tick += (_, _) => elapsed.Text = ++seconds < 4 ? "" : $"{seconds} seconds";
        clock.Start();
        d.Closed += (_, _) => clock.Stop();
        d.Show();
        return d;
    }

    public static bool Confirm(string title, string message, string yes = "OK", Window? owner = null)
    {
        var d = new Dialog(title);
        if (owner != null) { d.Owner = owner; d.WindowStartupLocation = WindowStartupLocation.CenterOwner; }
        d.Text(message);
        d.Button(yes);
        d.Button("Cancel", cancel: true);
        return d.ShowDialog() == true;
    }

    public enum Choice { Close, Retry, EditRule, Terminal }

    /// <summary>A server that signs in but has no files to show.</summary>
    public static (Dialog Window, Func<Choice> Show) NoFiles(string host, string message)
    {
        var d = new Dialog("File browsing unavailable");
        d.Text(host).FontWeight = FontWeights.SemiBold;
        d.Text(message);
        var choice = Choice.Close;
        d.Button("Open terminal", () => { choice = Choice.Terminal; d.Close(); }, isDefault: true);
        d.Button("Close", () => d.Close(), cancel: true);
        return (d, () => { d.ShowDialog(); return choice; });
    }

    /// <summary>A link that did not open, with the two things worth doing about it.</summary>
    public static (Dialog Window, Func<Choice> Show) Failed(string host, string message)
    {
        var d = new Dialog("Could not open link");
        d.Text(host).FontWeight = FontWeights.SemiBold;
        d.Text(message);
        var choice = Choice.Close;
        d.Button("Try again", () => { choice = Choice.Retry; d.Close(); }, isDefault: true);
        d.Button("Edit rule\u2026", () => { choice = Choice.EditRule; d.Close(); });
        d.Button("Close", () => d.Close(), cancel: true);
        return (d, () => { d.ShowDialog(); return choice; });
    }

    public static void Message(string title, string message, Window? owner = null)
    {
        var d = new Dialog(title);
        if (owner != null) { d.Owner = owner; d.WindowStartupLocation = WindowStartupLocation.CenterOwner; }
        d.Text(message);
        d.Button("Close", isDefault: true, cancel: true);
        d.ShowDialog();
    }
}

/// <summary>A password box that can show what was typed and says when Caps Lock is on.</summary>
sealed class SecretBox : StackPanel
{
    readonly PasswordBox hidden = new();
    readonly TextBox shown = new() { Visibility = Visibility.Collapsed };
    readonly CheckBox reveal = Form.Tip(new CheckBox { Content = "Show", Margin = new Thickness(8, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center }, "Shows what you typed instead of dots, until you untick it.");
    readonly TextBlock caps = new() { Text = "Caps Lock is on.", FontSize = 12, Margin = new Thickness(0, 3, 0, 0), Visibility = Visibility.Collapsed };

    public event Action? Changed;
    public string Password { get => hidden.Password; set => hidden.Password = value; }
    public bool Revealed { get => reveal.IsChecked == true; set { reveal.IsChecked = value; Swap(); } }

    public SecretBox(string name = "Password")
    {
        System.Windows.Automation.AutomationProperties.SetName(hidden, name);
        System.Windows.Automation.AutomationProperties.SetName(shown, name);
        var row = new DockPanel();
        DockPanel.SetDock(reveal, Dock.Right);
        row.Children.Add(reveal);
        var both = new Grid();
        both.Children.Add(hidden);
        both.Children.Add(shown);
        row.Children.Add(both);
        Children.Add(row);
        caps.SetResourceReference(TextBlock.ForegroundProperty, "Warn");
        Children.Add(caps);

        hidden.PasswordChanged += (_, _) => { if (!Revealed) Changed?.Invoke(); };
        shown.TextChanged += (_, _) => { if (Revealed && hidden.Password != shown.Text) { hidden.Password = shown.Text; Changed?.Invoke(); } };
        reveal.Click += (_, _) => { Swap(); Take(); };
        PreviewKeyUp += (_, _) => Caps();
        GotKeyboardFocus += (_, _) => Caps();
    }

    void Caps() => caps.Visibility = Keyboard.IsKeyToggled(Key.CapsLock) ? Visibility.Visible : Visibility.Collapsed;

    void Swap()
    {
        if (Revealed) shown.Text = hidden.Password;
        shown.Visibility = Revealed ? Visibility.Visible : Visibility.Collapsed;
        hidden.Visibility = Revealed ? Visibility.Hidden : Visibility.Visible;
        if (!Revealed) shown.Text = "";
    }

    public void Take()
    {
        if (Revealed) { shown.Focus(); shown.CaretIndex = shown.Text.Length; }
        else hidden.Focus();
    }
}

/// <summary>Asks the user on the UI thread on behalf of connection threads.</summary>
sealed class UiPrompter(Dispatcher dispatcher) : IPrompter
{
    readonly object oneAtATime = new();

    T Ask<T>(Func<T> show)
    {
        if (Env.NoUi) return default!;
        lock (oneAtATime) return dispatcher.Invoke(show);
    }

    static Dialog Prompt(string title)
    {
        var d = new Dialog(title) { Topmost = true };
        d.Loaded += (_, _) => d.Activate();
        return d;
    }

    static string Where(Target t) => $"{t.User}@{t.Host}" + (t.Port == 22 ? "" : $" port {t.Port}");

    public bool ConfirmHostKey(Target target, string keyType, string fingerprint, bool passwordAtStake) => Ask(() =>
    {
        var d = HostKey(target, keyType, fingerprint, passwordAtStake);
        d.Topmost = true;
        d.Loaded += (_, _) => d.Activate();
        return d.ShowDialog() == true;
    });

    /// <summary>The command that prints the same fingerprint on the server.</summary>
    internal static string FingerprintCommand(string keyType)
    {
        var kind = keyType.Contains("ed25519") ? "ed25519" : keyType.Contains("ecdsa") ? "ecdsa" : keyType.Contains("rsa") ? "rsa" : null;
        return kind == null ? "" : $"ssh-keygen -lf /etc/ssh/ssh_host_{kind}_key.pub";
    }

    internal static Dialog HostKey(Target target, string keyType, string fingerprint, bool passwordAtStake)
    {
        var d = new Dialog("New server");
        d.Text($"First connection to {target.Host}. Check that this fingerprint is the server's:");
        d.Add(new TextBox { Text = $"{keyType}\n{fingerprint}", IsReadOnly = true, Margin = new Thickness(0, 0, 0, 8) });
        var command = FingerprintCommand(keyType);
        if (command.Length > 0)
        {
            d.Text("To see it on the server itself:", dim: true).Margin = new Thickness(0, 0, 0, 2);
            var line = d.Add(new TextBox { Text = command, IsReadOnly = true, Margin = new Thickness(0, 0, 0, 8), FontSize = 12 });
            System.Windows.Automation.AutomationProperties.SetName(line, "Command to run on the server");
        }
        if (passwordAtStake)
            d.Text("Your password will be sent to this server. Continue only if you meant to visit it.")
                .SetResourceReference(TextBlock.ForegroundProperty, "Danger");
        d.Button("Trust and connect");
        d.Button("Cancel", cancel: true);
        return d;
    }

    Secret? AskSecret(string title, string message) => Ask(() =>
    {
        var d = Prompt(title);
        d.Text(message);
        var box = d.Add(new SecretBox());
        var remember = d.Add(new CheckBox { Content = "Remember", Margin = new Thickness(0, 10, 0, 0) });
        d.Button("OK", isDefault: true);
        d.Button("Cancel", cancel: true);
        d.Loaded += (_, _) => box.Take();
        return d.ShowDialog() == true ? new Secret(box.Password, remember.IsChecked == true) : null;
    });

    public Secret? AskPassword(Target target) => AskSecret("Password", $"Password for {Where(target)}");

    public Secret? AskPassphrase(Target target, string keyFile) =>
        AskSecret("Key passphrase", $"Passphrase for {keyFile}\n(connecting to {Where(target)})");

    public string? AskInteractive(Target target, string instruction, string prompt, bool echo) => Ask(() =>
    {
        var d = Prompt("Sign in");
        d.Text($"{Where(target)} asks:", dim: true);
        if (instruction.Trim().Length > 0) d.Text(instruction.Trim());
        d.Text(prompt.Trim());
        var plain = echo ? new TextBox() : null;
        var hidden = echo ? null : new SecretBox("Answer");
        d.Add((FrameworkElement?)plain ?? hidden!);
        d.Button("OK", isDefault: true);
        d.Button("Cancel", cancel: true);
        d.Loaded += (_, _) => { if (plain != null) plain.Focus(); else hidden!.Take(); };
        return d.ShowDialog() == true ? plain?.Text ?? hidden!.Password : null;
    });
}
