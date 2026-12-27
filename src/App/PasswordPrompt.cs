using System;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using SSHExplorer.Core;

namespace SSHExplorer.App;

/// <summary>The popup where the Windows password is typed so it can be checked. The page behind it never changes.</summary>
sealed class PasswordPrompt
{
    public Dialog Window { get; }
    public SecretBox Field { get; } = new("Windows password");
    public TextBlock Rules { get; }
    public TextBlock Result { get; }
    public bool Succeeded { get; private set; }
    readonly Func<string, (bool Ok, string Message)> confirm;

    /// <param name="confirm">Checks the typed password; it is handed over once and not kept here.</param>
    public PasswordPrompt(Window? owner, Func<string, (bool Ok, string Message)> confirm)
    {
        this.confirm = confirm;
        Window = new Dialog("Windows password", 440) { Owner = owner, WindowStartupLocation = owner != null ? WindowStartupLocation.CenterOwner : WindowStartupLocation.CenterScreen };
        Window.Text("Type your Windows account password so Windows can confirm it is yours. It is checked and then discarded: never saved or logged. A PIN does not work.");
        Window.Add(Field);
        Rules = Window.Text("", dim: true);
        Rules.Margin = new Thickness(0, 6, 0, 4);
        Result = Window.Text("");
        Result.SetResourceReference(TextBlock.ForegroundProperty, "Danger");
        Window.Button("Check and allow", Submit, isDefault: true);
        Window.Button("Cancel", cancel: true);
        Field.Changed += ShowRules;
        ShowRules();
    }

    /// <summary>Each rule with a tick or a cross, as the password is typed.</summary>
    public void ShowRules() =>
        Rules.Text = string.Join("   ", PasswordRules.Check(Field.Password).Select(r => (r.Met ? "\u2713 " : "\u2717 ") + r.Rule));

    public void Submit()
    {
        var typed = Field.Password;
        Field.Password = "";
        ShowRules();
        var (ok, message) = confirm(typed);
        typed = "";
        Result.Text = ok ? "" : message;
        if (!ok) return;
        Succeeded = true;
        if (Window.IsVisible) Window.DialogResult = true;
    }
}
