using System;
using System.Runtime.InteropServices;
using SSHExplorer.Core;

namespace SSHExplorer.App;

/// <summary>Checks the password of the Windows account that runs this program, before password sign-in to this PC is allowed.</summary>
static class WindowsAccount
{
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool LogonUser(string user, string domain, string password, int logonType, int provider, out IntPtr token);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr handle);

    const int LogonNetwork = 3, ProviderDefault = 0;

    /// <summary>Whether this really is the account's password. It is asked of Windows once and not kept.</summary>
    public static (bool Ok, string Message) Verify(string password)
    {
        if (!LogonUser(Environment.UserName, Environment.UserDomainName, password, LogonNetwork, ProviderDefault, out var token))
        {
            return Marshal.GetLastWin32Error() switch
            {
                1326 => (false, "That is not this account's password."),
                1327 => (false, "Windows does not allow this account to sign in with a password (it may have none, or only a PIN)."),
                1331 => (false, "This account is disabled."),
                1909 or 1328 => (false, "This account is locked or restricted right now."),
                var code => (false, $"Windows could not check it (error {code})."),
            };
        }
        CloseHandle(token);
        return (true, "");
    }

    /// <summary>
    /// The whole check: strong enough, then really the account's. Only on success is the date saved;
    /// the password itself is never saved or logged.
    /// </summary>
    public static (bool Ok, string Message) Confirm(Store store, string password, Func<string, (bool Ok, string Message)> verify)
    {
        if (PasswordRules.Problem(password) is { } weak) return (false, weak);
        var (ok, message) = verify(password);
        if (!ok) return (false, message);
        store.UpdateServer(s => s.PasswordChecked = DateTime.UtcNow);
        return (true, "Password accepted.");
    }
}
