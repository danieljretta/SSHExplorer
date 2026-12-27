using System.Text;
using Renci.SshNet;

namespace SSHExplorer.Core;

/// <summary>The local end of a terminal.</summary>
public interface IScreen
{
    (uint Columns, uint Rows) Size { get; }
    /// <summary>Waits for typing; keys such as arrows arrive as escape sequences. 0 when there is no more.</summary>
    int Read(char[] buffer);
    void Write(char[] buffer, int count);
}

/// <summary>The session behind "Open terminal here".</summary>
public static class Terminal
{
    /// <summary>
    /// What is typed for the user so the shell starts in <paramref name="folder"/>; null to leave it where
    /// it is. Folder names come from the server, so one holding characters a shell might act on is not used.
    /// </summary>
    public static string? ChangeFolder(string folder)
    {
        if (folder is "" or "/" || folder.Any(char.IsControl)) return null;
        // Nowhere in particular: stay where the server puts the user.
        if (folder.Length == 0) return null;
        // "/C:/..." is how a Windows server's drives are written.
        if (folder.Length >= 3 && folder[0] == '/' && char.IsLetter(folder[1]) && folder[2] == ':')
        {
            var path = folder.Substring(1).Replace('/', '\\');
            if (path.Length == 2) path += "\\";
            // The server's shell may be cmd or PowerShell: "pushd" means the same to both, and these
            // characters mean something to one of them.
            return path.IndexOfAny(['"', '%', '$', '`', '!', '^']) >= 0 ? null : $"pushd \"{path}\"";
        }
        // fish reads backslashes inside single quotes, and csh reads "!".
        if (folder.IndexOfAny(['\\', '!']) >= 0) return null;
        // The leading space keeps it out of most shell histories.
        return $" cd -- '{folder.Replace("'", "'\\''")}'";
    }

    /// <summary>
    /// Runs a shell on a signed-in client until it ends. True if the shell finished by itself. If the
    /// connection is lost it says so, waits for Enter and returns false.
    /// </summary>
    public static bool Run(SshClient client, string folder, IScreen screen)
    {
        var size = screen.Size;
        using var shell = client.CreateShellStream("xterm-256color", size.Columns, size.Rows, 0, 0, 16384);
        var lost = false;
        client.ErrorOccurred += (_, _) => { lost = true; shell.Dispose(); };

        var sending = new object();
        void Send(byte[] data, int count)
        {
            lock (sending)
            {
                shell.Write(data, 0, count);
                shell.Flush();
            }
        }

        // The folder is typed once the server has gone quiet, so that it shows once, at the prompt.
        var line = ChangeFolder(folder) is { } change ? Encoding.UTF8.GetBytes(change + "\r") : null;
        // It goes ahead of anything the user types, however early they start.
        void GoToFolder()
        {
            lock (sending)
            {
                if (line is not { } start) return;
                line = null;
                Send(start, start.Length);
            }
        }
        using var atPrompt = new Timer(_ =>
        {
            try { GoToFolder(); }
            catch (Exception e) when (Ended(e)) { }
        }, null, 5000, Timeout.Infinite);

        // One thread reads the keyboard throughout: a second reader would lose keys to the first.
        var over = false;
        var typing = new Thread(() =>
        {
            var chars = new char[1024];
            var bytes = new byte[Encoding.UTF8.GetMaxByteCount(chars.Length)];
            // Keeps the two halves of a character together when they arrive apart.
            var encoder = Encoding.UTF8.GetEncoder();
            int n;
            while ((n = screen.Read(chars)) > 0)
            {
                if (!Volatile.Read(ref over))
                {
                    try
                    {
                        GoToFolder();
                        Send(bytes, encoder.GetBytes(chars, 0, n, bytes, 0, false));
                        continue;
                    }
                    catch (Exception e) when (Ended(e)) { }
                }
                if (Array.IndexOf(chars, '\r', 0, n) >= 0) return;
            }
        }) { IsBackground = true };
        typing.Start();

        using var resize = new Timer(_ =>
        {
            var now = screen.Size;
            if (now.Equals(size)) return;
            size = now;
            try { shell.ChangeWindowSize(now.Columns, now.Rows, 0, 0); }
            catch (Exception e) when (e is ObjectDisposedException or Renci.SshNet.Common.SshException or InvalidOperationException) { }
        }, null, 200, 200);

        var received = new byte[16384];
        var text = new char[Encoding.UTF8.GetMaxCharCount(received.Length)];
        var decoder = Encoding.UTF8.GetDecoder();
        try
        {
            int n;
            while ((n = shell.Read(received, 0, received.Length)) > 0)
            {
                screen.Write(text, decoder.GetChars(received, 0, n, text, 0));
                if (line != null) atPrompt.Change(300, Timeout.Infinite);
            }
        }
        catch (ObjectDisposedException) { }
        if (!lost && client.IsConnected) return true;

        Volatile.Write(ref over, true);
        var message = "\r\n\r\nConnection lost.\r\nPress Enter to close.\r\n".ToCharArray();
        screen.Write(message, message.Length);
        typing.Join();
        return false;
    }

    /// <summary>What writing to a session that has just ended can throw.</summary>
    static bool Ended(Exception e) =>
        e is IOException or ObjectDisposedException or InvalidOperationException or Renci.SshNet.Common.SshException;
}
