using System;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace SSHExplorer.App;

/// <summary>
/// One request line, one reply line, tab separated, over a pipe only the current user can open.
/// The Explorer property page (src/Shell) speaks the same protocol.
/// </summary>
static class Ipc
{
    static readonly UTF8Encoding Utf8 = new(false);

    static NamedPipeServerStream Create(bool first)
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User!,
            PipeAccessRights.FullControl, AccessControlType.Allow));
        return new NamedPipeServerStream(Env.Instance, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096, security);
    }

    public static void Serve(Func<string[], string> handle, CancellationToken stop)
    {
        var pipe = Create(true);
        Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                try { await pipe.WaitForConnectionAsync(stop); }
                catch (Exception e) when (e is OperationCanceledException or IOException or ObjectDisposedException)
                {
                    if (stop.IsCancellationRequested) break;
                    pipe.Dispose();
                    pipe = Create(false);
                    continue;
                }
                var connected = pipe;
                pipe = Create(false);
                _ = Task.Run(() => Answer(connected, handle));
            }
            pipe.Dispose();
        });
    }

    static void Answer(NamedPipeServerStream pipe, Func<string[], string> handle)
    {
        using (pipe)
        {
            try
            {
                var line = ReadLine(pipe);
                if (line == null) return;
                string reply;
                try { reply = handle(line.Split('\t')); }
                catch (Exception e) { Env.Log("request failed: " + e.Message); reply = "ERR\t" + Clean(e.Message); }
                var bytes = Utf8.GetBytes(reply + "\n");
                pipe.Write(bytes, 0, bytes.Length);
                pipe.WaitForPipeDrain();
            }
            catch (IOException) { }
        }
    }

    static string? ReadLine(Stream stream)
    {
        var buffer = new MemoryStream();
        int b;
        while ((b = stream.ReadByte()) >= 0 && b != '\n')
        {
            if (buffer.Length > 16 * 1024) return null;
            buffer.WriteByte((byte)b);
        }
        return b < 0 && buffer.Length == 0 ? null : Utf8.GetString(buffer.ToArray()).TrimEnd('\r');
    }

    public static string Clean(string text) => text.Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ');

    /// <summary>Sends to the running instance; null if there is none.</summary>
    public static string? Send(int timeoutMs, params string[] fields)
    {
        try
        {
            using var pipe = new NamedPipeClientStream(".", Env.Instance, PipeDirection.InOut);
            pipe.Connect(timeoutMs);
            // Refuse a pipe of this name made by another account.
            if (!pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier))!.Equals(WindowsIdentity.GetCurrent().Owner)
                && !pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier))!.Equals(WindowsIdentity.GetCurrent().User))
                return null;
            var bytes = Utf8.GetBytes(string.Join("\t", Array.ConvertAll(fields, Clean)) + "\n");
            pipe.Write(bytes, 0, bytes.Length);
            return ReadLine(pipe);
        }
        catch (Exception e) when (e is TimeoutException or IOException or UnauthorizedAccessException) { return null; }
    }
}
