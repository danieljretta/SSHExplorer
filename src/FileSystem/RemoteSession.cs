using System;
using System.IO;
using System.Net.Sockets;
using System.Threading;
using Renci.SshNet;
using Renci.SshNet.Common;
using SSHExplorer.Core;

namespace SSHExplorer.FileSystem;

/// <summary>One connection that can be dropped and is re-established when next needed.</summary>
public sealed class RemoteSession : IDisposable
{
    readonly Func<Connector.Connection> connect;
    readonly object gate = new();
    volatile Connector.Connection? connection;
    bool disposed;
    DateTime failedAt = DateTime.MinValue;
    long lastUsed = DateTime.UtcNow.Ticks;
    int openHandles;

    public RemoteSession(Func<Connector.Connection> connect, Connector.Connection? initial = null)
    {
        this.connect = connect;
        connection = initial;
    }

    /// <summary>Increases with every new connection, so open files know to reopen.</summary>
    public int Generation { get; private set; }
    public DateTime LastUsedUtc => new(Interlocked.Read(ref lastUsed), DateTimeKind.Utc);
    public int OpenHandles => Volatile.Read(ref openHandles);
    // No lock here: the settings window reads these, and a connect holding the lock may be waiting for
    // a prompt on that very window's thread.
    public bool Connected
    {
        get
        {
            try { return connection?.Client.IsConnected == true; }
            catch (ObjectDisposedException) { return false; }
        }
    }
    public Connector.Connection? Current => connection;

    public void Touch() => Interlocked.Exchange(ref lastUsed, DateTime.UtcNow.Ticks);
    public void HandleOpened() { Interlocked.Increment(ref openHandles); Touch(); }
    public void HandleClosed() { Interlocked.Decrement(ref openHandles); Touch(); }

    public SftpClient Client()
    {
        lock (gate)
        {
            if (disposed) throw new ObjectDisposedException(nameof(RemoteSession));
            if (connection?.Client.IsConnected == true) return connection.Client;
            // Explorer issues bursts of requests; do not repeat a failing sign-in (or its prompts) for each.
            if (DateTime.UtcNow - failedAt < TimeSpan.FromSeconds(10)) throw new SshConnectionException("Not connected.");
            connection?.Dispose();
            connection = null;
            try { connection = connect(); }
            catch { failedAt = DateTime.UtcNow; throw; }
            Generation++;
            return connection.Client;
        }
    }

    static bool IsConnectionFailure(Exception e) =>
        e is SshConnectionException or SocketException or ObjectDisposedException or SshOperationTimeoutException or IOException
        || (e is SshException && e.InnerException is SocketException);

    /// <summary>Runs an operation; if the connection turns out to be dead, reconnects and tries once more.</summary>
    public T Run<T>(Func<SftpClient, T> operation, bool retry = true)
    {
        var client = Client();
        try { return operation(client); }
        catch (Exception e) when (IsConnectionFailure(e))
        {
            Drop(client);
            if (!retry) throw;
            return operation(Client());
        }
    }

    public void Run(Action<SftpClient> operation, bool retry = true) =>
        Run(c => { operation(c); return 0; }, retry);

    void Drop(SftpClient client)
    {
        lock (gate)
        {
            if (connection?.Client != client) return;
            connection.Dispose();
            connection = null;
        }
    }

    /// <summary>The user asked for this server again: try now, whatever just failed.</summary>
    public void RetryNow()
    {
        lock (gate) failedAt = DateTime.MinValue;
    }

    /// <summary>Closes the connection; the next request reconnects.</summary>
    public void Disconnect()
    {
        lock (gate)
        {
            connection?.Dispose();
            connection = null;
            failedAt = DateTime.MinValue;
        }
    }

    public void Dispose()
    {
        Disconnect();
        lock (gate) disposed = true;
    }
}
