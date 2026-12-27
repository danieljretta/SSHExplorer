using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using Fsp;
using Renci.SshNet.Common;
using Renci.SshNet.Sftp;
using SSHExplorer.Core;
using FileInfo = Fsp.Interop.FileInfo;
using VolumeInfo = Fsp.Interop.VolumeInfo;

namespace SSHExplorer.FileSystem;

sealed class Handle
{
    public string Path = "";
    public bool IsDirectory;
    public bool Writable;
    public bool Counted = true;
    public SftpFileStream? Stream;
    public int Generation;
    public List<(string Name, FileInfo Info)>? Listing;
}

public sealed class SftpFs : FileSystemBase
{
    const int Ok = 0;
    const int NotFound = unchecked((int)0xC0000034);
    const int AccessDenied = unchecked((int)0xC0000022);
    const int Collision = unchecked((int)0xC0000035);
    const int NotEmpty = unchecked((int)0xC0000101);
    const int EndOfFile = unchecked((int)0xC0000011);
    const int IoError = unchecked((int)0xC00000E9);
    const int Disconnected = unchecked((int)0xC000020C);
    const int WriteProtected = unchecked((int)0xC00000A2);
    const uint SymlinkTag = 0xA000000C;
    readonly ShareOptions options;

    readonly RemoteSession session;
    readonly RemoteTree tree;
    readonly bool windowsRemote;
    readonly byte[] security = BuildSecurity();
    readonly Action<string> log;

    readonly Action<string> refused;
    readonly System.Collections.Concurrent.ConcurrentDictionary<string, ulong> sizes = new(StringComparer.Ordinal);
    ulong totalSpace, freeSpace;
    DateTime spaceExpires;

    public SftpFs(RemoteSession session, bool windowsRemote, Action<string>? log = null, Action<string>? refused = null,
        ShareOptions? options = null)
    {
        this.options = options ?? new ShareOptions();
        this.refused = refused ?? (_ => { });
        this.session = session;
        this.windowsRemote = windowsRemote;
        this.log = log ?? (_ => { });
        tree = new RemoteTree(session);
    }

    static byte[] BuildSecurity()
    {
        // Only the signed-in user (and the system) may use the mount.
        var sid = WindowsIdentity.GetCurrent().User!.Value;
        var sd = new RawSecurityDescriptor($"O:{sid}G:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)");
        var bytes = new byte[sd.BinaryLength];
        sd.GetBinaryForm(bytes, 0);
        return bytes;
    }

    string Remote(string windowsPath) => PathMap.ToRemote(windowsPath, windowsRemote);

    string WindowsName(string name, bool atRoot) =>
        windowsRemote && atRoot && name.Length == 2 && name[1] == ':' ? name[0] + "$" : PathMap.ToWindowsName(name);

    FileInfo Info(SftpFileAttributes a, bool link, string name)
    {
        var dir = a.IsDirectory;
        var size = dir || a.IsSymbolicLink ? 0UL : (ulong)Math.Max(0, a.Size);
        var time = a.LastWriteTimeUtc.Year < 1602 ? 0UL : (ulong)a.LastWriteTimeUtc.ToFileTimeUtc();
        uint flags = dir ? (uint)FileAttributes.Directory : (uint)FileAttributes.Archive;
        if (!dir && !a.OwnerCanWrite) flags |= (uint)FileAttributes.ReadOnly;
        if (options.HideDotFiles && name.Length > 1 && name[0] == '.') flags |= (uint)FileAttributes.Hidden;
        // Labelled as a link so that deleting it in Windows removes the link and does not walk into the
        // target. Opening it is still handled here, so it works without Windows symlink evaluation.
        if (link) flags |= (uint)FileAttributes.ReparsePoint;
        return new FileInfo
        {
            FileAttributes = flags,
            ReparseTag = link ? SymlinkTag : 0,
            FileSize = size,
            AllocationSize = (size + 4095) / 4096 * 4096,
            CreationTime = time,
            LastAccessTime = time,
            LastWriteTime = time,
            ChangeTime = time,
        };
    }

    Node Require(string path) => tree.Find(path) ?? throw new SftpPathNotFoundException(path);

    FileInfo InfoFor(string path)
    {
        var n = Require(path);
        return Info(n.Attributes, n.IsLink, n.Name);
    }

    public override int ExceptionHandler(Exception ex)
    {
        if (ex is SftpPathNotFoundException) return NotFound;
        // Say which operation failed: the server's own message is often just "Failure".
        var during = new System.Diagnostics.StackTrace(ex).GetFrames()?.Select(f => f.GetMethod())
            .LastOrDefault(m => m?.DeclaringType == typeof(SftpFs) || m?.DeclaringType == typeof(RemoteTree))?.Name;
        log($"{ex.GetType().Name} in {during ?? "?"}: {ex.Message}");
        return ex switch
        {
            SftpPermissionDeniedException => AccessDenied,
            SshAuthenticationException or SignInCancelledException or HostKeyRejectedException => AccessDenied,
            SshConnectionException or System.Net.Sockets.SocketException or SshOperationTimeoutException => Disconnected,
            _ => IoError,
        };
    }

    public override int GetVolumeInfo(out VolumeInfo info)
    {
        info = default;
        info.TotalSize = 1UL << 40;
        info.FreeSize = 1UL << 39;
        // Never reconnect just to report free space: Explorer asks all the time, so remember it too.
        if (session.Connected && DateTime.UtcNow > spaceExpires)
        {
            try
            {
                var s = session.Current!.Client.GetStatus(session.Current.Home);
                (totalSpace, freeSpace, spaceExpires) = (s.TotalBlocks * s.BlockSize, s.AvailableBlocks * s.BlockSize, DateTime.UtcNow.AddSeconds(15));
            }
            catch (Exception e) when (e is SshException or NotSupportedException or InvalidOperationException) { spaceExpires = DateTime.UtcNow.AddSeconds(15); }
        }
        if (totalSpace > 0) (info.TotalSize, info.FreeSize) = (totalSpace, freeSpace);
        info.SetVolumeLabel("SSHExplorer");
        return Ok;
    }

    public override int GetSecurityByName(string name, out uint attributes, ref byte[] descriptor)
    {
        // WinFsp treats the reparse attribute specially here; we follow links ourselves.
        attributes = InfoFor(Remote(name)).FileAttributes & ~(uint)FileAttributes.ReparsePoint;
        if (descriptor != null) descriptor = security;
        return Ok;
    }

    public override int GetSecurity(object node, object desc, ref byte[] descriptor)
    {
        descriptor = security;
        return Ok;
    }

    public override int SetSecurity(object node, object desc, AccessControlSections sections, byte[] descriptor) => Ok;

    public override int Open(string name, uint options, uint access, out object node, out object desc,
        out FileInfo info, out string normalized)
    {
        var item = Require(Remote(name));
        node = null!;
        normalized = null!;
        desc = new Handle { Path = item.Path, IsDirectory = item.Attributes.IsDirectory };
        info = Info(item.Attributes, item.IsLink, item.Name);
        session.HandleOpened();
        return Ok;
    }

    public override int Create(string name, uint options, uint access, uint attributes, byte[] descriptor,
        ulong allocation, out object node, out object desc, out FileInfo info, out string normalized)
    {
        var path = Remote(name);
        node = null!; desc = null!; info = default; normalized = null!;
        if (tree.Find(path) != null) return Collision;
        if (this.options.ReadOnly) return WriteProtected;
        var directory = (options & 1) != 0; // FILE_DIRECTORY_FILE
        var h = new Handle { Path = path, IsDirectory = directory, Writable = true };
        session.Run(c =>
        {
            if (directory) c.CreateDirectory(path);
            else h.Stream = c.Open(path, FileMode.CreateNew, FileAccess.ReadWrite);
        }, retry: false);
        h.Generation = session.Generation;
        sizes[path] = 0;
        tree.Changed(path);
        if (!directory) tree.RestoreMode(path);
        desc = h;
        info = InfoFor(path);
        session.HandleOpened();
        return Ok;
    }

    // Caller holds lock(h).
    SftpFileStream StreamFor(Handle h, bool write)
    {
        var client = session.Client();
        if (h.Stream != null && h.Generation == session.Generation && (!write || h.Writable)) return h.Stream;
        CloseStream(h);
        h.Stream = client.Open(h.Path, FileMode.Open, write ? FileAccess.ReadWrite : FileAccess.Read);
        h.Writable = write;
        h.Generation = session.Generation;
        return h.Stream;
    }

    /// <summary>Whether the handle's stream belongs to the connection that is up now.</summary>
    bool Live(Handle h) => h.Stream != null && h.Generation == session.Generation && session.Connected;

    void CloseStream(Handle h)
    {
        var s = h.Stream;
        var live = Live(h);
        h.Stream = null;
        // A stream from a dropped connection is left alone: asking to close it waits for a reply that
        // can never come. Its data was flushed as it was written.
        if (s == null || !live) return;
        var closing = System.Threading.Tasks.Task.Run(() =>
        {
            try { s.Dispose(); }
            catch (Exception e) when (e is SshException or ObjectDisposedException or InvalidOperationException or System.Net.Sockets.SocketException) { }
        });
        // Never hold up Windows for long on a server that has stopped answering.
        if (!closing.Wait(TimeSpan.FromSeconds(5))) log("closing a file timed out: " + h.Path);
    }

    T WithStream<T>(Handle h, bool write, Func<SftpFileStream, T> action)
    {
        session.Touch();
        lock (h)
            return session.Run(_ => action(StreamFor(h, write)));
    }

    public override int Read(object node, object desc, IntPtr buffer, ulong offset, uint length, out uint done)
    {
        var h = (Handle)desc;
        var data = new byte[length];
        var total = WithStream(h, false, s =>
        {
            var n = 0;
            s.Position = (long)offset;
            int r;
            while (n < data.Length && (r = s.Read(data, n, data.Length - n)) > 0) n += r;
            return n;
        });
        System.Runtime.InteropServices.Marshal.Copy(data, 0, buffer, total);
        done = (uint)total;
        return total == 0 && length > 0 ? EndOfFile : Ok;
    }

    public override int Write(object node, object desc, IntPtr buffer, ulong offset, uint length, bool toEnd,
        bool constrained, out uint done, out FileInfo info)
    {
        var h = (Handle)desc;
        if (options.ReadOnly) { done = 0; info = default; return WriteProtected; }
        var data = new byte[length];
        System.Runtime.InteropServices.Marshal.Copy(buffer, data, 0, (int)length);
        var (written, size) = WithStream(h, true, s =>
        {
            // Asking the server for the size before every block would double an upload's round trips.
            // It is asked again whenever the answer decides how much gets written.
            var current = sizes.TryGetValue(h.Path, out var cached) && !toEnd && !(constrained && offset + length > cached)
                ? cached : (ulong)s.Length;
            var at = toEnd ? current : offset;
            var count = length;
            if (constrained) count = at >= current ? 0 : (uint)Math.Min(count, current - at);
            if (count > 0)
            {
                s.Position = (long)at;
                s.Write(data, 0, (int)count);
                s.Flush();
            }
            var after = Math.Max(current, count > 0 ? at + count : current);
            sizes[h.Path] = after;
            return (count, after);
        });
        tree.Changed(h.Path);
        done = written;
        // Work the result out here: asking the server after every block would double the traffic.
        var now = (ulong)DateTime.UtcNow.ToFileTimeUtc();
        info = new FileInfo
        {
            FileAttributes = (uint)FileAttributes.Archive,
            FileSize = size,
            AllocationSize = (size + 4095) / 4096 * 4096,
            CreationTime = now, LastAccessTime = now, LastWriteTime = now, ChangeTime = now,
        };
        return Ok;
    }

    public override int Overwrite(object node, object desc, uint attributes, bool replace, ulong allocation,
        out FileInfo info) => SetFileSize(node, desc, 0, false, out info);

    public override int SetFileSize(object node, object desc, ulong size, bool allocationOnly, out FileInfo info)
    {
        var h = (Handle)desc;
        if (options.ReadOnly) { info = default; return WriteProtected; }
        WithStream(h, true, s =>
        {
            if (!allocationOnly || size < (ulong)s.Length) s.SetLength((long)size);
            s.Flush();
            sizes.TryRemove(h.Path, out _);
            return 0;
        });
        tree.Changed(h.Path);
        info = InfoFor(h.Path);
        return Ok;
    }

    public override int Flush(object node, object desc, out FileInfo info)
    {
        info = default;
        if (desc is not Handle h) return Ok;
        lock (h) if (Live(h)) h.Stream!.Flush();
        info = InfoFor(h.Path);
        return Ok;
    }

    public override int GetFileInfo(object node, object desc, out FileInfo info)
    {
        info = InfoFor(((Handle)desc).Path);
        return Ok;
    }

    public override int SetBasicInfo(object node, object desc, uint attributes, ulong creation, ulong access,
        ulong write, ulong change, out FileInfo info)
    {
        var h = (Handle)desc;
        var item = Require(h.Path);
        // WinFsp: all ones means "leave alone"; 0 means all attributes were cleared.
        bool? readOnly = attributes == uint.MaxValue || item.Attributes.IsDirectory
            ? null : (attributes & (uint)FileAttributes.ReadOnly) != 0;
        var modeChanges = readOnly is { } r && r == item.Attributes.OwnerCanWrite;
        if (options.ReadOnly && (modeChanges || (write != 0 && write != ulong.MaxValue))) { info = default; return WriteProtected; }
        if ((write != 0 && write != ulong.MaxValue) || modeChanges)
        {
            lock (h) if (Live(h)) h.Stream!.Flush();
            try
            {
                session.Run(c =>
                {
                    var a = c.GetAttributes(h.Path);
                    if (write != 0 && write != ulong.MaxValue) a.LastWriteTimeUtc = DateTime.FromFileTimeUtc((long)write);
                    if (modeChanges)
                    {
                        a.OwnerCanWrite = !readOnly!.Value;
                        if (readOnly.Value) a.GroupCanWrite = a.OthersCanWrite = false;
                    }
                    c.SetAttributes(h.Path, a);
                });
            }
            // Not the owner: copying a file should still succeed even if its time cannot be set.
            catch (SftpPermissionDeniedException) when (!modeChanges) { }
            tree.Changed(h.Path);
        }
        info = InfoFor(h.Path);
        return Ok;
    }

    public override int CanDelete(object node, object desc, string name)
    {
        var h = (Handle)desc;
        if (options.ReadOnly) return WriteProtected;
        var item = Require(h.Path);
        if (item.Unsure) return AccessDenied;
        if (item.IsLink || !item.Attributes.IsDirectory) return Ok;
        return tree.List(h.Path, fresh: true).Count > 0 ? NotEmpty : Ok;
    }

    public override int Rename(object node, object desc, string name, string newName, bool replace)
    {
        var h = (Handle)desc;
        if (options.ReadOnly) return WriteProtected;
        var (from, to) = (Remote(name), Remote(newName));
        if (!replace && from != to && tree.Find(to) != null) return Collision;
        lock (h) CloseStream(h);
        tree.Rename(from, to, replace);
        sizes.Clear();
        h.Path = to;
        return Ok;
    }

    public override void Cleanup(object node, object desc, string name, uint flags)
    {
        if (desc is not Handle h) return;
        // Count here: Windows may delay the final Close long after the program closed the file.
        Release(h);
        // A Windows server keeps a file locked while it is open there, and WinFsp may not call Close for a
        // long time. A later paged read or write simply reopens it.
        if (windowsRemote) lock (h) CloseStream(h);
        if ((flags & CleanupDelete) == 0 || options.ReadOnly) return;
        try
        {
            lock (h) CloseStream(h);
            tree.Delete(h.Path);
        }
        catch (Exception ex)
        {
            ExceptionHandler(ex);
            // Windows has already counted the delete as done, so say otherwise.
            var why = ex is SftpPermissionDeniedException ? "permission denied" : ex.Message;
            refused($"Not deleted: {RemoteTree.Split(h.Path).Name} ({why}). Press F5 to see it again.");
        }
    }

    public override void Close(object node, object desc)
    {
        if (desc is not Handle h) return;
        try { lock (h) CloseStream(h); }
        catch (Exception ex) { ExceptionHandler(ex); }
        sizes.TryRemove(h.Path, out _);
        Release(h);
    }

    void Release(Handle h)
    {
        lock (h)
        {
            if (!h.Counted) return;
            h.Counted = false;
        }
        session.HandleClosed();
    }

    public override bool ReadDirectoryEntry(object node, object desc, string pattern, string marker,
        ref object context, out string name, out FileInfo info)
    {
        var h = (Handle)desc;
        if (context == null)
        {
            if (h.Listing == null || marker == null)
            {
                session.Touch();
                var atRoot = h.Path == "/";
                // A search for particular names can use what was just read; a plain listing is new.
                h.Listing = tree.List(h.Path, fresh: marker == null && (pattern == null || pattern == "*")).Values
                    .Select(n => (WindowsName(n.Name, atRoot), Info(n.Attributes, n.IsLink, n.Name)))
                    .OrderBy(e => e.Item1, StringComparer.Ordinal)
                    .ToList();
            }
            var start = marker == null ? 0 : h.Listing.FindIndex(e => string.CompareOrdinal(e.Name, marker) > 0);
            context = start < 0 ? h.Listing.Count : start;
        }
        var i = (int)context;
        if (i >= h.Listing!.Count) { name = null!; info = default; return false; }
        (name, info) = h.Listing[i];
        context = i + 1;
        return true;
    }
}
