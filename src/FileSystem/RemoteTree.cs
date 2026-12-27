using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.ExceptionServices;
using System.Threading.Tasks;
using Renci.SshNet.Common;
using Renci.SshNet.Sftp;
using SSHExplorer.Core;

namespace SSHExplorer.FileSystem;

/// <param name="Unsure">On a Windows server that will not say what is a junction: not safe to delete.</param>
public sealed record Node(string Name, string Path, SftpFileAttributes Attributes, bool IsLink, ISftpFile? Entry, bool Unsure = false);

/// <summary>
/// Path operations with a short-lived listing cache. SSH.NET resolves links (REALPATH) before acting on
/// a path, so GetAttributes, DeleteFile and RenameFile all reach a link's TARGET. Only entries from a
/// parent listing refer to the link itself, so links are always handled through those.
/// </summary>
public sealed class RemoteTree(RemoteSession session, TimeSpan? lifetime = null)
{
    readonly TimeSpan ttl = lifetime ?? TimeSpan.FromSeconds(4);
    readonly Dictionary<string, Listing> cache = new(StringComparer.Ordinal);

    sealed class Listing
    {
        public DateTime Expires;
        public Dictionary<string, Node> Items = null!;
        public readonly HashSet<string> Dirty = new(StringComparer.Ordinal);
    }

    // Windows' "safe save" and many editors move the old file aside before putting the new one in place.
    readonly Dictionary<string, (DateTime Expires, int Mode)> movedAway = new(StringComparer.Ordinal);

    /// <summary>Gives a file the permissions of the one that was just moved away from the same path.</summary>
    public void RestoreMode(string path)
    {
        int mode;
        lock (movedAway)
        {
            if (!movedAway.TryGetValue(path, out var old)) return;
            movedAway.Remove(path);
            if (old.Expires < DateTime.UtcNow) return;
            mode = old.Mode;
        }
        SetMode(path, mode);
    }

    public void SetMode(string path, int mode)
    {
        try
        {
            session.Run(c =>
            {
                var a = c.GetAttributes(path);
                UnixMode.Set(a, mode);
                c.SetAttributes(path, a);
            });
            Changed(path);
        }
        catch (SshException e) when (e is not SshConnectionException) { }
    }

    public static (string Parent, string Name) Split(string path)
    {
        var cut = path.LastIndexOf('/');
        return (cut <= 0 ? "/" : path.Substring(0, cut), path.Substring(cut + 1));
    }

    static string Join(string parent, string name) => parent.TrimEnd('/') + "/" + name;

    public void Invalidate(string? path = null)
    {
        lock (cache)
        {
            if (path == null) { cache.Clear(); return; }
            cache.Remove(path);
            cache.Remove(Split(path).Parent);
        }
    }

    /// <summary>
    /// We changed this one item (not a link's own identity): ask about it alone next time, rather than
    /// reading its whole folder again.
    /// </summary>
    public void Changed(string path)
    {
        var (parent, name) = Split(path);
        lock (cache)
            if (cache.TryGetValue(parent, out var listing)) listing.Dirty.Add(name);
    }

    // The dictionaries handed out are never modified; a change makes a new one.
    void Put(string parent, string name, Node? node)
    {
        lock (cache)
        {
            if (!cache.TryGetValue(parent, out var listing)) return;
            var items = new Dictionary<string, Node>(listing.Items, StringComparer.Ordinal);
            if (node == null) items.Remove(name);
            else items[name] = node;
            listing.Items = items;
            listing.Dirty.Remove(name);
        }
    }

    Listing? Cached(string path)
    {
        lock (cache)
            return cache.TryGetValue(path, out var hit) && hit.Expires > DateTime.UtcNow ? hit : null;
    }

    void Refresh(string parent, string name)
    {
        var path = Join(parent, name);
        Node? before = null;
        lock (cache)
            if (cache.TryGetValue(parent, out var listing)) listing.Items.TryGetValue(name, out before);
        try
        {
            var attributes = session.Run(c => c.GetAttributes(path));
            Put(parent, name, new Node(name, path, attributes, before?.IsLink ?? false, before?.Entry, before?.Unsure ?? false));
        }
        catch (SftpPathNotFoundException) { Put(parent, name, before is { IsLink: true } ? before : null); }
    }

    public IReadOnlyDictionary<string, Node> List(string path, bool fresh = false)
    {
        if (!fresh && Cached(path) is { } hit)
        {
            string[] dirty;
            lock (cache) dirty = hit.Dirty.ToArray();
            foreach (var name in dirty) Refresh(path, name);
            lock (cache) return hit.Items;
        }

        var items = session.Run(client =>
        {
            var entries = client.ListDirectory(path)
                // A server must not be able to name its way out of the folder it is listing.
                .Where(e => e.Name is not ("." or ".." or "") && e.Name.IndexOf('/') < 0)
                .ToList();
            // Show what each link points to; a broken or looping link stays as the link. Asked for
            // side by side, because one after another is slow on a distant server.
            var targets = new ConcurrentDictionary<string, SftpFileAttributes>(StringComparer.Ordinal);
            try
            {
                Parallel.ForEach(entries.Where(e => e.Attributes.IsSymbolicLink), new ParallelOptions { MaxDegreeOfParallelism = 16 }, e =>
                {
                    try { targets[e.Name] = client.GetAttributes(Join(path, e.Name)); }
                    catch (SshException ex) when (ex is not SshConnectionException) { }
                });
            }
            catch (AggregateException all) { ExceptionDispatchInfo.Capture(all.InnerExceptions[0]).Throw(); }

            // "/" on a Windows server is the list of drives.
            var windows = session.Current is { WindowsRemote: true } && path != "/" && entries.Count > 0;
            var junctions = windows ? session.Current!.ReparsePoints(path) : null;
            return entries.ToDictionary(e => e.Name, e => new Node(e.Name, Join(path, e.Name),
                targets.TryGetValue(e.Name, out var target) ? target : e.Attributes,
                e.Attributes.IsSymbolicLink || junctions?.Contains(e.Name) == true, e,
                windows && junctions == null), StringComparer.Ordinal);
        });
        lock (cache)
        {
            if (cache.Count > 200) cache.Clear();
            cache[path] = new Listing { Expires = DateTime.UtcNow + ttl, Items = items };
        }
        return items;
    }

    public Node? Find(string path)
    {
        if (path == "/") return new Node("", "/", session.Run(c => c.GetAttributes("/")), false, null);
        var (parent, name) = Split(path);
        try
        {
            var cached = Cached(path: parent) != null;
            if (List(parent).TryGetValue(name, out var node)) return node;
            if (!cached) return null;
            // It may have just been made on the server: ask about this one item before saying no.
            session.Run(client => client.GetAttributes(path));
            return List(parent, fresh: true).TryGetValue(name, out node) ? node : null;
        }
        catch (SftpPathNotFoundException) { return null; }
        catch (SftpPermissionDeniedException)
        {
            // A folder that can be entered but not listed: ask about the item directly.
            try { return new Node(name, path, session.Run(c => c.GetAttributes(path)), false, null, session.Current?.WindowsRemote == true); }
            catch (SftpPathNotFoundException) { return null; }
        }
    }

    /// <summary>Deletes the item itself: for a link, only the link.</summary>
    public void Delete(string path)
    {
        // What is a link comes from a listing at most a couple of seconds old.
        var folder = Split(path).Parent;
        if (Cached(folder) is { } old && old.Expires - DateTime.UtcNow < ttl - TimeSpan.FromSeconds(2))
            Invalidate(path);
        var node = Find(path) ?? throw new SftpPathNotFoundException(path);
        if (node.Unsure) throw new System.IO.IOException("the server does not say which folders are junctions");
        session.Run(client =>
        {
            if (node.IsLink) node.Entry!.Delete();
            else if (node.Attributes.IsDirectory) client.DeleteDirectory(path);
            else client.DeleteFile(path);
        }, retry: false);
        var (parent, name) = Split(path);
        Put(parent, name, null);
        lock (cache) cache.Remove(path);
    }
    public void Rename(string from, string to, bool replace)
    {
        var source = Find(from) ?? throw new SftpPathNotFoundException(from);
        var target = from == to ? null : Find(to);
        if (target != null)
        {
            if (!replace) throw new System.IO.IOException("Target exists.");
            if (target.IsLink) Delete(to); // replace the link, not what it points to
            // Editors also save by renaming a new file over the old one: keep the old permissions.
            else if (!source.IsLink && !target.Attributes.IsDirectory) SetMode(from, UnixMode.Get(target.Attributes));
            else if (source.IsLink) Delete(to);
        }
        session.Run(client =>
        {
            if (source.IsLink) source.Entry!.MoveTo(to);
            else
            {
                try { client.RenameFile(from, to, isPosix: replace); }
                catch (NotSupportedException)
                {
                    if (replace && client.Exists(to)) client.DeleteFile(to);
                    client.RenameFile(from, to);
                }
            }
        }, retry: false);
        if (!source.IsLink && !source.Attributes.IsDirectory)
        {
            if (target == null) RestoreMode(to);
            lock (movedAway)
            {
                if (movedAway.Count > 100) movedAway.Clear();
                movedAway[from] = (DateTime.UtcNow.AddSeconds(5), UnixMode.Get(source.Attributes));
            }
        }
        // Links and folders: forget what was known. A plain file only changes its own two entries.
        if (source.IsLink || target is { IsLink: true }) { Invalidate(from); Invalidate(to); }
        else if (source.Attributes.IsDirectory) Invalidate();
        else
        {
            var (parent, name) = Split(from);
            Put(parent, name, null);
            Changed(to);
        }
    }
}
