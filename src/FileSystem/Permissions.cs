using System;
using Renci.SshNet.Common;
using SSHExplorer.Core;

namespace SSHExplorer.FileSystem;

public sealed record ItemPermissions(int Mode, int Uid, int Gid, bool IsDirectory);

/// <summary>Unix permissions of items in a mounted share, for the Explorer property page.</summary>
public static class Permissions
{
    public static ItemPermissions Read(RemoteSession session, string remotePath)
    {
        session.Touch();
        var a = session.Run(c => c.GetAttributes(remotePath));
        return new ItemPermissions(UnixMode.Get(a), a.UserId, a.GroupId, a.IsDirectory);
    }

    /// <summary>
    /// With <paramref name="recursive"/>, folders get the mode as given; files get it without execute bits
    /// unless they were already executable. Links inside the folder are left alone.
    /// </summary>
    public static (int Changed, int Failed) Change(RemoteSession session, string remotePath, int mode, bool recursive)
    {
        if (mode is < 0 or > 4095) throw new ArgumentOutOfRangeException(nameof(mode));
        var tree = new RemoteTree(session, TimeSpan.Zero);
        var changed = 0;
        var failed = 0;

        void Apply(string path, int value)
        {
            session.Touch();
            try
            {
                session.Run(c =>
                {
                    var a = c.GetAttributes(path);
                    UnixMode.Set(a, value);
                    c.SetAttributes(path, a);
                });
                changed++;
            }
            catch (SshException e) when (e is not SshConnectionException) { failed++; }
        }

        void Walk(string folder, int depth)
        {
            if (depth > 64) return;
            try
            {
                foreach (var node in tree.List(folder, fresh: true).Values)
                {
                    if (node.IsLink) continue;
                    if (node.Attributes.IsDirectory)
                    {
                        Walk(node.Path, depth + 1);
                        Apply(node.Path, mode);
                    }
                    else Apply(node.Path, (UnixMode.Get(node.Attributes) & 0x49) != 0 ? mode : mode & ~0x49);
                }
            }
            catch (SshException e) when (e is not SshConnectionException) { failed++; }
        }

        var root = Read(session, remotePath);
        // Children first: taking away a folder's execute bit must not lock us out of it halfway.
        if (recursive && root.IsDirectory)
        {
            // Make sure the folder can be walked even if it is closed to its owner right now.
            if ((root.Mode & 0x140) != 0x140) Apply(remotePath, root.Mode | 0x1C0);
            Walk(remotePath, 0);
            changed = Math.Max(0, changed - ((root.Mode & 0x140) != 0x140 ? 1 : 0));
        }
        Apply(remotePath, mode);
        return (changed, failed);
    }
}
