using System.Text.RegularExpressions;

namespace SSHExplorer.Core;

public static class Lifetime
{
    /// <summary>How long an un-kept connection survives with no window and no open file.</summary>
    public static readonly TimeSpan Grace = TimeSpan.FromSeconds(30);

    /// <summary>Whether to drop the connection now. The \\sshe path stays either way and reconnects on use.</summary>
    /// <summary>Time left before the connection is dropped; null while nothing is counting down.</summary>
    public static TimeSpan? Remaining(Rule rule, DateTime connectedUtc, DateTime lastUsedUtc, int openHandles,
        bool windowOpen, DateTime nowUtc)
    {
        if (rule.Mount == MountMode.Permanent || openHandles > 0 || (rule.Mount == MountMode.None && windowOpen)) return null;
        var left = rule.Mount == MountMode.Timed
            ? new[] { connectedUtc.AddMinutes(rule.TimedMinutes), lastUsedUtc.AddMinutes(rule.IdleMinutes) }.Max() - nowUtc
            : lastUsedUtc + Grace - nowUtc;
        return left > TimeSpan.Zero ? left : TimeSpan.Zero;
    }

    public static bool ShouldDisconnect(Rule rule, DateTime connectedUtc, DateTime lastUsedUtc, int openHandles,
        bool windowOpen, DateTime nowUtc) => rule.Mount switch
    {
        MountMode.Permanent => false,
        MountMode.Timed => openHandles == 0 && nowUtc - connectedUtc >= TimeSpan.FromMinutes(rule.TimedMinutes)
                           && nowUtc - lastUsedUtc >= TimeSpan.FromMinutes(rule.IdleMinutes),
        _ => openHandles == 0 && !windowOpen && nowUtc - lastUsedUtc >= Grace,
    };
}

public static class Links
{
    /// <summary>Splits \\sshe\share\rest; null for any other path.</summary>
    public static (string Share, string Tail)? SplitUnc(string path)
    {
        var m = Regex.Match(path, @"^\\\\sshe\\([^\\]+)(\\.*)?$", RegexOptions.IgnoreCase);
        return m.Success ? (m.Groups[1].Value, m.Groups[2].Value) : null;
    }

    static readonly Regex DriveFolder = new(@"^\\[A-Za-z]\$(\\|$)", RegexOptions.Compiled);

    public static string RemotePath(string rest) => PathMap.ToRemote(rest, DriveFolder.IsMatch(rest));

    /// <summary>The sshe:// link that opens the given \\sshe path.</summary>
    public static string? FromUnc(string path)
    {
        if (SplitUnc(path) is not { } unc || !UncPath.TryParseShare(unc.Share, out var user, out var host, out var port)) return null;
        var remote = RemotePath(unc.Tail);
        return new SshAddress(host, user, port == 22 ? null : port, remote == "/" ? "" : remote).ToUrl();
    }
}

/// <summary>The twelve Unix permission bits.</summary>
public static class UnixMode
{
    public static int Get(Renci.SshNet.Sftp.SftpFileAttributes a)
    {
        var bits = new[]
        {
            a.IsUIDBitSet, a.IsGroupIDBitSet, a.IsStickyBitSet,
            a.OwnerCanRead, a.OwnerCanWrite, a.OwnerCanExecute,
            a.GroupCanRead, a.GroupCanWrite, a.GroupCanExecute,
            a.OthersCanRead, a.OthersCanWrite, a.OthersCanExecute,
        };
        return bits.Aggregate(0, (mode, bit) => (mode << 1) | (bit ? 1 : 0));
    }

    public static void Set(Renci.SshNet.Sftp.SftpFileAttributes a, int mode)
    {
        bool Bit(int i) => (mode & (1 << i)) != 0;
        a.IsUIDBitSet = Bit(11); a.IsGroupIDBitSet = Bit(10); a.IsStickyBitSet = Bit(9);
        a.OwnerCanRead = Bit(8); a.OwnerCanWrite = Bit(7); a.OwnerCanExecute = Bit(6);
        a.GroupCanRead = Bit(5); a.GroupCanWrite = Bit(4); a.GroupCanExecute = Bit(3);
        a.OthersCanRead = Bit(2); a.OthersCanWrite = Bit(1); a.OthersCanExecute = Bit(0);
    }
}
