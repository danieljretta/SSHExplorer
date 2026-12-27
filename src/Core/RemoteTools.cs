using System.Text;
using Renci.SshNet;
using Renci.SshNet.Sftp;

namespace SSHExplorer.Core;

/// <summary>Plain remote file and command operations, for the command line. Nothing here asks questions.</summary>
public static class RemoteTools
{
    /// <summary>A file is there already and the caller did not say to replace it.</summary>
    public sealed class AlreadyExistsException(string message) : IOException(message);

    public sealed record Entry(string Name, string Path, bool IsDirectory, bool IsLink, long Size, DateTime ModifiedUtc, string Mode);

    /// <summary>Where a path given on the command line points. Empty and "~" are the home folder; relative paths start there.</summary>
    public static string Resolve(Connector.Connection c, string? path)
    {
        if (string.IsNullOrEmpty(path) || path == "~") return c.Home;
        if (path!.StartsWith("~/")) return Join(c.Home, path.Substring(2));
        if (path.StartsWith("/")) return path;
        return Join(c.Home, path);
    }

    static string Join(string folder, string name) => folder.TrimEnd('/') + "/" + name;

    public static string Mode(SftpFileAttributes a)
    {
        var s = new StringBuilder(9);
        s.Append(a.OwnerCanRead ? 'r' : '-').Append(a.OwnerCanWrite ? 'w' : '-').Append(a.OwnerCanExecute ? 'x' : '-');
        s.Append(a.GroupCanRead ? 'r' : '-').Append(a.GroupCanWrite ? 'w' : '-').Append(a.GroupCanExecute ? 'x' : '-');
        s.Append(a.OthersCanRead ? 'r' : '-').Append(a.OthersCanWrite ? 'w' : '-').Append(a.OthersCanExecute ? 'x' : '-');
        return s.ToString();
    }

    /// <summary>The entries of a folder, folders first, or the one entry if the path is a file.</summary>
    public static List<Entry> List(Connector.Connection c, string path)
    {
        var full = Resolve(c, path);
        var attributes = c.Client.GetAttributes(full);
        var files = attributes.IsDirectory
            ? c.Client.ListDirectory(full).Where(f => f.Name is not ("." or "..")).ToList()
            : new List<ISftpFile> { c.Client.Get(full) };
        return files
            .Select(f => new Entry(f.Name, f.FullName, f.IsDirectory, f.IsSymbolicLink, f.IsDirectory ? 0 : f.Length, f.LastWriteTimeUtc, Mode(f.Attributes)))
            .OrderByDescending(e => e.IsDirectory).ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>Copies a remote file to a stream.</summary>
    public static long Read(Connector.Connection c, string path, Stream output)
    {
        var full = Resolve(c, path);
        if (c.Client.GetAttributes(full).IsDirectory) throw new IOException($"{path} is a folder.");
        var before = output.CanSeek ? output.Position : 0;
        c.Client.DownloadFile(full, output);
        output.Flush();
        return output.CanSeek ? output.Position - before : -1;
    }

    /// <summary>Saves a remote file. Refuses to replace a local file unless told to.</summary>
    public static long Download(Connector.Connection c, string remote, string local, bool overwrite)
    {
        if (Directory.Exists(local)) local = System.IO.Path.Combine(local, System.IO.Path.GetFileName(remote.TrimEnd('/')));
        if (File.Exists(local) && !overwrite) throw new AlreadyExistsException($"{local} exists. Use --force to replace it.");
        var temp = local + ".part-" + Guid.NewGuid().ToString("N").Substring(0, 6);
        try
        {
            using (var file = File.Create(temp)) Read(c, remote, file);
            Compat.Replace(temp, local);
            return new FileInfo(local).Length;
        }
        finally { try { File.Delete(temp); } catch (IOException) { } }
    }

    /// <summary>Sends a local file. Refuses to replace a remote file unless told to.</summary>
    public static long Upload(Connector.Connection c, string local, string remote, bool overwrite)
    {
        if (!File.Exists(local)) throw new FileNotFoundException($"{local} was not found.");
        var full = Resolve(c, remote);
        if (c.Client.Exists(full) && c.Client.GetAttributes(full).IsDirectory) full = Join(full, System.IO.Path.GetFileName(local));
        if (!overwrite && c.Client.Exists(full)) throw new AlreadyExistsException($"{remote} exists on the server. Use --force to replace it.");
        using var file = File.OpenRead(local);
        c.Client.UploadFile(file, full, canOverride: true);
        return file.Length;
    }

    public sealed record ExecResult(int ExitCode, string Output, string Error);

    /// <summary>Runs one command on the server and waits for it.</summary>
    public static ExecResult Exec(SshClient client, string command, TimeSpan timeout)
    {
        using var run = client.CreateCommand(command);
        run.CommandTimeout = timeout;
        var output = run.Execute();
        return new ExecResult(run.ExitStatus ?? 0, output, run.Error);
    }
}
