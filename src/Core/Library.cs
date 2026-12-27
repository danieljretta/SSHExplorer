using System.Text;
using System.Text.Json;

namespace SSHExplorer.Core;

/// <summary>A saved host in the library: where it is, and which category it is filed under.</summary>
public sealed class LibraryHost
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public string Host { get; set; } = "";
    public string User { get; set; } = "";
    public int Port { get; set; } = 22;
    /// <summary>Levels joined by "/", e.g. "Work/Servers/Web". Empty for the top level. At most five levels.</summary>
    public string Category { get; set; } = "";
    public string Notes { get; set; } = "";

    /// <summary>What it is called when shown: the name, or user@host.</summary>
    public string Title => Name.Length > 0 ? Name : Address;
    public string Address => (User.Length > 0 ? User + "@" : "") + Host + (Port == 22 ? "" : ":" + Port);
    public string Url => new SshAddress(Host, User.Length > 0 ? User : null, Port == 22 ? null : Port, "").ToUrl();

    public bool SameServer(LibraryHost other) =>
        User == other.User && Port == other.Port && Host.Equals(other.Host, StringComparison.OrdinalIgnoreCase);

    public string? Validate()
    {
        if (!SshAddress.IsValidHost(Host)) return "Enter a host name or address.";
        if (User.Length > 0 && !SshAddress.IsValidUser(User)) return "Invalid user name.";
        if (Port is < 1 or > 65535) return "Port must be 1-65535.";
        if (Name.Length > 100) return "The name is too long.";
        if (Notes.Length > 2000) return "The notes are too long.";
        return LibraryCategory.TryNormalize(Category, out _, out var problem) ? null : problem;
    }
}

/// <summary>Everything in library.json. Categories are listed too, so an empty one survives.</summary>
public sealed class LibraryData
{
    public int Version { get; set; } = 1;
    public List<string> Categories { get; set; } = [];
    public List<LibraryHost> Hosts { get; set; } = [];

    /// <summary>Every category in use or listed, with each of its parents, in name order.</summary>
    public List<string> AllCategories()
    {
        var all = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var path in Categories.Concat(Hosts.Select(h => h.Category)))
            foreach (var step in LibraryCategory.Steps(path)) all.Add(step);
        return all.ToList();
    }

    /// <summary>The hosts in a category and, with below, in every category under it. "" is everything.</summary>
    public List<LibraryHost> In(string category, bool below = true) =>
        Hosts.Where(h => below ? LibraryCategory.IsWithin(h.Category, category) : LibraryCategory.Same(h.Category, category)).ToList();
}

public static class LibraryCategory
{
    public const int MaxDepth = 5;
    public const int MaxNameLength = 60;

    public static string[] Split(string? path) =>
        (path ?? "").Split(new[] { '/' }, StringSplitOptions.RemoveEmptyEntries).Select(s => s.Trim()).Where(s => s.Length > 0).ToArray();

    public static string Join(IEnumerable<string> levels) => string.Join("/", levels);

    public static int Depth(string? path) => Split(path).Length;

    /// <summary>Cleans a category path: no empty levels, no stray spaces. Fails when it has too many levels or a bad name.</summary>
    public static bool TryNormalize(string? path, out string normalized, out string problem)
    {
        var levels = Split(path);
        normalized = Join(levels);
        problem = "";
        if (levels.Length > MaxDepth) { problem = $"Categories go at most {MaxDepth} levels deep."; return false; }
        foreach (var level in levels)
        {
            if (level.Length > MaxNameLength) { problem = $"A category name can have at most {MaxNameLength} characters."; return false; }
            if (level.Any(char.IsControl)) { problem = "A category name cannot contain control characters."; return false; }
        }
        return true;
    }

    /// <summary>"A/B/C" gives "A", "A/B", "A/B/C".</summary>
    public static IEnumerable<string> Steps(string? path)
    {
        var levels = Split(path);
        for (var i = 1; i <= levels.Length; i++) yield return Join(levels.Take(i));
    }

    public static string Parent(string? path) => Join(Split(path).Take(Math.Max(0, Depth(path) - 1)));

    public static string Leaf(string? path) => Split(path).LastOrDefault() ?? "";

    public static bool Same(string? a, string? b) => string.Equals(Join(Split(a)), Join(Split(b)), StringComparison.OrdinalIgnoreCase);

    /// <summary>Whether path is the category itself or under it. Everything is under "".</summary>
    public static bool IsWithin(string? path, string? category)
    {
        var p = Split(path);
        var c = Split(category);
        return c.Length <= p.Length && c.Select((s, i) => string.Equals(s, p[i], StringComparison.OrdinalIgnoreCase)).All(x => x);
    }

    /// <summary>The path with the category at its start replaced, for moving or renaming a whole branch.</summary>
    public static string Rebase(string path, string from, string to)
    {
        var rest = Split(path).Skip(Depth(from));
        return Join(Split(to).Concat(rest));
    }

    /// <summary>How deep the branch under a category goes, counting the category itself.</summary>
    public static int DeepestBelow(LibraryData data, string category) =>
        data.AllCategories().Concat(data.Hosts.Select(h => h.Category)).Where(c => IsWithin(c, category)).Select(Depth).DefaultIfEmpty(Depth(category)).Max();
}

/// <summary>What the library does that is more than storing it.</summary>
public static class Library
{
    public const string Magic = "SSHExplorer library";

    /// <summary>A category is added with its parents. False when it was already there.</summary>
    public static bool AddCategory(LibraryData data, string path)
    {
        if (!LibraryCategory.TryNormalize(path, out var clean, out var problem)) throw new ArgumentException(problem);
        if (clean.Length == 0) return false;
        var had = data.AllCategories().Contains(clean, StringComparer.OrdinalIgnoreCase);
        if (!had) data.Categories.Add(clean);
        return !had;
    }

    /// <summary>Moves or renames a category with everything under it. Throws when it would go deeper than five levels, or into itself.</summary>
    public static int MoveCategory(LibraryData data, string from, string to)
    {
        if (!LibraryCategory.TryNormalize(from, out from, out var problem)) throw new ArgumentException(problem);
        if (!LibraryCategory.TryNormalize(to, out to, out problem)) throw new ArgumentException(problem);
        if (from.Length == 0) throw new ArgumentException("The top level cannot be moved.");
        if (LibraryCategory.IsWithin(to, from) && !LibraryCategory.Same(to, from)) throw new ArgumentException("A category cannot go inside itself.");
        if (to.Length == 0) throw new ArgumentException("Give the category a name.");
        var depth = LibraryCategory.DeepestBelow(data, from) - LibraryCategory.Depth(from) + LibraryCategory.Depth(to);
        if (depth > LibraryCategory.MaxDepth) throw new ArgumentException($"That would make categories go deeper than {LibraryCategory.MaxDepth} levels.");
        var moved = 0;
        foreach (var h in data.Hosts.Where(h => LibraryCategory.IsWithin(h.Category, from)))
        {
            h.Category = LibraryCategory.Rebase(h.Category, from, to);
            moved++;
        }
        data.Categories = data.Categories.Select(c => LibraryCategory.IsWithin(c, from) ? LibraryCategory.Rebase(c, from, to) : c).ToList();
        AddCategory(data, to);
        return moved;
    }

    /// <summary>Removes a category. Its hosts and subcategories move up to its parent, unless remove is set, which removes the hosts.</summary>
    public static (int Moved, int Removed) RemoveCategory(LibraryData data, string category, bool remove)
    {
        var parent = LibraryCategory.Parent(category);
        var below = data.Hosts.Where(h => LibraryCategory.IsWithin(h.Category, category)).ToList();
        var moved = 0;
        var removed = 0;
        if (remove)
        {
            removed = data.Hosts.RemoveAll(below.Contains);
            data.Categories.RemoveAll(c => LibraryCategory.IsWithin(c, category));
        }
        else
        {
            var subs = data.AllCategories().Where(c => LibraryCategory.IsWithin(c, category) && !LibraryCategory.Same(c, category)).ToList();
            foreach (var h in below) { h.Category = LibraryCategory.Rebase(h.Category, category, parent) ; moved++; }
            data.Categories.RemoveAll(c => LibraryCategory.IsWithin(c, category));
            foreach (var sub in subs) AddCategory(data, LibraryCategory.Rebase(sub, category, parent));
        }
        return (moved, removed);
    }

    // ---- files ----

    sealed class FileHost
    {
        public string? Name { get; set; }
        public string? Host { get; set; }
        public string? User { get; set; }
        public int Port { get; set; } = 22;
        public string? Category { get; set; }
        public string? Notes { get; set; }
    }

    sealed class FileFormat
    {
        public string Format { get; set; } = Magic;
        public int Version { get; set; } = 1;
        /// <summary>The category this was exported from; "" for the whole library.</summary>
        public string Category { get; set; } = "";
        public List<string> Categories { get; set; } = [];
        public List<FileHost> Hosts { get; set; } = [];
    }

    /// <summary>
    /// A file of one category and everything under it, or the whole library. There are no passwords or keys in it,
    /// only where the hosts are and how they are filed.
    /// </summary>
    public static string Export(LibraryData data, string category = "")
    {
        LibraryCategory.TryNormalize(category, out category, out _);
        var file = new FileFormat
        {
            Category = category,
            Categories = data.AllCategories().Where(c => LibraryCategory.IsWithin(c, category) && !LibraryCategory.Same(c, category)).ToList(),
            Hosts = data.In(category).Select(h => new FileHost { Name = h.Name, Host = h.Host, User = h.User, Port = h.Port, Category = h.Category, Notes = h.Notes }).ToList(),
        };
        return JsonSerializer.Serialize(file, Json.Options);
    }

    public sealed record ImportResult(int Added, int Updated, int Skipped, string Category);

    /// <summary>
    /// Reads an exported file into the library. A host already filed under the same category with the same user, host and port
    /// is updated, not repeated. With under set, the file's categories go inside that category.
    /// Anything that would go past five levels, or is not a usable host, is skipped and counted.
    /// </summary>
    public static ImportResult Import(LibraryData data, string text, string under = "")
    {
        FileFormat? file;
        try { file = JsonSerializer.Deserialize<FileFormat>(text, Json.Options); }
        catch (JsonException) { throw new InvalidDataException("This is not an SSHExplorer library file."); }
        if (file?.Format != Magic || !text.Contains(Magic)) throw new InvalidDataException("This is not an SSHExplorer library file.");
        if (file.Version != 1) throw new InvalidDataException("This file is from a newer version.");
        if (!LibraryCategory.TryNormalize(under, out under, out var problem)) throw new ArgumentException(problem);

        string Place(string? category)
        {
            LibraryCategory.TryNormalize(category, out var clean, out _);
            return LibraryCategory.Join(LibraryCategory.Split(under).Concat(LibraryCategory.Split(clean)));
        }

        int added = 0, updated = 0, skipped = 0;
        foreach (var c in file.Categories ?? [])
            if (LibraryCategory.TryNormalize(Place(c), out var placed, out _)) AddCategory(data, placed);
        foreach (var f in file.Hosts ?? [])
        {
            var host = new LibraryHost
            {
                Name = (f.Name ?? "").Trim(), Host = (f.Host ?? "").Trim(), User = (f.User ?? "").Trim(), Port = f.Port,
                Category = Place(f.Category), Notes = f.Notes ?? "",
            };
            if (host.Validate() != null) { skipped++; continue; }
            host.Category = LibraryCategory.Join(LibraryCategory.Split(host.Category));
            var same = data.Hosts.FirstOrDefault(h => h.SameServer(host) && LibraryCategory.Same(h.Category, host.Category));
            if (same is null) { data.Hosts.Add(host); added++; }
            else
            {
                if (host.Name.Length > 0) same.Name = host.Name;
                if (host.Notes.Length > 0) same.Notes = host.Notes;
                updated++;
            }
            AddCategory(data, host.Category);
        }
        return new ImportResult(added, updated, skipped, file.Category ?? "");
    }

    /// <summary>The hosts of the history that are not in the library yet, filed under the category.</summary>
    public static int AddFromHistory(LibraryData data, IEnumerable<HistoryEntry> history, string category = "")
    {
        LibraryCategory.TryNormalize(category, out category, out _);
        var added = 0;
        foreach (var h in history)
        {
            var host = new LibraryHost { Host = h.Host, User = h.User, Port = h.Port, Category = category };
            if (host.Validate() != null || data.Hosts.Any(x => x.SameServer(host))) continue;
            data.Hosts.Add(host);
            added++;
        }
        if (added > 0) AddCategory(data, category);
        return added;
    }

    /// <summary>A plain list for people and spreadsheets.</summary>
    public static string Csv(IEnumerable<LibraryHost> hosts)
    {
        static string Cell(string v) => "\"" + (v.Length > 0 && "=+-@".Contains(v[0]) ? "'" : "") + v.Replace("\"", "\"\"") + "\"";
        var sb = new StringBuilder("Category,Name,Host,User,Port,Notes\r\n");
        foreach (var h in hosts) sb.Append(string.Join(",", Cell(h.Category), Cell(h.Name), Cell(h.Host), Cell(h.User), h.Port, Cell(h.Notes))).Append("\r\n");
        return sb.ToString();
    }
}