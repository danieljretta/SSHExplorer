using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using SSHExplorer.Core;

namespace SSHExplorer.App;

/// <summary>The library on the command line: the same saved hosts and categories as the Library tab.</summary>
static partial class Cli
{
    static object HostInfo(LibraryHost h) => new
    {
        id = h.Id, name = h.Name, host = h.Host, user = h.User, port = h.Port, address = h.Address, category = h.Category, notes = h.Notes,
    };

    static string CategoryArg(Opts o, string name = "category")
    {
        var text = o.Get(name) ?? "";
        if (!LibraryCategory.TryNormalize(text, out var clean, out var problem)) throw new UsageException(problem);
        return clean;
    }

    static int LibraryCommand(Run r, List<string> rest)
    {
        switch (rest.FirstOrDefault() ?? "list")
        {
            case "list": return LibraryList(r);
            case "add": return LibraryAdd(r, rest.Skip(1).ToList());
            case "remove": return LibraryRemove(r, rest.Skip(1).ToList());
            case "move": return LibraryMove(r, rest.Skip(1).ToList());
            case "category": return LibraryCategories(r, rest.Skip(1).ToList());
            case "export": return LibraryExport(r, rest.Skip(1).ToList());
            case "import": return LibraryImport(r, rest.Skip(1).ToList());
            default: throw new UsageException("library: use list, add, remove, move, category, export or import.");
        }
    }

    static int LibraryList(Run r)
    {
        var data = r.Store.LoadLibrary();
        var category = CategoryArg(r.Opts);
        var hosts = data.In(category).OrderBy(h => h.Category, StringComparer.OrdinalIgnoreCase).ThenBy(h => h.Title, StringComparer.OrdinalIgnoreCase).ToList();
        var categories = data.AllCategories().Where(c => LibraryCategory.IsWithin(c, category)).ToList();
        var text = new StringBuilder();
        foreach (var group in hosts.GroupBy(h => h.Category, StringComparer.OrdinalIgnoreCase))
        {
            text.AppendLine(group.Key.Length == 0 ? "(top level)" : group.Key.Replace("/", " > "));
            foreach (var h in group) text.AppendLine($"  {h.Title}{(h.Name.Length > 0 ? "  " + h.Address : "")}");
        }
        foreach (var empty in categories.Where(c => !hosts.Any(h => LibraryCategory.Same(h.Category, c)) && !categories.Any(o => LibraryCategory.IsWithin(o, c) && !LibraryCategory.Same(o, c))))
            text.AppendLine(empty.Replace("/", " > ") + "  (empty)");
        Say(r, new Dictionary<string, object?> { ["categories"] = categories, ["hosts"] = hosts.Select(HostInfo).ToList() },
            hosts.Count == 0 && categories.Count == 0 ? "The library is empty." : text.ToString().TrimEnd());
        return Ok;
    }

    static int LibraryAdd(Run r, List<string> rest)
    {
        if (rest.Count != 1) throw new UsageException("library add <user@host[:port]> [--name N] [--category A/B/C] [--notes TEXT] [--force]");
        var a = ParseAddress(rest[0]);
        var host = new LibraryHost
        {
            Name = r.Opts.Get("name") ?? "", Host = a.Host, User = a.User ?? "", Port = a.Port ?? 22,
            Category = CategoryArg(r.Opts), Notes = r.Opts.Get("notes") ?? "",
        };
        if (host.Validate() is { } problem) throw new UsageException(problem);
        var added = true;
        r.Store.UpdateLibrary(l =>
        {
            var same = l.Hosts.FirstOrDefault(h => h.SameServer(host) && LibraryCategory.Same(h.Category, host.Category));
            if (same != null)
            {
                if (!r.Opts.Has("force")) throw new CliException("exists", $"{host.Address} is in that category already. Use --force to update it.", Failed);
                if (host.Name.Length > 0) same.Name = host.Name;
                if (r.Opts.Has("notes")) same.Notes = host.Notes;
                host = same;
                added = false;
            }
            else l.Hosts.Add(host);
            Library.AddCategory(l, host.Category);
        });
        Say(r, new Dictionary<string, object?> { ["host"] = HostInfo(host), ["added"] = added }, $"{(added ? "Saved" : "Updated")} {host.Title}.");
        return Ok;
    }

    /// <summary>Hosts named by an id or by an address, in one category if --category is given.</summary>
    static List<LibraryHost> Find(Run r, LibraryData data, string what)
    {
        if (Guid.TryParse(what, out var id)) return data.Hosts.Where(h => h.Id == id).ToList();
        var a = ParseAddress(what);
        var found = data.Hosts.Where(h => h.Host.Equals(a.Host, StringComparison.OrdinalIgnoreCase) && h.Port == (a.Port ?? 22) && (a.User == null || h.User == a.User));
        if (r.Opts.Has("category")) found = found.Where(h => LibraryCategory.Same(h.Category, CategoryArg(r.Opts)));
        return found.ToList();
    }

    static int LibraryRemove(Run r, List<string> rest)
    {
        if (rest.Count != 1) throw new UsageException("library remove <id | user@host[:port]> [--category A/B]");
        var gone = new List<LibraryHost>();
        r.Store.UpdateLibrary(l =>
        {
            gone = Find(r, l, rest[0]);
            l.Hosts.RemoveAll(gone.Contains);
        });
        if (gone.Count == 0) throw new CliException("not-found", $"No saved host matches {rest[0]}.", NotFound);
        Say(r, new Dictionary<string, object?> { ["removed"] = gone.Select(HostInfo).ToList() }, $"Removed {gone.Count} host{(gone.Count == 1 ? "" : "s")}.");
        return Ok;
    }

    static int LibraryMove(Run r, List<string> rest)
    {
        if (rest.Count != 1 || !r.Opts.Has("to")) throw new UsageException("library move <id | user@host[:port]> --to A/B/C   (--to \"\" for the top level; --category narrows which one)");
        if (!LibraryCategory.TryNormalize(r.Opts.Get("to"), out var to, out var problem)) throw new UsageException(problem);
        var moved = new List<LibraryHost>();
        r.Store.UpdateLibrary(l =>
        {
            moved = Find(r, l, rest[0]);
            foreach (var h in moved) h.Category = to;
            if (moved.Count > 0) Library.AddCategory(l, to);
        });
        if (moved.Count == 0) throw new CliException("not-found", $"No saved host matches {rest[0]}.", NotFound);
        Say(r, new Dictionary<string, object?> { ["moved"] = moved.Select(HostInfo).ToList() }, $"Moved {moved.Count} host{(moved.Count == 1 ? "" : "s")} to {(to.Length == 0 ? "the top level" : to)}.");
        return Ok;
    }

    static int LibraryCategories(Run r, List<string> rest)
    {
        const string usage = "library category add <A/B/C> | move <from> <to> (also renames) | remove <A/B> [--delete-hosts]";
        if (rest.Count < 2) throw new UsageException(usage);
        string Clean(string text)
        {
            if (!LibraryCategory.TryNormalize(text, out var clean, out var problem)) throw new UsageException(problem);
            return clean;
        }
        var path = Clean(rest[1]);
        if (path.Length == 0) throw new UsageException("Give a category name.");
        switch (rest[0])
        {
            case "add":
            {
                var added = false;
                r.Store.UpdateLibrary(l => added = Library.AddCategory(l, path));
                Say(r, new Dictionary<string, object?> { ["category"] = path, ["added"] = added }, added ? $"Added {path}." : $"{path} exists already.");
                return Ok;
            }
            case "move" when rest.Count == 3:
            {
                var to = Clean(rest[2]);
                var moved = 0;
                try
                {
                    r.Store.UpdateLibrary(l =>
                    {
                        if (!l.AllCategories().Contains(path, StringComparer.OrdinalIgnoreCase)) throw new CliException("not-found", $"No category {path}.", NotFound);
                        moved = Library.MoveCategory(l, path, to);
                    });
                }
                catch (ArgumentException e) { throw new UsageException(e.Message); }
                Say(r, new Dictionary<string, object?> { ["from"] = path, ["to"] = to, ["hosts"] = moved }, $"Moved {path} to {to} ({moved} host{(moved == 1 ? "" : "s")}).");
                return Ok;
            }
            case "remove":
            {
                var movedUp = 0; var removed = 0;
                r.Store.UpdateLibrary(l =>
                {
                    if (!l.AllCategories().Contains(path, StringComparer.OrdinalIgnoreCase)) throw new CliException("not-found", $"No category {path}.", NotFound);
                    (movedUp, removed) = Library.RemoveCategory(l, path, r.Opts.Has("delete-hosts"));
                });
                Say(r, new Dictionary<string, object?> { ["category"] = path, ["movedUp"] = movedUp, ["removedHosts"] = removed },
                    removed > 0 ? $"Removed {path} and {removed} host{(removed == 1 ? "" : "s")}." : $"Removed {path}; {movedUp} host{(movedUp == 1 ? "" : "s")} moved up.");
                return Ok;
            }
            default: throw new UsageException(usage);
        }
    }

    static int LibraryExport(Run r, List<string> rest)
    {
        if (rest.Count != 1) throw new UsageException("library export <file | -> [--category A/B] [--force]");
        var category = CategoryArg(r.Opts);
        var data = r.Store.LoadLibrary();
        var count = data.In(category).Count;
        var text = Library.Export(data, category);
        if (rest[0] == "-")
        {
            // The file itself, so it can be piped; --json does not wrap it.
            r.Out.WriteLine(text);
            return Ok;
        }
        if (File.Exists(rest[0]) && !r.Opts.Has("force")) throw new CliException("exists", $"{rest[0]} exists. Use --force to replace it.", Failed);
        File.WriteAllText(rest[0], text, new UTF8Encoding(false));
        Say(r, new Dictionary<string, object?> { ["file"] = Path.GetFullPath(rest[0]), ["hosts"] = count }, $"Saved {count} host{(count == 1 ? "" : "s")} to {rest[0]}.");
        return Ok;
    }

    static int LibraryImport(Run r, List<string> rest)
    {
        if (rest.Count != 1) throw new UsageException("library import <file | -> [--under A/B]");
        var under = CategoryArg(r.Opts, "under");
        string text;
        if (rest[0] == "-") text = r.In.ReadToEnd();
        else if (File.Exists(rest[0])) text = File.ReadAllText(rest[0]);
        else throw new CliException("not-found", $"No file {rest[0]}.", NotFound);
        Library.ImportResult result = null!;
        try { r.Store.UpdateLibrary(l => result = Library.Import(l, text, under)); }
        catch (InvalidDataException e) { throw new UsageException(e.Message); }
        catch (ArgumentException e) { throw new UsageException(e.Message); }
        Say(r, new Dictionary<string, object?> { ["added"] = result.Added, ["updated"] = result.Updated, ["skipped"] = result.Skipped },
            $"Imported {result.Added} host{(result.Added == 1 ? "" : "s")}" + (result.Updated > 0 ? $", {result.Updated} updated" : "") + (result.Skipped > 0 ? $", {result.Skipped} skipped" : "") + ".");
        return Ok;
    }
}