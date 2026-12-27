using System.Text.Json;
using SSHExplorer.Core;
using Xunit;

namespace Unit;

public class LibraryTests
{
    static LibraryHost H(string host, string category = "", string user = "me", int port = 22, string name = "") =>
        new() { Host = host, User = user, Port = port, Category = category, Name = name };

    [Theory]
    [InlineData("A/B/C", "A/B/C")]
    [InlineData(" A / B ", "A/B")]
    [InlineData("/A//B/", "A/B")]
    [InlineData("", "")]
    [InlineData(null, "")]
    [InlineData("1/2/3/4/5", "1/2/3/4/5")]
    public void CategoriesAreCleaned(string? input, string expected)
    {
        Assert.True(LibraryCategory.TryNormalize(input, out var clean, out _));
        Assert.Equal(expected, clean);
    }

    [Theory]
    [InlineData("1/2/3/4/5/6")]
    [InlineData("a\tb")]
    public void BadCategoriesAreRefused(string input)
    {
        Assert.False(LibraryCategory.TryNormalize(input, out _, out var problem));
        Assert.NotEmpty(problem);
    }

    [Fact]
    public void ACategoryNameHasALength()
    {
        Assert.True(LibraryCategory.TryNormalize(new string('x', 60), out _, out _));
        Assert.False(LibraryCategory.TryNormalize(new string('x', 61), out _, out _));
    }

    [Fact]
    public void PathsKnowTheirParentsAndSteps()
    {
        Assert.Equal(new[] { "A", "A/B", "A/B/C" }, LibraryCategory.Steps("A/B/C"));
        Assert.Equal("A/B", LibraryCategory.Parent("A/B/C"));
        Assert.Equal("", LibraryCategory.Parent("A"));
        Assert.Equal("C", LibraryCategory.Leaf("A/B/C"));
        Assert.True(LibraryCategory.IsWithin("A/B/C", "a/b"));
        Assert.True(LibraryCategory.IsWithin("A", ""));
        Assert.False(LibraryCategory.IsWithin("A/Bee", "A/B"));
        Assert.False(LibraryCategory.IsWithin("A", "A/B"));
        Assert.Equal("X/Y/C", LibraryCategory.Rebase("A/B/C", "A/B", "X/Y"));
    }

    [Fact]
    public void ListedParentsComeWithAChild()
    {
        var data = new LibraryData { Categories = { "A/B/C" }, Hosts = { H("h", "D") } };
        Assert.Equal(new[] { "A", "A/B", "A/B/C", "D" }, data.AllCategories());
    }

    [Fact]
    public void HostsAreFoundByCategoryWithOrWithoutWhatIsBelow()
    {
        var data = new LibraryData { Hosts = { H("a", ""), H("b", "W"), H("c", "W/S"), H("d", "Other") } };
        Assert.Equal(new[] { "a", "b", "c", "d" }, data.In("").Select(h => h.Host));
        Assert.Equal(new[] { "b", "c" }, data.In("W").Select(h => h.Host));
        Assert.Equal(new[] { "b" }, data.In("W", below: false).Select(h => h.Host));
        Assert.Equal(new[] { "a" }, data.In("", below: false).Select(h => h.Host));
    }

    [Fact]
    public void HostsAreChecked()
    {
        Assert.Null(H("box.example.com", "A/B").Validate());
        Assert.NotNull(H("").Validate());
        Assert.NotNull(H("bad host").Validate());
        Assert.NotNull(H("box", user: "bad user").Validate());
        Assert.NotNull(H("box", port: 0).Validate());
        Assert.NotNull(H("box", "1/2/3/4/5/6").Validate());
        Assert.Equal("me@box:2222", H("box", port: 2222).Address);
        Assert.Equal("box", H("box", user: "").Address);
        Assert.Equal("Web", H("box", name: "Web").Title);
        Assert.Equal("sshe://me@box:2222", H("box", port: 2222).Url);
    }

    [Fact]
    public void ACategoryMovesWithEverythingUnderIt()
    {
        var data = new LibraryData { Hosts = { H("a", "W"), H("b", "W/S"), H("c", "W/S/Web"), H("d", "Home") }, Categories = { "W/Empty" } };
        Assert.Equal(3, Library.MoveCategory(data, "W", "Work/Old"));
        Assert.Equal(new[] { "Work/Old", "Work/Old/S", "Work/Old/S/Web", "Home" }, data.Hosts.Select(h => h.Category));
        Assert.Contains("Work/Old/Empty", data.AllCategories());
        Assert.DoesNotContain("W", data.AllCategories());
    }

    [Fact]
    public void MovingCannotGoPastFiveLevelsOrIntoItself()
    {
        var data = new LibraryData { Hosts = { H("a", "A/B/C") } };
        Assert.Throws<ArgumentException>(() => Library.MoveCategory(data, "A", "1/2/3/A"));   // A/B/C would be 6 deep
        Assert.Throws<ArgumentException>(() => Library.MoveCategory(data, "A", "A/B/X"));      // inside itself
        Assert.Throws<ArgumentException>(() => Library.MoveCategory(data, "", "X"));
        Assert.Equal("A/B/C", data.Hosts[0].Category); // nothing changed
        Assert.Equal(1, Library.MoveCategory(data, "A", "1/2/A")); // 5 deep is fine
        Assert.Equal("1/2/A/B/C", data.Hosts[0].Category);
    }

    [Fact]
    public void RenamingToADifferentCaseWorks()
    {
        var data = new LibraryData { Hosts = { H("a", "work") } };
        Library.MoveCategory(data, "work", "Work");
        Assert.Equal("Work", data.Hosts[0].Category);
    }

    [Fact]
    public void RemovingACategoryKeepsItsHostsUpOneLevelOrRemovesThem()
    {
        LibraryData Fresh() => new() { Hosts = { H("a", "W"), H("b", "W/S"), H("c", "W/S/Web") }, Categories = { "W/Empty" } };
        var keep = Fresh();
        Assert.Equal((3, 0), Library.RemoveCategory(keep, "W", remove: false));
        Assert.Equal(new[] { "", "S", "S/Web" }, keep.Hosts.Select(h => h.Category));
        Assert.Contains("Empty", keep.AllCategories());
        Assert.DoesNotContain("W", keep.AllCategories());

        var gone = Fresh();
        Assert.Equal((0, 3), Library.RemoveCategory(gone, "W", remove: true));
        Assert.Empty(gone.Hosts);
        Assert.Empty(gone.AllCategories());

        var inner = Fresh();
        Library.RemoveCategory(inner, "W/S", remove: false);
        Assert.Equal(new[] { "W", "W", "W/Web" }, inner.Hosts.Select(h => h.Category));
    }

    [Fact]
    public void ExportingACategoryTakesItsBranchOnly()
    {
        var data = new LibraryData { Hosts = { H("a", "W", name: "A"), H("b", "W/S"), H("c", "Home") }, Categories = { "W/Empty", "Home/Other" } };
        var json = Library.Export(data, "W");
        using var doc = JsonDocument.Parse(json);
        Assert.Equal("W", doc.RootElement.GetProperty("Category").GetString());
        Assert.Equal(new[] { "a", "b" }, doc.RootElement.GetProperty("Hosts").EnumerateArray().Select(h => h.GetProperty("Host").GetString()));
        Assert.DoesNotContain("Home", json.Replace("\"Category\": \"W\"", ""));
        Assert.Equal(3, JsonDocument.Parse(Library.Export(data)).RootElement.GetProperty("Hosts").GetArrayLength());
        // No secrets or ids leave.
        Assert.DoesNotContain("Id", json);
    }

    [Fact]
    public void ImportingARoundTripGivesTheSameLibrary()
    {
        var source = new LibraryData { Hosts = { H("a", "W", name: "A"), H("b", "W/S/Web", port: 2222) }, Categories = { "W/Empty" } };
        var target = new LibraryData();
        var result = Library.Import(target, Library.Export(source, "W"));
        Assert.Equal((2, 0, 0), (result.Added, result.Updated, result.Skipped));
        Assert.Equal(source.Hosts.Select(h => (h.Host, h.Category, h.Port, h.Name)), target.Hosts.Select(h => (h.Host, h.Category, h.Port, h.Name)));
        Assert.Contains("W/Empty", target.AllCategories());
    }

    [Fact]
    public void ImportingTwiceDoesNotRepeatHosts()
    {
        var source = new LibraryData { Hosts = { H("a", "W", name: "New name") } };
        var target = new LibraryData { Hosts = { H("A", "w", name: "Old") } };
        var result = Library.Import(target, Library.Export(source));
        Assert.Equal((0, 1, 0), (result.Added, result.Updated, result.Skipped));
        Assert.Single(target.Hosts);
        Assert.Equal("New name", target.Hosts[0].Name);
        // The same server in another category is another entry.
        var other = new LibraryData { Hosts = { H("a", "Home") } };
        Assert.Equal(1, Library.Import(target, Library.Export(other)).Added);
        Assert.Equal(2, target.Hosts.Count);
    }

    [Fact]
    public void ImportCanPutAFileInsideACategory()
    {
        var source = new LibraryData { Hosts = { H("a", "S/Web"), H("b", "") } };
        var target = new LibraryData();
        Library.Import(target, Library.Export(source), under: "Work");
        Assert.Equal(new[] { "Work/S/Web", "Work" }, target.Hosts.Select(h => h.Category));
        Assert.Throws<ArgumentException>(() => Library.Import(new LibraryData(), Library.Export(source), under: "1/2/3/4/5/6"));
    }

    [Fact]
    public void ImportSkipsWhatIsTooDeepOrUnusable()
    {
        var text = """
        { "Format": "SSHExplorer library", "Version": 1, "Hosts": [
          { "Host": "ok", "User": "me", "Category": "A/B" },
          { "Host": "deep", "Category": "1/2/3/4/5/6" },
          { "Host": "bad host" },
          { "Host": "", "User": "me" },
          { "Host": "port", "Port": 70000 },
          { "Host": "user", "User": "bad user" } ] }
        """;
        var target = new LibraryData();
        var result = Library.Import(target, text);
        Assert.Equal((1, 0, 5), (result.Added, result.Updated, result.Skipped));
        Assert.Equal("ok", target.Hosts.Single().Host);
        // Under a category the depth counts too: "A/B" below three levels is five, which fits; one more level does not.
        var deeper = new LibraryData();
        Assert.Equal(1, Library.Import(deeper, text, under: "1/2/3").Added);
        Assert.Equal("1/2/3/A/B", deeper.Hosts.Single().Category);
        Assert.Equal(0, Library.Import(new LibraryData(), text, under: "1/2/3/4").Added);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{}")]
    [InlineData("{\"Format\":\"SSHExplorer backup\",\"Version\":1}")]
    [InlineData("{\"Format\":\"SSHExplorer library\",\"Version\":2}")]
    [InlineData("[]")]
    public void ThingsThatAreNotLibraryFilesAreRefused(string text)
    {
        var target = new LibraryData();
        Assert.Throws<InvalidDataException>(() => Library.Import(target, text));
        Assert.Empty(target.Hosts);
    }

    [Fact]
    public void HistoryHostsAreAddedOnlyOnce()
    {
        var data = new LibraryData { Hosts = { H("known", "W") } };
        var history = new[]
        {
            new HistoryEntry { Host = "known", User = "me", Port = 22 },
            new HistoryEntry { Host = "new", User = "me", Port = 22 },
            new HistoryEntry { Host = "bad host", User = "me", Port = 22 },
        };
        Assert.Equal(1, Library.AddFromHistory(data, history, "Inbox"));
        Assert.Equal(0, Library.AddFromHistory(data, history, "Inbox"));
        Assert.Equal("Inbox", data.Hosts.Single(h => h.Host == "new").Category);
        Assert.Contains("Inbox", data.AllCategories());
    }

    [Fact]
    public void TheStoreKeepsTheLibrary()
    {
        var folder = Path.Combine(Path.GetTempPath(), "sshe-lib-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new Store(folder, folder);
            Assert.Empty(store.LoadLibrary().Hosts);
            store.UpdateLibrary(l => { l.Hosts.Add(H("box", "A/B")); Library.AddCategory(l, "A/B"); });
            var again = new Store(folder, folder).LoadLibrary();
            Assert.Equal("A/B", again.Hosts.Single().Category);
            Assert.Equal(new[] { "A", "A/B" }, again.AllCategories());
        }
        finally { try { Directory.Delete(folder, true); } catch (IOException) { } }
    }

    [Fact]
    public void AFullBackupCarriesTheLibrary()
    {
        string Folder() => Path.Combine(Path.GetTempPath(), "sshe-libbk-" + Guid.NewGuid().ToString("N"));
        var a = Folder(); var b = Folder();
        try
        {
            var from = new Store(a, a);
            from.UpdateLibrary(l => { l.Hosts.Add(H("box", "Work/Servers", name: "Box")); Library.AddCategory(l, "Work/Empty"); });
            var file = Backup.Parse(Backup.Export(from, new BackupChoice(true, null, null, false, null)));
            Assert.NotNull(file.Library);
            var to = new Store(b, b);
            Backup.Import(to, file, null);
            var got = to.LoadLibrary();
            Assert.Equal("Work/Servers", got.Hosts.Single().Category);
            Assert.Contains("Work/Empty", got.AllCategories());
            // Restoring twice repeats nothing.
            Backup.Import(to, file, null);
            Assert.Single(to.LoadLibrary().Hosts);
            // Without settings, the library stays out.
            Assert.Null(Backup.Parse(Backup.Export(from, new BackupChoice(false, null, null, false, null))).Library);
        }
        finally { foreach (var f in new[] { a, b }) try { Directory.Delete(f, true); } catch (IOException) { } }
    }
}