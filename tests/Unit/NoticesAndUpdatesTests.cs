// The checks that keep the notices honest and the update check working against GitHub's answers.
using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using SSHExplorer.Core;
using Xunit;

namespace Unit;

public sealed class NoticesTests
{
    static string Root()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "THIRD-PARTY-NOTICES.md"))) dir = dir.Parent;
        return dir?.FullName ?? throw new FileNotFoundException("THIRD-PARTY-NOTICES.md was not found above the test folder.");
    }

    [Fact]
    public void EveryPackageTheProgramIsBuiltWithIsListedAtItsVersion()
    {
        var notices = File.ReadAllText(Path.Combine(Root(), "THIRD-PARTY-NOTICES.md"));
        var assets = Path.Combine(Root(), "src", "App", "obj", "project.assets.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(assets));
        var packages = doc.RootElement.GetProperty("libraries").EnumerateObject().Select(p => p.Name)
            .Where(n => !n.StartsWith("SSHExplorer.") && !n.StartsWith("Microsoft.NETFramework.ReferenceAssemblies"))
            .ToList();
        Assert.NotEmpty(packages);
        foreach (var package in packages)
        {
            var (id, version) = (package.Split('/')[0], package.Split('/')[1]);
            Assert.True(Regex.IsMatch(notices, $@"\|\s*{Regex.Escape(id)}\s*\|\s*{Regex.Escape(version)}\s*\|"),
                $"THIRD-PARTY-NOTICES.md should list {id} {version}.");
        }
    }

    [Fact]
    public void WinFspAndTheLicenseTextAreThere()
    {
        var notices = File.ReadAllText(Path.Combine(Root(), "THIRD-PARTY-NOTICES.md"));
        Assert.Contains("WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos", notices);
        Assert.Contains("https://github.com/winfsp/winfsp", notices);
        Assert.Contains("Permission is hereby granted, free of charge", notices);
        Assert.Contains("Apache License 2.0", notices);
    }
}

public sealed class UpdateCheckTests : IDisposable
{
    const string Page = "https://github.com/danieljretta/SSHExplorer/releases";
    readonly HttpListener server = new();
    readonly string url;
    int status = 200;
    string body = "";

    public UpdateCheckTests()
    {
        var port = 49000 + new Random().Next(0, 900);
        url = $"http://localhost:{port}/";
        server.Prefixes.Add(url);
        server.Start();
        Task.Run(async () =>
        {
            while (server.IsListening)
            {
                HttpListenerContext context;
                try { context = await server.GetContextAsync(); } catch (Exception) { return; }
                context.Response.StatusCode = status;
                var bytes = System.Text.Encoding.UTF8.GetBytes(body);
                context.Response.OutputStream.Write(bytes, 0, bytes.Length);
                context.Response.Close();
            }
        });
    }

    public void Dispose() => server.Close();

    Updates.Result Ask(string tag, string? html = null, string mine = "0.1.39")
    {
        body = JsonSerializer.Serialize(new { tag_name = tag, html_url = html ?? $"{Page}/tag/{tag}" });
        return Updates.Check(Version.Parse(mine), url);
    }

    [Fact]
    public void ANewerReleaseIsOfferedWithItsPage()
    {
        var r = Ask("v0.1.40");
        Assert.Equal("Version 0.1.40 is available.", r.Text);
        Assert.Equal($"{Page}/tag/v0.1.40", r.Page);
    }

    [Theory]
    [InlineData("v0.1.39")]   // the same
    [InlineData("0.1.38")]    // older
    public void TheSameOrAnOlderReleaseIsNotAnUpdate(string tag)
    {
        var r = Ask(tag);
        Assert.Equal("You have the latest version.", r.Text);
        Assert.Null(r.Page);
    }

    [Fact]
    public void TagsWithoutAVAndWithASuffixAreRead()
    {
        Assert.Equal("Version 0.2.0 is available.", Ask("0.2.0").Text);
        Assert.Equal("Version 0.2.0 is available.", Ask("v0.2.0-rc1").Text);
        Assert.Equal("Version 1.0.0 is available.", Ask("1.0.0").Text);
    }

    [Fact]
    public void APageThatIsNotThisProjectsReleasesIsNotOpened()
    {
        var r = Ask("v0.9.0", "https://evil.example/download");
        Assert.Equal("Version 0.9.0 is available.", r.Text);
        Assert.Equal(Page, r.Page);
    }

    [Fact]
    public void NoReleasesYetIsSaidPlainly()
    {
        status = 404;
        body = "{\"message\":\"Not Found\"}";
        var r = Updates.Check(new Version(0, 1, 39), url);
        Assert.Equal("No releases have been published yet.", r.Text);
        Assert.Null(r.Page);
    }

    [Theory]
    [InlineData(403)]
    [InlineData(429)]
    public void BeingLimitedIsSaidPlainly(int code)
    {
        status = code;
        body = "{\"message\":\"rate limit\"}";
        Assert.Contains("limiting requests", Updates.Check(new Version(0, 1, 39), url).Text);
    }

    [Fact]
    public void NonsenseAndOutagesDoNotThrow()
    {
        body = "not json";
        Assert.StartsWith("Could not", Updates.Check(new Version(0, 1, 39), url).Text);
        body = "{\"tag_name\":\"latest\"}";
        Assert.Equal("Could not read the latest release.", Updates.Check(new Version(0, 1, 39), url).Text);
        status = 500;
        Assert.StartsWith("Could not check", Updates.Check(new Version(0, 1, 39), url).Text);
        server.Close();
        Assert.StartsWith("Could not check", Updates.Check(new Version(0, 1, 39), url).Text);
    }
}
