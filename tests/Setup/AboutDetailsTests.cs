// What "Copy details" gives for a bug report.
using System;
using SSHExplorer.App;
using Xunit;

namespace Setup;

public sealed class AboutDetailsTests
{
    [Fact]
    public void ItListsVersionsOneToALine()
    {
        var text = AboutDetails.Build("0.1.39", true, "Windows 10.0.22631.0, X64", ".NET Framework 4.8.9300.0", "2.1.25156",
            new[] { ("SSH.NET", (string?)"2026.0.1"), ("Gone", null) });
        Assert.Equal("SSHExplorer 0.1.39 (installed copy)\nWindows 10.0.22631.0, X64\n.NET Framework 4.8.9300.0\nWinFsp 2.1.25156\nSSH.NET 2026.0.1\nGone not found", text);
        Assert.Contains("not the installed copy", AboutDetails.Build("0.1.39", false, "w", "f", null, Array.Empty<(string, string?)>()));
        Assert.Contains("WinFsp not installed", AboutDetails.Build("0.1.39", false, "w", "f", null, Array.Empty<(string, string?)>()));
    }

    [Fact]
    public void TheRealOneNamesTheLibrariesAndNothingPersonal()
    {
        var text = AboutDetails.Current("0.1.39");
        Assert.StartsWith("SSHExplorer 0.1.39", text);
        Assert.Contains("SSH.NET 2026.0.1", text);
        Assert.Contains("BouncyCastle.Cryptography 2.", text);
        Assert.Contains("System.Text.Json 10.", text);
        Assert.Contains("SshNet.Agent 2024.", text);
        Assert.DoesNotContain("not found", text);
        Assert.DoesNotContain(Environment.UserName, text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Environment.MachineName, text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(@"C:\", text);
    }
}
