// The list at the top of the Server tab.
using System.Linq;
using System.ServiceProcess;
using SSHExplorer.App;
using SSHExplorer.Core;
using Xunit;

namespace Setup;

public sealed class ServerNoticeTests
{
    static ServerStatus Running => new(true, ServiceControllerStatus.Running);
    static ServerStatus Stopped => new(true, ServiceControllerStatus.Stopped);
    static ServerStatus None => new(false, null);

    [Fact]
    public void EveryLineIsAnItemAndAValue()
    {
        var n = ServerNotice.Build(Running, new ServerSettings(), false, true);
        Assert.Equal(new[] { "Status", "Who", "Networks", "Sign in", "Firewall rule", "Allows", "Wrong passwords", "Applied" },
            n.Lines.Select(l => l.Item));
        Assert.All(n.Lines, l => Assert.True(l.Value.Length > 0 && l.Value.Length < 100, l.Item));
    }

    [Fact]
    public void NotInstalledOrStoppedIsNotReachable()
    {
        var a = ServerNotice.Build(None, new ServerSettings(), false, true);
        Assert.False(a.Reachable);
        Assert.Equal("Not reachable (not installed)", a.Value("Status"));
        Assert.Equal("None yet", a.Value("Firewall rule"));
        Assert.Equal("No", a.Value("Applied"));
        var b = ServerNotice.Build(Stopped, new ServerSettings(), false, true);
        Assert.False(b.Reachable);
        Assert.Equal("Not reachable (stopped)", b.Value("Status"));
    }

    [Fact]
    public void RunningOnAPrivateNetworkIsReachableFromTheLocalSubnet()
    {
        var n = ServerNotice.Build(Running, new ServerSettings(), false, true);
        Assert.True(n.Reachable);
        Assert.Equal("Reachable", n.Value("Status"));
        Assert.Equal("PCs on this local network", n.Value("Who"));
        Assert.Equal("Private only", n.Value("Networks"));
        Assert.Equal("Key only", n.Value("Sign in"));
        Assert.StartsWith(ServerNotice.LanRule, n.Value("Firewall rule"));
        Assert.Contains("own OpenSSH rule is off", n.Value("Firewall rule"));
        Assert.Equal("TCP port 22 from the local subnet", n.Value("Allows"));
    }

    [Fact]
    public void TheLocalSubnetIsGivenAsAnAddressRange()
    {
        var n = ServerNotice.Build(Running, new ServerSettings { ExtraAddresses = "10.6.0.0/24" }, false, true, new[] { "192.168.50.0/24" });
        Assert.Equal("PCs in 192.168.50.0/24, 10.6.0.0/24", n.Value("Who"));
        Assert.Equal("TCP port 22 from 192.168.50.0/24, 10.6.0.0/24", n.Value("Allows"));
        Assert.DoesNotContain("subnet", n.Value("Allows"));
        Assert.Equal("PCs in 192.168.50.0/24", ServerNotice.Build(Running, new ServerSettings(), false, true, new[] { "192.168.50.0/24", "192.168.50.0/24" }).Value("Who"));
    }

    [Theory]
    [InlineData("192.168.50.20", "255.255.255.0", "192.168.50.0/24")]
    [InlineData("10.6.0.2", "255.255.255.0", "10.6.0.0/24")]
    [InlineData("172.20.5.9", "255.255.240.0", "172.20.0.0/20")]
    [InlineData("10.1.2.3", "255.0.0.0", "10.0.0.0/8")]
    [InlineData("192.168.1.77", "255.255.255.255", "192.168.1.77/32")]
    public void ASubnetIsTheAddressAndItsMask(string address, string mask, string expected) =>
        Assert.Equal(expected, ServerSetup.Subnet(System.Net.IPAddress.Parse(address), System.Net.IPAddress.Parse(mask)));

    [Fact]
    public void ARunningServerOnAPublicNetworkSaysWhatToDo()
    {
        var shut = ServerNotice.Build(Running, new ServerSettings(), true, true);
        Assert.False(shut.Reachable);
        Assert.Contains("Public", shut.Value("Status"));
        Assert.Contains("set it to Private", shut.Value("Status"));
        var open = ServerNotice.Build(Running, new ServerSettings { PublicNetworks = true }, true, true);
        Assert.Contains("Public network", open.Value("Status"));
        Assert.Equal("Private and Public", open.Value("Networks"));
    }

    [Fact]
    public void ExtraRangesAndPasswordsAreListed()
    {
        var s = new ServerSettings { ExtraAddresses = "10.6.0.9/24", PasswordLogin = true, MaxTries = 4, ResetMinutes = 15 };
        var n = ServerNotice.Build(Running, s, false, false);
        Assert.Contains("10.6.0.0/24", n.Value("Who"));
        Assert.Contains("10.6.0.0/24", n.Value("Allows"));
        Assert.Equal("Key or Windows password", n.Value("Sign in"));
        Assert.Contains("15 min after 4", n.Value("Wrong passwords"));
        Assert.Contains("guard not running", n.Value("Wrong passwords"));
        Assert.DoesNotContain("guard not running", ServerNotice.Build(Running, s, false, true).Value("Wrong passwords"));
    }

    [Fact]
    public void BlockingIsReportedAsOffOrNotApplicable()
    {
        Assert.Equal("Not limited", ServerNotice.Build(Running, new ServerSettings { PasswordLogin = true, LimitTries = false }, false, true).Value("Wrong passwords"));
        Assert.Equal("Not applicable", ServerNotice.Build(Running, new ServerSettings(), false, true).Value("Wrong passwords"));
    }

    [Fact]
    public void UnappliedSettingsAreFlagged()
    {
        var s = new ServerSettings();
        s.Applied = s.Signature();
        Assert.Equal("Yes", ServerNotice.Build(Running, s, false, true).Value("Applied"));
        s.PublicNetworks = true;
        Assert.StartsWith("Not yet", ServerNotice.Build(Running, s, false, true).Value("Applied"));
    }
}
