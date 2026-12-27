namespace Unit;

public class LifetimeTests
{
    static readonly DateTime Start = new(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);

    static bool Drop(Rule rule, int usedAt, int now, int handles = 0, bool window = false) =>
        Lifetime.ShouldDisconnect(rule, Start, Start.AddSeconds(usedAt), handles, window, Start.AddSeconds(now));

    [Fact]
    public void Unkept()
    {
        var rule = new Rule();
        Assert.False(Drop(rule, 0, 20));
        Assert.True(Drop(rule, 0, 31));
        Assert.False(Drop(rule, 0, 3600, window: true));
        Assert.False(Drop(rule, 0, 3600, handles: 1));
    }

    [Fact]
    public void TimedLastsAtLeastXThenWhileUsedWithinY()
    {
        var rule = new Rule { Mount = MountMode.Timed, TimedMinutes = 30, IdleMinutes = 10 };
        Assert.False(Drop(rule, 0, 29 * 60));
        Assert.True(Drop(rule, 0, 30 * 60));
        Assert.False(Drop(rule, 45 * 60, 50 * 60));
        Assert.True(Drop(rule, 45 * 60, 55 * 60));
    }

    [Fact]
    public void PermanentNeverDrops() => Assert.False(Drop(new Rule { Mount = MountMode.Permanent }, 0, 999999));
}

public class LinkTests
{
    [Theory]
    [InlineData(@"\\sshe\root@box\etc\nginx", "sshe://root@box/etc/nginx")]
    [InlineData(@"\\SSHE\me@box!2222", "sshe://me@box:2222")]
    [InlineData(@"\\sshe\me@win\C$\Program Files", "sshe://me@win/C:/Program%20Files")]
    [InlineData(@"\\sshe\me@ipv6~fe80~~1\tmp", "sshe://me@[fe80::1]/tmp")]
    public void FromUnc(string unc, string url)
    {
        Assert.Equal(url, Links.FromUnc(unc));
        Assert.True(SshAddress.TryParse(url, out _, out _));
    }

    [Theory]
    [InlineData(@"C:\temp")]
    [InlineData(@"\\server\share")]
    [InlineData(@"\\sshe\nouser")]
    public void OtherPathsGiveNothing(string path) => Assert.Null(Links.FromUnc(path));
}

public class UnixModeTests
{
    [Fact]
    public void AllBitsRoundTrip()
    {
        var a = (Renci.SshNet.Sftp.SftpFileAttributes)System.Runtime.Serialization.FormatterServices
            .GetUninitializedObject(typeof(Renci.SshNet.Sftp.SftpFileAttributes));
        foreach (var mode in new[] { 0, 1, 420, 493, 2048 + 511, 1024, 512, 4095 })
        {
            UnixMode.Set(a, mode);
            Assert.Equal(mode, UnixMode.Get(a));
        }
    }
}
