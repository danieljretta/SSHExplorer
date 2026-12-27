namespace Unit;

public class ServerTests
{
    // Throwaway keys made for these tests; the fingerprints are what ssh-keygen -l printed for them.
    const string Ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEbhn2M0QuFQG0JzoonElKk4GOvKpCBV696o3xfKCLbE laptop";
    const string EdPrint = "SHA256:AmToC0Nq6oQJNpUN6owyGI9m4Fb+g+J8OdTJ3ZeRPsU";
    const string Rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCoG30/a3PWA3abn2lAZK0Sa08nGtvP562ImEj/06C21dSJlg9De/RV8+B/rslfVj9F/Zg0NMjbb0nqoNpc9qxcbdSPxF6ZumR5LhCtajpDnYPOiWrh2jKKyVODW/ObNQVoD7sIGVtUeQQvhXMytFP0PMPczdktbvEn6O0D4R0h28iqH/KE2IRgQcAy3IQdhhlCiWmuMa0pOnO2EGp1dzwAz4ZUhWC0qCjSbBUDs0UX02DKDp+5RsSbf+7wda0HfxtLa2NaFRRzOmggIwmzxRPebIrDtpNVi6wUFgOQmI/Gwp6cIfHb9ysMla3G8AR64egM7ZFTxJGtKrtCaPi0gfmN old rsa";
    const string RsaPrint = "SHA256:EMbgLxyGGfB8e8Yu+0GkkzCbP4jbVWKcHK0aV2UomdI";

    [Fact]
    public void KeysAreReadAndFingerprinted()
    {
        var a = ServerKey.Parse(Ed);
        Assert.Equal(("ssh-ed25519", "laptop", "ed25519", EdPrint), (a.Type, a.Name, a.Kind, a.Fingerprint));
        Assert.Equal(Ed, a.Line);
        var b = ServerKey.Parse("  " + Rsa + "  ");
        Assert.Equal(("old rsa", "rsa", RsaPrint), (b.Name, b.Kind, b.Fingerprint));
    }

    [Fact]
    public void NameComesFromTheCommentOrTheUser()
    {
        var bare = string.Join(" ", Ed.Split(' ').Take(2));
        Assert.Equal("Unnamed key", ServerKey.Parse(bare).Name);
        Assert.Equal("Phone", ServerKey.Parse(Ed, "Phone").Name);
        Assert.Equal("laptop", ServerKey.Parse(Ed, "  ").Name);
        Assert.Equal(80, ServerKey.Parse(Ed, new string('n', 200)).Name.Length);
        // A name cannot break out of its line.
        Assert.DoesNotContain('\n', ServerKey.Parse(Ed, "a\r\nssh-rsa evil").Name);
    }

    [Theory]
    [InlineData("")]
    [InlineData("hello world")]
    [InlineData("ssh-ed25519")]
    [InlineData("ssh-ed25519 not-base64!! x")]
    [InlineData("ssh-ed25519 AAAA x")]
    // Options in front would let a key run a command instead of signing in.
    [InlineData("command=\"calc\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEbhn2M0QuFQG0JzoonElKk4GOvKpCBV696o3xfKCLbE x")]
    [InlineData("-----BEGIN OPENSSH PRIVATE KEY-----")]
    // The text says ed25519 and the key says something else.
    [InlineData("ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIEbhn2M0QuFQG0JzoonElKk4GOvKpCBV696o3xfKCLbE x")]
    public void NonsenseIsRefused(string line) => Assert.Throws<FormatException>(() => ServerKey.Parse(line));

    [Fact]
    public void ThePrivateKeyHasItsOwnMessage() =>
        Assert.Contains("private", Assert.Throws<FormatException>(() => ServerKey.Parse("x PRIVATE KEY y")).Message);

    [Fact]
    public void SettingsAreCheckedAndTold()
    {
        var s = new ServerSettings();
        s.Validate();
        s.MaxTries = 0;
        Assert.Throws<ArgumentException>(s.Validate);
        s.MaxTries = 21;
        Assert.Throws<ArgumentException>(s.Validate);
        s.MaxTries = 3;
        s.ResetMinutes = 1441;
        Assert.Throws<ArgumentException>(s.Validate);
        s.ResetMinutes = 1;
        s.Validate();
    }

    [Fact]
    public void SomethingToApplyIsNoticed()
    {
        var s = new ServerSettings();
        // Nothing has been applied yet, not even the defaults.
        Assert.False(s.IsApplied);
        s.Applied = s.Signature();
        Assert.True(s.IsApplied);
        s.PasswordLogin = true;
        Assert.False(s.IsApplied);
        s.Applied = s.Signature();
        s.ResetMinutes = 11;
        Assert.False(s.IsApplied);
    }

    [Fact]
    public void OpeningPublicNetworksIsASettingOfItsOwn()
    {
        var s = new ServerSettings();
        var off = s.Signature();
        s.PublicNetworks = true;
        Assert.NotEqual(off, s.Signature());
        // Settings applied before the option existed still count as applied while it is off.
        s.PublicNetworks = false;
        Assert.Equal(off, s.Signature());
        s.PublicNetworks = true;
        Assert.True(ServerRequest.Decode(ServerRequest.From(s, "me", "S-1-5-21-1", @"C:\Users\me", "abc").Encode()).Settings().PublicNetworks);
        Assert.False(ServerRequest.Decode(ServerRequest.From(new ServerSettings(), "me", "S-1-5-21-1", @"C:\Users\me", "abc").Encode()).Settings().PublicNetworks);
    }

    [Theory]
    [InlineData("10.6.0.0/24", "10.6.0.0/24")]
    [InlineData("10.6.0.7", "10.6.0.7/32")]
    [InlineData("10.6.0.9/24", "10.6.0.0/24")]
    [InlineData("10.6.0.0/24, 192.168.50.0/24;100.64.0.0/10", "10.6.0.0/24,192.168.50.0/24,100.64.0.0/10")]
    [InlineData("10.6.0.0/24 10.6.0.0/24", "10.6.0.0/24")]
    [InlineData("172.16.0.0/12", "172.16.0.0/12")]
    [InlineData("", "")]
    public void ExtraRangesAreReadAndCleaned(string text, string expected) =>
        Assert.Equal(expected, string.Join(",", ServerSettings.ParseRanges(text)));

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("8.8.8.8")]
    [InlineData("10.0.0.0/7")]
    [InlineData("172.32.0.0/16")]
    [InlineData("192.169.0.0/16")]
    [InlineData("100.128.0.0/16")]
    [InlineData("10.6.0.0/33")]
    [InlineData("10.6.0.256")]
    [InlineData("10.6.0.0/24; Remove-NetFirewallRule *")]
    [InlineData("LocalSubnet")]
    [InlineData("10.6.0.0/24/1")]
    [InlineData("1,2,3,4,5,6,7,8,9")]
    public void OnlyPrivateRangesAreAccepted(string text) =>
        Assert.Throws<ArgumentException>(() => ServerSettings.ParseRanges(text));

    [Fact]
    public void ExtraRangesTravelWithTheRequestAndAreCheckedAgain()
    {
        var s = new ServerSettings { ExtraAddresses = "10.6.0.0/24" };
        var off = new ServerSettings().Signature();
        Assert.NotEqual(off, s.Signature());
        var back = ServerRequest.Decode(ServerRequest.From(s, "me", "S-1-5-21-1", @"C:\Users\me", "abc").Encode()).Settings();
        Assert.Equal("10.6.0.0/24", back.ExtraAddresses);
        // The elevated side refuses a range that the screen would not have sent.
        s.ExtraAddresses = "8.8.8.0/24";
        Assert.ThrowsAny<Exception>(() => ServerRequest.Decode(ServerRequest.From(s, "me", "S-1-5-21-1", @"C:\Users\me", "abc").Encode()).Settings());
    }

    [Fact]
    public void SettingsSurviveTheStore()
    {
        using var t = new TempDir();
        var store = new Store(t.Path, t.Path);
        store.UpdateServer(s => { s.PasswordLogin = true; s.MaxTries = 5; });
        var back = store.LoadServer();
        Assert.Equal((true, 5), (back.PasswordLogin, back.MaxTries));
        // Settings saved by an older version, which kept the keys here, are still read.
        File.WriteAllText(Path.Combine(t.Path, "server.json"), "{\"Keys\":[{\"Type\":\"x\"}],\"PasswordLogin\":true,\"MaxTries\":7}");
        Assert.Equal((true, 7), (store.LoadServer().PasswordLogin, store.LoadServer().MaxTries));
    }

    [Fact]
    public void TheRequestIsCheckedAgain()
    {
        var s = new ServerSettings { PasswordLogin = true, PasswordChecked = DateTime.UtcNow, MaxTries = 4, ResetMinutes = 20 };
        var request = ServerRequest.From(s, "me", "S-1-5-21-1", @"C:\Users\me", "abc123");
        var back = ServerRequest.Decode(request.Encode()).Settings();
        Assert.Equal((true, 4, 20), (back.PasswordLogin, back.MaxTries, back.ResetMinutes));

        Assert.Throws<FormatException>(() => ServerRequest.Decode("not base64!"));
        Assert.Throws<FormatException>(() => ServerRequest.Decode(Convert.ToBase64String(new byte[] { 1, 2, 3 })));
        // A wild number or an odd id is refused.
        foreach (var bad in new Action<ServerRequest>[]
                 {
                     r => r.MaxTries = 999,
                     r => r.ResetMinutes = 0,
                     r => r.Nonce = "a b",
                     r => r.Nonce = "",
                 })
        {
            var r = ServerRequest.From(s, "me", "S-1-5-21-1", @"C:\Users\me", "abc123");
            bad(r);
            Assert.ThrowsAny<Exception>(() => ServerRequest.Decode(r.Encode()).Settings());
        }
    }
    // ---- the server's settings file ----

    const string Stock = "#Port 22\r\nSubsystem\tsftp\tsftp-server.exe\r\nMatch Group administrators\r\n       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys\r\n";

    [Theory]
    [InlineData(true, "PasswordAuthentication yes")]
    [InlineData(false, "PasswordAuthentication no")]
    public void ThePasswordSettingGoesFirst(bool on, string line)
    {
        var text = SshdConfig.Apply(Stock, on);
        var lines = text.Split(new[] { "\r\n" }, StringSplitOptions.None);
        // Before any "Match": settings after one only apply to what it matches.
        Assert.StartsWith("# BEGIN SSHExplorer", lines[0]);
        Assert.Contains(line, lines.Take(5));
        Assert.True(Array.IndexOf(lines, line) < Array.FindIndex(lines, l => l.StartsWith("Match")));
        Assert.EndsWith(Stock, text);
        Assert.DoesNotContain("\n", text.Replace("\r\n", ""));
    }

    [Fact]
    public void TheBlockIsReplacedNotRepeated()
    {
        var once = SshdConfig.Apply(Stock, true);
        var twice = SshdConfig.Apply(once, false);
        Assert.Equal(1, twice.Split(new[] { "# BEGIN SSHExplorer" }, StringSplitOptions.None).Length - 1);
        Assert.Contains("PasswordAuthentication no", twice);
        Assert.DoesNotContain("PasswordAuthentication yes", twice);
        Assert.Equal(twice, SshdConfig.Apply(twice, false));
    }

    [Fact]
    public void RemovingTheBlockGivesBackTheOriginal()
    {
        Assert.Equal(Stock, SshdConfig.Remove(SshdConfig.Apply(Stock, true)));
        Assert.Equal(Stock, SshdConfig.Remove(Stock));
        Assert.True(SshdConfig.HasBlock(SshdConfig.Apply(Stock, true)));
        Assert.False(SshdConfig.HasBlock(Stock));
    }

    [Fact]
    public void UnixLineEndingsStayUnix()
    {
        var text = SshdConfig.Apply("Port 22\nMatch all\n", false);
        Assert.DoesNotContain("\r", text);
        Assert.EndsWith("Port 22\nMatch all\n", text);
    }

    [Fact]
    public void AnEmptyFileGetsJustTheBlock()
    {
        var text = SshdConfig.Apply("", false);
        Assert.StartsWith("# BEGIN SSHExplorer", text);
        Assert.EndsWith("# END SSHExplorer", text.TrimEnd());
    }

    // ---- the announcement ----

    [Fact]
    public void ThePasswordBannerNamesTheAccountAndNothingElseDoes()
    {
        var text = PasswordBanner.Text("Palm");
        Assert.Equal("Palm", PasswordBanner.User("Welcome\r\n" + text + "More\r\n"));
        Assert.Null(PasswordBanner.User(null));
        Assert.Null(PasswordBanner.User("user: Palm"));
        Assert.Null(PasswordBanner.User("SSHExplorer password sign-in, user: bad;name"));
        Assert.Null(PasswordBanner.User("say SSHExplorer password sign-in, user: Palm"));
    }

    [Fact]
    public void TheConfigNamesTheBannerOnlyWhenAsked()
    {
        var with = SshdConfig.Apply(Stock, true, bannerFile: @"C:\ProgramData\ssh\sshexplorer-banner.txt");
        Assert.Contains("Banner C:/ProgramData/ssh/sshexplorer-banner.txt", with);
        Assert.StartsWith(SshdConfig.Begin, with);
        Assert.DoesNotContain("Banner", SshdConfig.Apply(Stock, true));
        Assert.Equal(Stock, SshdConfig.Remove(with));
    }

    // ---- administrators and their own keys ----

    [Fact]
    public void AdministratorsAreSentToTheirOwnKeysAndBack()
    {
        var on = SshdConfig.Apply(Stock, true, ownKeyFiles: true);
        // Only the two lines that name the shared file are switched off.
        Assert.Contains("#SSHE# Match Group administrators", on);
        Assert.Contains("#SSHE#        AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys", on);
        Assert.Contains("Subsystem\tsftp", on);
        Assert.Equal(on, SshdConfig.Apply(on, true, ownKeyFiles: true));
        // Switching off a password does not undo it; removing everything does.
        Assert.Contains("#SSHE# Match", SshdConfig.Apply(on, false, ownKeyFiles: true));
        Assert.Equal(Stock, SshdConfig.Remove(on));
        // For someone who is not an administrator the lines stay as they were.
        Assert.DoesNotContain("#SSHE#", SshdConfig.Apply(on, true, ownKeyFiles: false));
    }

    [Fact]
    public void AnAdministratorsBlockWithMoreInItIsNotTouched()
    {
        var odd = "Port 22\r\nMatch Group administrators\r\n       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys\r\n       X11Forwarding no\r\n";
        var e = Assert.Throws<InvalidOperationException>(() => SshdConfig.Apply(odd, false, ownKeyFiles: true));
        Assert.Contains("Match Group administrators", e.Message);
        // Without the wish to change it, it is left alone.
        Assert.Contains("X11Forwarding no", SshdConfig.Apply(odd, false));
    }

    [Fact]
    public void ABlockOfOtherUsersIsLeftAlone()
    {
        var other = "Match User bob\r\n       AuthorizedKeysFile bobs\r\nMatch Group administrators\r\n       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys\r\n";
        var text = SshdConfig.Apply(other, false, ownKeyFiles: true);
        Assert.Contains("\r\nMatch User bob\r\n       AuthorizedKeysFile bobs\r\n", text);
        Assert.Contains("#SSHE# Match Group administrators", text);
        Assert.Equal(other, SshdConfig.Remove(text));
    }

    // ---- the file of allowed keys ----

    const string Own = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOWNKEYOWNKEYOWNKEYOWNKEYOWNKEYOWNKEYOWNKEY0 handwritten";

    [Fact]
    public void TheListIsWhatTheFileHolds()
    {
        var text = "# my keys\r\n" + Ed + "\r\n\r\ncommand=\"calc\" " + Ed + "\r\nnot a key\r\n" + Rsa + "\r\n";
        var keys = AuthorizedKeysFile.Keys(text);
        Assert.Equal(new[] { "laptop", "old rsa" }, keys.Select(k => k.Name).ToArray());
        // Comments and blank lines are not counted; a key with options and a stray line are "other".
        Assert.Equal(2, AuthorizedKeysFile.Other(text));
        Assert.Empty(AuthorizedKeysFile.Keys(""));
        Assert.Equal(0, AuthorizedKeysFile.Other(""));
    }

    [Fact]
    public void AddingAKeyKeepsTheRestAndIsNotRepeated()
    {
        var one = ServerKey.Parse(Ed);
        Assert.Equal(Ed + "\r\n", AuthorizedKeysFile.Add("", one));
        var text = "# mine\r\nssh-ed25519 AAAAOWNKEY handwritten";
        // A file that does not end in a new line gets one first.
        var added = AuthorizedKeysFile.Add(text, one);
        Assert.Equal(text + "\r\n" + Ed + "\r\n", added);
        Assert.Equal(added, AuthorizedKeysFile.Add(added, one));
        // The same key under another name is the same key.
        Assert.Equal(added, AuthorizedKeysFile.Add(added, ServerKey.Parse(Ed, "again")));
        Assert.Equal("a\n" + Ed + "\n", AuthorizedKeysFile.Add("a\n", one));
    }

    [Fact]
    public void RemovingAKeyTakesOnlyThatKey()
    {
        var text = "# mine\r\n" + Ed + "\r\n" + Rsa + "\r\ncommand=\"calc\" " + Ed + "\r\n";
        var removed = AuthorizedKeysFile.Remove(text, ServerKey.Parse(Ed));
        Assert.Equal("# mine\r\n" + Rsa + "\r\ncommand=\"calc\" " + Ed + "\r\n", removed);
        Assert.Equal(removed, AuthorizedKeysFile.Remove(removed, ServerKey.Parse(Ed)));
        Assert.Equal("", AuthorizedKeysFile.Remove(Ed + "\r\n", ServerKey.Parse(Ed)).Trim());
    }
    // ---- guessing ----

    [Theory]
    [InlineData("sshd: Failed password for me from 192.168.1.9 port 50123 ssh2", "192.168.1.9")]
    [InlineData("sshd: Failed password for invalid user admin from 10.0.0.7 port 22 ssh2", "10.0.0.7")]
    [InlineData("sshd: Failed password for me from fe80::1%12 port 5 ssh2", "fe80::1")]
    [InlineData("sshd: Failed password for me from ::ffff:192.168.1.9 port 5 ssh2", "192.168.1.9")]
    [InlineData("4 sshd: Failed password for invalid user a b from 172.16.0.2 port 1 ssh2", "172.16.0.2")]
    [InlineData("sshd: Accepted password for me from 192.168.1.9 port 50123 ssh2", null)]
    [InlineData("sshd: Failed publickey for me from 192.168.1.9 port 50123 ssh2", null)]
    [InlineData("sshd: Failed password for me from not-an-address port 5 ssh2", null)]
    [InlineData("", null)]
    public void WrongPasswordsAreSpotted(string line, string? address) =>
        Assert.Equal(address, FailedLogin.Parse(line)?.ToString());

    static readonly DateTime T0 = new(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
    static System.Net.IPAddress Ip(string s) => System.Net.IPAddress.Parse(s);

    [Fact]
    public void ABlockComesAfterTheLimitAndEndsAfterTheTime()
    {
        var c = new AttemptCounter(3, TimeSpan.FromMinutes(10));
        var pc = Ip("192.168.1.9");
        Assert.False(c.Fail(pc, T0));
        Assert.False(c.Fail(pc, T0.AddSeconds(5)));
        Assert.True(c.Fail(pc, T0.AddSeconds(10)));
        Assert.True(c.IsBlocked(pc));
        // Still blocked: no second block while the first one stands.
        Assert.False(c.Fail(pc, T0.AddSeconds(20)));
        Assert.Empty(c.Release(T0.AddMinutes(9)));
        Assert.Equal(new[] { pc }, c.Release(T0.AddSeconds(10).AddMinutes(10)));
        Assert.False(c.IsBlocked(pc));
        // A fresh count after the block.
        Assert.False(c.Fail(pc, T0.AddMinutes(30)));
        Assert.False(c.Fail(pc, T0.AddMinutes(30)));
        Assert.True(c.Fail(pc, T0.AddMinutes(30)));
    }

    [Fact]
    public void OldFailuresAreForgotten()
    {
        var c = new AttemptCounter(3, TimeSpan.FromMinutes(10));
        var pc = Ip("10.1.1.1");
        c.Fail(pc, T0);
        c.Fail(pc, T0.AddMinutes(1));
        // The first two are past the window by now.
        Assert.False(c.Fail(pc, T0.AddMinutes(12)));
        Assert.False(c.IsBlocked(pc));
    }

    [Fact]
    public void EachPcIsCountedOnItsOwnAndThisPcNever()
    {
        var c = new AttemptCounter(2, TimeSpan.FromMinutes(5));
        Assert.False(c.Fail(Ip("10.0.0.1"), T0));
        Assert.False(c.Fail(Ip("10.0.0.2"), T0));
        Assert.True(c.Fail(Ip("10.0.0.1"), T0));
        Assert.False(c.IsBlocked(Ip("10.0.0.2")));
        for (var i = 0; i < 10; i++) Assert.False(c.Fail(System.Net.IPAddress.Loopback, T0));
        Assert.False(c.Fail(System.Net.IPAddress.IPv6Loopback, T0));
    }

    [Fact]
    public void ALinkToTheDriveReadsBack()
    {
        var a = SshAddress.Parse(new SshAddress("my-pc", "me", null, "/C:/").ToUrl());
        Assert.Equal(("my-pc", "me"), (a.Host, a.User));
        Assert.Equal("/C:", a.Path);
    }
}
