// Letting any address in.
using System;
using SSHExplorer.Core;
using Xunit;

namespace Unit;

public sealed class AnyAddressTests
{
    [Fact]
    public void ItIsOffByDefaultAndPartOfWhatIsApplied()
    {
        var s = new ServerSettings();
        Assert.False(s.AnyAddress);
        var before = s.Signature();
        s.AnyAddress = true;
        Assert.NotEqual(before, s.Signature());
        s.AnyAddress = false;
        Assert.Equal(before, s.Signature());
    }

    [Fact]
    public void PasswordsFromAnywhereNeedTheWrongPasswordLimit()
    {
        var s = new ServerSettings { AnyAddress = true, PasswordLogin = true, PasswordChecked = DateTime.UtcNow, LimitTries = false };
        Assert.Throws<ArgumentException>(s.Validate);
        s.LimitTries = true;
        s.Validate();
        // Keys alone need no limit.
        new ServerSettings { AnyAddress = true, LimitTries = false }.Validate();
    }

    [Fact]
    public void TheRequestCarriesIt()
    {
        var s = new ServerSettings { AnyAddress = true };
        var back = ServerRequest.Decode(ServerRequest.From(s, "me", "S-1-5-21-1", @"C:\Users\me", "abc").Encode()).Settings();
        Assert.True(back.AnyAddress);
    }
}
