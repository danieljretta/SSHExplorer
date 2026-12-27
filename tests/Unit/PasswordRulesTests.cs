// What a password must have before password sign-in is allowed.
using System;
using System.Linq;
using SSHExplorer.Core;
using Xunit;

namespace Unit;

public sealed class PasswordRulesTests
{
    [Theory]
    [InlineData("Abcdef1!", true)]
    [InlineData("abcdef1!", false)]   // no capital
    [InlineData("ABCDEF1!", true)]
    [InlineData("Abcdefg!", false)]   // no number
    [InlineData("Abcdefg1", false)]   // no symbol
    [InlineData("Abc1!", false)]      // too short
    [InlineData("Abcd 1 e", false)]   // a space is not a symbol
    [InlineData("Abcdef1_", true)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void StrengthNeedsEightCharactersACapitalANumberAndASymbol(string? password, bool strong) =>
        Assert.Equal(strong, PasswordRules.IsStrong(password));

    [Fact]
    public void ItSaysWhatIsMissing()
    {
        Assert.Null(PasswordRules.Problem("Abcdef1!"));
        Assert.Equal("It needs 8 characters, a capital, a number, a symbol.", PasswordRules.Problem(""));
        Assert.Equal("It needs a capital.", PasswordRules.Problem("abcdef1!"));
        Assert.Equal(new[] { true, false, true, true }, PasswordRules.Check("abcdef1!").Select(r => r.Met));    }

    [Fact]
    public void PasswordSignInNeedsACheckedPassword()
    {
        var s = new ServerSettings { PasswordLogin = true };
        Assert.Throws<ArgumentException>(s.Validate);
        s.PasswordChecked = DateTime.UtcNow;
        s.Validate();
        s.PasswordLogin = false;
        s.PasswordChecked = null;
        s.Validate();
    }
}
