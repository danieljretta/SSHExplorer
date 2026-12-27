// What the running program tells an installer that asks it to quit.
using SSHExplorer.App;
using Xunit;

namespace Setup;

public sealed class ReinstallTests
{
    [Fact]
    public void QuitSaysWhetherTheWindowWasOpen()
    {
        Assert.Equal(Agent.WindowOpen, Agent.QuitReply(true));
        Assert.Equal("OK", Agent.QuitReply(false));
        Assert.NotEqual(Agent.QuitReply(true), Agent.QuitReply(false));
    }

    [Fact]
    public void BothRepliesAreSuccessfulAnswers()
    {
        // Older callers only look for "OK" at the start.
        Assert.StartsWith("OK", Agent.QuitReply(true));
        Assert.StartsWith("OK", Agent.QuitReply(false));
    }
}
