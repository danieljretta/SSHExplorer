// Remembering the window's place for the last few arrangements of monitors.
using System.Linq;
using SSHExplorer.App;
using Xunit;

namespace Setup;

public sealed class WindowMemoryTests
{
    static WindowSetup At(string key, double left = 10) => new() { Key = key, Left = left, Top = 20, Width = 800, Height = 900 };

    [Fact]
    public void AnArrangementOfMonitorsHasOneName()
    {
        var one = WindowMemory.Key(new[] { (0, 0, 1920, 1080, true) });
        var two = WindowMemory.Key(new[] { (0, 0, 1920, 1080, true), (1920, 0, 2560, 1440, false) });
        var swapped = WindowMemory.Key(new[] { (1920, 0, 2560, 1440, false), (0, 0, 1920, 1080, true) });
        Assert.NotEqual(one, two);
        Assert.Equal(two, swapped);                                   // the order they are listed in does not matter
        Assert.NotEqual(one, WindowMemory.Key(new[] { (0, 0, 2560, 1440, true) }));            // another resolution
        Assert.NotEqual(two, WindowMemory.Key(new[] { (0, 0, 1920, 1080, false), (1920, 0, 2560, 1440, true) })); // another main monitor
    }

    [Fact]
    public void OnlyTheLastFiveArrangementsAreKeptNewestFirst()
    {
        var places = new WindowPlaces();
        for (var i = 1; i <= 7; i++) WindowMemory.Remember(places, At("K" + i));
        Assert.Equal(new[] { "K7", "K6", "K5", "K4", "K3" }, places.Setups.Select(s => s.Key));
        Assert.Null(WindowMemory.Find(places, "K1"));
        Assert.NotNull(WindowMemory.Find(places, "K3"));
    }

    [Fact]
    public void ComingBackToAnArrangementMovesItToTheFrontWithoutRepeating()
    {
        var places = new WindowPlaces();
        foreach (var k in new[] { "A", "B", "C" }) WindowMemory.Remember(places, At(k));
        WindowMemory.Remember(places, At("A", left: 99));
        Assert.Equal(new[] { "A", "C", "B" }, places.Setups.Select(s => s.Key));
        Assert.Equal(99, WindowMemory.Find(places, "A")!.Left);
    }

    [Fact]
    public void AWindowThatWouldBeOutOfReachIsNotPutThere()
    {
        // One monitor, 1920 by 1080.
        bool Reach(double left, double top, double width = 800) =>
            WindowMemory.Reachable(new WindowSetup { Left = left, Top = top, Width = width, Height = 600 }, 0, 0, 1920, 1080);
        Assert.True(Reach(100, 100));
        Assert.True(Reach(1800, 100));          // 120 across is enough to grab
        Assert.False(Reach(1850, 100));         // only 70 across
        Assert.False(Reach(-790, 100));         // off the left, 10 across
        Assert.False(Reach(100, 1070));         // title bar below the bottom
        Assert.False(Reach(100, -30));          // title bar above the top
        Assert.False(Reach(-20000, -20000));    // a monitor that is gone
    }
}
