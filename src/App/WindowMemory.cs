using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;

namespace SSHExplorer.App;

/// <summary>Where the window was, for one arrangement of monitors.</summary>
sealed class WindowSetup
{
    public string Key { get; set; } = "";
    public double Left { get; set; }
    public double Top { get; set; }
    public double Width { get; set; }
    public double Height { get; set; }
    public bool Maximized { get; set; }
}

/// <summary>The window file: the tab, and the position for the last few arrangements of monitors, newest first.</summary>
sealed class WindowPlaces
{
    public int Tab { get; set; }
    public List<WindowSetup> Setups { get; set; } = new();
    // Written by older versions, before positions were kept: just a size.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public double Width { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public double Height { get; set; }
}

static class WindowMemory
{
    /// <summary>How many arrangements of monitors are remembered.</summary>
    public const int Keep = 5;

    /// <summary>Names an arrangement of monitors: each one's place and size, and which is the main one.</summary>
    public static string Key(IEnumerable<(int X, int Y, int Width, int Height, bool Primary)> screens) =>
        string.Join(";", screens.Select(s => $"{s.X},{s.Y},{s.Width}x{s.Height}{(s.Primary ? "*" : "")}").OrderBy(s => s, StringComparer.Ordinal));

    public static string CurrentKey() =>
        Key(System.Windows.Forms.Screen.AllScreens.Select(s => (s.Bounds.X, s.Bounds.Y, s.Bounds.Width, s.Bounds.Height, s.Primary)));

    public static WindowSetup? Find(WindowPlaces places, string key) => places.Setups.FirstOrDefault(s => s.Key == key);

    /// <summary>Records the window's place for this arrangement as the newest, and forgets all but the last <see cref="Keep"/>.</summary>
    public static void Remember(WindowPlaces places, WindowSetup setup)
    {
        places.Setups.RemoveAll(s => s.Key == setup.Key);
        places.Setups.Insert(0, setup);
        if (places.Setups.Count > Keep) places.Setups.RemoveRange(Keep, places.Setups.Count - Keep);
    }

    /// <summary>
    /// Whether enough of the title bar is on a screen to grab it. The screens are given as the one box around all of them,
    /// in the same units as the window's position.
    /// </summary>
    public static bool Reachable(WindowSetup s, double screenLeft, double screenTop, double screenWidth, double screenHeight)
    {
        var across = Math.Min(s.Left + s.Width, screenLeft + screenWidth) - Math.Max(s.Left, screenLeft);
        var down = Math.Min(s.Top + 40, screenTop + screenHeight) - Math.Max(s.Top, screenTop);
        return across >= 100 && down >= 30 && s.Top >= screenTop - 1;
    }
}
