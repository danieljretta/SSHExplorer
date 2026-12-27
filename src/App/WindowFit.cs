using System;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;

namespace SSHExplorer.App;

// The smallest height the window may have: tall enough that the Settings, Server and About
// panes show everything without a scroll bar, whatever is in them at the moment.
sealed partial class SettingsWindow
{
    const int SettingsPane = 4, ServerPane = 5, AboutPane = 6;
    static readonly int[] FixedPanes = { SettingsPane, ServerPane, AboutPane };

    /// <summary>Window height not taken by a pane: title bar, tabs, borders, room for the status line.</summary>
    double fitChrome = 140;
    bool fitQueued;

    void QueueFit()
    {
        if (fitQueued) return;
        fitQueued = true;
        Dispatcher.BeginInvoke(DispatcherPriority.Background, new System.Action(() => { fitQueued = false; FitHeight(); }));
    }

    static ScrollViewer? ScrollOf(FrameworkElement page) =>
        (page as Panel)?.Children.OfType<ScrollViewer>().FirstOrDefault();

    /// <summary>Sets MinHeight from what the panes need now. Runs again whenever layout changes.</summary>
    internal void FitHeight()
    {
        if (Tabs.Items.Count <= AboutPane) return;
        var selected = Tabs.SelectedContent as FrameworkElement;
        var live = IsLoaded && selected is { ActualHeight: > 0 };
        double width = Width - 30;
        if (live)
        {
            var margin = selected!.Margin;
            fitChrome = ActualHeight - selected.ActualHeight - margin.Top - margin.Bottom
                        - (statusBar.Visibility == Visibility.Visible ? statusBar.ActualHeight : 0) + 30;
            width = selected.ActualWidth + margin.Left + margin.Right;
        }
        double need = 0;
        foreach (var index in FixedPanes)
        {
            if (((TabItem)Tabs.Items[index]).Content is not FrameworkElement page) continue;
            double height;
            if (live && ReferenceEquals(page, selected))
            {
                // On screen now: its own size, plus what its scroll viewer is hiding.
                height = page.DesiredSize.Height;
                if (ScrollOf(page) is { } scroll) height += Math.Max(0, scroll.ExtentHeight - scroll.ViewportHeight);
            }
            else
            {
                // Not shown: ask it how tall it wants to be at this width.
                page.Measure(new Size(Math.Max(100, width), double.PositiveInfinity));
                height = page.DesiredSize.Height;
            }
            need = Math.Max(need, height);
        }
        var wanted = Math.Min(Math.Ceiling(need + fitChrome + 6), SystemParameters.WorkArea.Height);
        if (Math.Abs(MinHeight - wanted) > 0.5) MinHeight = wanted;
    }
}

