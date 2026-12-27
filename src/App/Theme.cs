using System;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using Microsoft.Win32;
using SSHExplorer.Core;

namespace SSHExplorer.App;

static class ThemeManager
{
    [DllImport("dwmapi.dll")]
    static extern int DwmSetWindowAttribute(IntPtr window, int attribute, ref int value, int size);

    public static Theme Choice { get; private set; } = Theme.System;

    public static bool Dark => Choice == Theme.Dark || (Choice == Theme.System &&
        Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1) is 0);

    static ResourceDictionary? styles;

    public static void Apply(Theme choice)
    {
        Choice = choice;
        var app = Application.Current;
        if (app == null) return;
        void Brush(string key, string light, string dark) =>
            app.Resources[key] = new SolidColorBrush((Color)ColorConverter.ConvertFromString(Dark ? dark : light));
        Brush("Bg", "#FFF3F3F3", "#FF202020");
        Brush("Surface", "#FFFFFFFF", "#FF2B2B2B");
        Brush("Fg", "#FF1B1B1B", "#FFF2F2F2");
        Brush("Dim", "#FF5F5F5F", "#FFB0B0B0");
        Brush("Line", "#FFD0D0D0", "#FF454545");
        Brush("Hover", "#FFE8E8E8", "#FF3A3A3A");
        Brush("Accent", "#FF005FB8", "#FF4CC2FF");
        Brush("OnAccent", "#FFFFFFFF", "#FF000000");
        Brush("Danger", "#FFC42B1C", "#FFFF99A4");
        Brush("Good", "#FF0F7B0F", "#FF6CCB5F");
        Brush("Warn", "#FF9D5D00", "#FFFCE100");
        if (styles == null)
        {
            using var stream = typeof(ThemeManager).Assembly.GetManifestResourceStream("SSHExplorer.App.Styles.xaml")!;
            styles = (ResourceDictionary)XamlReader.Load(stream);
            app.Resources.MergedDictionaries.Add(styles);
        }
    }

    public static void Attach(Window window)
    {
        window.SetResourceReference(Window.BackgroundProperty, "Bg");
        window.SetResourceReference(Window.ForegroundProperty, "Fg");
        window.FontFamily = new FontFamily("Segoe UI");
        window.FontSize = 13;
        window.UseLayoutRounding = true;
        window.SourceInitialized += (_, _) =>
        {
            var dark = Dark ? 1 : 0;
            DwmSetWindowAttribute(new WindowInteropHelper(window).Handle, 20, ref dark, sizeof(int));
        };
    }
}
