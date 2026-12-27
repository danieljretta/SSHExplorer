using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using Renci.SshNet.Common;
using SSHExplorer.Core;
using SSHExplorer.FileSystem;

namespace SSHExplorer.App;

sealed class ActiveMount
{
    public required Mount Mount { get; init; }
    /// <summary>Re-read from the rules at every new connection, so edits apply without remounting.</summary>
    public required Target Target { get; set; }
    public required string Url { get; init; }
    public DateTime ConnectedUtc { get; set; }
    public int Generation { get; set; }
    public DateTime NextRetryUtc { get; set; }
    /// <summary>The user declined to sign in again, or the server asks questions: wait to be used.</summary>
    public bool NoRetry { get; set; }
    public bool Interactive { get; set; }
    /// <summary>An Explorer window was showing this share at the last check.</summary>
    public bool WindowOpen { get; set; }
    public string State => Mount.Session.Connected ? "Connected" : "Disconnected";
    public string Name => Mount.Share;
    public string Kept => Target.Rule.Mount switch { MountMode.Permanent => "Always", MountMode.Timed => "Timed", _ => "While open" };
}

/// <summary>Owns every mounted share and decides how long each connection lives.</summary>
sealed class MountManager : IDisposable
{
    readonly Store store;
    readonly Connector connector;
    readonly Dictionary<string, ActiveMount> mounts = new(StringComparer.OrdinalIgnoreCase);
    // One sign-in at a time per server, so two quick clicks do not prompt twice, and a slow server
    // does not hold up the others.
    readonly Dictionary<string, object> gates = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>"Always" links that could not be restored because the network was not there yet.</summary>
    readonly Dictionary<string, (DateTime NextUtc, int Failures)> pending = new(StringComparer.OrdinalIgnoreCase);
    readonly Timer timer;
    int ticking;

    public event Action? Changed;
    /// <summary>Something failed where Windows gives the user no message.</summary>
    public event Action<string>? Refused;

    public MountManager(Store store, IPrompter prompter)
    {
        this.store = store;
        connector = new Connector(store, prompter, null,
            Env.NoUi ? new AgentOptions(null, false) : new AgentOptions());
        timer = new Timer(_ => Tick(), null, 5000, 5000);
    }

    public IReadOnlyList<ActiveMount> Mounts { get { lock (mounts) return mounts.Values.ToList(); } }

    Target Resolve(SshAddress address) => Resolver.Resolve(address, store.LoadConfig(),
        SshConfig.Load(Path.Combine(store.UserSshFolder, "config")), store.UserSshFolder, Environment.UserName);

    object Gate(SshAddress address)
    {
        var key = $"{address.User}@{address.Host}:{address.Port}";
        lock (gates)
        {
            if (!gates.TryGetValue(key, out var gate)) gates[key] = gate = new object();
            return gate;
        }
    }

    /// <summary>Connects as needed and shows the linked folder. A link only chooses where to go.</summary>
    public string Open(string url, bool show = true)
    {
        var address = SshAddress.Parse(url);
        ActiveMount? active;
        lock (Gate(address))
        {
            var target = connector.ApplyBannerUser(Resolve(address), address.User != null);
            lock (mounts) mounts.TryGetValue(target.Share, out active);
            if (active == null) active = Create(target);
        }
        var session = active.Mount.Session;
        session.Touch();
        session.RetryNow();
        session.Client();
        active.NoRetry = false;
        var connection = session.Current!;
        var wanted = address.Path.Length > 0 ? address.Path : active.Target.Rule.StartFolder ?? "";
        var remote = PathMap.Resolve(wanted, connection.Home, connection.Variable);
        var path = active.Mount.Root + PathMap.ToWindows(remote, connection.WindowsRemote);
        if (show) Show(path);
        return path;
    }

    ActiveMount Create(Target target)
    {
        var connection = connector.Connect(target);
        var url = new SshAddress(target.Host, target.User, target.Port == 22 ? null : target.Port, "").ToUrl();
        ActiveMount? active = null;
        var session = new RemoteSession(() =>
        {
            // The url names user, host and port, so this is the same share with today's rules.
            var current = Resolve(SshAddress.Parse(url));
            var next = connector.Connect(current);
            active!.Target = current;
            active.Interactive = next.Interactive;
            Keep(active);
            return next;
        }, connection);
        Mount mount;
        var options = new ShareOptions { ReadOnly = target.Rule.ReadOnly, HideDotFiles = store.LoadConfig().HideDotFiles };
        try { mount = new Mount(session, target.Share, connection.WindowsRemote, Env.Log, m => Refused?.Invoke(m), options, target.Rule.DriveLetter); }
        catch { session.Dispose(); throw; }
        active = new ActiveMount
        {
            Mount = mount, Target = target, Url = url, ConnectedUtc = DateTime.UtcNow,
            Generation = session.Generation, Interactive = connection.Interactive,
        };
        lock (mounts) mounts[target.Share] = active;
        Keep(active);
        lock (pending) pending.Remove(url);
        Env.Log($"mounted {mount.Root}");
        Integration.Refresh(store);
        Changed?.Invoke();
        return active;
    }

    /// <summary>Makes saved rules and settings take effect on shares that are already open.</summary>
    public void ApplyRules()
    {
        var hide = store.LoadConfig().HideDotFiles;
        foreach (var active in Mounts)
        {
            try
            {
                var current = Resolve(SshAddress.Parse(active.Url));
                // Only the rule: who and where this share is signed in to stays as it was opened.
                active.Target = active.Target with { Rule = current.Rule, HasRule = current.HasRule };
                active.Mount.Options.ReadOnly = current.Rule.ReadOnly;
                active.Mount.Options.HideDotFiles = hide;
                Keep(active);
            }
            catch (Exception e) when (e is ArgumentException or FormatException or IOException) { Env.Log($"rules {active.Mount.Root}: {e.Message}"); }
        }
    }

    /// <summary>Closes every connection; the folders stay and reconnect when used.</summary>
    public void DisconnectAll()
    {
        foreach (var m in Mounts) m.Mount.Session.Disconnect();
        Changed?.Invoke();
    }

    /// <summary>While set (the PC is locked), "Always" shares are not reconnected.</summary>
    public bool Paused { get; set; }

    /// <summary>Records whether this share is to be restored at sign-in.</summary>
    void Keep(ActiveMount active) => store.UpdateConfig(c =>
    {
        c.Permanent.Remove(active.Url);
        if (active.Target.Rule.Mount == MountMode.Permanent) c.Permanent.Add(active.Url);
    });
    static void Show(string path)
    {
        if (Environment.GetEnvironmentVariable("SSHE_NO_EXPLORER") is { Length: > 0 } && Env.Sandbox)
        {
            Env.Log("show " + path);
            return;
        }
        // Give the share a moment to appear. Never run what a link points to: folders are explored,
        // files are only selected in their folder.
        for (var i = 0; i < 20 && !Directory.Exists(path) && !File.Exists(path); i++) Thread.Sleep(100);
        if (Directory.Exists(path))
            Process.Start(new ProcessStartInfo(path) { UseShellExecute = true, Verb = "explore" });
        else if (File.Exists(path))
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = false });
        else
            throw new FileNotFoundException($"{path} was not found on the server.");
    }

    public void Restore()
    {
        foreach (var url in store.LoadConfig().Permanent.ToList()) Restore(url, 0);
    }

    void Restore(string url, int failures)
    {
        try { Open(url, show: false); }
        catch (Exception e)
        {
            Env.Log($"restore {url}: {e.Message}");
            // Only try again if the server could not be reached: repeating a refused sign-in could
            // get the account locked out.
            if (!Unreachable(e)) return;
            var wait = TimeSpan.FromSeconds(Math.Min(300, 10 << Math.Min(failures, 5)));
            lock (pending) pending[url] = (DateTime.UtcNow + wait, failures + 1);
        }
    }

    internal static bool Unreachable(Exception e) =>
        e is System.Net.Sockets.SocketException or SshOperationTimeoutException
        || (e is SshConnectionException && e is not SshPassPhraseNullOrEmptyException);

    void RetryPending()
    {
        List<(string Url, int Failures)> due;
        lock (pending)
        {
            due = pending.Where(p => p.Value.NextUtc <= DateTime.UtcNow).Select(p => (p.Key, p.Value.Failures)).ToList();
            foreach (var d in due) pending.Remove(d.Url);
        }
        var wanted = due.Count == 0 ? null : store.LoadConfig().Permanent;
        foreach (var (url, failures) in due.Where(d => wanted!.Contains(d.Url)))
            ThreadPool.QueueUserWorkItem(_ => Restore(url, failures));
    }

    /// <summary>Removes the share altogether (the user asked to).</summary>
    public void Remove(ActiveMount active)
    {
        lock (mounts) mounts.Remove(active.Name);
        store.UpdateConfig(c => c.Permanent.Remove(active.Url));
        active.Mount.Dispose();
        Changed?.Invoke();
    }

    public ActiveMount? Find(string share)
    {
        lock (mounts) return mounts.TryGetValue(share, out var m) ? m : null;
    }

    void Tick()
    {
        if (Interlocked.Exchange(ref ticking, 1) == 1) return;
        try
        {
            RetryPending();
            var all = Mounts;
            if (all.Count == 0) return;
            var windows = ExplorerWindows();
            var changed = false;
            foreach (var m in all)
            {
                var s = m.Mount.Session;
                if (s.Generation != m.Generation) { m.Generation = s.Generation; m.ConnectedUtc = DateTime.UtcNow; changed = true; }
                if (!s.Connected)
                {
                    if (m.Target.Rule.Mount == MountMode.Permanent && !Paused) Reconnect(m);
                    continue;
                }
                var open = windows.Any(w => w.Equals(m.Mount.Root, StringComparison.OrdinalIgnoreCase)
                                            || w.StartsWith(m.Mount.Root + "\\", StringComparison.OrdinalIgnoreCase)
                                            || (m.Mount.Drive is { } d && w.StartsWith(d, StringComparison.OrdinalIgnoreCase)));
                m.WindowOpen = open;
                if (open && m.Target.Rule.Mount == MountMode.None) s.Touch();
                if (Lifetime.ShouldDisconnect(m.Target.Rule, m.ConnectedUtc, s.LastUsedUtc, s.OpenHandles, open, DateTime.UtcNow))
                {
                    s.Disconnect();
                    Env.Log($"disconnected {m.Mount.Root}");
                    changed = true;
                }
                else if (m.Target.Rule.Mount == MountMode.Permanent) s.Touch();
            }
            if (changed) Changed?.Invoke();
        }
        catch (Exception e) { Env.Log("timer: " + e.Message); }
        finally { Interlocked.Exchange(ref ticking, 0); }
    }

    /// <summary>"Always" shares are brought back after a drop, unless that would mean asking the user.</summary>
    static void Reconnect(ActiveMount m)
    {
        if (m.NoRetry || m.Interactive || DateTime.UtcNow < m.NextRetryUtc) return;
        m.NextRetryUtc = DateTime.UtcNow.AddSeconds(30);
        ThreadPool.QueueUserWorkItem(_ =>
        {
            try { m.Mount.Session.Client(); }
            catch (SignInCancelledException) { m.NoRetry = true; }
            catch (Exception e)
            {
                Env.Log($"reconnect {m.Mount.Root}: {e.Message}");
                if (!Unreachable(e)) m.NoRetry = true;
            }
        });
    }

    /// <summary>Folders shown in open Explorer windows. Uses its own thread, as shell COM needs STA.</summary>
    static List<string> ExplorerWindows()
    {
        var result = new List<string>();
        var thread = new Thread(() =>
        {
            try
            {
                dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("Shell.Application")!)!;
                foreach (var window in shell.Windows())
                {
                    try { result.Add((string)window.Document.Folder.Self.Path); }
                    catch (Exception e) when (e is COMException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException) { }
                }
                Marshal.FinalReleaseComObject(shell);
            }
            catch (Exception e) when (e is COMException or InvalidCastException) { }
        }) { IsBackground = true };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join(3000);
        return result.ToList();
    }

    public void Dispose()
    {
        timer.Dispose();
        foreach (var m in Mounts) m.Mount.Dispose();
        lock (mounts) mounts.Clear();
    }
}
