using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;
using Renci.SshNet;

namespace Integration;

/// <summary>Key material and a clean folder, set up once against the test VM (see vm/start-vm.ps1).</summary>
public sealed class Vm : IDisposable
{
    public const int Port = 2222;       // plain sshd: publickey and password
    public const int PamPort = 2223;    // password, keyboard-interactive and a "login as: test" banner

    public string Temp { get; } = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "sshe-it-" + Guid.NewGuid().ToString("N"))).FullName;
    public string Root { get; }
    public string AdminKey => Path.Combine(Root, "vm", "keys", "id_ed25519");
    public string Password { get; }
    public RSA AgentKey { get; } = new RSACng(2048);
    public const string Passphrase = "correct horse";

    public string Key(string name) => Path.Combine(Temp, name);

    public Vm()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "SPEC.md"))) dir = dir.Parent;
        Root = dir?.FullName ?? throw new InvalidOperationException("Repository root not found.");
        Password = File.ReadAllLines(Path.Combine(Root, "vm", "credentials.txt")).First(l => l.StartsWith("password: ")).Substring(10);

        Keygen("plain", "-t ed25519 -N \"\"");
        Keygen("locked", $"-t ed25519 -N \"{Passphrase}\"");
        Keygen("ecdsa", "-t ecdsa -b 256 -N \"\"");
        Keygen("rsapem", $"-t rsa -b 2048 -m PEM -N \"{Passphrase}\"");
        Keygen("stranger", "-t ed25519 -N \"\"");
        Keygen("ppksource", "-t ed25519 -N \"\"");

        using var scp = new SftpClient(Info("root", AdminKey));
        scp.Connect();
        using var ssh = new SshClient(Info("root", AdminKey));
        ssh.Connect();
        var work = "ppk-" + Guid.NewGuid().ToString("N");
        Run(ssh, "mkdir " + work);
        scp.UploadFile(new MemoryStream(File.ReadAllBytes(Key("ppksource"))), work + "/ppksource");
        Run(ssh, $"cd {work} && chmod 600 ppksource && printf '%s' '{Passphrase}' > pass && " +
                 "for v in 2 3; do puttygen ppksource -O private --ppk-param version=$v,memory=1024,passes=2 -o v$v.ppk 2>/dev/null || puttygen ppksource -O private --ppk-param version=$v -o v$v.ppk; " +
                 "puttygen ppksource -O private --ppk-param version=$v,memory=1024,passes=2 --new-passphrase pass -o v${v}e.ppk 2>/dev/null || puttygen ppksource -O private --ppk-param version=$v --new-passphrase pass -o v${v}e.ppk; done");
        foreach (var name in new[] { "v2.ppk", "v3.ppk", "v2e.ppk", "v3e.ppk" })
            using (var file = File.Create(Key(name))) scp.DownloadFile(work + "/" + name, file);

        var keys = new[] { "plain", "locked", "ecdsa", "rsapem", "ppksource" }.Select(n => File.ReadAllText(Key(n) + ".pub").Trim())
            .Append("ssh-rsa " + Convert.ToBase64String(FakeAgent.Blob(AgentKey)) + " agent")
            .Append(File.ReadAllText(AdminKey + ".pub").Trim());
        // Appended, so that suites running side by side do not remove each other's keys.
        var upload = "/root/keys-" + Guid.NewGuid().ToString("N");
        scp.UploadFile(new MemoryStream(Encoding.ASCII.GetBytes(string.Join("\n", keys) + "\n")), upload);
        Run(ssh, $"cat {upload} >> /home/test/.ssh/authorized_keys && rm {upload}");
    }

    public ConnectionInfo Info(string user, string key) =>
        new("127.0.0.1", Port, user, new PrivateKeyAuthenticationMethod(user, new PrivateKeyFile(key)));

    static void Run(SshClient ssh, string command)
    {
        using var c = ssh.RunCommand(command);
        if (c.ExitStatus != 0) throw new InvalidOperationException($"VM command failed: {c.Error}");
    }

    void Keygen(string name, string options)
    {
        using var p = Process.Start(new ProcessStartInfo("ssh-keygen", $"-q {options} -C {name} -f \"{Key(name)}\"")
        { UseShellExecute = false, CreateNoWindow = true })!;
        p.WaitForExit();
        if (p.ExitCode != 0) throw new InvalidOperationException("ssh-keygen failed for " + name);
    }

    public void Dispose()
    {
        AgentKey.Dispose();
        try { Directory.Delete(Temp, true); } catch (IOException) { }
    }
}

/// <summary>A minimal SSH agent on a named pipe holding one RSA key, so the real agent is never touched.</summary>
public sealed class FakeAgent : IDisposable
{
    public string PipeName { get; } = "sshe-test-agent-" + Guid.NewGuid().ToString("N");
    public int Signatures;
    readonly RSA key;
    readonly System.Threading.CancellationTokenSource stop = new();

    public FakeAgent(RSA key)
    {
        this.key = key;
        var first = Create(); // exists before the constructor returns
        System.Threading.Tasks.Task.Run(() => Serve(first));
    }

    static byte[] U32(int v) => new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v };
    static byte[] Str(byte[] data) => U32(data.Length).Concat(data).ToArray();
    static byte[] Mpint(byte[] n) => Str((n[0] & 0x80) != 0 ? new byte[] { 0 }.Concat(n).ToArray() : n);

    public static byte[] Blob(RSA rsa)
    {
        var p = rsa.ExportParameters(false);
        return Str(Encoding.ASCII.GetBytes("ssh-rsa")).Concat(Mpint(p.Exponent!)).Concat(Mpint(p.Modulus!)).ToArray();
    }

    NamedPipeServerStream Create() =>
        new(PipeName, PipeDirection.InOut, 4, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);

    async System.Threading.Tasks.Task Serve(NamedPipeServerStream pipe)
    {
        while (!stop.IsCancellationRequested)
        {
            try { await pipe.WaitForConnectionAsync(stop.Token); }
            catch (OperationCanceledException) { pipe.Dispose(); return; }
            var connected = pipe;
            pipe = Create();
            _ = System.Threading.Tasks.Task.Run(() => Handle(connected));
        }
    }

    static bool Fill(Stream s, byte[] b)
    {
        for (int n = 0, r; n < b.Length; n += r)
            if ((r = s.Read(b, n, b.Length - n)) == 0) return false;
        return true;
    }

    static int ReadInt(byte[] b, int at) => (b[at] << 24) | (b[at + 1] << 16) | (b[at + 2] << 8) | b[at + 3];

    void Handle(Stream pipe)
    {
        using (pipe)
        {
            var header = new byte[4];
            while (Fill(pipe, header))
            {
                var body = new byte[ReadInt(header, 0)];
                if (!Fill(pipe, body)) return;
                byte[] reply;
                if (body[0] == 11) // list identities
                    reply = new byte[] { 12 }.Concat(U32(1)).Concat(Str(Blob(key))).Concat(Str(Encoding.ASCII.GetBytes("test"))).ToArray();
                else if (body[0] == 13) // sign
                {
                    var keyLength = ReadInt(body, 1);
                    var dataLength = ReadInt(body, 5 + keyLength);
                    var data = body.Skip(9 + keyLength).Take(dataLength).ToArray();
                    var flags = ReadInt(body, 9 + keyLength + dataLength);
                    var (name, hash) = (flags & 4) != 0 ? ("rsa-sha2-512", HashAlgorithmName.SHA512)
                        : (flags & 2) != 0 ? ("rsa-sha2-256", HashAlgorithmName.SHA256) : ("ssh-rsa", HashAlgorithmName.SHA1);
                    System.Threading.Interlocked.Increment(ref Signatures);
                    var signature = Str(Encoding.ASCII.GetBytes(name)).Concat(Str(key.SignData(data, hash, RSASignaturePadding.Pkcs1))).ToArray();
                    reply = new byte[] { 14 }.Concat(Str(signature)).ToArray();
                }
                else reply = new byte[] { 5 };
                var framed = Str(reply);
                pipe.Write(framed, 0, framed.Length);
                pipe.Flush();
            }
        }
    }

    public void Dispose() => stop.Cancel();
}
