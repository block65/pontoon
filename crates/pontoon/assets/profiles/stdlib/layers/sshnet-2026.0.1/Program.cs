// sftp-probe probe for SSH.NET (Renci.SshNet). One source serves every
// SSH.NET the sshnet-* layers pin, so it keeps to the API SSH.NET 2016.0.0
// already had.
//
//   probe name
//   probe put HOST PORT USER LOCAL REMOTE
//   probe exec HOST PORT USER COMMAND
//   probe shell HOST PORT USER
//
// It signs in with the password SFTP_PROBE_PASSWORD, or, when SFTP_PROBE_KEY
// names a private key in OpenSSH's format, with that key alone, read from
// SFTP_PROBE_KEY.pem where this SSH.NET cannot read OpenSSH's format. It
// prints the one-line JSON report sftp-probe reads and exits 0 only when the
// action succeeded. The sshnet-2016.0.0 layer builds it with SSHNET_LEGACY,
// for what 2016.0.0 lacks.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using Renci.SshNet;
using Renci.SshNet.Common;
using Renci.SshNet.Security;

#if !SSHNET_LEGACY
// A key's algorithms, each signing as its own does and noting its name when
// it signs: SSH.NET tries a key's algorithms in order (an RSA key's
// rsa-sha2-512, rsa-sha2-256, ssh-rsa) until the server takes one, so the
// last to sign is the one the key signed in with. SSH.NET 2016.0.0 has no
// IPrivateKeySource, and one algorithm a key.
sealed class RecordingKey : IPrivateKeySource
{
    public string Signed;
    public readonly List<string> Tried = new List<string>();
    public IReadOnlyCollection<HostAlgorithm> HostKeyAlgorithms { get; }

    public RecordingKey(IPrivateKeySource inner)
    {
        HostKeyAlgorithms = inner.HostKeyAlgorithms.Select(a => (HostAlgorithm)new Recording(a, this)).ToList();
    }

    sealed class Recording : HostAlgorithm
    {
        readonly HostAlgorithm _inner;
        readonly RecordingKey _key;

        public Recording(HostAlgorithm inner, RecordingKey key) : base(inner.Name)
        {
            _inner = inner;
            _key = key;
        }

        public override byte[] Data => _inner.Data;

        public override byte[] Sign(byte[] data)
        {
            _key.Signed = Name;
            _key.Tried.Add(Name);
            return _inner.Sign(data);
        }

        public override bool VerifySignature(byte[] data, byte[] signature) => _inner.VerifySignature(data, signature);
    }
}
#endif

static class Probe
{
    const int FieldMax = 4096;

    static string Version()
    {
        var assembly = typeof(SshClient).Assembly;
        var informational = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        // The package's version: 2026.0.1.1+abc -> 2026.0.1.
        if (!string.IsNullOrEmpty(informational))
            return string.Join(".", informational.Split('+')[0].Split('.').Take(3));
        var v = assembly.GetName().Version;
        return $"{v.Major}.{v.Minor}.{v.Build}";
    }

    // The private key at path, in OpenSSH's format, else as the PEM beside
    // it at path.pem; null, with why, when this SSH.NET reads neither.
    static PrivateKeyFile LoadKey(string path, StringBuilder log, out string error)
    {
        error = null;
        string first;
        try
        {
            var key = new PrivateKeyFile(path);
            log.AppendLine($"key: {path} (OpenSSH format)");
            return key;
        }
        catch (Exception e)
        {
            first = $"{e.GetType().Name}: {e.Message}";
            log.AppendLine($"key: {path}: {first}");
        }
        if (!File.Exists(path + ".pem"))
        {
            error = $"SSH.NET {Version()} cannot read the key: {first} (and no PEM beside it)";
            return null;
        }
        try
        {
            var key = new PrivateKeyFile(path + ".pem");
            log.AppendLine($"key: {path}.pem (PEM)");
            return key;
        }
        catch (Exception e)
        {
            error = $"SSH.NET {Version()} cannot read the key: {first}; its PEM: {e.GetType().Name}: {e.Message}";
            return null;
        }
    }

    static string Text(string s)
    {
        if (string.IsNullOrEmpty(s)) return null;
        return s.Length > FieldMax ? s.Substring(s.Length - FieldMax) : s;
    }

    static int Main(string[] args)
    {
        var name = "sshnet-" + Version();
        if (args.Length == 1 && args[0] == "name")
        {
            Console.WriteLine(name);
            return 0;
        }
        var shapes = new Dictionary<string, int> { ["put"] = 6, ["exec"] = 5, ["shell"] = 4 };
        if (args.Length == 0 || !shapes.TryGetValue(args[0], out var want) || want != args.Length)
        {
            Console.Error.WriteLine("usage: probe put HOST PORT USER LOCAL REMOTE | exec HOST PORT USER COMMAND | shell HOST PORT USER");
            return 2;
        }
        var password = Environment.GetEnvironmentVariable("SFTP_PROBE_PASSWORD");
        var keyPath = Environment.GetEnvironmentVariable("SFTP_PROBE_KEY");
        if (string.IsNullOrEmpty(keyPath) && password == null)
        {
            Console.Error.WriteLine("set SFTP_PROBE_PASSWORD or SFTP_PROBE_KEY");
            return 2;
        }
        if (!int.TryParse(args[2], out var port))
        {
            Console.Error.WriteLine("PORT must be a number");
            return 2;
        }

        var r = new Dictionary<string, object>
        {
            ["probe"] = name, ["client"] = "sshnet", ["version"] = Version(), ["action"] = args[0],
            ["host"] = args[1], ["port"] = port, ["user"] = args[3], ["ok"] = false, ["stage"] = "connect",
            ["kex"] = null, ["host_key"] = null, ["cipher"] = null, ["mac"] = null, ["fingerprint"] = null,
            ["auth"] = string.IsNullOrEmpty(keyPath) ? "password" : "publickey", ["key_alg"] = null,
            ["exit_status"] = null, ["stdout"] = null, ["stderr"] = null, ["error"] = null, ["log"] = null,
        };
        var log = new StringBuilder();
        log.AppendLine($"SSH.NET {Version()}, .NET {Environment.Version}");

        AuthenticationMethod[] methods;
        string keyError = null;
        Func<string> keyAlg = () => null;
        if (string.IsNullOrEmpty(keyPath))
        {
            var passwordAuth = new PasswordAuthenticationMethod(args[3], password);
            var keyboard = new KeyboardInteractiveAuthenticationMethod(args[3]);
            keyboard.AuthenticationPrompt += (sender, e) =>
            {
                foreach (var prompt in e.Prompts) prompt.Response = password;
            };
            methods = new AuthenticationMethod[] { passwordAuth, keyboard };
        }
        else
        {
            var key = LoadKey(keyPath, log, out keyError);
            if (key == null)
            {
                // No key this SSH.NET can read: sign in with none, which
                // fails at auth, as an unusable key does.
                methods = new AuthenticationMethod[] { new NoneAuthenticationMethod(args[3]) };
            }
            else
            {
#if SSHNET_LEGACY
                // 2016.0.0 signs with a key's one algorithm: ssh-rsa for RSA.
                var legacyAlg = key.HostKey.Name;
                keyAlg = () => legacyAlg;
                methods = new AuthenticationMethod[] { new PrivateKeyAuthenticationMethod(args[3], key) };
#else
                var recording = new RecordingKey(key);
                keyAlg = () =>
                {
                    log.AppendLine($"key signed with: {string.Join(", ", recording.Tried)}");
                    return recording.Signed;
                };
                methods = new AuthenticationMethod[] { new PrivateKeyAuthenticationMethod(args[3], recording) };
#endif
            }
        }
        var info = new ConnectionInfo(args[1], port, args[3], methods)
        {
            Timeout = TimeSpan.FromSeconds(10),
        };
        BaseClient client = args[0] == "put" ? new SftpClient(info) : (BaseClient)new SshClient(info);
        var sawHostKey = false;
        client.HostKeyReceived += (sender, e) =>
        {
            sawHostKey = true;
            e.CanTrust = true;
            r["host_key"] = e.HostKeyName;
            using (var sha = SHA256.Create())
                r["fingerprint"] = "SHA256:" + Convert.ToBase64String(sha.ComputeHash(e.HostKey)).TrimEnd('=');
            log.AppendLine($"host key: {e.HostKeyName} {e.KeyLength} bits");
        };

        try
        {
            client.Connect();
            r["stage"] = "session";
            if (!string.IsNullOrEmpty(keyPath)) r["key_alg"] = keyAlg();
            switch (args[0])
            {
                case "put":
                    using (var input = File.OpenRead(args[4]))
                        ((SftpClient)client).UploadFile(input, args[5]);
                    r["ok"] = true;
                    break;
                case "exec":
                    Exec((SshClient)client, args[4], r, log);
                    break;
                case "shell":
                    Shell((SshClient)client, r, log);
                    break;
            }
            if ((bool)r["ok"]) r["stage"] = "done";
        }
        catch (Exception e)
        {
            if ((string)r["stage"] == "connect" && !(e is SocketException))
                r["stage"] = sawHostKey || e is SshAuthenticationException ? "auth" : "handshake";
            // An unreadable key is why sign-in failed, not why a handshake did.
            r["error"] = Text((string)r["stage"] == "auth" && keyError != null ? keyError : $"{e.GetType().Name}: {e.Message}");
            log.AppendLine(e.ToString());
        }
        finally
        {
            // What was agreed, read where the connection got that far.
            r["kex"] = Text(info.CurrentKeyExchangeAlgorithm);
            if (!string.IsNullOrEmpty(info.CurrentHostKeyAlgorithm)) r["host_key"] = info.CurrentHostKeyAlgorithm;
            r["cipher"] = Text(info.CurrentClientEncryption);
            r["mac"] = Text(info.CurrentClientHmacAlgorithm);
            log.AppendLine($"server version: {info.ServerVersion}");
            try { client.Dispose(); } catch (Exception) { }
        }
        r["log"] = Text(log.ToString());
        Console.WriteLine(JsonSerializer.Serialize(r));
        return (bool)r["ok"] ? 0 : 1;
    }

    // Whether the server has answered a channel request with
    // SSH_MSG_CHANNEL_FAILURE. SshCommand and ShellStream never say, in any
    // version: a refused exec reads as an empty command that exited 0 (2016)
    // or with no status (2024 on). The session they share raises
    // ChannelFailureReceived; it is not public API, so the probe finds it by
    // name, and says in its log when it cannot.
    static volatile bool refused;
    static bool watching;

    static void OnChannelFailure(object sender, EventArgs e) => refused = true;

    static void WatchChannelFailures(BaseClient client, StringBuilder log)
    {
        const BindingFlags any = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
        try
        {
            var session = typeof(BaseClient).GetProperty("Session", any)?.GetValue(client);
            var evt = session?.GetType().GetEvent("ChannelFailureReceived", any);
            var handler = typeof(Probe).GetMethod(nameof(OnChannelFailure), BindingFlags.Static | BindingFlags.NonPublic);
            if (evt != null && handler != null)
            {
                evt.GetAddMethod(true).Invoke(session, new object[] { Delegate.CreateDelegate(evt.EventHandlerType, handler) });
                watching = true;
            }
        }
        catch (Exception e)
        {
            log.AppendLine($"cannot watch for channel failures: {e.Message}");
        }
        if (!watching) log.AppendLine("cannot watch for channel failures: a refused request reads as accepted");
    }

    static void Refused(Dictionary<string, object> r, string request)
    {
        r["ok"] = false;
        r["error"] = $"the server refused the {request} request";
    }

    // ok is whether the server took the request, whatever the command did.
    static void Exec(SshClient client, string command, Dictionary<string, object> r, StringBuilder log)
    {
        WatchChannelFailures(client, log);
        var cmd = client.CreateCommand(command);
        cmd.CommandTimeout = TimeSpan.FromSeconds(15);
        cmd.Execute();
        r["stdout"] = Text(cmd.Result);
        r["stderr"] = Text(cmd.Error);
        if (refused)
        {
            Refused(r, "exec");
            return;
        }
        // An int in 2016.0.0, an int? from 2024.0.0.
        object status = cmd.ExitStatus;
        r["exit_status"] = status;
        r["ok"] = true;
    }

    static void Shell(SshClient client, Dictionary<string, object> r, StringBuilder log)
    {
        WatchChannelFailures(client, log);
        using (var stream = client.CreateShellStream("xterm", 80, 24, 800, 600, 1024))
        {
            if (refused)
            {
                Refused(r, "pty or shell");
                return;
            }
            r["ok"] = true;
            stream.Write("exit\n");
            stream.Flush();
            var output = new StringBuilder();
            // ShellStream says nothing of the channel closing in every
            // version, so the probe reads until a second passes quietly
            // after output, or ten seconds in all.
            var deadline = DateTime.UtcNow.AddSeconds(10);
            var quiet = DateTime.MaxValue;
            var buffer = new byte[4096];
            while (DateTime.UtcNow < deadline && DateTime.UtcNow < quiet && client.IsConnected)
            {
                if (stream.DataAvailable)
                {
                    var n = stream.Read(buffer, 0, buffer.Length);
                    if (n <= 0) break;
                    output.Append(Encoding.UTF8.GetString(buffer, 0, n));
                    quiet = DateTime.UtcNow.AddSeconds(1);
                }
                else
                {
                    Thread.Sleep(50);
                }
            }
            r["stdout"] = Text(output.ToString());
            if (refused) Refused(r, "pty or shell");
        }
    }
}
