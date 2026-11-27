// sftp-probe probe for Apache MINA SSHD's client (org.apache.sshd:sshd-core and
// sshd-sftp, 2.x). Prints one JSON report, as sftp-probe's report.sh does, and
// exits 0 only when the action succeeded.
//
//   java -Dsftp.probe.log=FILE MinaProbe NAME VERSION put|exec|shell HOST PORT USER [ARG...]
//
// It signs in with the password SFTP_PROBE_PASSWORD, or, when SFTP_PROBE_KEY
// names a private key in OpenSSH's format, with that key alone (KEY.pem
// beside it if MINA cannot read the first). Every host key is accepted. FILE
// is where slf4j-simple writes MINA's debug log, whose tail goes in the report.
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.Map;
import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.channel.ChannelExec;
import org.apache.sshd.client.channel.ChannelShell;
import org.apache.sshd.client.channel.ClientChannel;
import org.apache.sshd.client.channel.ClientChannelEvent;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.kex.KexProposalOption;

public final class MinaProbe {
    private static final long TIMEOUT_MS = 15_000;
    private static final int FIELD_MAX = 4096;

    public static void main(String[] args) throws Exception {
        if (args.length < 6) {
            System.err.println("usage: MinaProbe NAME VERSION put|exec|shell HOST PORT USER [ARG...]");
            System.exit(2);
        }
        String action = args[2];
        int want = action.equals("put") ? 8 : action.equals("exec") ? 7 : action.equals("shell") ? 6 : -1;
        String password = System.getenv("SFTP_PROBE_PASSWORD");
        String key = System.getenv("SFTP_PROBE_KEY");
        if (key != null && key.isEmpty()) {
            key = null;
        }
        if (args.length != want || (password == null && key == null)) {
            System.err.println("usage: MinaProbe NAME VERSION put HOST PORT USER LOCAL REMOTE | exec ... COMMAND | shell ...; set SFTP_PROBE_PASSWORD or SFTP_PROBE_KEY");
            System.exit(2);
        }
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("probe", args[0]);
        r.put("client", "mina-sshd");
        r.put("version", args[1]);
        r.put("action", action);
        r.put("host", args[3]);
        r.put("port", Integer.parseInt(args[4]));
        r.put("user", args[5]);
        r.put("ok", false);
        r.put("stage", "connect");
        for (String field : new String[] {"kex", "host_key", "cipher", "mac", "fingerprint",
                "auth", "key_alg", "exit_status", "stdout", "stderr", "error", "log"}) {
            r.put(field, null);
        }
        r.put("auth", key == null ? "password" : "publickey");

        SshClient client = SshClient.setUpDefaultClient();
        client.setServerKeyVerifier((session, address, hostKey) -> {
            record(r, hostKey);
            return true;
        });
        ClientSession session = null;
        try {
            client.start();
            session = client.connect(args[5], args[3], Integer.parseInt(args[4]))
                    .verify(TIMEOUT_MS).getSession();
            r.put("stage", "handshake");
            String keyType = null;
            if (key == null) {
                session.addPasswordIdentity(password);
            } else {
                KeyPair pair = identity(r, key);
                session.addPublicKeyIdentity(pair);
                keyType = KeyUtils.getKeyType(pair);
            }
            try {
                session.auth().verify(TIMEOUT_MS);
            } finally {
                negotiated(r, session);
            }
            r.put("stage", "session");
            // Ed25519 and ECDSA keys sign with their own algorithm; which an
            // RSA key used is read from the log below.
            if (keyType != null && !keyType.equals("ssh-rsa")) {
                r.put("key_alg", keyType);
            }
            switch (action) {
                case "put" -> put(session, Path.of(args[6]), args[7]);
                case "exec" -> run(r, session.createExecChannel(args[6]), new byte[0]);
                default -> run(r, session.createShellChannel(), "exit\n".getBytes(StandardCharsets.UTF_8));
            }
            if (action.equals("put")) {
                r.put("ok", true);
            }
            if (Boolean.TRUE.equals(r.get("ok"))) {
                r.put("stage", "done");
            }
        } catch (Exception e) {
            r.put("error", e.toString());
        } finally {
            if (session != null) {
                negotiated(r, session);
                try {
                    session.close();
                } catch (Exception ignored) {
                    // The report is what matters.
                }
            }
            try {
                client.stop();
            } catch (Exception ignored) {
                // As above.
            }
        }
        String log = System.getProperty("sftp.probe.log");
        if (key != null && r.get("key_alg") == null && log != null && Files.isReadable(Path.of(log))) {
            r.put("key_alg", rsaAlgorithm(Files.readAllLines(Path.of(log), StandardCharsets.UTF_8),
                    !"connect".equals(r.get("stage")) && !"handshake".equals(r.get("stage"))
                            && !"auth".equals(r.get("stage"))));
        }
        if (log != null && Files.isReadable(Path.of(log))) {
            // The closing of each of MINA's components takes a line of its own,
            // which would push the handshake out of the tail.
            StringBuilder kept = new StringBuilder();
            for (String line : Files.readAllLines(Path.of(log), StandardCharsets.UTF_8)) {
                if (!line.contains("closeable.") && !line.contains("close(")) {
                    kept.append(line).append('\n');
                }
            }
            r.put("log", tail(kept.toString()));
        }
        System.out.println(json(r));
        System.exit(Boolean.TRUE.equals(r.get("ok")) ? 0 : 1);
    }

    /**
     * Upload {@code local} to {@code remote}. The SFTP client's package moved
     * in 2.6 (org.apache.sshd.client.subsystem.sftp to
     * org.apache.sshd.sftp.client), so it is found by name.
     */
    private static void put(ClientSession session, Path local, String remote) throws Exception {
        Class<?> factory;
        try {
            factory = Class.forName("org.apache.sshd.sftp.client.SftpClientFactory");
        } catch (ClassNotFoundException e) {
            factory = Class.forName("org.apache.sshd.client.subsystem.sftp.SftpClientFactory");
        }
        Object instance = factory.getMethod("instance").invoke(null);
        Object sftp = factory.getMethod("createSftpClient", ClientSession.class).invoke(instance, session);
        try {
            Method write = sftp.getClass().getMethod("write", String.class);
            write.setAccessible(true);
            try (OutputStream out = (OutputStream) write.invoke(sftp, remote);
                    InputStream in = Files.newInputStream(local)) {
                in.transferTo(out);
            }
        } finally {
            ((AutoCloseable) sftp).close();
        }
    }

    /** Run an exec or shell channel to its end: ok when the server took the request. */
    private static void run(Map<String, Object> r, ClientChannel channel, byte[] input) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        channel.setIn(new ByteArrayInputStream(input));
        channel.setOut(out);
        channel.setErr(err);
        if (channel instanceof ChannelShell shell) {
            shell.setUsePty(true);
        }
        try {
            channel.open().verify(TIMEOUT_MS);
            channel.waitFor(EnumSet.of(ClientChannelEvent.CLOSED), TIMEOUT_MS);
            Integer status = channel.getExitStatus();
            // MINA asks for no reply to exec and shell requests, so a refusal
            // shows only as a channel the server closes with no exit status.
            if (status != null) {
                r.put("exit_status", status);
                r.put("ok", true);
            } else {
                r.put("error", "the server closed the channel without an exit status");
            }
        } finally {
            r.put("stdout", tail(out.toString(StandardCharsets.UTF_8)));
            r.put("stderr", tail(err.toString(StandardCharsets.UTF_8)));
            channel.close(false);
        }
    }

    /**
     * The key at {@code key}, or else KEY.pem. MINA's key loading changed
     * between 2.2 (loadKeys()) and 2.3 on (loadKeys(SessionContext)), so
     * FileKeyPairProvider is called by name. A key it cannot read (Ed25519,
     * without the optional EdDSA jar) stops the probe at auth.
     */
    private static KeyPair identity(Map<String, Object> r, String key) throws Exception {
        Class<?> provider = Class.forName("org.apache.sshd.common.keyprovider.FileKeyPairProvider");
        List<String> tried = new ArrayList<>();
        for (String path : new String[] {key, key + ".pem"}) {
            if (!Files.isReadable(Path.of(path))) {
                continue;
            }
            try {
                Object files = provider.getConstructor(Path[].class).newInstance((Object) new Path[] {Path.of(path)});
                Iterable<?> pairs = null;
                for (Method m : provider.getMethods()) {
                    if (m.getName().equals("loadKeys") && m.getParameterCount() <= 1) {
                        pairs = (Iterable<?>) (m.getParameterCount() == 0 ? m.invoke(files) : m.invoke(files, (Object) null));
                        break;
                    }
                }
                if (pairs != null) {
                    for (Object pair : pairs) {
                        return (KeyPair) pair;
                    }
                }
                tried.add(path + ": no key read");
            } catch (Exception e) {
                Throwable cause = e instanceof java.lang.reflect.InvocationTargetException ? e.getCause() : e;
                tried.add(path + ": " + cause);
            }
        }
        r.put("stage", "auth");
        String pub = Files.isReadable(Path.of(key + ".pub"))
                ? Files.readString(Path.of(key + ".pub")).trim().split("\\s+")[0] : "";
        throw new Exception("this MINA SSHD cannot read the " + (pub.isEmpty() ? "" : pub + " ") + "key"
                + (pub.equals("ssh-ed25519") ? " (Ed25519 needs the optional net.i2p.crypto:eddsa jar)" : "")
                + ": " + String.join("; ", tried));
    }

    /**
     * The algorithm an RSA key signed in with, from MINA's debug log, where
     * each publickey request names its "type=": the last one when signed in.
     * MINA before 2.5 has no rsa-sha2, so names ssh-rsa.
     */
    private static String rsaAlgorithm(List<String> log, boolean signedIn) {
        Pattern type = Pattern.compile("SSH_MSG_USERAUTH_REQUEST.*publickey.*?type=([a-z0-9@.-]+)");
        String last = null;
        for (String line : log) {
            Matcher m = type.matcher(line);
            if (m.find()) {
                last = m.group(1);
            }
        }
        return signedIn ? last : null;
    }

    private static void record(Map<String, Object> r, PublicKey key) {
        r.put("fingerprint", KeyUtils.getFingerPrint(key));
        if (r.get("host_key") == null) {
            r.put("host_key", KeyUtils.getKeyType(key));
        }
    }

    /** What the session agreed: kex, host key algorithm, client-to-server cipher and MAC. */
    private static void negotiated(Map<String, Object> r, ClientSession session) {
        String kex = session.getNegotiatedKexParameter(KexProposalOption.ALGORITHMS);
        if (kex == null) {
            return;
        }
        r.put("kex", kex);
        r.put("host_key", session.getNegotiatedKexParameter(KexProposalOption.SERVERKEYS));
        r.put("cipher", session.getNegotiatedKexParameter(KexProposalOption.C2SENC));
        String cipher = (String) r.get("cipher");
        String mac = session.getNegotiatedKexParameter(KexProposalOption.C2SMAC);
        // An AEAD cipher (chacha20-poly1305, AES-GCM) has no separate MAC.
        boolean aead = cipher != null && (cipher.contains("poly1305") || cipher.contains("gcm"));
        r.put("mac", aead ? null : mac);
        if ("connect".equals(r.get("stage")) || "handshake".equals(r.get("stage"))) {
            r.put("stage", "auth");
        }
    }

    private static String tail(String text) {
        if (text == null || text.isEmpty()) {
            return null;
        }
        return text.length() > FIELD_MAX ? text.substring(text.length() - FIELD_MAX) : text;
    }

    private static String json(Map<String, Object> r) {
        StringBuilder b = new StringBuilder("{");
        for (Map.Entry<String, Object> e : r.entrySet()) {
            if (b.length() > 1) {
                b.append(',');
            }
            b.append('"').append(e.getKey()).append("\":");
            Object v = e.getValue();
            if (v == null || v instanceof Number || v instanceof Boolean) {
                b.append(v);
            } else {
                b.append('"');
                for (char c : v.toString().toCharArray()) {
                    switch (c) {
                        case '"' -> b.append("\\\"");
                        case '\\' -> b.append("\\\\");
                        case '\n' -> b.append("\\n");
                        case '\t' -> b.append("\\t");
                        default -> {
                            if (c >= 0x20 && c != 0x7f) {
                                b.append(c);
                            }
                        }
                    }
                }
                b.append('"');
            }
        }
        return b.append('}').toString();
    }
}
