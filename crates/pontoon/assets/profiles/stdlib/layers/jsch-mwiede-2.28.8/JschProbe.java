// sftp-probe probe for JSch: com.jcraft:jsch and its fork com.github.mwiede:jsch,
// which keeps the package and API. Prints one JSON report, as sftp-probe's
// report.sh does, and exits 0 only when the action succeeded.
//
//   java JschProbe NAME VERSION put|exec|shell HOST PORT USER [ARG...]
//
// It signs in with the password SFTP_PROBE_PASSWORD, or, when SFTP_PROBE_KEY
// names a private key in OpenSSH's format, with that key alone: JSch 0.1.55
// reads only PEM, so it takes KEY.pem beside it. Every host key is accepted.
import com.jcraft.jsch.Channel;
import com.jcraft.jsch.ChannelExec;
import com.jcraft.jsch.ChannelSftp;
import com.jcraft.jsch.ChannelShell;
import com.jcraft.jsch.HostKey;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Logger;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.UIKeyboardInteractive;
import com.jcraft.jsch.UserInfo;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class JschProbe {
    private static final int TIMEOUT_MS = 15_000;
    private static final int FIELD_MAX = 4096;
    private static final List<String> LOG = new ArrayList<>();

    public static void main(String[] args) {
        if (args.length < 6) {
            System.err.println("usage: JschProbe NAME VERSION put|exec|shell HOST PORT USER [ARG...]");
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
            System.err.println("usage: JschProbe NAME VERSION put HOST PORT USER LOCAL REMOTE | exec ... COMMAND | shell ...; set SFTP_PROBE_PASSWORD or SFTP_PROBE_KEY");
            System.exit(2);
        }
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("probe", args[0]);
        r.put("client", args[0].startsWith("jsch-mwiede") ? "jsch-mwiede" : "jsch");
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

        JSch.setLogger(new Logger() {
            @Override
            public boolean isEnabled(int level) {
                return true;
            }

            @Override
            public void log(int level, String message) {
                synchronized (LOG) {
                    LOG.add(message);
                }
            }
        });
        JSch jsch = new JSch();
        Session session = null;
        try {
            if (key != null) {
                identity(r, jsch, key);
            }
            session = jsch.getSession(args[5], args[3], Integer.parseInt(args[4]));
            session.setConfig("StrictHostKeyChecking", "no");
            if (key == null) {
                session.setPassword(password);
                session.setUserInfo(new Answers(password));
                session.setConfig("PreferredAuthentications", "password,keyboard-interactive");
            } else {
                session.setUserInfo(new Answers(null));
                session.setConfig("PreferredAuthentications", "publickey");
            }
            session.connect(TIMEOUT_MS);
            if (key != null) {
                keyAlgorithm(r);
            }
            r.put("stage", "session");
            negotiated(r, session, jsch);
            switch (action) {
                case "put" -> {
                    ChannelSftp sftp = (ChannelSftp) session.openChannel("sftp");
                    sftp.connect(TIMEOUT_MS);
                    sftp.put(args[6], args[7]);
                    sftp.disconnect();
                    r.put("ok", true);
                }
                case "exec" -> {
                    ChannelExec exec = (ChannelExec) session.openChannel("exec");
                    exec.setCommand(args[6]);
                    run(r, exec, new byte[0]);
                }
                default -> {
                    ChannelShell shell = (ChannelShell) session.openChannel("shell");
                    shell.setPty(true);
                    run(r, shell, "exit\n".getBytes(StandardCharsets.UTF_8));
                }
            }
            if (Boolean.TRUE.equals(r.get("ok"))) {
                r.put("stage", "done");
            }
        } catch (Exception e) {
            r.put("error", e.toString());
            if (key != null && "session".equals(r.get("stage"))) {
                keyAlgorithm(r);
            }
        } finally {
            if (session != null) {
                negotiated(r, session, jsch);
                session.disconnect();
            }
        }
        stages(r);
        synchronized (LOG) {
            r.put("log", tail(String.join("\n", LOG)));
        }
        System.out.println(json(r));
        System.exit(Boolean.TRUE.equals(r.get("ok")) ? 0 : 1);
    }

    /** The key's type, from KEY.pub beside it: ssh-ed25519, ecdsa-sha2-nistp256, ssh-rsa. */
    private static String keyType(String key) {
        try {
            String pub = new String(java.nio.file.Files.readAllBytes(java.nio.file.Path.of(key + ".pub")),
                    StandardCharsets.UTF_8).trim();
            return pub.split("\\s+")[0];
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Add the key at {@code key} to JSch, as it is, or else as KEY.pem: JSch
     * 0.1.55 reads PEM only, and no Ed25519 at all. A key it cannot read stops
     * the probe at auth.
     */
    private static void identity(Map<String, Object> r, JSch jsch, String key) throws Exception {
        r.put("key_alg", null);
        List<String> tried = new ArrayList<>();
        for (String path : new String[] {key, key + ".pem"}) {
            if (!java.nio.file.Files.isReadable(java.nio.file.Path.of(path))) {
                continue;
            }
            try {
                jsch.addIdentity(path);
                synchronized (LOG) {
                    LOG.add("probe: signing in with " + path);
                }
                return;
            } catch (Exception e) {
                // JSch's message ends with the key's bytes as Java prints an
                // array ("invalid privatekey: [B@3a71f4dd"); only the words help.
                String message = String.valueOf(e.getMessage()).replaceAll(":? *\\[B@[0-9a-f]+", "");
                tried.add(path + ": " + message);
            }
        }
        r.put("stage", "auth");
        String type = keyType(key);
        throw new Exception("this JSch cannot read the " + (type == null ? "" : type + " ") + "key: "
                + String.join("; ", tried));
    }

    /**
     * The algorithm the key signed in with. Ed25519 and ECDSA keys sign with
     * their own. For RSA, a JSch with rsa-sha2 names the one it used in its
     * log ("rsa-sha2-512 preauth success", then "... auth success"); one
     * with none (0.1.55) has ssh-rsa alone.
     */
    private static void keyAlgorithm(Map<String, Object> r) {
        String type = keyType(System.getenv("SFTP_PROBE_KEY"));
        if (type != null && !type.equals("ssh-rsa")) {
            r.put("key_alg", type);
            return;
        }
        List<String> log;
        synchronized (LOG) {
            log = new ArrayList<>(LOG);
        }
        String used = null;
        for (String line : log) {
            java.util.regex.Matcher m = java.util.regex.Pattern
                    .compile("^((?:rsa-sha2-(?:256|512))|ssh-rsa) (?:preauth )?success").matcher(line);
            if (m.find()) {
                used = m.group(1);
            }
        }
        if (used == null && "ssh-rsa".equals(type) && "0.1.55".equals(r.get("version"))) {
            used = "ssh-rsa";
        }
        r.put("key_alg", used);
    }

    /** Run an exec or shell channel to its end: ok when the server took the request. */
    private static void run(Map<String, Object> r, Channel channel, byte[] input) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        channel.setInputStream(new ByteArrayInputStream(input));
        channel.setOutputStream(out);
        if (channel instanceof ChannelExec exec) {
            exec.setErrStream(err);
        } else {
            channel.setExtOutputStream(err);
        }
        channel.connect(TIMEOUT_MS);
        long deadline = System.currentTimeMillis() + TIMEOUT_MS;
        while (!channel.isClosed() && System.currentTimeMillis() < deadline) {
            Thread.sleep(50);
        }
        int status = channel.getExitStatus();
        r.put("stdout", tail(out.toString(StandardCharsets.UTF_8)));
        r.put("stderr", tail(err.toString(StandardCharsets.UTF_8)));
        // JSch sends exec and shell requests without asking for a reply, so a
        // refusal shows only as a channel the server closes with no exit status.
        if (status >= 0) {
            r.put("exit_status", status);
            r.put("ok", true);
        } else {
            r.put("error", "the server closed the channel without an exit status");
        }
        channel.disconnect();
    }

    /** Fill in what the session agreed, from the session and the log. */
    private static void negotiated(Map<String, Object> r, Session session, JSch jsch) {
        HostKey key = session.getHostKey();
        if (key != null) {
            r.put("fingerprint", key.getFingerPrint(jsch));
            if (r.get("host_key") == null) {
                r.put("host_key", key.getType());
            }
        }
        List<String> log;
        synchronized (LOG) {
            log = new ArrayList<>(LOG);
        }
        for (String line : log) {
            // mwiede: "kex: algorithm: K", "kex: host key algorithm: H",
            // "kex: client->server cipher: C MAC: M compression: none";
            // 0.1.55: "kex: client->server C M none" only.
            if (line.startsWith("kex: algorithm: ")) {
                r.put("kex", line.substring(16).trim());
            } else if (line.startsWith("kex: host key algorithm: ")) {
                r.put("host_key", line.substring(25).trim());
            } else if (line.startsWith("kex: client->server cipher: ")) {
                String[] words = line.split(" ");
                r.put("cipher", words[3]);
                r.put("mac", words.length > 5 && !words[5].equals("<implicit>") ? words[5] : null);
            } else if (line.startsWith("kex: client->server ") && r.get("cipher") == null) {
                String[] words = line.split(" ");
                if (words.length >= 4) {
                    r.put("cipher", words[2]);
                    r.put("mac", words[3]);
                }
            }
        }
        if (r.get("kex") == null) {
            // 0.1.55 logs each side's KEXINIT lists as "kex: server: L" and
            // "kex: client: L", kex first; the agreed one is the client's
            // first the server offers.
            String server = first(log, "kex: server: ");
            String client = first(log, "kex: client: ");
            if (server != null && client != null) {
                List<String> offered = List.of(server.split(","));
                for (String name : client.split(",")) {
                    if (offered.contains(name)) {
                        r.put("kex", name);
                        break;
                    }
                }
            }
        }
    }

    private static String first(List<String> log, String prefix) {
        for (String line : log) {
            if (line.startsWith(prefix)) {
                return line.substring(prefix.length()).trim();
            }
        }
        return null;
    }

    /** How far the connection got, from the log, unless it is already further. */
    private static void stages(Map<String, Object> r) {
        String stage = (String) r.get("stage");
        if (!stage.equals("connect")) {
            return;
        }
        List<String> log;
        synchronized (LOG) {
            log = new ArrayList<>(LOG);
        }
        for (String line : log) {
            if (line.startsWith("Remote version string") && stage.equals("connect")) {
                stage = "handshake";
            }
            if (line.contains("SSH_MSG_SERVICE_ACCEPT") || line.startsWith("Authentications that can continue")) {
                stage = "auth";
            }
        }
        r.put("stage", stage);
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

    /** Answers every password and keyboard-interactive prompt with the password. */
    private record Answers(String password) implements UserInfo, UIKeyboardInteractive {
        @Override
        public String getPassphrase() {
            return null;
        }

        @Override
        public String getPassword() {
            return password;
        }

        @Override
        public boolean promptPassword(String message) {
            return true;
        }

        @Override
        public boolean promptPassphrase(String message) {
            return false;
        }

        @Override
        public boolean promptYesNo(String message) {
            return true;
        }

        @Override
        public void showMessage(String message) {}

        @Override
        public String[] promptKeyboardInteractive(String destination, String name, String instruction,
                String[] prompt, boolean[] echo) {
            String[] answers = new String[prompt.length];
            java.util.Arrays.fill(answers, password);
            return answers;
        }
    }
}
