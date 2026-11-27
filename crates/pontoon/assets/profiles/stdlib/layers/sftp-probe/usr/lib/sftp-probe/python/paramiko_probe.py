# sftp-probe probe for paramiko, 1.x on Python 2.7 to the latest on Python 3:
#   python paramiko_probe.py PREFIX name
#   python paramiko_probe.py PREFIX put|exec|shell HOST PORT USER [ARG...]
# PREFIX is the directory paramiko was installed into (pip --target). The
# report has the keys of report.sh's probe_emit; it exits 0 only when ok.
# It signs in with SFTP_PROBE_PASSWORD, or with the key SFTP_PROBE_KEY names
# alone (OpenSSH's format, or the PEM beside it at KEY.pem, whichever this
# paramiko reads).
import base64
import hashlib
import json
import logging
import os
import socket
import sys

FIELD_MAX = 4096
# What a report keeps of control characters: tab and newline.
CONTROL = dict.fromkeys(c for c in range(32) if c not in (9, 10))
CONTROL[127] = None

sys.path.insert(0, sys.argv[1])
import paramiko  # noqa: E402

VERSION = paramiko.__version__
NAME = "paramiko-" + VERSION


def text(value):
    """`value` as report text: decoded, its last FIELD_MAX characters, no control characters."""
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    value = u"%s" % value
    value = value[-FIELD_MAX:].translate(CONTROL)
    return value or None


def fingerprint(key):
    blob = key.asbytes() if hasattr(key, "asbytes") else str(key)
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii")
    return "SHA256:" + digest.rstrip("=")


class Transport(paramiko.Transport):
    """paramiko's Transport, keeping the first key exchange's algorithms,
    which paramiko forgets once the exchange is done."""

    agreed = None

    def _parse_kex_init(self, m):
        paramiko.Transport._parse_kex_init(self, m)
        if self.agreed is None:
            kex = None
            for name, kind in self._kex_info.items():
                if type(self.kex_engine) is kind:
                    kex = name
            self.agreed = dict(
                kex=kex,
                host_key=getattr(self, "host_key_type", None),
                cipher=getattr(self, "local_cipher", None),
                mac=getattr(self, "local_mac", None),
            )


# The signature algorithm paramiko signed in with: 2.9 on choose it for an
# RSA key from the server's server-sig-algs in _finalize_pubkey_algorithm;
# before that a key signs with the algorithm it is named for.
SIGNED = {}
_finalize = getattr(paramiko.auth_handler.AuthHandler, "_finalize_pubkey_algorithm", None)
if _finalize is not None:
    def _recording_finalize(self, key_type):
        algorithm = _finalize(self, key_type)
        SIGNED["alg"] = algorithm
        return algorithm
    paramiko.auth_handler.AuthHandler._finalize_pubkey_algorithm = _recording_finalize

# The key class for each public key type, where this paramiko has it.
KEY_CLASSES = {"ssh-rsa": "RSAKey", "ssh-ed25519": "Ed25519Key"}


def load_key(path):
    """The private key at `path`, read in OpenSSH's format or else from the
    PEM beside it; ValueError says why neither would do."""
    with open(path + ".pub") as pub:
        key_type = pub.read().split()[0]
    name = "ECDSAKey" if key_type.startswith("ecdsa-sha2-") else KEY_CLASSES.get(key_type)
    cls = getattr(paramiko, name, None) if name else None
    if cls is None:
        raise ValueError("paramiko %s cannot sign in with %s keys" % (VERSION, key_type))
    problems = []
    for candidate in (path, path + ".pem"):
        if not os.path.exists(candidate):
            continue
        try:
            key = cls.from_private_key_file(candidate)
        except Exception as error:  # the next format may do
            problems.append("%s: %s: %s" % (os.path.basename(candidate), type(error).__name__, error))
            continue
        # paramiko 1.x reads a P-384 or P-521 key but signs it as
        # nistp256, the only curve it knows, which no server accepts.
        if key.get_name() != key_type:
            raise ValueError("paramiko %s cannot sign in with %s keys (it names this one %s)"
                             % (VERSION, key_type, key.get_name()))
        return key
    raise ValueError("paramiko %s cannot read the %s key: %s" % (VERSION, key_type, "; ".join(problems)))


class Log(logging.Handler):
    def __init__(self):
        logging.Handler.__init__(self)
        self.lines = []

    def emit(self, record):
        self.lines.append(self.format(record))


def main():
    if sys.argv[2:] == ["name"]:
        print(NAME)
        return 0
    args = sys.argv[2:]
    action = args[0] if args else None
    if (action, len(args)) not in (("put", 6), ("exec", 5), ("shell", 4)):
        sys.stderr.write(
            "usage: %s PREFIX put HOST PORT USER LOCAL REMOTE | exec HOST PORT USER COMMAND"
            " | shell HOST PORT USER\n" % sys.argv[0]
        )
        return 2
    password = os.environ.get("SFTP_PROBE_PASSWORD")
    key_path = os.environ.get("SFTP_PROBE_KEY") or None
    if password is None and key_path is None:
        sys.stderr.write("%s: set SFTP_PROBE_PASSWORD or SFTP_PROBE_KEY\n" % sys.argv[0])
        return 2
    host, port, user = args[1], int(args[2]), args[3]

    log = Log()
    log.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    logger = logging.getLogger("paramiko")
    logger.setLevel(logging.DEBUG)
    logger.addHandler(log)

    report = dict(
        probe=NAME, client="paramiko", version=VERSION, action=action,
        host=host, port=port, user=user, ok=False, stage="connect",
        kex=None, host_key=None, cipher=None, mac=None, fingerprint=None,
        auth="publickey" if key_path else "password", key_alg=None, exit_status=None, stdout=None, stderr=None, error=None, log=None,
    )
    transport = None
    try:
        sock = socket.create_connection((host, port), 10)
        report["stage"] = "handshake"
        transport = Transport(sock)
        transport.start_client()
        report["stage"] = "auth"
        if key_path:
            key = load_key(key_path)
            transport.auth_publickey(user, key)
            report["key_alg"] = SIGNED.get("alg") or key.get_name()
        else:
            authenticate(transport, user, password)
        report["stage"] = "session"
        if action == "put":
            sftp = paramiko.SFTPClient.from_transport(transport)
            sftp.put(args[4], args[5])
            sftp.close()
        else:
            run(transport, report, args[4] if action == "exec" else None)
        report["ok"] = True
        report["stage"] = "done"
    except Exception as error:  # every failure is the report's to tell
        report["error"] = "%s: %s" % (type(error).__name__, error)
    finally:
        if transport is not None:
            report.update(transport.agreed or {})
            try:
                key = transport.get_remote_server_key()
                report["fingerprint"] = fingerprint(key)
            except Exception:
                pass
            transport.close()
    report["log"] = "\n".join(log.lines)
    for key in ("stdout", "stderr", "error", "log", "kex", "host_key", "cipher", "mac", "key_alg"):
        report[key] = text(report[key])
    keys = ("probe", "client", "version", "action", "host", "port", "user", "ok", "stage",
            "kex", "host_key", "cipher", "mac", "fingerprint", "auth", "key_alg", "exit_status", "stdout",
            "stderr", "error", "log")
    sys.stdout.write("{%s}\n" % ",".join(
        "%s:%s" % (json.dumps(key), json.dumps(report[key])) for key in keys))
    return 0 if report["ok"] else 1


def authenticate(transport, user, password):
    """Sign in with the password, else keyboard-interactive answered with it."""
    try:
        transport.auth_password(user, password)
        return
    except paramiko.BadAuthenticationType as error:
        if "keyboard-interactive" not in error.allowed_types:
            raise
    except paramiko.AuthenticationException:
        if transport.is_authenticated() or not transport.is_active():
            raise
    transport.auth_interactive(user, lambda title, instructions, prompts: [password] * len(prompts))


def run(transport, report, command):
    """Ask for `command`'s exec, or a shell when it is None; ok once the server accepts."""
    channel = transport.open_session()
    channel.settimeout(15)
    if command is None:
        channel.get_pty()
        channel.invoke_shell()
        channel.sendall(b"exit\n")
    else:
        channel.exec_command(command)
    out, err = [], []
    try:
        while True:
            chunk = channel.recv(32768)
            if not chunk:
                break
            out.append(chunk)
        while channel.recv_stderr_ready():
            err.append(channel.recv_stderr(32768))
        while True:
            chunk = channel.recv_stderr(32768)
            if not chunk:
                break
            err.append(chunk)
    except socket.timeout:
        pass
    report["stdout"] = b"".join(out)
    report["stderr"] = b"".join(err)
    # The exit status may follow the end of output.
    channel.status_event.wait(5)
    if channel.exit_status_ready():
        report["exit_status"] = channel.recv_exit_status()
    channel.close()


if __name__ == "__main__":
    sys.exit(main())
