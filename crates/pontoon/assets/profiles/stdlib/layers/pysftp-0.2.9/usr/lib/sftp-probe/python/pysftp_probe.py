# sftp-probe probe for pysftp, the paramiko wrapper many Python scripts
# upload with, used as they use it:
#   python3 pysftp_probe.py PREFIX name
#   python3 pysftp_probe.py PREFIX put|exec|shell HOST PORT USER [ARG...]
# PREFIX is the directory pysftp and its paramiko were installed into (pip
# --target). The report has the keys of report.sh's probe_emit; it exits 0
# only when ok.
#
# It signs in as pysftp.Connection does: with SFTP_PROBE_PASSWORD (password
# only; pysftp never tries keyboard-interactive), or with the key file
# SFTP_PROBE_KEY names, which pysftp reads as RSA, else DSA, so other key
# types fail as they do for its users. Host keys are not checked
# (cnopts.hostkeys = None), as pysftp's users turn that off; what pysftp
# negotiates is read from the paramiko Transport it makes.
import base64
import hashlib
import json
import logging
import os
import socket
import sys
import warnings

FIELD_MAX = 4096
CONTROL = dict.fromkeys(c for c in range(32) if c not in (9, 10))
CONTROL[127] = None

sys.path.insert(0, sys.argv[1])
warnings.simplefilter("ignore")
import paramiko  # noqa: E402
import pysftp  # noqa: E402

VERSION = getattr(pysftp, "__version__", "0.2.9")
NAME = "pysftp-" + VERSION


def text(value):
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    value = ("%s" % value)[-FIELD_MAX:].translate(CONTROL)
    return value or None


def fingerprint(key):
    digest = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode("ascii")
    return "SHA256:" + digest.rstrip("=")


# pysftp makes its own paramiko Transport; these hooks keep it, the first
# key exchange's algorithms (which paramiko forgets once it is done), the
# signature algorithm a key signed with, and the last channel opened.
SEEN = {"transport": None, "agreed": None, "alg": None, "channel": None}

_init = paramiko.Transport.__init__


def _recording_init(self, *args, **kwargs):
    _init(self, *args, **kwargs)
    SEEN["transport"] = self


paramiko.Transport.__init__ = _recording_init

_parse_kex_init = paramiko.Transport._parse_kex_init


def _recording_parse_kex_init(self, m):
    _parse_kex_init(self, m)
    if SEEN["agreed"] is None:
        kex = None
        for name, kind in self._kex_info.items():
            if type(self.kex_engine) is kind:
                kex = name
        SEEN["agreed"] = dict(
            kex=kex,
            host_key=getattr(self, "host_key_type", None),
            cipher=getattr(self, "local_cipher", None),
            mac=getattr(self, "local_mac", None),
        )


paramiko.Transport._parse_kex_init = _recording_parse_kex_init

_finalize = getattr(paramiko.auth_handler.AuthHandler, "_finalize_pubkey_algorithm", None)
if _finalize is not None:
    def _recording_finalize(self, key_type):
        algorithm = _finalize(self, key_type)
        SEEN["alg"] = algorithm
        return algorithm
    paramiko.auth_handler.AuthHandler._finalize_pubkey_algorithm = _recording_finalize

_open_session = paramiko.Transport.open_session


def _recording_open_session(self, *args, **kwargs):
    channel = _open_session(self, *args, **kwargs)
    SEEN["channel"] = channel
    return channel


paramiko.Transport.open_session = _recording_open_session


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
    for name in ("paramiko", "pysftp"):
        logger = logging.getLogger(name)
        logger.setLevel(logging.DEBUG)
        logger.addHandler(log)

    report = dict(
        probe=NAME, client="pysftp", version=VERSION, action=action,
        host=host, port=port, user=user, ok=False, stage="connect",
        kex=None, host_key=None, cipher=None, mac=None, fingerprint=None,
        auth="publickey" if key_path else "password", key_alg=None, exit_status=None,
        stdout=None, stderr=None, error=None, log=None,
    )
    log.lines.append("pysftp %s over paramiko %s" % (VERSION, paramiko.__version__))
    conn = None
    try:
        if action == "shell":
            raise NotSupported("shell is not supported by this client")
        cnopts = pysftp.CnOpts()
        cnopts.hostkeys = None
        if key_path:
            conn = pysftp.Connection(host, username=user, private_key=key_path, port=port, cnopts=cnopts)
        else:
            conn = pysftp.Connection(host, username=user, password=password, port=port, cnopts=cnopts)
        report["stage"] = "session"
        if key_path:
            key = conn._tconnect.get("pkey")
            report["key_alg"] = SEEN["alg"] or (key.get_name() if key is not None else None)
        if action == "put":
            conn.put(args[4], args[5])
        else:
            # pysftp's execute returns the command's output, stdout or else
            # stderr; the exit status is the channel's, which it keeps.
            lines = conn.execute(args[4])
            report["stdout"] = b"".join(lines)
            channel = SEEN["channel"]
            if channel is not None and channel.status_event.wait(5) and channel.exit_status_ready():
                report["exit_status"] = channel.recv_exit_status()
        report["ok"] = True
        report["stage"] = "done"
    except NotSupported as error:
        report["stage"] = "session"
        report["error"] = str(error)
    except Exception as error:  # every failure is the report's to tell
        transport = SEEN["transport"]
        report["error"] = "%s: %s" % (type(error).__name__, error)
        key_type = public_key_type(key_path) if key_path else None
        if (report["stage"] == "connect" and key_type not in (None, "ssh-rsa", "ssh-dss")
                and SEEN["agreed"] is None):
            # pysftp reads a key file as RSA, then DSA, before it starts
            # the key exchange, so any other key fails there.
            report["stage"] = "auth"
            report["error"] = "pysftp %s reads a key file only as RSA or DSA, so not this %s key (%s)" % (
                VERSION, key_type, report["error"])
        elif report["stage"] == "connect" and transport is not None:
            # A transport means the socket connected; a finished key
            # exchange means the failure came at sign-in.
            report["stage"] = "auth" if SEEN["agreed"] else "handshake"
    finally:
        transport = SEEN["transport"]
        if SEEN["agreed"]:
            report.update(SEEN["agreed"])
        if transport is not None:
            try:
                report["fingerprint"] = fingerprint(transport.get_remote_server_key())
            except Exception:
                pass
        try:
            if conn is not None:
                conn.close()
            elif transport is not None:
                transport.close()
        except Exception:
            pass
    # Only a key that signed in has an algorithm to report.
    if report["stage"] not in ("session", "done"):
        report["key_alg"] = None
    report["log"] = "\n".join(log.lines)
    for key in ("stdout", "stderr", "error", "log", "kex", "host_key", "cipher", "mac", "key_alg"):
        report[key] = text(report[key])
    keys = ("probe", "client", "version", "action", "host", "port", "user", "ok", "stage",
            "kex", "host_key", "cipher", "mac", "fingerprint", "auth", "key_alg", "exit_status", "stdout",
            "stderr", "error", "log")
    sys.stdout.write("{%s}\n" % ",".join(
        "%s:%s" % (json.dumps(key), json.dumps(report[key])) for key in keys))
    return 0 if report["ok"] else 1


class NotSupported(Exception):
    pass


def public_key_type(path):
    """The key type KEY.pub names, or None."""
    try:
        with open(path + ".pub") as pub:
            return pub.read().split()[0]
    except (OSError, IndexError):
        return None


if __name__ == "__main__":
    sys.exit(main())
