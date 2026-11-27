# sftp-probe probe for asyncssh, on Python 3:
#   python3 asyncssh_probe.py PREFIX name
#   python3 asyncssh_probe.py PREFIX put|exec|shell HOST PORT USER [ARG...]
# PREFIX is the directory asyncssh was installed into (pip --target). The
# report has the keys of report.sh's probe_emit; it exits 0 only when ok.
# It signs in with SFTP_PROBE_PASSWORD, or with the key SFTP_PROBE_KEY names
# alone, in OpenSSH's format.
import asyncio
import json
import logging
import os
import sys

FIELD_MAX = 4096
# What a report keeps of control characters: tab and newline.
CONTROL = dict.fromkeys(c for c in range(32) if c not in (9, 10))
CONTROL[127] = None
KEYS = ("probe", "client", "version", "action", "host", "port", "user", "ok", "stage",
        "kex", "host_key", "cipher", "mac", "fingerprint", "auth", "key_alg", "exit_status", "stdout",
        "stderr", "error", "log")

sys.path.insert(0, sys.argv[1])
import asyncssh  # noqa: E402

VERSION = asyncssh.__version__
NAME = "asyncssh-" + VERSION


def text(value):
    """`value` as report text: decoded, its last FIELD_MAX characters, no control characters."""
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    value = str(value)[-FIELD_MAX:].translate(CONTROL)
    return value or None


class Log(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(self.format(record))
        # The server's host key algorithms, which asyncssh logs, after
        # "Received key exchange request", but keeps nowhere a client can read.
        message = str(record.msg)
        if message.endswith("Received key exchange request"):
            AGREED.setdefault("peer kexinit", True)
        elif (message.endswith("Host key algs: %s") and record.args
                and "peer kexinit" in AGREED):
            AGREED.setdefault("peer host keys", record.args[0])


class Client(asyncssh.SSHClient):
    """Accepts any host key, answers password and keyboard-interactive with the
    password, and marks the report's stage as the connection goes."""

    def __init__(self, report, password):
        self.report = report
        self.password = password
        self.tried_password = False
        self.tried_kbdint = False

    def connection_made(self, conn):
        self.report["stage"] = "handshake"

    def validate_host_public_key(self, host, addr, port, key):
        return True

    def auth_banner_received(self, msg, lang):
        pass

    def public_key_auth_requested(self):
        return None

    def password_auth_requested(self):
        self.report["stage"] = "auth"
        if self.tried_password:
            return None
        self.tried_password = True
        return self.password

    def kbdint_auth_requested(self):
        self.report["stage"] = "auth"
        if self.tried_kbdint:
            return None
        self.tried_kbdint = True
        return ""

    def kbdint_challenge_received(self, name, instructions, lang, prompts):
        return [self.password] * len(prompts)

    def auth_completed(self):
        self.report["stage"] = "session"


AGREED = {}
choose_alg = asyncssh.connection.SSHConnection._choose_alg


def recording_choose_alg(self, alg_type, local_algs, remote_algs):
    """asyncssh's own choice of each algorithm, the first of each kind kept,
    since it forgets the key exchange's once it is done."""
    alg = choose_alg(self, alg_type, local_algs, remote_algs)
    AGREED.setdefault(alg_type, alg)
    AGREED.setdefault("host keys", list(getattr(self, "_server_host_key_algs", None) or []))
    return alg


asyncssh.connection.SSHConnection._choose_alg = recording_choose_alg
validate_server_host_key = asyncssh.connection.SSHClientConnection.validate_server_host_key


def recording_validate_server_host_key(self, key_data):
    """asyncssh's check of the server's host key, keeping the key, so a
    connection that fails to sign in still reports it."""
    key = validate_server_host_key(self, key_data)
    AGREED.setdefault("server key", key)
    return key


asyncssh.connection.SSHClientConnection.validate_server_host_key = \
    recording_validate_server_host_key
public_key_auth_requested = asyncssh.connection.SSHClientConnection.public_key_auth_requested


async def recording_public_key_auth_requested(self):
    """asyncssh's next key to sign in with, keeping the signature algorithm
    it chose for it from the server's server-sig-algs."""
    AGREED["auth started"] = True
    key = await public_key_auth_requested(self)
    if key is not None:
        AGREED["signed with"] = key.sig_algorithm
    return key


asyncssh.connection.SSHClientConnection.public_key_auth_requested = \
    recording_public_key_auth_requested


def negotiated(report):
    """What the connection agreed, as asyncssh chose it."""
    def name(value):
        return value.decode("ascii") if isinstance(value, bytes) and value else None

    report["kex"] = name(AGREED.get("key exchange"))
    # The client's first host key algorithm the server offers, as SSH agrees it.
    # asyncssh logs the list as text, comma separated, or as a list of bytes.
    offered = AGREED.get("peer host keys") or []
    if isinstance(offered, (str, bytes)):
        offered = (offered.decode("ascii") if isinstance(offered, bytes) else offered).split(",")
    offered = [name(alg) if isinstance(alg, bytes) else str(alg).strip() for alg in offered]
    for alg in AGREED.get("host keys") or []:
        if name(alg) in offered:
            report["host_key"] = name(alg)
            break
    report["cipher"] = name(AGREED.get("encryption"))
    report["mac"] = name(AGREED.get("MAC"))
    key = AGREED.get("server key")
    if key is not None:
        report["fingerprint"] = key.get_fingerprint("sha256")


async def probe(report, args, password, key_path):
    action, host, port, user = args[0], args[1], int(args[2]), args[3]
    conn = None
    try:
        if key_path:
            try:
                key = asyncssh.read_private_key(key_path)
            except Exception as error:
                report["stage"] = "auth"
                raise ValueError("asyncssh %s cannot read the key: %s: %s"
                                 % (VERSION, type(error).__name__, error))
            auth = dict(client_keys=[key], preferred_auth="publickey")
        else:
            auth = dict(client_keys=None, preferred_auth="password,keyboard-interactive")
        conn, _ = await asyncio.wait_for(asyncssh.create_connection(
            lambda: Client(report, password), host, port, username=user,
            known_hosts=None, agent_path=None, **auth,
        ), 20)
        if key_path:
            signed = AGREED.get("signed with")
            report["key_alg"] = signed.decode("ascii") if isinstance(signed, bytes) else signed
        report["stage"] = "session"
        if action == "put":
            async with conn.start_sftp_client() as sftp:
                await sftp.put(args[4], args[5])
        else:
            command = args[4] if action == "exec" else None
            process = await conn.create_process(
                command, term_type="xterm" if command is None else None,
                encoding=None, stderr=asyncssh.PIPE)
            if command is None:
                process.stdin.write(b"exit\n")
            process.stdin.write_eof()
            try:
                result = await asyncio.wait_for(process.wait(), 15)
                report["stdout"] = result.stdout
                report["stderr"] = result.stderr
                report["exit_status"] = result.exit_status
            except asyncio.TimeoutError:
                process.close()
        report["ok"] = True
        report["stage"] = "done"
    except Exception as error:  # every failure is the report's to tell
        report["error"] = "%s: %s" % (type(error).__name__, error)
        if report["stage"] == "handshake" and AGREED.get("auth started"):
            report["stage"] = "auth"
    finally:
        negotiated(report)
        if conn is not None:
            conn.close()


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

    log = Log()
    log.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    logger = logging.getLogger("asyncssh")
    logger.setLevel(logging.DEBUG)
    logger.addHandler(log)
    asyncssh.set_debug_level(2)

    report = dict.fromkeys(KEYS)
    report.update(probe=NAME, client="asyncssh", version=VERSION, action=action,
                  host=args[1], port=int(args[2]), user=args[3], ok=False, stage="connect",
                  auth="publickey" if key_path else "password")
    asyncio.run(probe(report, args, password, key_path))
    report["log"] = "\n".join(log.lines)
    for key in ("stdout", "stderr", "error", "log", "kex", "host_key", "cipher", "mac", "key_alg"):
        report[key] = text(report[key])
    sys.stdout.write("{%s}\n" % ",".join(
        "%s:%s" % (json.dumps(key), json.dumps(report[key])) for key in KEYS))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
