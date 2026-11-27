// sftp-probe probe for the Node ssh2 library, any version from 0.5 on:
//   node ssh2-probe.js DIR name
//   node ssh2-probe.js DIR put|exec|shell HOST PORT USER [ARG...]
// DIR holds the node_modules with the ssh2 to drive. Prints the one-line
// JSON report sftp-probe reads, and exits 0 only when the action succeeded.
'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const dir = process.argv[2];
const args = process.argv.slice(3);
const ssh2 = require(path.join(dir, 'node_modules', 'ssh2'));
const version = require(path.join(dir, 'node_modules', 'ssh2', 'package.json')).version;
const probe = 'ssh2-' + version;
const legacy = version.startsWith('0.');
if (args[0] === 'name') {
  console.log(probe);
  process.exit(0);
}

const [action, host, port, user, arg1, arg2] = args;
const arity = { put: 6, exec: 5, shell: 4 }[action];
if (arity === undefined || args.length !== arity) {
  console.error('usage: put HOST PORT USER LOCAL REMOTE | exec HOST PORT USER COMMAND | shell HOST PORT USER');
  process.exit(2);
}
// SFTP_PROBE_KEY names a key in OpenSSH's format to sign in with alone;
// KEY.pem beside it is the same key as PEM, which 0.x reads instead.
const keyPath = process.env.SFTP_PROBE_KEY || '';
const password = process.env.SFTP_PROBE_PASSWORD;
if (!keyPath && password === undefined) {
  console.error('set SFTP_PROBE_PASSWORD or SFTP_PROBE_KEY');
  process.exit(2);
}

const report = {
  probe, client: 'ssh2', version, action, host, port: Number(port), user,
  ok: false, stage: 'connect', kex: null, host_key: null, cipher: null, mac: null,
  fingerprint: null, auth: keyPath ? 'publickey' : 'password', key_alg: null,
  exit_status: null, stdout: null, stderr: null, error: null, log: null,
};
const log = [];
const tail = (text) => (text ? text.slice(-4096) : null);
let finished = false;
function finish(error) {
  if (finished) return;
  finished = true;
  negotiatedFromLog();
  if (error) report.error = String(error.message || error) + (error.level ? ' (' + error.level + ')' : '');
  report.log = tail(log.join('\n'));
  report.stdout = tail(report.stdout);
  report.stderr = tail(report.stderr);
  // Only a key that signed in has an algorithm to report.
  if (report.stage !== 'session' && report.stage !== 'done') report.key_alg = null;
  process.stdout.write(JSON.stringify(report) + '\n');
  process.exit(report.ok ? 0 : 1);
}

// The negotiated algorithms: 1.x hands them to a handshake event; 0.x logs
// each as "DEBUG: KEX algorithm: X", "Host key format: X",
// "Client->Server Cipher: X" and "Client->Server HMAC algorithm: X".
const agreed = {};
const CHOSEN = /^DEBUG: (KEX algorithm|Host key format|Client->Server Cipher|Client->Server HMAC algorithm): (\S+)$/;
// Per-packet parser lines, which would crowd the rest out of the log's tail.
const NOISE = /Parser: (IN_PACKET|Decrypting|pktLen|HMAC size|Verifying MAC)|CHANNEL_DATA|CHANNEL_WINDOW_ADJUST/;
function debug(line) {
  if (!NOISE.test(line)) log.push(line);
  if (report.stage === 'connect' && /Remote ident|Server ident|IN_GREETING|KEXINIT/.test(line)) {
    report.stage = 'handshake';
  }
  if (report.stage === 'handshake' && /SERVICE_ACCEPT|USERAUTH_REQUEST/.test(line)) {
    report.stage = 'auth';
  }
  const chosen = CHOSEN.exec(line);
  if (chosen) agreed[chosen[1]] = chosen[2];
}

const conn = new ssh2.Client();
let handshake = false;
conn.on('handshake', (negotiated) => {
  handshake = true;
  report.stage = 'auth';
  report.kex = negotiated.kex;
  report.host_key = negotiated.serverHostKey;
  report.cipher = negotiated.cs && negotiated.cs.cipher;
  report.mac = (negotiated.cs && negotiated.cs.mac) || null;
});
conn.on('keyboard-interactive', (name, instructions, lang, prompts, reply) => {
  reply(prompts.map(() => password));
});
conn.on('error', (error) => finish(error));
conn.on('end', () => finish(new Error('the connection ended')));
conn.on('close', () => finish(new Error('the connection closed')));

function negotiatedFromLog() {
  if (handshake) return;
  report.kex = agreed['KEX algorithm'] || report.kex;
  report.host_key = agreed['Host key format'] || report.host_key;
  report.cipher = agreed['Client->Server Cipher'] || report.cipher;
  report.mac = agreed['Client->Server HMAC algorithm'] || report.mac;
}

conn.on('ready', () => {
  report.stage = 'session';
  if (action === 'put') {
    conn.sftp((error, sftp) => {
      if (error) return finish(error);
      sftp.fastPut(arg1, arg2, (error) => {
        if (error) return finish(error);
        report.ok = true;
        report.stage = 'done';
        conn.end();
        finish();
      });
    });
    return;
  }
  const run = (error, stream) => {
    if (error) return finish(error);
    report.ok = true;
    report.stage = 'done';
    report.stdout = '';
    report.stderr = '';
    stream.on('data', (data) => { report.stdout += data.toString(); });
    stream.stderr.on('data', (data) => { report.stderr += data.toString(); });
    stream.on('exit', (code) => { if (typeof code === 'number') report.exit_status = code; });
    stream.on('close', (code) => {
      if (report.exit_status === null && typeof code === 'number') report.exit_status = code;
      conn.end();
      finish();
    });
    if (action === 'shell') stream.end('exit\n');
  };
  if (action === 'exec') conn.exec(arg1, run);
  else conn.shell(run);
});

// The key's own algorithm, from KEY.pub: what a key that is not RSA signs
// with, and the only one 0.x signs an RSA key with (ssh-rsa: it predates
// rsa-sha2). 1.x picks an RSA key's from the server's server-sig-algs, so
// the probe takes it from the publickey request 1.x sends.
let keyType = null;
let privateKey;
if (keyPath) {
  try {
    keyType = fs.readFileSync(keyPath + '.pub', 'utf8').split(' ')[0] || null;
  } catch (error) {
    keyType = null;
  }
  report.key_alg = keyType;
  const file = legacy ? keyPath + '.pem' : keyPath;
  if (!fs.existsSync(file)) {
    report.stage = 'auth';
    finish(new Error(`ssh2 ${version} reads only PEM keys, and ${keyType || 'this'} key has no ${path.basename(file)}`));
  }
  privateKey = fs.readFileSync(file);
  if (!legacy) {
    const Protocol = require(path.join(dir, 'node_modules', 'ssh2', 'lib', 'protocol', 'Protocol.js'));
    const authPK = Protocol.prototype.authPK;
    Protocol.prototype.authPK = function (username, pubKey, keyAlgo, ...rest) {
      if (keyAlgo) report.key_alg = keyAlgo;
      return authPK.call(this, username, pubKey, keyAlgo, ...rest);
    };
  }
}

const credentials = keyPath
  ? { privateKey }
  : { password, tryKeyboard: true };
try {
  connect();
} catch (error) {
  // A key the library cannot read or use.
  report.stage = 'auth';
  finish(error);
}

function connect() {
conn.connect({
  host,
  port: Number(port),
  username: user,
  ...credentials,
  readyTimeout: 20000,
  // Every host key is accepted; its type and SHA-256 fingerprint are kept.
  // 0.x hands the verifier only a hash, in hex, of the hostHash it is given.
  hostHash: legacy ? 'sha256' : undefined,
  hostVerifier: (key) => {
    if (legacy) {
      report.fingerprint = 'SHA256:' + Buffer.from(String(key), 'hex').toString('base64').replace(/=+$/, '');
      return true;
    }
    if (key.length > 4) {
      const type = key.slice(4, 4 + key.readUInt32BE(0)).toString();
      if (/^[a-z0-9@.-]+$/.test(type)) report.host_key = type;
    }
    report.fingerprint = 'SHA256:' + crypto.createHash('sha256').update(key).digest('base64').replace(/=+$/, '');
    return true;
  },
  debug,
});
}
