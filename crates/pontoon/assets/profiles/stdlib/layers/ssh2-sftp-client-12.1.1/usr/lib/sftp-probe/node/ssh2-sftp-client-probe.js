// sftp-probe probe for ssh2-sftp-client, the promise wrapper over ssh2 that
// most Node code uploads with, used as its README shows:
//   node ssh2-sftp-client-probe.js DIR name
//   node ssh2-sftp-client-probe.js DIR put|exec|shell HOST PORT USER [ARG...]
// DIR holds the node_modules with the ssh2-sftp-client to drive. Prints the
// one-line JSON report sftp-probe reads, and exits 0 only when it succeeded.
//
// `new Client().connect({...})` takes ssh2's own connect options, so the
// probe signs in as ssh2 does (password, then keyboard-interactive; or the
// key alone) and reads what was negotiated from the wrapped ssh2 client,
// `sftp.client`. The wrapper has no exec or shell.
'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const dir = process.argv[2];
const args = process.argv.slice(3);
const modules = path.join(dir, 'node_modules');
const Client = require(path.join(modules, 'ssh2-sftp-client'));
const version = require(path.join(modules, 'ssh2-sftp-client', 'package.json')).version;
const ssh2Version = require(path.join(modules, 'ssh2', 'package.json')).version;
const probe = 'ssh2-sftp-client-' + version;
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
const keyPath = process.env.SFTP_PROBE_KEY || '';
const password = process.env.SFTP_PROBE_PASSWORD;
if (!keyPath && password === undefined) {
  console.error('set SFTP_PROBE_PASSWORD or SFTP_PROBE_KEY');
  process.exit(2);
}

const report = {
  probe, client: 'ssh2-sftp-client', version, action, host, port: Number(port), user,
  ok: false, stage: 'connect', kex: null, host_key: null, cipher: null, mac: null,
  fingerprint: null, auth: keyPath ? 'publickey' : 'password', key_alg: null,
  exit_status: null, stdout: null, stderr: null, error: null, log: null,
};
const log = [`ssh2-sftp-client ${version} over ssh2 ${ssh2Version}`];
const tail = (text) => (text ? text.slice(-4096) : null);
let finished = false;
function finish(error) {
  if (finished) return;
  finished = true;
  if (error) report.error = String(error.message || error);
  report.log = tail(log.join('\n'));
  // Only a key that signed in has an algorithm to report.
  if (report.stage !== 'session' && report.stage !== 'done') report.key_alg = null;
  process.stdout.write(JSON.stringify(report) + '\n');
  process.exit(report.ok ? 0 : 1);
}

if (action !== 'put') {
  report.stage = 'session';
  finish(new Error(`${action} is not supported by this client`));
}

// Per-packet parser lines, which would crowd the rest out of the log's tail.
const NOISE = /Parser: (IN_PACKET|Decrypting|pktLen|HMAC size|Verifying MAC)|CHANNEL_DATA|CHANNEL_WINDOW_ADJUST/;
function debug(line) {
  if (!NOISE.test(line)) log.push(line);
  if (report.stage === 'connect' && /Remote ident|Server ident|KEXINIT/.test(line)) report.stage = 'handshake';
  if (report.stage === 'handshake' && /SERVICE_ACCEPT|USERAUTH_REQUEST/.test(line)) report.stage = 'auth';
}

const sftp = new Client();
sftp.client.on('handshake', (negotiated) => {
  report.stage = 'auth';
  report.kex = negotiated.kex;
  report.host_key = negotiated.serverHostKey;
  report.cipher = negotiated.cs && negotiated.cs.cipher;
  report.mac = (negotiated.cs && negotiated.cs.mac) || null;
});
sftp.client.on('keyboard-interactive', (name, instructions, lang, prompts, reply) => {
  reply(prompts.map(() => password));
});

// The key's signature algorithm: a key that is not RSA signs with its own,
// and ssh2 picks an RSA key's from the server's server-sig-algs, which the
// probe reads from the publickey request it sends.
let privateKey;
if (keyPath) {
  try {
    report.key_alg = fs.readFileSync(keyPath + '.pub', 'utf8').split(' ')[0] || null;
  } catch (error) {
    report.key_alg = null;
  }
  privateKey = fs.readFileSync(keyPath);
  const Protocol = require(path.join(modules, 'ssh2', 'lib', 'protocol', 'Protocol.js'));
  const authPK = Protocol.prototype.authPK;
  Protocol.prototype.authPK = function (username, pubKey, keyAlgo, ...rest) {
    if (keyAlgo) report.key_alg = keyAlgo;
    return authPK.call(this, username, pubKey, keyAlgo, ...rest);
  };
}

const credentials = keyPath ? { privateKey } : { password, tryKeyboard: true };

(async () => {
  try {
    await sftp.connect({
      host,
      port: Number(port),
      username: user,
      ...credentials,
      readyTimeout: 20000,
      // Every host key is accepted; its type and SHA-256 fingerprint are kept.
      hostVerifier: (key) => {
        if (key.length > 4) {
          const type = key.slice(4, 4 + key.readUInt32BE(0)).toString();
          if (/^[a-z0-9@.-]+$/.test(type)) report.host_key = type;
        }
        report.fingerprint = 'SHA256:' + crypto.createHash('sha256').update(key).digest('base64').replace(/=+$/, '');
        return true;
      },
      debug,
    });
    report.stage = 'session';
    await sftp.put(arg1, arg2);
    report.ok = true;
    report.stage = 'done';
    await sftp.end();
    finish();
  } catch (error) {
    // A key ssh2 cannot parse fails before any connection.
    if (keyPath && report.stage === 'connect' && /key|parse/i.test(String(error.message))) report.stage = 'auth';
    finish(error);
  }
})();
