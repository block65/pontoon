# sftp-clients

Every SFTP client in pontoon's stdlib, old and current, against one OpenSSH
server, driven by the `sftp-probe` layer. A starting point for testing an
SFTP server against the clients that connect to it: put the server under test
in place of `sftp-server`.

```sh
pontoon build && pontoon up
pontoon exec c-alpine-3-1 -- sh -c 'echo hi > /tmp/f; SFTP_PROBE_PASSWORD=probe sftp-probe run put 10.20.9.2 22 probe /tmp/f {probe}.txt'
```

| VM | Clients |
|---|---|
| `sftp-server` (10.20.9.2) | OpenSSH 10's sshd, user `probe`, password `probe`: port 22 with Ed25519 and RSA host keys, 2022 with RSA allowing `ssh-rsa`, 2023 with RSA signing rsa-sha2 only |
| `c-alpine-3-1` | OpenSSH 6.7, PuTTY 0.67, lftp 4.6, curl 7.49 with libssh2 1.4.3 |
| `c-alpine-3-5` | OpenSSH 7.4, phpseclib 1.0.5 and 2.0.4 |
| `c-alpine-3-6` | PuTTY 0.71, paramiko 1.18.5 |
| `c-alpine-3-10` | curl 7.66 with libssh2 1.9.0 |
| `c-alpine-3-15` | OpenSSH 8.8, PuTTY 0.76, paramiko 2.8.1 |
| `c-alpine-3-22` | OpenSSH 10.0, PuTTY 0.83, lftp 4.9, curl 8.14 with libssh2 1.11.1, FileZilla's fzsftp 3.68, rclone 1.40 and 1.76, Go x/crypto from 2019 and 0.59 |
| `c-scripting` | paramiko 5.1, asyncssh 2.24, Node ssh2 0.5 and 1.17, phpseclib 3.0.59, Ruby net-ssh 8.2 |
| `c-developer` | What a developer uploads with: Rust's russh-sftp 4.0 and ssh2 crate 0.9.7, Node's ssh2-sftp-client 12.1, Python's pysftp 0.2.9 (over paramiko 3.5.1) |
| `c-java` | JSch 0.1.55, mwiede JSch 2.28.8, MINA SSHD 2.2.0 and 2.20.0 |
| `c-dotnet` | SSH.NET 2016.0.0 and 2026.0.1 |
| `c-winscp` | WinSCP 6.7.1 under Wine |

The server's traffic is captured to `sftp.pcap` in its state directory. The
whole topology takes about 6 GB of RAM, 2 GB of it WinSCP's. `just integration
sftp-clients` checks it.
