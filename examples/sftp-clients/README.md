# sftp-clients

The stdlib's SFTP clients and the libraries developers upload with, old and
current, beside one OpenSSH server that all of them can reach. A starting
point for testing an SFTP server against the clients that connect to it: put
the server under test in place of `sftp-server`, and the code that drives
each client in a layer of your own.

```sh
pontoon build && pontoon up
pontoon exec c-alpine-3-1 -- sh -c 'echo hi > /tmp/f; curl -sSk -u demo:demo -T /tmp/f sftp://10.20.9.2/home/demo/'
pontoon exec c-scripting -- env PYTHONPATH=/opt/paramiko-5.1.0 python3 -c 'import paramiko; print(paramiko.__version__)'
```

| VM | Clients |
|---|---|
| `sftp-server` (10.20.9.2) | OpenSSH 10's sshd with its legacy algorithms back on; user `demo`, password `demo` |
| `c-alpine-3-1` | OpenSSH 6.7, PuTTY 0.67, lftp 4.6, curl 7.49 with libssh2 1.4.3 |
| `c-alpine-3-5` | OpenSSH 7.4, phpseclib 1.0.5 and 2.0.4 |
| `c-alpine-3-6` | PuTTY 0.71, paramiko 1.18.5 |
| `c-alpine-3-10` | curl 7.66 with libssh2 1.9.0 |
| `c-alpine-3-15` | OpenSSH 8.8, PuTTY 0.76, paramiko 2.8.1 |
| `c-alpine-3-22` | OpenSSH 10.0, PuTTY 0.83, lftp 4.9, curl 8.14 with libssh2 1.11.1, FileZilla's fzsftp 3.68, rclone 1.40 and 1.76 |
| `c-scripting` | paramiko 5.1, asyncssh 2.24, pysftp 0.2.9, Node ssh2 0.5 and 1.17, ssh2-sftp-client 12.1, phpseclib 3.0.59, Ruby net-ssh 8.2 |
| `c-java` | JSch 0.1.55, mwiede JSch 2.28.8, MINA SSHD 2.2.0 and 2.20.0 |
| `c-winscp` | WinSCP 6.7.1 under Wine |

The topology takes about 4.5 GB of RAM, 2 GB of it WinSCP's. `just
integration sftp-clients` checks it.
