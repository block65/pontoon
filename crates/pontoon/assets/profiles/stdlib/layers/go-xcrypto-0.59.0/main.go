// sftp-probe probe for Go's golang.org/x/crypto/ssh client, with
// github.com/pkg/sftp for uploads. One source serves every x/crypto the
// go-xcrypto-* layers pin, so it keeps to what Go 1.12 and the 2019 APIs
// have: no generics, no `any`.
//
//	probe name
//	probe put HOST PORT USER LOCAL REMOTE
//	probe exec HOST PORT USER COMMAND
//	probe shell HOST PORT USER
//
// It signs in with the password SFTP_PROBE_PASSWORD, or, when SFTP_PROBE_KEY
// names a private key in OpenSSH's format, with that key alone, read from
// SFTP_PROBE_KEY.pem where this x/crypto cannot read OpenSSH's format (the
// 2019 one reads it for Ed25519 only). It prints the one-line JSON report
// sftp-probe reads and exits 0 only when the action succeeded.
//
// x/crypto does not say what it negotiated, so the probe reads both sides'
// KEXINIT, which travel in the clear, off the connection and agrees the
// algorithms as RFC 4253 section 7.1 does: the client's first that the
// server offers.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const fieldMax = 4096

// report is the probe's JSON report; a nil field is null.
type report struct {
	Probe       *string `json:"probe"`
	Client      *string `json:"client"`
	Version     *string `json:"version"`
	Action      *string `json:"action"`
	Host        *string `json:"host"`
	Port        *int    `json:"port"`
	User        *string `json:"user"`
	OK          bool    `json:"ok"`
	Stage       *string `json:"stage"`
	Kex         *string `json:"kex"`
	HostKey     *string `json:"host_key"`
	Cipher      *string `json:"cipher"`
	MAC         *string `json:"mac"`
	Fingerprint *string `json:"fingerprint"`
	Auth        *string `json:"auth"`
	KeyAlg      *string `json:"key_alg"`
	ExitStatus  *int    `json:"exit_status"`
	Stdout      *string `json:"stdout"`
	Stderr      *string `json:"stderr"`
	Error       *string `json:"error"`
	Log         *string `json:"log"`
}

// text is s cut to its last fieldMax bytes, or nil when empty.
func text(s string) *string {
	if s == "" {
		return nil
	}
	if len(s) > fieldMax {
		s = s[len(s)-fieldMax:]
	}
	return &s
}

func moduleVersion(path string) string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	for _, dep := range info.Deps {
		if dep.Path == path {
			return dep.Version
		}
	}
	return "unknown"
}

// probeVersion is x/crypto's version without its v, a pseudo-version cut
// to its date: v0.59.0 -> 0.59.0, v0.0.0-20190820162420-60c769a6c586 ->
// 0.0.0-20190820.
func probeVersion() string {
	v := strings.TrimPrefix(moduleVersion("golang.org/x/crypto"), "v")
	parts := strings.Split(v, "-")
	if len(parts) == 3 && len(parts[1]) == 14 {
		return parts[0] + "-" + parts[1][:8]
	}
	return v
}

// kexinit is a parsed SSH_MSG_KEXINIT's name-lists, in their order.
type kexinit [][]string

// sniffer keeps the first bytes one side sends until its KEXINIT is read.
type sniffer struct {
	mu      sync.Mutex
	buf     []byte
	banner  string
	init    kexinit
	stopped bool
}

func (s *sniffer) feed(p []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return
	}
	s.buf = append(s.buf, p...)
	if len(s.buf) > 1<<16 {
		s.stopped = true
		return
	}
	if s.banner == "" {
		// Lines before the version line are allowed from a server.
		for {
			i := bytes.IndexByte(s.buf, '\n')
			if i < 0 {
				return
			}
			line := strings.TrimRight(string(s.buf[:i]), "\r")
			s.buf = s.buf[i+1:]
			if strings.HasPrefix(line, "SSH-") {
				s.banner = line
				break
			}
		}
	}
	if len(s.buf) < 6 {
		return
	}
	length := int(binary.BigEndian.Uint32(s.buf))
	if length > 1<<15 || length < 2 {
		s.stopped = true
		return
	}
	if len(s.buf) < 4+length {
		return
	}
	padding := int(s.buf[4])
	payload := s.buf[5 : 4+length-padding]
	s.stopped = true
	if len(payload) < 17 || payload[0] != 20 {
		return
	}
	rest := payload[17:]
	var lists kexinit
	for i := 0; i < 10 && len(rest) >= 4; i++ {
		n := int(binary.BigEndian.Uint32(rest))
		if len(rest) < 4+n {
			break
		}
		names := string(rest[4 : 4+n])
		rest = rest[4+n:]
		lists = append(lists, strings.Split(names, ","))
	}
	s.init = lists
}

func (s *sniffer) state() (string, kexinit) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.banner, s.init
}

// sniffedConn records what each side sends first.
type sniffedConn struct {
	net.Conn
	sent, received *sniffer
}

func (c *sniffedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.received.feed(p[:n])
	return n, err
}

func (c *sniffedConn) Write(p []byte) (int, error) {
	c.sent.feed(p)
	return c.Conn.Write(p)
}

// agreed is the client's first name in list i that the server offers.
func agreed(client, server kexinit, i int) string {
	if len(client) <= i || len(server) <= i {
		return ""
	}
	offered := map[string]bool{}
	for _, name := range server[i] {
		offered[name] = true
	}
	for _, name := range client[i] {
		if offered[name] {
			return name
		}
	}
	return ""
}

// recordingSigner signs as the key it wraps does and keeps the algorithm of
// the last signature, which is what the key signed in with. Its
// SignWithAlgorithm makes it an ssh.AlgorithmSigner, by shape, to an
// x/crypto that has one (and picks rsa-sha2 through it); the 2019 one only
// calls Sign, which for RSA is ssh-rsa.
type recordingSigner struct {
	inner ssh.Signer
	used  string
}

func (s *recordingSigner) PublicKey() ssh.PublicKey { return s.inner.PublicKey() }

func (s *recordingSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	sig, err := s.inner.Sign(rand, data)
	if err == nil {
		s.used = sig.Format
	}
	return sig, err
}

func (s *recordingSigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	as, ok := s.inner.(interface {
		SignWithAlgorithm(io.Reader, []byte, string) (*ssh.Signature, error)
	})
	if !ok {
		return s.Sign(rand, data)
	}
	sig, err := as.SignWithAlgorithm(rand, data, algorithm)
	if err == nil {
		s.used = sig.Format
	}
	return sig, err
}

// loadKey reads the private key at path, in OpenSSH's format, else as the
// PEM beside it at path.pem.
func loadKey(path string, log io.Writer) (ssh.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err == nil {
		fmt.Fprintf(log, "key: %s (OpenSSH format)\n", path)
		return signer, nil
	}
	fmt.Fprintf(log, "key: %s: %v\n", path, err)
	pem, perr := os.ReadFile(path + ".pem")
	if perr != nil {
		return nil, fmt.Errorf("this x/crypto cannot read the key: %v (and no PEM beside it)", err)
	}
	signer, perr = ssh.ParsePrivateKey(pem)
	if perr != nil {
		return nil, fmt.Errorf("this x/crypto cannot read the key: %v; its PEM: %v", err, perr)
	}
	fmt.Fprintf(log, "key: %s.pem (PEM)\n", path)
	return signer, nil
}

func aead(cipher string) bool {
	return strings.HasSuffix(cipher, "-gcm@openssh.com") || cipher == "chacha20-poly1305@openssh.com"
}

func main() {
	r := &report{Client: text("go-xcrypto")}
	name := "go-xcrypto-" + probeVersion()
	r.Probe, r.Version = text(name), text(moduleVersion("golang.org/x/crypto"))
	args := os.Args[1:]
	if len(args) == 1 && args[0] == "name" {
		fmt.Println(name)
		return
	}
	shapes := map[string]int{"put": 6, "exec": 5, "shell": 4}
	if len(args) == 0 || shapes[args[0]] != len(args) {
		fmt.Fprintln(os.Stderr, "usage: probe put HOST PORT USER LOCAL REMOTE | exec HOST PORT USER COMMAND | shell HOST PORT USER")
		os.Exit(2)
	}
	keyPath := os.Getenv("SFTP_PROBE_KEY")
	password, set := os.LookupEnv("SFTP_PROBE_PASSWORD")
	if keyPath == "" && !set {
		fmt.Fprintln(os.Stderr, "set SFTP_PROBE_PASSWORD or SFTP_PROBE_KEY")
		os.Exit(2)
	}
	port, err := strconv.Atoi(args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, "PORT must be a number")
		os.Exit(2)
	}
	r.Action, r.Host, r.Port, r.User = text(args[0]), text(args[1]), &port, text(args[3])
	var log bytes.Buffer
	fmt.Fprintf(&log, "golang.org/x/crypto %s, github.com/pkg/sftp %s, %s\n",
		moduleVersion("golang.org/x/crypto"), moduleVersion("github.com/pkg/sftp"), runtime.Version())

	// The key, or why it cannot be used, before anything is sent: a key
	// this x/crypto cannot read leaves it no method, so it fails at auth.
	var auth []ssh.AuthMethod
	var signer *recordingSigner
	var keyErr error
	if keyPath != "" {
		r.Auth = text("publickey")
		key, err := loadKey(keyPath, &log)
		if err != nil {
			keyErr = err
		} else {
			signer = &recordingSigner{inner: key}
			auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
		}
	} else {
		r.Auth = text("password")
		auth = []ssh.AuthMethod{
			ssh.Password(password),
			ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = password
				}
				return answers, nil
			}),
		}
	}

	stage := "connect"
	fail := func(err error) {
		r.Error = text(err.Error())
		fmt.Fprintf(&log, "error: %v\n", err)
	}
	sent, received := &sniffer{}, &sniffer{}
	defer func() {
		_, mine := sent.state()
		banner, theirs := received.state()
		if banner != "" && stage == "connect" {
			stage = "handshake"
		}
		fmt.Fprintf(&log, "server version: %s\n", banner)
		labels := []string{"kex", "host key", "ciphers c->s", "ciphers s->c", "MACs c->s", "MACs s->c"}
		for i, label := range labels {
			if i < len(mine) && i < len(theirs) {
				fmt.Fprintf(&log, "%s: client %s; server %s\n", label,
					strings.Join(mine[i], ","), strings.Join(theirs[i], ","))
			}
		}
		r.Kex = text(agreed(mine, theirs, 0))
		if hk := agreed(mine, theirs, 1); hk != "" {
			r.HostKey = text(hk)
		}
		cipher := agreed(mine, theirs, 2)
		r.Cipher = text(cipher)
		if !aead(cipher) {
			r.MAC = text(agreed(mine, theirs, 4))
		}
		r.Stage = text(stage)
		r.Log = text(log.String())
		out, _ := json.Marshal(r)
		fmt.Println(string(out))
		if !r.OK {
			os.Exit(1)
		}
	}()

	addr := net.JoinHostPort(args[1], args[2])
	raw, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		fail(err)
		return
	}
	conn := &sniffedConn{Conn: raw, sent: sent, received: received}
	config := &ssh.ClientConfig{
		User: args[3],
		Auth: auth,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			stage = "auth"
			sum := sha256.Sum256(key.Marshal())
			r.Fingerprint = text("SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]))
			r.HostKey = text(key.Type())
			return nil
		},
		Timeout: 10 * time.Second,
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
	if signer != nil && signer.used != "" {
		fmt.Fprintf(&log, "key signed with %s\n", signer.used)
	}
	if err != nil {
		// An unreadable key is why sign-in failed, not why a handshake did.
		if keyErr != nil && stage == "auth" {
			err = keyErr
		}
		fail(err)
		return
	}
	stage = "session"
	if signer != nil {
		r.KeyAlg = text(signer.used)
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	switch args[0] {
	case "put":
		err = put(client, args[4], args[5])
		if err == nil {
			r.OK = true
		}
	case "exec", "shell":
		var accepted bool
		var stdout, stderr string
		var status *int
		accepted, status, stdout, stderr, err = run(client, args[0], args)
		r.OK, r.ExitStatus, r.Stdout, r.Stderr = accepted, status, text(stdout), text(stderr)
	}
	if err != nil {
		fail(err)
	}
	if r.OK {
		stage = "done"
	}
}

func put(client *ssh.Client, local, remote string) error {
	in, err := os.Open(local)
	if err != nil {
		return err
	}
	defer in.Close()
	sc, err := sftp.NewClient(client)
	if err != nil {
		return fmt.Errorf("sftp subsystem: %v", err)
	}
	defer sc.Close()
	out, err := sc.Create(remote)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// run asks for exec or a shell; accepted is whether the server took the
// request, whatever the command then did.
func run(client *ssh.Client, action string, args []string) (bool, *int, string, string, error) {
	session, err := client.NewSession()
	if err != nil {
		return false, nil, "", "", fmt.Errorf("session: %v", err)
	}
	defer session.Close()
	var stdout, stderr bytes.Buffer
	session.Stdout, session.Stderr = &stdout, &stderr
	if action == "exec" {
		err = session.Start(args[4])
	} else {
		session.Stdin = strings.NewReader("exit\n")
		if err = session.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
			return false, nil, "", "", fmt.Errorf("pty: %v", err)
		}
		err = session.Shell()
	}
	if err != nil {
		return false, nil, stdout.String(), stderr.String(), err
	}
	done := make(chan error, 1)
	go func() { done <- session.Wait() }()
	select {
	case err = <-done:
	case <-time.After(15 * time.Second):
		err = errors.New("no exit after 15s")
	}
	var status *int
	if err == nil {
		zero := 0
		status = &zero
	} else if exit, ok := err.(*ssh.ExitError); ok {
		code := exit.ExitStatus()
		status = &code
		err = nil
	} else if _, ok := err.(*ssh.ExitMissingError); ok {
		err = nil
	}
	return true, status, stdout.String(), stderr.String(), err
}
