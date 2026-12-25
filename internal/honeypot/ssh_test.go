package honeypot

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
)

func startSSH(t *testing.T, s *SSH) (addr string, stop func()) {
	t.Helper()
	key, err := NewEphemeralHostKey()
	if err != nil {
		t.Fatal(err)
	}
	s.HostKey = key
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	return ln.Addr().String(), func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	}
}

// End to end with a real SSH client: password and key attempts are recorded,
// rejected, and the password never appears anywhere in the events.
func TestSSH_RecordsAndRejectsLogins(t *testing.T) {
	rec, mem := newRecorder()
	addr, stop := startSSH(t, &SSH{Rec: rec})

	_, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(clientKey)
	_, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer), ssh.Password("123456")},
		ClientVersion:   "SSH-2.0-libssh_0.9.6",
		HostKeyCallback: func(_ string, _ net.Addr, _ ssh.PublicKey) error { return nil },
		BannerCallback:  func(string) error { return nil },
		Timeout:         5 * time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "unable to authenticate") {
		t.Fatalf("login must fail, got %v", err)
	}
	stop()

	evs := mem.Events()
	if n := len(byType(evs, events.TypeHoneypotConnection)); n != 1 {
		t.Errorf("connection events: %d", n)
	}
	auth := byType(evs, events.TypeHoneypotAuthAttempt)
	if len(auth) != 2 {
		t.Fatalf("auth events: %+v", auth)
	}
	methods := map[string]events.Event{}
	for _, e := range auth {
		methods[e.Attributes["method"]] = e
	}
	pw := methods["password"]
	if pw.Attributes["username"] != "root" || pw.Attributes["password_len"] != "6" || pw.Attributes["attack"] != "T1110" || pw.Attributes["client_version"] != "SSH-2.0-libssh_0.9.6" {
		t.Errorf("password event attrs %v", pw.Attributes)
	}
	if pk := methods["publickey"]; pk.Attributes["key_type"] != "ssh-ed25519" || !strings.HasPrefix(pk.Attributes["key_fingerprint"], "SHA256:") {
		t.Errorf("publickey event attrs %v", pk.Attributes)
	}
	for _, e := range evs {
		for k, v := range e.Attributes {
			if strings.Contains(v, "123456") {
				t.Fatalf("password leaked in %s", k)
			}
		}
	}
}

func TestSSH_SendsFakeBanner(t *testing.T) {
	rec, _ := newRecorder()
	addr, stop := startSSH(t, &SSH{Rec: rec})
	defer stop()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	buf := make([]byte, len(fakeSSHVersion))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != fakeSSHVersion {
		t.Fatalf("banner %q err %v", buf, err)
	}
}

// A slow or silent client is cut off by the per-connection timeout.
func TestSSH_ConnTimeout(t *testing.T) {
	rec, mem := newRecorder()
	addr, stop := startSSH(t, &SSH{Rec: rec, ConnTimeout: 200 * time.Millisecond})
	defer stop()
	conn, _ := net.Dial("tcp", addr)
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := io.ReadAll(conn) // returns when the server closes
	if err != nil {
		t.Fatalf("server did not close the connection: %v", err)
	}
	if len(mem.Events()) != 1 {
		t.Errorf("want 1 connection event, got %d", len(mem.Events()))
	}
}

// Above MaxConns, new connections are dropped and produce no events.
func TestSSH_DropsConnectionsAtCapacity(t *testing.T) {
	rec, mem := newRecorder()
	addr, stop := startSSH(t, &SSH{Rec: rec, MaxConns: 1, ConnTimeout: 5 * time.Second})
	defer stop()
	first, _ := net.Dial("tcp", addr)
	defer first.Close()
	waitFor(t, func() bool { return len(mem.Events()) == 1 })

	second, _ := net.Dial("tcp", addr)
	defer second.Close()
	_ = second.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadAll(second); err != nil {
		t.Fatalf("second connection should be closed by server: %v", err)
	}
	if n := len(mem.Events()); n != 1 {
		t.Errorf("events %d, want 1", n)
	}
}

func TestSSH_ServeReturnsListenerError(t *testing.T) {
	rec, _ := newRecorder()
	key, _ := NewEphemeralHostKey()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ln.Close()
	if err := (&SSH{Rec: rec, HostKey: key}).Serve(context.Background(), ln); err == nil {
		t.Fatal("want error")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A password stolen from the fake /.env is recognized on the other service too.
func TestSSH_CanaryPasswordUsed(t *testing.T) {
	rec, mem := newRecorder()
	canary := newCanary(t)
	pw, id := canary.New()
	addr, stop := startSSH(t, &SSH{Rec: rec, Canary: canary})
	_, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: "admin", Auth: []ssh.AuthMethod{ssh.Password(pw)}, Timeout: 5 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, _ ssh.PublicKey) error { return nil },
	})
	stop()
	if err == nil {
		t.Fatal("a canary password must not open anything")
	}
	auth := byType(mem.Events(), events.TypeHoneypotAuthAttempt)
	if len(auth) != 1 || auth[0].Severity != events.SeverityCritical || auth[0].Attributes["indicator"] != events.IndicatorCanaryUsed || auth[0].Attributes["canary_id"] != id || auth[0].Attributes["attack"] != "T1078" {
		t.Fatalf("events %+v", auth)
	}
}
