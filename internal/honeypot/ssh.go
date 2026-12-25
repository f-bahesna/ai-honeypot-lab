package honeypot

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
)

// fakeSSHVersion is what a scanner sees in the banner. An old Ubuntu OpenSSH
// string makes the decoy look worth attacking.
const fakeSSHVersion = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"

var errDenied = errors.New("permission denied")

// SSH is a fake SSH server that completes the real key exchange (so real
// clients and bots get far enough to send credentials) and then rejects
// every login. There is no shell: nothing is ever executed.
type SSH struct {
	Rec         *events.Recorder
	Canary      *Canary // recognizes passwords from the fake /.env; may be nil
	HostKey     ssh.Signer
	MaxConns    int           // concurrent connections; extra ones are dropped. Default 64.
	ConnTimeout time.Duration // hard limit per connection. Default 30s.
}

// NewEphemeralHostKey makes a fresh ed25519 host key. It changes on every
// start, so clients see a "host key changed" warning; that is fine for a lab.
func NewEphemeralHostKey() (ssh.Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

func (s *SSH) config() *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		ServerVersion: fakeSSHVersion,
		MaxAuthTries:  6,
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			attrs := s.connAttrs(c)
			attrs["method"] = "password"
			attrs["password_len"] = strconv.Itoa(len(pw)) // never the password itself
			attrs["attack"] = events.AttackBruteForce
			sev, summary := events.SeverityMedium, "SSH password attempt user="+c.User()
			if id, ok := s.Canary.Find(string(pw)); ok {
				attrs["indicator"], attrs["canary_id"], attrs["attack"] = events.IndicatorCanaryUsed, id, events.AttackValidAccounts
				sev, summary = events.SeverityCritical, events.IndicatorCanaryUsed+": "+summary
			}
			s.Rec.Record(events.TypeHoneypotAuthAttempt, sev, "honeypot:ssh", summary, attrs)
			return nil, errDenied
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			attrs := s.connAttrs(c)
			attrs["method"] = "publickey"
			attrs["key_type"] = key.Type()
			attrs["key_fingerprint"] = ssh.FingerprintSHA256(key)
			s.Rec.Record(events.TypeHoneypotAuthAttempt, events.SeverityLow, "honeypot:ssh",
				"SSH public key offered user="+c.User(), attrs)
			return nil, errDenied
		},
	}
	cfg.AddHostKey(s.HostKey)
	return cfg
}

func (s *SSH) connAttrs(c ssh.ConnMetadata) map[string]string {
	ip, port := splitAddr(c.RemoteAddr().String())
	return map[string]string{
		"service": "ssh", "remote_ip": ip, "remote_port": port,
		"username": c.User(), "client_version": string(c.ClientVersion()),
	}
}

// Serve accepts connections on ln until ctx is cancelled.
func (s *SSH) Serve(ctx context.Context, ln net.Listener) error {
	cfg := s.config()
	maxConns := s.MaxConns
	if maxConns <= 0 {
		maxConns = 64
	}
	slots := make(chan struct{}, maxConns)
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()

	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			// At capacity: drop without an event, or a flood of connections
			// would turn into a flood of events (resource exhaustion).
			s.Rec.Log.Warn("ssh honeypot at capacity, dropping connection")
			conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			s.handle(ctx, conn, cfg)
		}()
	}
}

func (s *SSH) handle(ctx context.Context, conn net.Conn, cfg *ssh.ServerConfig) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	timeout := s.ConnTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	ip, port := splitAddr(conn.RemoteAddr().String())
	s.Rec.Record(events.TypeHoneypotConnection, events.SeverityLow, "honeypot:ssh",
		"TCP connection to fake SSH service",
		map[string]string{"service": "ssh", "remote_ip": ip, "remote_port": port})

	// Every auth callback denies, so this returns an error once the client
	// gives up or hits MaxAuthTries. A nil error would mean a bug.
	if sc, _, _, err := ssh.NewServerConn(conn, cfg); err == nil {
		s.Rec.Log.Error("ssh honeypot accepted a login; closing")
		sc.Close()
	}
}
