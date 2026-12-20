package mocktarget

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestServeSSH_SendsBannerOnly(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ServeSSH(ctx, ln, quiet) }()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(c).ReadString('\n')
	rest, _ := io.ReadAll(c) // server closes right after the banner
	c.Close()
	if line != SSHBanner+"\r\n" || len(rest) != 0 {
		t.Fatalf("line %q rest %q", line, rest)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestServeSSH_ListenerError(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ln.Close()
	if err := ServeSSH(context.Background(), ln, quiet); err == nil {
		t.Fatal("want error")
	}
}

func TestHandler(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler(quiet).ServeHTTP(rec, httptest.NewRequest("HEAD", "/", nil))
	if rec.Header().Get("Server") != HTTPServer || !strings.Contains(rec.Body.String(), "Nothing here is vulnerable") {
		t.Fatalf("%v %q", rec.Header(), rec.Body.String())
	}
}

func TestServeHTTP(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ServeHTTP(ctx, ln, quiet) }()
	res, err := http.Get("http://" + ln.Addr().String() + "/etc/passwd")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.Header.Get("Server") != HTTPServer || strings.Contains(string(body), "root:") {
		t.Fatalf("server %q body %q", res.Header.Get("Server"), body)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closed.Close()
	if err := ServeHTTP(context.Background(), closed, quiet); err == nil {
		t.Fatal("want error")
	}
}
