package ssh

import (
	"bytes"
	"context"
	"errors"
	cryptossh "golang.org/x/crypto/ssh"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestRunConfiguredTimeoutCoversCommand(t *testing.T) {
	env := startServer(t, func(string) ([]byte, uint32) { time.Sleep(450 * time.Millisecond); return []byte("late"), 0 })
	cfg := env.config()
	args, err := BuildCollectorArgs("host_identity", "scan-lab-001", "attempt-lab-001", "linux-box-lab-001", "quick", "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Policy.AllowedArgs = args
	cfg.Timeout = 60 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = Run(ctx, cfg)
	if !errors.Is(err, ErrTimeout) || time.Since(start) > 300*time.Millisecond {
		t.Fatalf("configured timeout not enforced: elapsed=%s err=%v", time.Since(start), err)
	}
}

func TestRunConfiguredTimeoutCoversHandshake(t *testing.T) {
	env := startServer(t, func(string) ([]byte, uint32) { return nil, 0 })
	cfg := env.config()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	done := make(chan struct{})
	defer close(done)
	go func() {
		c, e := ln.Accept()
		if e == nil {
			defer func() { _ = c.Close() }()
			<-done
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	cfg.Policy.Port, _ = strconv.Atoi(port)
	args, err := BuildCollectorArgs("host_identity", "scan-lab-001", "attempt-lab-001", "linux-box-lab-001", "quick", "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Policy.AllowedArgs = args
	cfg.Timeout = 60 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 450*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = Run(ctx, cfg)
	if !errors.Is(err, ErrTimeout) || time.Since(start) > 300*time.Millisecond {
		t.Fatalf("handshake timeout not enforced: elapsed=%s err=%v", time.Since(start), err)
	}
}

func captureConfig(t *testing.T, env *testServer) DialConfig {
	t.Helper()
	cfg := env.config()
	args, err := BuildCollectorArgs("host_identity", "scan-lab-001", "attempt-lab-001", "linux-box-lab-001", "quick", "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Policy.AllowedArgs = args
	return cfg
}

func TestRunCapturedNonzeroPreservesOutputAndLegacyRunRejects(t *testing.T) {
	payload := []byte(`{"module_id":"host_identity","status":"timeout"}`)
	env := startServer(t, func(string) ([]byte, uint32) { return payload, 7 })
	cfg := captureConfig(t, env)
	got, err := RunCaptured(context.Background(), cfg)
	var exit *cryptossh.ExitError
	if !errors.As(err, &exit) || got.ExitCode == nil || *got.ExitCode != 7 || !bytes.Equal(got.Stdout, payload) || got.OutputTruncated {
		t.Fatalf("lost failed response: %+v %v", got, err)
	}
	raw, err := Run(context.Background(), cfg)
	if err == nil || raw != nil {
		t.Fatal("legacy Run changed fail-closed output contract")
	}
}

func TestRunCapturedRetainsBoundedPrefixAndStopsPeer(t *testing.T) {
	env := startServer(t, func(string) ([]byte, uint32) { return bytes.Repeat([]byte("x"), 64<<10), 0 })
	cfg := captureConfig(t, env)
	cfg.MaxOutputBytes = 17
	got, err := RunCaptured(context.Background(), cfg)
	if !errors.Is(err, ErrOutput) || !got.OutputTruncated || len(got.Stdout) != 17 || string(got.Stdout) != "xxxxxxxxxxxxxxxxx" {
		t.Fatalf("output budget: bytes=%d truncated=%v err=%v", len(got.Stdout), got.OutputTruncated, err)
	}
}

func TestRunCapturedStderrBudgetFailsWithoutExposingText(t *testing.T) {
	env := startStreamingServer(t, func(ch cryptossh.Channel) {
		_, _ = ch.Stderr().Write(bytes.Repeat([]byte("private-stderr"), 100000))
		_, _ = ch.SendRequest("exit-status", false, cryptossh.Marshal(struct{ Status uint32 }{0}))
	})
	got, err := RunCaptured(context.Background(), captureConfig(t, env))
	if !errors.Is(err, ErrOutput) || !got.OutputTruncated || len(got.Stdout) != 0 || bytes.Contains([]byte(err.Error()), []byte("private-stderr")) {
		t.Fatalf("stderr budget: %+v err=%v", got, err)
	}
}

func TestRunCapturedCancelRetainsReceivedPrefixWithoutRace(t *testing.T) {
	sent := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	env := startStreamingServer(t, func(ch cryptossh.Channel) {
		_, _ = ch.Write([]byte("received-prefix"))
		close(sent)
		<-release
	})
	cfg := captureConfig(t, env)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { <-sent; time.Sleep(30 * time.Millisecond); cancel() }()
	got, err := RunCaptured(ctx, cfg)
	if !errors.Is(err, context.Canceled) || string(got.Stdout) != "received-prefix" || got.ExitCode != nil {
		t.Fatalf("cancelled capture lost: bytes=%q exit=%v err=%v", got.Stdout, got.ExitCode, err)
	}
}

func TestRunCapturedRejectsWrongIdentityWithoutExecuting(t *testing.T) {
	called := false
	env := startServer(t, func(string) ([]byte, uint32) { called = true; return []byte("must-not-run"), 0 })
	other := startServer(t, func(string) ([]byte, uint32) { return nil, 0 })
	cfg := captureConfig(t, env)
	cfg.IdentityPath = other.identity
	result, err := RunCaptured(context.Background(), cfg)
	if err == nil || called || len(result.Stdout) != 0 || result.ExitCode != nil || result.OutputTruncated {
		t.Fatalf("wrong identity accepted: called=%v result=%+v err=%v", called, result, err)
	}
}
