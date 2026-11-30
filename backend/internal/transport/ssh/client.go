package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	cryptossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

var (
	ErrIdentity = errors.New("ssh identity is invalid")
	ErrHostKey  = errors.New("ssh host key verification failed")
	ErrTimeout  = errors.New("ssh command timed out")
	ErrOutput   = errors.New("ssh command output exceeded the byte limit")
)

type DialConfig struct {
	Address        string
	Policy         Policy
	IdentityPath   string
	Timeout        time.Duration
	MaxOutputBytes int64
}

func (c DialConfig) Validate() error {
	if _, err := ParseLoopbackAddress(c.Address); err != nil {
		return err
	}
	if err := Validate(c.Policy); err != nil {
		return err
	}
	if c.IdentityPath == "" {
		return ErrIdentity
	}
	if c.MaxOutputBytes < 0 {
		return fmt.Errorf("ssh output limit is invalid")
	}
	return nil
}

// CommandResult preserves bounded untrusted output independently of execution
// success. A nonnil ExitCode records a remote exit status, never a security PASS.
type CommandResult struct {
	Stdout          []byte
	ExitCode        *int
	OutputTruncated bool
}

// Run retains its historical fail-closed output contract. New consumers that
// can validate failure evidence must explicitly opt in to RunCaptured.
func Run(ctx context.Context, cfg DialConfig) ([]byte, error) {
	result, err := RunCaptured(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return result.Stdout, nil
}

// RunCaptured executes the fixed Collector endpoint and returns untrusted,
// bounded stdout even on failure. Callers must validate it before evidence use.
func RunCaptured(ctx context.Context, cfg DialConfig) (CommandResult, error) {
	empty := CommandResult{}
	if err := ctx.Err(); err != nil {
		return empty, transportError(ctx, err)
	}
	if err := cfg.Validate(); err != nil {
		return empty, err
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args, err := CommandLine(cfg.Policy)
	if err != nil {
		return empty, err
	}
	remote, err := JoinCommand(cfg.Policy.AllowedBinary, args[1:])
	if err != nil {
		return empty, err
	}
	signer, err := loadIdentity(cfg.IdentityPath)
	if err != nil {
		return empty, err
	}
	callback, err := strictHostKeyCallback(cfg.Policy.KnownHostsPath)
	if err != nil {
		return empty, err
	}
	maxOut := cfg.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = 8 << 20
	}
	dialer := net.Dialer{}
	addr := net.JoinHostPort(cfg.Address, strconv.Itoa(cfg.Policy.Port))
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return empty, transportError(ctx, err)
	}
	defer func() { _ = conn.Close() }()
	// NewClientConn does not apply ClientConfig.Timeout to an existing connection.
	// The connection deadline and cancellation callback cover handshake, channel
	// creation, exec acknowledgement, and command IO, including stalled peers.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return empty, err
		}
	}
	clientCfg := &cryptossh.ClientConfig{
		User: cfg.Policy.User, Auth: []cryptossh.AuthMethod{cryptossh.PublicKeys(signer)}, HostKeyCallback: callback,
		HostKeyAlgorithms: []string{cryptossh.KeyAlgoED25519, cryptossh.KeyAlgoECDSA256, cryptossh.KeyAlgoRSASHA256},
	}
	cc, chans, reqs, err := cryptossh.NewClientConn(conn, addr, clientCfg)
	if err != nil {
		var keyErr *knownhosts.KeyError
		if errors.Is(err, ErrHostKey) || errors.As(err, &keyErr) {
			return empty, ErrHostKey
		}
		return empty, transportError(ctx, err)
	}
	client := cryptossh.NewClient(cc, chans, reqs)
	defer func() { _ = client.Close() }()
	session, err := client.NewSession()
	if err != nil {
		return empty, transportError(ctx, err)
	}
	defer func() { _ = session.Close() }()
	closeConn := func() { _ = conn.Close() }
	stdout := &captureBuffer{max: maxOut, onLimit: closeConn}
	stderr := &captureBuffer{max: 1 << 20, onLimit: closeConn}
	session.Stdout = stdout
	session.Stderr = stderr
	// Run waits for stdout/stderr copier goroutines before returning. Closing the
	// underlying connection interrupts each blocking SSH operation; no background
	// output writer survives the snapshot or can race with the returned bytes.
	err = session.Run(remote)
	result := CommandResult{Stdout: stdout.snapshot(), OutputTruncated: stdout.exceeded() || stderr.exceeded()}
	var exit *cryptossh.ExitError
	if errors.As(err, &exit) {
		code := exit.ExitStatus()
		result.ExitCode = &code
	} else if err == nil {
		code := 0
		result.ExitCode = &code
	}
	if result.OutputTruncated {
		return result, errors.Join(ErrOutput, transportError(ctx, err))
	}
	if err != nil {
		return result, transportError(ctx, err)
	}
	if ctx.Err() != nil {
		return result, transportError(ctx, ctx.Err())
	}
	return result, nil
}

func transportError(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return errors.Join(context.Canceled, err)
	}
	var netErr net.Error
	deadline, hasDeadline := ctx.Deadline()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout() || hasDeadline && !time.Now().Before(deadline) {
		return errors.Join(ErrTimeout, context.DeadlineExceeded, err)
	}
	return err
}

func loadIdentity(path string) (cryptossh.Signer, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrIdentity
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, ErrIdentity
	}
	data, err := io.ReadAll(io.LimitReader(file, 1<<16))
	if err != nil {
		return nil, ErrIdentity
	}
	signer, err := cryptossh.ParsePrivateKey(data)
	for i := range data {
		data[i] = 0
	}
	if err != nil {
		return nil, ErrIdentity
	}
	return signer, nil
}

func strictHostKeyCallback(path string) (cryptossh.HostKeyCallback, error) {
	if err := ValidateKnownHosts(path); err != nil {
		return nil, err
	}
	cb, err := knownhosts.New(path)
	if err != nil {
		return nil, ErrKnownHosts
	}
	return func(hostname string, remote net.Addr, key cryptossh.PublicKey) error {
		if err := cb(hostname, remote, key); err != nil {
			return ErrHostKey
		}
		return nil
	}, nil
}

var errOutputLimit = errors.New("output limit")

type captureBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	max       int64
	truncated bool
	onLimit   func()
}

func (b *captureBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	remaining := b.max - int64(b.buf.Len())
	if int64(len(p)) <= remaining {
		n, err := b.buf.Write(p)
		b.mu.Unlock()
		return n, err
	}
	n := int(remaining)
	if n > 0 {
		_, _ = b.buf.Write(p[:n])
	}
	b.truncated = true
	b.mu.Unlock()
	if b.onLimit != nil {
		b.onLimit()
	}
	return n, errOutputLimit
}

func (b *captureBuffer) snapshot() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

func (b *captureBuffer) exceeded() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}
