// Package testmail runs in-memory IMAP and SMTP servers for tests.
package testmail

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"github.com/juliowriter/mailserver-mcp/internal/config"
)

// Sent is a message the SMTP server accepted.
type Sent struct {
	Login, From string
	To          []string
	Data        []byte
}

// Server is a running pair of mail servers.
type Server struct {
	Config *config.Server
	CAFile string

	mu        sync.Mutex
	passwords map[string]string
	users     map[string]*imapmemserver.User
	sent      []Sent
	logins    int
	conns     map[net.Conn]struct{}
	outage    bool
}

// Options change what the servers offer.
type Options struct {
	NoMove, NoUIDPlus bool
	MaxSize           int64
}

// Start runs servers that stop with the test.
func Start(t testing.TB, o Options) *Server {
	t.Helper()
	cert, ca := certificate(t)
	s := &Server{CAFile: ca, passwords: map[string]string{}, users: map[string]*imapmemserver.User{}, conns: map[net.Conn]struct{}{}}
	tc := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}

	caps := imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapSpecialUse: {}, imap.CapListExtended: {}}
	if !o.NoMove {
		caps[imap.CapMove] = struct{}{}
	}
	if !o.NoUIDPlus {
		caps[imap.CapUIDPlus] = struct{}{}
	}
	is := imapserver.New(&imapserver.Options{
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return &session{s: s}, nil, nil
		},
		Caps: caps, TLSConfig: tc, Logger: log.New(io.Discard, "", 0),
	})
	il, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = is.Serve(tls.NewListener(&tracker{il, s}, tc)) }()
	t.Cleanup(func() { _ = is.Close() })

	ss := smtp.NewServer(smtp.BackendFunc(func(*smtp.Conn) (smtp.Session, error) { return &smtpSession{s: s}, nil }))
	ss.Domain, ss.TLSConfig, ss.MaxMessageBytes = "localhost", tc, o.MaxSize
	ss.ErrorLog = log.New(io.Discard, "", 0)
	sl, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = ss.Serve(sl) }()
	t.Cleanup(func() { _ = ss.Close() })

	s.Config = &config.Server{
		Domains: []string{"example.com"}, CAFile: ca,
		IMAPHost: "127.0.0.1", IMAPPort: il.Addr().(*net.TCPAddr).Port, IMAPTLS: "implicit",
		SMTPHost: "127.0.0.1", SMTPPort: sl.Addr().(*net.TCPAddr).Port, SMTPTLS: "starttls",
	}
	if err := s.Config.Validate(); err != nil {
		t.Fatal(err)
	}
	return s
}

// AddUser creates a mailbox with the usual folders.
func (s *Server) AddUser(t testing.TB, address, password string) *imapmemserver.User {
	t.Helper()
	u := imapmemserver.NewUser(address, password)
	for name, attr := range map[string]imap.MailboxAttr{"INBOX": "", "Sent": imap.MailboxAttrSent, "Drafts": imap.MailboxAttrDrafts, "Trash": imap.MailboxAttrTrash, "Work": ""} {
		o := &imap.CreateOptions{}
		if attr != "" {
			o.SpecialUse = []imap.MailboxAttr{attr}
		}
		if err := u.Create(name, o); err != nil {
			t.Fatal(err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users[address], s.passwords[address] = u, password
	return u
}

// SetPassword changes what logins the servers accept.
func (s *Server) SetPassword(address, password string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.passwords[address] = password
}

// SetOutage makes IMAP logins fail with a temporary error.
func (s *Server) SetOutage(on bool) { s.mu.Lock(); s.outage = on; s.mu.Unlock() }

// Deliver puts a message in a folder.
func Deliver(t testing.TB, u *imapmemserver.User, folder, raw string, flags ...imap.Flag) {
	t.Helper()
	raw = strings.ReplaceAll(strings.ReplaceAll(raw, "\r\n", "\n"), "\n", "\r\n")
	if _, err := u.Append(folder, literal{strings.NewReader(raw)}, &imap.AppendOptions{Flags: flags, Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
}

type literal struct{ *strings.Reader }

func (l literal) Size() int64 { return l.Reader.Size() }

// Sent returns the accepted messages.
func (s *Server) Sent() []Sent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Sent(nil), s.sent...)
}

// Logins counts IMAP login attempts.
func (s *Server) Logins() int { s.mu.Lock(); defer s.mu.Unlock(); return s.logins }

// Open counts open IMAP connections.
func (s *Server) Open() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.conns) }

// DropConnections cuts every IMAP connection.
func (s *Server) DropConnections() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		_ = c.Close()
	}
}

type tracker struct {
	net.Listener
	s *Server
}

type trackedConn struct {
	net.Conn
	s *Server
}

func (l *tracker) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tc := &trackedConn{c, l.s}
	l.s.mu.Lock()
	l.s.conns[tc] = struct{}{}
	l.s.mu.Unlock()
	return tc, nil
}

func (c *trackedConn) Close() error {
	go func() { c.s.mu.Lock(); delete(c.s.conns, c); c.s.mu.Unlock() }()
	return c.Conn.Close()
}

type session struct {
	*imapmemserver.UserSession
	s *Server
}

func (x *session) Close() error {
	if x.UserSession != nil {
		return x.UserSession.Close()
	}
	return nil
}

func (x *session) Login(user, password string) error {
	x.s.mu.Lock()
	defer x.s.mu.Unlock()
	x.s.logins++
	if x.s.outage {
		return &imap.Error{Type: imap.StatusResponseTypeNo, Code: imap.ResponseCodeUnavailable, Text: "backend at db1.internal is down"}
	}
	u, ok := x.s.users[user]
	if !ok || x.s.passwords[user] != password {
		return imapserver.ErrAuthFailed
	}
	x.UserSession = imapmemserver.NewUserSession(u)
	return nil
}

type smtpSession struct {
	s   *Server
	cur Sent
}

func (x *smtpSession) AuthMechanisms() []string { return []string{sasl.Plain} }

func (x *smtpSession) Auth(string) (sasl.Server, error) {
	return sasl.NewPlainServer(func(_, user, password string) error {
		x.s.mu.Lock()
		defer x.s.mu.Unlock()
		if p, ok := x.s.passwords[user]; !ok || p != password {
			return smtp.ErrAuthFailed
		}
		x.cur.Login = user
		return nil
	}), nil
}

func (x *smtpSession) Mail(from string, _ *smtp.MailOptions) error {
	if x.cur.Login == "" {
		return smtp.ErrAuthRequired
	}
	x.cur.From = from
	return nil
}

func (x *smtpSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	if strings.HasPrefix(to, "reject@") {
		return &smtp.SMTPError{Code: 550, Message: "no such user on mx7.internal"}
	}
	x.cur.To = append(x.cur.To, to)
	return nil
}

func (x *smtpSession) Data(r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if strings.Contains(string(b), "Subject: refuse me") {
		return errors.New("policy")
	}
	x.cur.Data = b
	x.s.mu.Lock()
	x.s.sent = append(x.s.sent, x.cur)
	x.s.mu.Unlock()
	return nil
}

func (x *smtpSession) Reset()        { x.cur = Sent{Login: x.cur.Login} }
func (x *smtpSession) Logout() error { return nil }

func certificate(t testing.TB) (tls.Certificate, string) {
	t.Helper()
	c, der, err := shared()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, der, 0o600); err != nil {
		t.Fatal(err)
	}
	return c, p
}

// TrustAsSystem makes this test process trust the certificate of its test
// servers like one from a public authority. Call it from TestMain, before the
// first connection. It returns a function that cleans up.
func TrustAsSystem() (func(), error) {
	_, b, err := shared()
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "testmail")
	if err != nil {
		return nil, err
	}
	p := filepath.Join(dir, "ca.pem")
	return func() { _ = os.RemoveAll(dir) }, errors.Join(os.WriteFile(p, b, 0o600), os.Setenv("SSL_CERT_FILE", p))
}

// shared creates one certificate for all servers of a test process.
func shared() (tls.Certificate, []byte, error) {
	once.Do(func() { onceCert, oncePEM, errOnce = newCertificate() })
	return onceCert, oncePEM, errOnce
}

var (
	once     sync.Once
	onceCert tls.Certificate
	oncePEM  []byte
	errOnce  error
)

func newCertificate() (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), err
}
