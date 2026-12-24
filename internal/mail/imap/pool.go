// Package imap implements mail.Mailbox with go-imap. That library is still in
// beta, so nothing outside this package depends on it.
package imap

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"mime"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	goimap "github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-message/charset"
	"github.com/emersion/go-sasl"

	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/mail"
)

// Limits on connections and time.
const (
	PerKey      = 2
	PerMailbox  = 6
	idleTimeout = 5 * time.Minute
	checkAfter  = 20 * time.Second
	waitForSlot = 10 * time.Second
	opTimeout   = 60 * time.Second
	rolesTTL    = 10 * time.Minute
)

// Pool keeps a few open connections for each key, which is a grant or a
// portal session. Connections are never shared between keys.
type Pool struct {
	mu     sync.Mutex
	groups map[string]*group
	byBox  map[string]int
	wake   chan struct{}
	stop   chan struct{}
	once   sync.Once
	salt   []byte // for the login of a group
}

type group struct {
	mailbox string
	open    int
	idle    []*conn
	live    map[*conn]struct{}
	roles   map[mail.Role]string
	rolesAt time.Time
	login   [sha256.Size]byte // keyed hash of the password, never the password
	closed  bool
}

type conn struct {
	c    *imapclient.Client
	g    *group
	used time.Time
	old  bool // was used before
}

// NewPool returns a running pool. Close it to end all connections.
func NewPool() *Pool {
	p := &Pool{groups: map[string]*group{}, byBox: map[string]int{}, wake: make(chan struct{}), stop: make(chan struct{}), salt: make([]byte, 32)}
	_, _ = rand.Read(p.salt) // never fails
	go p.reap()
	return p
}

// Close ends every connection.
func (p *Pool) Close() {
	p.once.Do(func() { close(p.stop) })
	p.mu.Lock()
	keys := make([]string, 0, len(p.groups))
	for k := range p.groups {
		keys = append(keys, k)
	}
	p.mu.Unlock()
	for _, k := range keys {
		p.CloseKey(k)
	}
}

// CloseKey ends every connection opened for key, including busy ones.
func (p *Pool) CloseKey(key string) {
	p.mu.Lock()
	g := p.groups[key]
	delete(p.groups, key)
	var live []*conn
	if g != nil {
		g.closed = true
		for c := range g.live {
			live = append(live, c)
		}
		// Busy connections give their slot back when their call ends.
		for _, c := range g.idle {
			p.forget(c)
		}
		g.idle = nil
	}
	p.mu.Unlock()
	for _, c := range live {
		_ = c.c.Close()
	}
}

// Open counts connections, for the health page.
func (p *Pool) Open() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, v := range p.byBox {
		n += v
	}
	return n
}

func (p *Pool) reap() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-p.stop:
			return
		case now := <-t.C:
			p.reapAt(now)
		}
	}
}

func (p *Pool) reapAt(now time.Time) {
	p.mu.Lock()
	var dead []*conn
	for key, g := range p.groups {
		keep := g.idle[:0]
		for _, c := range g.idle {
			if now.Sub(c.used) >= idleTimeout {
				dead = append(dead, c)
				p.forget(c)
			} else {
				keep = append(keep, c)
			}
		}
		g.idle = keep
		if g.open == 0 && now.Sub(g.rolesAt) > rolesTTL {
			delete(p.groups, key)
		}
	}
	p.mu.Unlock()
	for _, c := range dead {
		_ = c.c.Close()
	}
}

// forget updates the counters for a connection that is going away. The caller
// holds the lock and removes c from the idle list.
func (p *Pool) forget(c *conn) {
	if _, ok := c.g.live[c]; !ok {
		return
	}
	delete(c.g.live, c)
	p.freeSlot(c.g)
}

func (p *Pool) freeSlot(g *group) {
	g.open--
	if p.byBox[g.mailbox]--; p.byBox[g.mailbox] <= 0 {
		delete(p.byBox, g.mailbox)
	}
	close(p.wake)
	p.wake = make(chan struct{})
}

// acquire returns an idle connection or a slot to open a new one.
func (p *Pool) acquire(ctx context.Context, b *Box) (*conn, *group, error) {
	h := hmac.New(sha256.New, p.salt)
	h.Write([]byte(b.acct.Password))
	login := [sha256.Size]byte(h.Sum(nil))
	timer := time.NewTimer(waitForSlot)
	defer timer.Stop()
	for {
		p.mu.Lock()
		g := p.groups[b.key]
		if g == nil {
			g = &group{mailbox: strings.ToLower(b.acct.Address), live: map[*conn]struct{}{}, login: login}
			p.groups[b.key] = g
		}
		if g.login != login { // never reuse a login made with another password
			p.mu.Unlock()
			p.CloseKey(b.key)
			continue
		}
		if n := len(g.idle); n > 0 {
			c := g.idle[n-1]
			g.idle = g.idle[:n-1]
			p.mu.Unlock()
			return c, g, nil
		}
		if g.open < PerKey {
			if p.byBox[g.mailbox] < PerMailbox {
				g.open++
				p.byBox[g.mailbox]++
				p.mu.Unlock()
				return nil, g, nil
			}
			// Another agent of the same mailbox may hold an unused one.
			if victim := p.idleOf(g.mailbox); victim != nil {
				p.forget(victim)
				p.mu.Unlock()
				_ = victim.c.Close()
				continue
			}
		}
		wake := p.wake
		p.mu.Unlock()
		select {
		case <-wake:
		case <-timer.C:
			return nil, nil, mail.ErrBusy
		case <-ctx.Done():
			return nil, nil, mail.ErrBusy.With(ctx.Err())
		}
	}
}

func (p *Pool) idleOf(mailbox string) *conn {
	for _, g := range p.groups {
		if g.mailbox == mailbox && len(g.idle) > 0 {
			c := g.idle[0]
			g.idle = g.idle[1:]
			return c
		}
	}
	return nil
}

func (p *Pool) release(c *conn, healthy bool) {
	c.used, c.old = time.Now(), true
	p.mu.Lock()
	if healthy && !c.g.closed {
		c.g.idle = append(c.g.idle, c)
		close(p.wake)
		p.wake = make(chan struct{})
		p.mu.Unlock()
		return
	}
	p.forget(c)
	p.mu.Unlock()
	_ = c.c.Close()
}

// Box is an open mailbox backed by the pool.
type Box struct {
	pool *Pool
	key  string
	srv  *config.Server
	acct mail.Account
}

var _ mail.Mailbox = (*Box)(nil)

// Mailbox returns a mailbox whose connections belong to key. It connects on
// first use.
func (p *Pool) Mailbox(key string, srv *config.Server, acct mail.Account) *Box {
	return &Box{pool: p, key: key, srv: srv, acct: acct}
}

// Login checks a password with a single connection that is closed at once.
func Login(ctx context.Context, srv *config.Server, acct mail.Account) error {
	c, err := dial(ctx, srv, acct)
	if err != nil {
		return err
	}
	_ = c.Logout().Wait()
	return c.Close()
}

// Capabilities logs in and lists what the server offers.
func Capabilities(ctx context.Context, srv *config.Server, acct *mail.Account) ([]string, error) {
	var a mail.Account
	if acct != nil {
		a = *acct
	}
	c, err := dial(ctx, srv, a)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	var out []string
	for k := range c.Caps() {
		out = append(out, string(k))
	}
	return out, nil
}

func dial(ctx context.Context, srv *config.Server, acct mail.Account) (*imapclient.Client, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	opts := &imapclient.Options{
		TLSConfig:   srv.TLS(srv.IMAPHost),
		WordDecoder: &mime.WordDecoder{CharsetReader: charset.Reader},
		Dialer:      &net.Dialer{Timeout: 10 * time.Second},
	}
	addr := net.JoinHostPort(srv.IMAPHost, strconv.Itoa(srv.IMAPPort))
	type result struct {
		c   *imapclient.Client
		err error
	}
	ch := make(chan result, 1)
	go func() {
		var r result
		if srv.IMAPTLS == "starttls" {
			r.c, r.err = imapclient.DialStartTLS(addr, opts)
		} else {
			r.c, r.err = imapclient.DialTLS(addr, opts)
		}
		ch <- r
	}()
	var c *imapclient.Client
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, mail.ErrUnavailable.With(fmt.Errorf("imap connect: %w", r.err))
		}
		c = r.c
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, mail.ErrUnavailable.With(ctx.Err())
	}
	if acct.Address == "" {
		return c, nil
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	var err error
	if c.Caps().Has(goimap.AuthCap(sasl.Plain)) {
		err = c.Authenticate(sasl.NewPlainClient("", srv.Username(acct.Address), acct.Password))
	} else {
		err = c.Login(srv.Username(acct.Address), acct.Password).Wait()
	}
	if err != nil {
		_ = c.Close()
		return nil, loginError(err)
	}
	return c, nil
}

// loginError tells a wrong password from a server that is having trouble.
// Only the first may revoke a grant.
func loginError(err error) error {
	var ie *goimap.Error
	if errors.As(err, &ie) && ie.Type == goimap.StatusResponseTypeNo {
		switch ie.Code {
		case goimap.ResponseCodeUnavailable, goimap.ResponseCodeServerBug, goimap.ResponseCodeInUse, goimap.ResponseCodeLimit,
			goimap.ResponseCodeContactAdmin, goimap.ResponseCodePrivacyRequired:
			return mail.ErrUnavailable.With(err)
		}
		return mail.ErrAuth.With(err)
	}
	return mail.ErrUnavailable.With(err)
}

// do runs fn on a connection. When a reused connection turns out to be dead
// and repeat is set, it runs once more on a new one.
func (b *Box) do(ctx context.Context, repeat bool, fn func(*imapclient.Client) error) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	for attempt := 0; ; attempt++ {
		c, err := b.connect(ctx)
		if err != nil {
			return err
		}
		wasOld := c.old
		stop := context.AfterFunc(ctx, func() { _ = c.c.Close() })
		err = fn(c.c)
		stop()
		broken := isBroken(c.c, err)
		b.pool.release(c, !broken && ctx.Err() == nil)
		if broken && wasOld && repeat && attempt == 0 && ctx.Err() == nil {
			continue
		}
		return opError(err)
	}
}

func (b *Box) connect(ctx context.Context) (*conn, error) {
	for {
		c, g, err := b.pool.acquire(ctx, b)
		if err != nil {
			return nil, err
		}
		if c != nil {
			if time.Since(c.used) > checkAfter {
				stop := context.AfterFunc(ctx, func() { _ = c.c.Close() })
				err := c.c.Noop().Wait()
				stop()
				if err != nil {
					b.pool.release(c, false)
					continue
				}
			}
			return c, nil
		}
		cl, err := dial(ctx, b.srv, b.acct)
		b.pool.mu.Lock()
		if err != nil || g.closed {
			b.pool.freeSlot(g)
			b.pool.mu.Unlock()
			if err == nil {
				_ = cl.Close()
				err = mail.ErrUnavailable // closed on purpose; the password is fine
			}
			return nil, err
		}
		c = &conn{c: cl, g: g, used: time.Now()}
		g.live[c] = struct{}{}
		b.pool.mu.Unlock()
		return c, nil
	}
}

func isBroken(c *imapclient.Client, err error) bool {
	select {
	case <-c.Closed():
		return true
	default:
	}
	var me *mail.Error
	var ie *goimap.Error
	return err != nil && !errors.As(err, &me) && !errors.As(err, &ie)
}

var errRefused = &mail.Error{Code: "mail_server_refused", Message: "The mail server refused this request."}

func opError(err error) error {
	if err == nil {
		return nil
	}
	var me *mail.Error
	if errors.As(err, &me) {
		return err
	}
	var ie *goimap.Error
	if errors.As(err, &ie) {
		switch ie.Code {
		case goimap.ResponseCodeNonExistent, goimap.ResponseCodeTryCreate:
			return mail.ErrNoFolder.With(err)
		case goimap.ResponseCodeUnavailable, goimap.ResponseCodeServerBug, goimap.ResponseCodeInUse:
			return mail.ErrUnavailable.With(err)
		}
		return errRefused.With(err)
	}
	return mail.ErrUnavailable.With(err)
}
