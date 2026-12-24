// Package approval sends messages that passed the policy, or holds them until
// the mailbox owner has reviewed them.
package approval

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/mail/mime"
	"github.com/juliowriter/mailserver-mcp/internal/policy"
	"github.com/juliowriter/mailserver-mcp/internal/store"
	"github.com/juliowriter/mailserver-mcp/internal/vault"
)

// Wait is how long a send waits for approval. After that the draft stays, but
// can't be approved.
const Wait = 7 * 24 * time.Hour

const maxDraft = 40 << 20

// Errors shown to agents or to the user in the portal.
var (
	ErrChanged  = &mail.Error{Code: "draft_changed", Message: "The draft changed after you opened it. Review it again."}
	ErrGone     = &mail.Error{Code: "draft_missing", Message: "The draft is not in your Drafts folder any more. It was sent, moved or deleted."}
	ErrNotReady = &mail.Error{Code: "not_waiting", Message: "This message is not waiting for approval any more."}
	ErrKeyUsed  = &mail.Error{Code: "idempotency_key_reused", Message: "This idempotency_key was already used for a different message. Use a new key for each message."}
	ErrRevoked  = &mail.Error{Code: "access_ended", Message: "This agent's access has ended."}
)

// Service sends and holds messages.
type Service struct {
	Store    *store.Store
	Rules    policy.Rules
	Recorder policy.Recorder
	Log      *slog.Logger
	// Sender returns the way to send for a mailbox owner's own login.
	Sender func(a mail.Account) (mail.Sender, error)
}

func ledger(err error) error {
	switch {
	case errors.Is(err, store.ErrLimit):
		return policy.ErrSendLimit
	case errors.Is(err, store.ErrKeyUsed):
		return ErrKeyUsed
	case errors.Is(err, store.ErrNotReady), errors.Is(err, store.ErrNotFound):
		return ErrNotReady
	}
	return err
}

// Submit sends a message or holds it, as the policy says. acct is the login
// behind the agent's token.
func (s *Service) Submit(ctx context.Context, eff policy.Effective, c policy.Caller, a *policy.Access, acct mail.Account, m policy.Message, rec *policy.Record) (policy.Outcome, error) {
	// Once started, a lost client connection must not leave the result open.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
	defer cancel()
	id := vault.NewToken("s_")[:24]
	n := store.Send{ID: id, Grant: c.Grant, Mailbox: c.Mailbox, ClientName: c.ClientName, Key: m.Key, Fingerprint: m.Fingerprint, MessageID: m.MessageID}
	earlier, err := s.Store.StartSend(ctx, n, eff.SendsPerHour)
	if err != nil {
		if errors.Is(err, store.ErrNotReady) {
			return policy.Outcome{}, ErrRevoked
		}
		return policy.Outcome{}, ledger(err)
	}
	if earlier != nil {
		rec.Result = "repeated"
		if earlier.State == store.SendStarted || earlier.State == store.SendUncertain {
			return policy.Outcome{}, mail.ErrSendUncertain
		}
		return policy.Outcome{State: earlier.State, ID: earlier.ID}, nil
	}
	if eff.Mode != policy.Direct {
		out, err := s.hold(ctx, a, m, n)
		if err != nil {
			s.end(ctx, id, store.SendFailed)
			return out, err
		}
		rec.Result, rec.Folder = "waiting", n.Folder
		return out, nil
	}
	ready, err := mime.Ready(m.Raw, c.Mailbox, time.Now())
	if err == nil {
		err = policy.CheckRecipients(eff, ready.Recipients) // as they go to the server
	}
	if err != nil {
		s.end(ctx, id, store.SendFailed)
		return policy.Outcome{}, err
	}
	warning, err := s.deliver(ctx, a.Box, acct, id, store.SendFailed, ready)
	return policy.Outcome{State: store.SendSent, ID: id, Warning: warning}, err
}

func (s *Service) end(ctx context.Context, id, state string) {
	if err := s.Store.EndSend(ctx, id, state); err != nil {
		s.Log.ErrorContext(ctx, "record end of send", "send", id, "state", state, "error", err)
	}
}

func (s *Service) hold(ctx context.Context, a *policy.Access, m policy.Message, n store.Send) (policy.Outcome, error) {
	ref, err := a.Box.SaveDraft(ctx, m.Raw)
	if err != nil {
		return policy.Outcome{}, err
	}
	// Read it back: servers may store it slightly differently.
	raw, err := a.Box.Raw(ctx, ref, maxDraft)
	if err != nil {
		return policy.Outcome{}, err
	}
	n.Folder, n.UIDValidity, n.UID, n.DraftHash, n.ExpiresAt = ref.Folder, ref.UIDValidity, ref.UID, Hash(raw), s.Store.Now().Add(Wait)
	return policy.Outcome{State: store.SendWaiting, ID: n.ID}, s.Store.HoldSend(ctx, n)
}

// deliver submits one message, once. failed is the state after a certain
// failure.
func (s *Service) deliver(ctx context.Context, box mail.Mailbox, acct mail.Account, id, failed string, m *mime.Outgoing) (warning string, err error) {
	snd, err := s.Sender(acct)
	if err == nil {
		err = snd.Send(ctx, acct.Address, m.Recipients, m.Wire)
	}
	if err != nil {
		if errors.Is(err, mail.ErrSendUncertain) {
			failed = store.SendUncertain
		}
		s.end(ctx, id, failed)
		return "", err
	}
	s.end(ctx, id, store.SendSent)
	if s.savesSent(snd) {
		if err := box.SaveSent(ctx, m.Copy); err != nil {
			s.Log.WarnContext(ctx, "copy to Sent failed", "send", id, "error", err)
			return "The message was sent, but no copy could be saved in Sent.", nil
		}
	}
	return "", nil
}

func (s *Service) savesSent(snd mail.Sender) bool {
	k, ok := snd.(interface{ SavesSent() bool })
	return !ok || k.SavesSent()
}

// Hash identifies the exact content of a draft.
func Hash(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// Review is a waiting message as the user sees it.
type Review struct {
	Send    store.Send
	Draft   *mime.Parsed
	Hash    string // of what is shown; needed to approve
	Changed bool   // edited since the agent asked
	Hidden  bool   // holds characters a person can't see
}

func (s *Service) load(ctx context.Context, box mail.Mailbox, w *store.Send) (raw []byte, ref mail.Ref, err error) {
	ref = mail.Ref{Folder: w.Folder, UIDValidity: w.UIDValidity, UID: w.UID}
	raw, err = box.Raw(ctx, ref, maxDraft)
	if errors.Is(err, mail.ErrNotFound) || errors.Is(err, mail.ErrStale) || errors.Is(err, mail.ErrNoFolder) {
		// Editing in webmail stores a new copy with the same Message-ID.
		if ref, err = box.FindDraft(ctx, w.MessageID); err == nil {
			raw, err = box.Raw(ctx, ref, maxDraft)
		}
		if errors.Is(err, mail.ErrNotFound) {
			return nil, ref, ErrGone
		}
	}
	return raw, ref, err
}

// Open reads a waiting message for review, with the user's own mailbox.
func (s *Service) Open(ctx context.Context, box mail.Mailbox, mailbox, id string) (*Review, error) {
	w, err := s.Store.GetSend(ctx, mailbox, id)
	if err != nil {
		return nil, ledger(err)
	}
	if w.State != store.SendWaiting || !s.Store.Now().Before(w.ExpiresAt) {
		return nil, ErrNotReady
	}
	raw, _, err := s.load(ctx, box, w)
	if err != nil {
		return &Review{Send: *w}, err
	}
	p, err := mime.Parse(raw)
	if err != nil {
		return &Review{Send: *w}, mime.ErrDraft.With(err)
	}
	h := Hash(raw)
	return &Review{Send: *w, Draft: p, Hash: h, Changed: h != w.DraftHash, Hidden: p.Clean()}, nil
}

// Approve sends a message the user has reviewed. seen is the hash from
// Review. Every rule is checked again, because it may have changed.
func (s *Service) Approve(ctx context.Context, box mail.Mailbox, acct mail.Account, id, seen string) (warning string, err error) {
	w, err := s.Store.GetSend(ctx, acct.Address, id)
	if err != nil {
		return "", ledger(err)
	}
	rec := policy.Record{Time: time.Now(), Tool: "send_message", Count: 1, Folder: w.Folder, Caller: policy.Caller{Grant: w.Grant, Mailbox: w.Mailbox, ClientName: w.ClientName}}
	defer func() {
		rec.Result, rec.Duration = "ok", time.Since(rec.Time)
		if err != nil {
			rec.Result = policy.ErrInternal.Code
			var me *mail.Error
			if errors.As(err, &me) {
				rec.Result = me.Code
			}
		}
		if s.Recorder != nil {
			s.Recorder.Record(context.WithoutCancel(ctx), rec)
		}
	}()
	if w.State != store.SendWaiting || !s.Store.Now().Before(w.ExpiresAt) {
		return "", ErrNotReady
	}
	gs, err := s.Store.Grants(ctx, store.GrantFilter{ID: w.Grant, Active: true})
	if err != nil {
		return "", err
	}
	if len(gs) != 1 {
		return "", ErrRevoked
	}
	g := gs[0]
	rec.Caller = policy.Caller{Grant: g.ID, Mailbox: g.Mailbox, ClientID: g.ClientID, ClientName: g.ClientName, Scopes: g.Scopes}
	eff, err := (&policy.Gate{Rules: s.Rules}).MaySend(ctx, rec.Caller)
	if err != nil {
		return "", err
	}
	raw, ref, err := s.load(ctx, box, w)
	if err != nil {
		return "", err
	}
	if seen == "" || Hash(raw) != seen {
		return "", ErrChanged
	}
	ready, err := mime.Ready(raw, acct.Address, time.Now())
	if err != nil {
		return "", err
	}
	rec.Recipients = ready.Recipients
	if err := policy.CheckRecipients(eff, ready.Recipients); err != nil {
		return "", err
	}
	if err := s.Store.ApproveSend(ctx, id, eff.SendsPerHour); err != nil {
		return "", ledger(err)
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
	defer cancel()
	warning, err = s.deliver(ctx, box, acct, id, store.SendWaiting, ready)
	if err != nil {
		return "", err
	}
	if _, err := box.Trash(ctx, []mail.Ref{ref}); err != nil {
		s.Log.WarnContext(ctx, "sent draft not moved to Trash", "send", id, "error", err)
		if warning == "" {
			warning = "The message was sent. The draft is still in Drafts because it could not be moved to Trash."
		}
	}
	return warning, nil
}

// Reject refuses a waiting send. The draft stays in Drafts.
func (s *Service) Reject(ctx context.Context, mailbox, id string) error {
	if _, err := s.Store.GetSend(ctx, mailbox, id); err != nil {
		return ledger(err)
	}
	return ledger(s.Store.EndSend(ctx, id, store.SendRejected))
}
