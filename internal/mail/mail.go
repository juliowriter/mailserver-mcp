// Package mail defines what the gateway can do with a mailbox. The IMAP and
// SMTP packages implement these interfaces, so nothing else depends on them.
package mail

import (
	"context"
	"errors"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/config"
)

// Account is a signed-in mailbox. The password belongs to Server and must
// never be sent to another one, so the two travel together.
type Account struct {
	Address  string
	Password string
	Server   *config.Server
}

// Ref locates one message.
type Ref struct {
	Folder      string
	UIDValidity uint32
	UID         uint32
}

// Role is the special purpose of a folder.
type Role string

// Folder roles.
const (
	RoleInbox   Role = "inbox"
	RoleSent    Role = "sent"
	RoleDrafts  Role = "drafts"
	RoleTrash   Role = "trash"
	RoleJunk    Role = "junk"
	RoleArchive Role = "archive"
	RoleAll     Role = "all"
)

// Folder is one folder of a mailbox.
type Folder struct {
	Name     string
	Role     Role
	Messages uint32
	Unread   uint32
}

// Address is a display name and an email address.
type Address struct {
	Name  string
	Email string
}

// Summary is what a message list shows.
type Summary struct {
	Ref            Ref
	MessageID      string
	From, To, Cc   []Address
	Subject        string
	Date           time.Time
	Unread         bool
	Starred        bool
	HasAttachments bool
	Size           int64
}

// Attachment describes a message part without its content.
type Attachment struct {
	PartID   string
	Filename string
	Type     string
	Size     int64
}

// Message is a summary with its text and attachment list.
type Message struct {
	Summary
	ReplyTo     []Address
	InReplyTo   []string
	References  []string
	Body        string
	BodyLength  int // characters in the whole body
	BodyPartial bool
	Attachments []Attachment
}

// Part is the decoded content of one message part.
type Part struct {
	Attachment
	Data []byte
}

// Query selects messages in one folder.
type Query struct {
	Folder        string
	From, To      string
	Subject, Text string
	Since, Before time.Time
	Unread        *bool
	Limit         int
	After         Ref // continue after this message; zero for the first page
}

// Page is one page of search results, newest first.
type Page struct {
	Messages []Summary
	Total    int
	More     bool
}

// Mailbox is an open mailbox. Implementations are safe for concurrent use.
type Mailbox interface {
	Folders(ctx context.Context) ([]Folder, error)
	Search(ctx context.Context, q Query) (*Page, error)
	Message(ctx context.Context, ref Ref) (*Message, error)
	Thread(ctx context.Context, ref Ref) ([]Summary, error)
	Part(ctx context.Context, ref Ref, partID string, maxBytes int64) (*Part, error)
	// Raw returns a whole message as stored.
	Raw(ctx context.Context, ref Ref, maxBytes int64) ([]byte, error)
	SaveDraft(ctx context.Context, raw []byte) (Ref, error)
	SaveSent(ctx context.Context, raw []byte) error
	// FindDraft finds a draft by its Message-ID header.
	FindDraft(ctx context.Context, messageID string) (Ref, error)
	SetFlags(ctx context.Context, refs []Ref, read, starred *bool) (int, error)
	Move(ctx context.Context, refs []Ref, folder string) (int, error)
	Trash(ctx context.Context, refs []Ref) (int, error)
}

// Sender submits mail for one account.
type Sender interface {
	// MaxSize is the largest message the server accepts, or 0 if unknown.
	MaxSize(ctx context.Context) (int64, error)
	Send(ctx context.Context, from string, to []string, raw []byte) error
}

// Error is a failure that is safe to show to an agent: it never holds server
// banners or hostnames.
type Error struct {
	Code    string
	Message string
	cause   error
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }
func (e *Error) Unwrap() error { return e.cause }

// Is matches errors with the same code.
func (e *Error) Is(t error) bool {
	var o *Error
	return errors.As(t, &o) && o.Code == e.Code
}

// With returns a copy that keeps the cause for the server log.
func (e *Error) With(cause error) *Error {
	c := *e
	c.cause = cause
	return &c
}

// Errors returned by mailboxes and senders.
var (
	ErrAuth           = &Error{Code: "login_rejected", Message: "The mail server rejected this login. The user must connect again."}
	ErrUnavailable    = &Error{Code: "mail_server_unavailable", Message: "The mail server is not answering. Try again in a minute."}
	ErrBusy           = &Error{Code: "too_many_connections", Message: "This mailbox has too many requests in progress. Wait a few seconds and try again."}
	ErrStale          = &Error{Code: "message_id_stale", Message: "This message ID is no longer valid. Search again to get a new one."}
	ErrNotFound       = &Error{Code: "message_not_found", Message: "The message is not there any more. It may have been moved or deleted. Search again."}
	ErrNoFolder       = &Error{Code: "folder_not_found", Message: "There is no folder with that name. Use list_folders to see the names."}
	ErrNoRoleFolder   = &Error{Code: "folder_missing", Message: "This mailbox has no folder for that purpose. Ask the user to create Drafts, Sent and Trash folders."}
	ErrNoPart         = &Error{Code: "part_not_found", Message: "This message has no such part. Use the part_id values from get_message."}
	ErrTooLarge       = &Error{Code: "too_large", Message: "That is larger than the allowed size."}
	ErrNotSupported   = &Error{Code: "not_supported", Message: "This mail server can't do that safely."}
	ErrRejected       = &Error{Code: "message_rejected", Message: "The mail server refused the message. It was not sent."}
	ErrBadRecipient   = &Error{Code: "recipient_rejected", Message: "The mail server refused a recipient. The message was not sent to anyone."}
	ErrSendUncertain  = &Error{Code: "send_uncertain", Message: "The connection dropped while sending, so the message may or may not have gone out. Don't send it again; ask the user to check."}
	ErrInvalidID      = &Error{Code: "invalid_message_id", Message: "That is not a message ID from this mailbox. Use IDs exactly as search_messages returns them."}
	ErrInvalidRequest = &Error{Code: "invalid_request", Message: "The request is not valid."}
)

// Invalid returns an invalid_request error with a specific message.
func Invalid(msg string) *Error { return &Error{Code: "invalid_request", Message: msg} }
