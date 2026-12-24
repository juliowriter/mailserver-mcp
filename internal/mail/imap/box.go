package imap

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	goimap "github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-message/textproto"

	"bufio"

	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/mail/mime"
)

const (
	maxFolders    = 500
	maxBodyBytes  = 2 << 20 // raw bytes of text read for one message
	maxThread     = 100
	maxThreadRefs = 30
)

func open(c *imapclient.Client, folder string, write bool) (*goimap.SelectData, error) {
	if folder == "" || strings.ContainsAny(folder, "\r\n\x00") {
		return nil, mail.ErrNoFolder
	}
	d, err := c.Select(folder, &goimap.SelectOptions{ReadOnly: !write}).Wait()
	var ie *goimap.Error
	if errors.As(err, &ie) && ie.Type == goimap.StatusResponseTypeNo &&
		(ie.Code == "" || ie.Code == goimap.ResponseCodeNonExistent || ie.Code == goimap.ResponseCodeCannot) {
		return nil, mail.ErrNoFolder.With(err)
	}
	return d, err
}

func openRef(c *imapclient.Client, folder string, validity uint32, write bool) error {
	d, err := open(c, folder, write)
	if errors.Is(err, mail.ErrNoFolder) {
		return mail.ErrStale.With(err)
	}
	if err != nil {
		return err
	}
	if d.UIDValidity != validity {
		return mail.ErrStale
	}
	return nil
}

var attrRoles = map[goimap.MailboxAttr]mail.Role{
	goimap.MailboxAttrSent: mail.RoleSent, goimap.MailboxAttrDrafts: mail.RoleDrafts, goimap.MailboxAttrTrash: mail.RoleTrash,
	goimap.MailboxAttrJunk: mail.RoleJunk, goimap.MailboxAttrArchive: mail.RoleArchive, goimap.MailboxAttrAll: mail.RoleAll,
}

var commonNames = map[mail.Role][]string{
	mail.RoleSent:    {"sent", "sent items", "sent messages", "sent mail"},
	mail.RoleDrafts:  {"drafts", "draft"},
	mail.RoleTrash:   {"trash", "deleted items", "deleted messages", "deleted"},
	mail.RoleJunk:    {"junk", "spam", "junk e-mail", "junk email"},
	mail.RoleArchive: {"archive", "archives"},
}

type listed struct {
	name  string
	leaf  string
	attrs []goimap.MailboxAttr
	stat  *goimap.StatusData
}

func (b *Box) list(c *imapclient.Client, counts bool) ([]listed, error) {
	caps := c.Caps()
	opts := &goimap.ListOptions{}
	if caps.Has(goimap.CapSpecialUse) && caps.Has(goimap.CapListExtended) {
		opts.ReturnSpecialUse = true
	}
	st := &goimap.StatusOptions{NumMessages: true, NumUnseen: true}
	if counts && caps.Has(goimap.CapListStatus) {
		opts.ReturnStatus = st
	}
	data, err := c.List("", "*", opts).Collect()
	if err != nil {
		return nil, err
	}
	var out []listed
	for _, d := range data {
		if slices.Contains(d.Attrs, goimap.MailboxAttrNoSelect) || slices.Contains(d.Attrs, goimap.MailboxAttrNonExistent) || len(out) >= maxFolders {
			continue
		}
		l := listed{name: d.Mailbox, leaf: d.Mailbox, attrs: d.Attrs, stat: d.Status}
		if d.Delim != 0 {
			if i := strings.LastIndex(l.name, string(d.Delim)); i >= 0 {
				l.leaf = l.name[i+len(string(d.Delim)):]
			}
		}
		if counts && l.stat == nil {
			if l.stat, err = c.Status(d.Mailbox, st).Wait(); err != nil {
				var ie *goimap.Error
				if !errors.As(err, &ie) {
					return nil, err
				}
				l.stat = nil
			}
		}
		out = append(out, l)
	}
	return out, nil
}

// assignRoles picks one folder for each role: the configured name, then the
// folder the server marks (preferring a usual name), then a usual name.
func (b *Box) assignRoles(ls []listed) map[mail.Role]string {
	roles := map[mail.Role]string{}
	for role, name := range map[mail.Role]string{
		mail.RoleSent: b.srv.Folders.Sent, mail.RoleDrafts: b.srv.Folders.Drafts, mail.RoleTrash: b.srv.Folders.Trash,
	} {
		for _, l := range ls {
			if name != "" && l.name == name {
				roles[role] = name
			}
		}
	}
	rank := func(role mail.Role, l listed) int {
		i := slices.Index(commonNames[role], strings.ToLower(l.leaf))
		if i < 0 {
			return 100
		}
		return i
	}
	marked := map[mail.Role]string{}
	best := map[mail.Role]int{}
	for _, l := range ls {
		for _, a := range l.attrs {
			if role, ok := attrRoles[a]; ok {
				if r := rank(role, l); marked[role] == "" || r < best[role] {
					marked[role], best[role] = l.name, r
				}
			}
		}
	}
	named := map[mail.Role]string{}
	best = map[mail.Role]int{}
	for _, l := range ls {
		for role := range commonNames {
			if r := rank(role, l); r < 100 && (named[role] == "" || r < best[role]) {
				named[role], best[role] = l.name, r
			}
		}
	}
	for _, m := range []map[mail.Role]string{marked, named} {
		for role, name := range m {
			if roles[role] == "" {
				roles[role] = name
			}
		}
	}
	return roles
}

func (b *Box) roles(c *imapclient.Client) (map[mail.Role]string, error) {
	b.pool.mu.Lock()
	if g := b.pool.groups[b.key]; g != nil && g.roles != nil && time.Since(g.rolesAt) < rolesTTL {
		defer b.pool.mu.Unlock()
		return g.roles, nil
	}
	b.pool.mu.Unlock()
	ls, err := b.list(c, false)
	if err != nil {
		return nil, err
	}
	return b.storeRoles(ls), nil
}

func (b *Box) storeRoles(ls []listed) map[mail.Role]string {
	r := b.assignRoles(ls)
	b.pool.mu.Lock()
	defer b.pool.mu.Unlock()
	if g := b.pool.groups[b.key]; g != nil {
		g.roles, g.rolesAt = r, time.Now()
	}
	return r
}

func (b *Box) roleFolder(c *imapclient.Client, role mail.Role) (string, error) {
	r, err := b.roles(c)
	if err != nil {
		return "", err
	}
	if r[role] == "" {
		return "", mail.ErrNoRoleFolder
	}
	return r[role], nil
}

// Folders lists the mailbox's folders.
func (b *Box) Folders(ctx context.Context) (out []mail.Folder, err error) {
	err = b.do(ctx, true, func(c *imapclient.Client) error {
		ls, err := b.list(c, true)
		if err != nil {
			return err
		}
		byName := map[string]mail.Role{}
		for role, name := range b.storeRoles(ls) {
			byName[name] = role
		}
		out = out[:0]
		for _, l := range ls {
			f := mail.Folder{Name: l.name, Role: byName[l.name]}
			if strings.EqualFold(l.name, "INBOX") {
				f.Role = mail.RoleInbox
			}
			if l.stat != nil {
				if l.stat.NumMessages != nil {
					f.Messages = *l.stat.NumMessages
				}
				if l.stat.NumUnseen != nil {
					f.Unread = *l.stat.NumUnseen
				}
			}
			out = append(out, f)
		}
		return nil
	})
	return out, err
}

func criteria(q mail.Query) *goimap.SearchCriteria {
	s := &goimap.SearchCriteria{Since: q.Since, Before: q.Before}
	for _, h := range [][2]string{{"From", q.From}, {"To", q.To}, {"Subject", q.Subject}} {
		if h[1] != "" {
			s.Header = append(s.Header, goimap.SearchCriteriaHeaderField{Key: h[0], Value: h[1]})
		}
	}
	if q.Text != "" {
		s.Text = []string{q.Text}
	}
	if q.Unread != nil {
		if *q.Unread {
			s.NotFlag = append(s.NotFlag, goimap.FlagSeen)
		} else {
			s.Flag = append(s.Flag, goimap.FlagSeen)
		}
	}
	return s
}

// find returns matching UIDs, newest first.
func find(c *imapclient.Client, s *goimap.SearchCriteria) ([]goimap.UID, error) {
	caps := c.Caps()
	if caps.Has(goimap.CapSort) {
		nums, err := c.UIDSort(&imapclient.SortOptions{
			SearchCriteria: s,
			SortCriteria:   []imapclient.SortCriterion{{Key: imapclient.SortKeyArrival, Reverse: true}},
		}).Wait()
		if err != nil {
			return nil, err
		}
		uids := make([]goimap.UID, len(nums))
		for i, n := range nums {
			uids[i] = goimap.UID(n)
		}
		return uids, nil
	}
	var opts *goimap.SearchOptions
	if caps.Has(goimap.CapESearch) {
		opts = &goimap.SearchOptions{ReturnAll: true}
	}
	d, err := c.UIDSearch(s, opts).Wait()
	if err != nil {
		return nil, err
	}
	uids := d.AllUIDs()
	slices.Sort(uids)
	slices.Reverse(uids)
	return uids, nil
}

// Search returns one page of matching messages.
func (b *Box) Search(ctx context.Context, q mail.Query) (page *mail.Page, err error) {
	err = b.do(ctx, true, func(c *imapclient.Client) error {
		d, err := open(c, q.Folder, false)
		if err != nil {
			return err
		}
		if q.After.UID != 0 && (q.After.Folder != q.Folder || q.After.UIDValidity != d.UIDValidity) {
			return mail.ErrStale
		}
		page = &mail.Page{}
		if d.NumMessages == 0 {
			return nil
		}
		uids, err := find(c, criteria(q))
		if err != nil {
			return err
		}
		page.Total = len(uids)
		if q.After.UID != 0 {
			i := slices.Index(uids, goimap.UID(q.After.UID))
			if i < 0 {
				return mail.ErrStale
			}
			uids = uids[i+1:]
		}
		if len(uids) > q.Limit {
			uids, page.More = uids[:q.Limit], true
		}
		page.Messages, err = summaries(c, q.Folder, d.UIDValidity, uids)
		return err
	})
	return page, err
}

var summaryItems = goimap.FetchOptions{
	UID: true, Envelope: true, Flags: true, RFC822Size: true, InternalDate: true,
	BodyStructure: &goimap.FetchItemBodyStructure{Extended: true},
}

func summaries(c *imapclient.Client, folder string, validity uint32, uids []goimap.UID) ([]mail.Summary, error) {
	if len(uids) == 0 {
		return nil, nil
	}
	opts := summaryItems
	msgs, err := c.Fetch(goimap.UIDSetNum(uids...), &opts).Collect()
	if err != nil {
		return nil, err
	}
	order := map[goimap.UID]int{}
	for i, u := range uids {
		order[u] = i
	}
	out := make([]mail.Summary, 0, len(msgs))
	for _, m := range msgs {
		if _, ok := order[m.UID]; ok {
			out = append(out, summary(m, folder, validity))
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return order[goimap.UID(out[i].Ref.UID)] < order[goimap.UID(out[j].Ref.UID)]
	})
	return out, nil
}

func summary(m *imapclient.FetchMessageBuffer, folder string, validity uint32) mail.Summary {
	s := mail.Summary{
		Ref:     mail.Ref{Folder: folder, UIDValidity: validity, UID: uint32(m.UID)},
		Unread:  !slices.Contains(m.Flags, goimap.FlagSeen),
		Starred: slices.Contains(m.Flags, goimap.FlagFlagged),
		Size:    m.RFC822Size,
		Date:    m.InternalDate,
	}
	if e := m.Envelope; e != nil {
		s.MessageID = strings.Trim(e.MessageID, "<>")
		s.From, s.To, s.Cc = addresses(e.From), addresses(e.To), addresses(e.Cc)
		s.Subject = mime.CleanText(e.Subject)
		if !e.Date.IsZero() {
			s.Date = e.Date
		}
	}
	if m.BodyStructure != nil {
		files := attachments(m.BodyStructure)
		s.HasAttachments = len(files) > 0
	}
	return s
}

func addresses(in []goimap.Address) []mail.Address {
	var out []mail.Address
	for _, a := range in {
		if e := a.Addr(); e != "" {
			out = append(out, mail.Address{Name: mime.CleanText(a.Name), Email: mime.CleanText(e)})
		}
	}
	return out
}

type textPart struct {
	path              []int
	encoding, charset string
	html              bool
}

func partID(path []int) string {
	s := make([]string, len(path))
	for i, n := range path {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ".")
}

func isText(sp *goimap.BodyStructureSinglePart) bool {
	typ := sp.MediaType()
	d := sp.Disposition()
	return (typ == "text/plain" || typ == "text/html") && (d == nil || !strings.EqualFold(d.Value, "attachment")) && sp.Filename() == ""
}

// block is a piece of text that a mail app shows. fallback is what an app
// without HTML would show in its place.
type block struct {
	parts, fallback []textPart
}

// shown returns the texts a person sees. Of alternative versions, that is the
// HTML one: a sender could put something else into the plain one.
func shown(bs goimap.BodyStructure, path []int) (out []block) {
	switch b := bs.(type) {
	case *goimap.BodyStructureSinglePart:
		if len(path) == 0 {
			path = []int{1}
		}
		if isText(b) {
			return []block{{parts: []textPart{{path: path, encoding: b.Encoding, charset: b.Params["charset"], html: b.MediaType() == "text/html"}}}}
		}
	case *goimap.BodyStructureMultiPart:
		var versions [][]textPart
		best := -1
		for i, c := range b.Children {
			sub := shown(c, append(slices.Clone(path), i+1))
			if !strings.EqualFold(b.Subtype, "alternative") {
				out = append(out, sub...)
				continue
			}
			var all []textPart
			for _, x := range sub {
				all = append(all, x.parts...)
			}
			if len(all) == 0 {
				continue
			}
			versions = append(versions, all)
			if best < 0 || slices.ContainsFunc(all, func(t textPart) bool { return t.html }) {
				best = len(versions) - 1
			}
		}
		if best >= 0 {
			one := block{parts: versions[best]}
			for i, v := range versions {
				if i != best {
					one.fallback = append(one.fallback, v...)
				}
			}
			out = append(out, one)
		}
	}
	return out
}

// attachments lists the other parts of a message.
func attachments(bs goimap.BodyStructure) (files []mail.Attachment) {
	bs.Walk(func(path []int, part goimap.BodyStructure) bool {
		sp, ok := part.(*goimap.BodyStructureSinglePart)
		if !ok {
			return true
		}
		path = slices.Clone(path)
		typ := sp.MediaType()
		name := sp.Filename()
		if isText(sp) {
			return true
		}
		size := int64(sp.Size)
		if strings.EqualFold(sp.Encoding, "base64") {
			size = size * 57 / 78
		}
		if name == "" {
			name = "attachment"
			if typ == "message/rfc822" {
				name = "message.eml"
			}
		}
		files = append(files, mail.Attachment{PartID: partID(path), Filename: mime.SafeFilename(name), Type: mime.CleanText(typ), Size: size})
		return true
	})
	return files
}

func fetchOne(c *imapclient.Client, uid uint32, opts *goimap.FetchOptions) (*imapclient.FetchMessageBuffer, error) {
	msgs, err := c.Fetch(goimap.UIDSetNum(goimap.UID(uid)), opts).Collect()
	if err != nil {
		return nil, err
	}
	for _, m := range msgs {
		if uint32(m.UID) == uid {
			return m, nil
		}
	}
	return nil, mail.ErrNotFound
}

func fetchText(c *imapclient.Client, uid uint32, t textPart) (string, bool, error) {
	sec := &goimap.FetchItemBodySection{Part: t.path, Peek: true, Partial: &goimap.SectionPartial{Offset: 0, Size: maxBodyBytes}}
	m, err := fetchOne(c, uid, &goimap.FetchOptions{UID: true, BodySection: []*goimap.FetchItemBodySection{sec}})
	if err != nil {
		return "", false, err
	}
	raw := m.FindBodySection(sec)
	s := mime.DecodeCharset(mime.DecodeTransfer(raw, t.encoding), t.charset)
	if t.html {
		s = mime.HTMLToText(s)
	} else {
		s = mime.CleanText(s)
	}
	return s, len(raw) >= maxBodyBytes, nil
}

var threadHeaders = &goimap.FetchItemBodySection{
	Specifier: goimap.PartSpecifierHeader, HeaderFields: []string{"Message-ID", "In-Reply-To", "References", "Reply-To"}, Peek: true,
}

func msgIDs(h textproto.Header, key string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(h.Get(key), func(r rune) bool { return strings.ContainsRune(" \t\r\n<>,", r) }) {
		if len(f) < 900 {
			out = append(out, f)
		}
	}
	return out
}

// Message reads one message without marking it as read.
func (b *Box) Message(ctx context.Context, ref mail.Ref) (out *mail.Message, err error) {
	err = b.do(ctx, true, func(c *imapclient.Client) error {
		if err := openRef(c, ref.Folder, ref.UIDValidity, false); err != nil {
			return err
		}
		opts := summaryItems
		opts.BodySection = []*goimap.FetchItemBodySection{threadHeaders}
		m, err := fetchOne(c, ref.UID, &opts)
		if err != nil {
			return err
		}
		out = &mail.Message{Summary: summary(m, ref.Folder, ref.UIDValidity)}
		if m.Envelope != nil {
			out.ReplyTo = addresses(m.Envelope.ReplyTo)
		}
		h, _ := textproto.ReadHeader(bufio.NewReader(bytes.NewReader(append(m.FindBodySection(threadHeaders), "\r\n\r\n"...))))
		out.InReplyTo, out.References = msgIDs(h, "In-Reply-To"), msgIDs(h, "References")
		if m.BodyStructure == nil {
			return nil
		}
		out.Attachments = attachments(m.BodyStructure)
		left := 20 // parts to read
		read := func(ts []textPart) (texts []string, err error) {
			for _, t := range ts {
				if left--; left < 0 {
					out.BodyPartial = true
					break
				}
				s, cut, err := fetchText(c, ref.UID, t)
				if err != nil {
					return nil, err
				}
				out.BodyPartial = out.BodyPartial || cut
				if s != "" {
					texts = append(texts, s)
				}
			}
			return texts, nil
		}
		var texts []string
		for _, b := range shown(m.BodyStructure, nil) {
			got, err := read(b.parts)
			if err == nil && len(got) == 0 { // such as a picture only
				got, err = read(b.fallback)
			}
			if err != nil {
				return err
			}
			texts = append(texts, got...)
		}
		out.Body = strings.Join(texts, "\n\n")
		return nil
	})
	return out, err
}

// Thread returns the headers of a whole conversation, oldest first, from the
// message's own folder, the inbox and Sent.
func (b *Box) Thread(ctx context.Context, ref mail.Ref) (out []mail.Summary, err error) {
	err = b.do(ctx, true, func(c *imapclient.Client) error {
		out = nil
		if err := openRef(c, ref.Folder, ref.UIDValidity, false); err != nil {
			return err
		}
		m, err := fetchOne(c, ref.UID, &goimap.FetchOptions{UID: true, BodySection: []*goimap.FetchItemBodySection{threadHeaders}})
		if err != nil {
			return err
		}
		h, _ := textproto.ReadHeader(bufio.NewReader(bytes.NewReader(append(m.FindBodySection(threadHeaders), "\r\n\r\n"...))))
		var ids []string
		for _, k := range []string{"Message-ID", "References", "In-Reply-To"} {
			for _, id := range msgIDs(h, k) {
				if !slices.Contains(ids, id) && len(ids) < maxThreadRefs {
					ids = append(ids, id)
				}
			}
		}
		roles, err := b.roles(c)
		if err != nil {
			return err
		}
		folders := []string{ref.Folder}
		for _, f := range []string{"INBOX", roles[mail.RoleSent], roles[mail.RoleArchive]} {
			if f != "" && !slices.Contains(folders, f) {
				folders = append(folders, f)
			}
		}
		seen := map[string]bool{}
		for _, f := range folders {
			d, err := open(c, f, false)
			if errors.Is(err, mail.ErrNoFolder) {
				continue
			}
			if err != nil {
				return err
			}
			uids := []goimap.UID{}
			if len(ids) > 0 && d.NumMessages > 0 {
				if uids, err = find(c, threadCriteria(ids)); err != nil {
					return err
				}
			}
			if f == ref.Folder && !slices.Contains(uids, goimap.UID(ref.UID)) {
				uids = append(uids, goimap.UID(ref.UID))
			}
			if len(uids) > maxThread {
				uids = uids[:maxThread]
			}
			ss, err := summaries(c, f, d.UIDValidity, uids)
			if err != nil {
				return err
			}
			for _, s := range ss {
				if s.MessageID != "" && seen[s.MessageID] {
					continue
				}
				seen[s.MessageID] = true
				out = append(out, s)
			}
		}
		sort.SliceStable(out, func(i, j int) bool { return out[i].Date.Before(out[j].Date) })
		if len(out) > maxThread {
			out = out[len(out)-maxThread:]
		}
		return nil
	})
	return out, err
}

func threadCriteria(ids []string) *goimap.SearchCriteria {
	var all []goimap.SearchCriteria
	for _, id := range ids {
		for _, k := range []string{"Message-ID", "References"} {
			all = append(all, goimap.SearchCriteria{Header: []goimap.SearchCriteriaHeaderField{{Key: k, Value: id}}})
		}
	}
	for len(all) > 1 {
		var next []goimap.SearchCriteria
		for i := 0; i < len(all); i += 2 {
			if i+1 == len(all) {
				next = append(next, all[i])
			} else {
				next = append(next, goimap.SearchCriteria{Or: [][2]goimap.SearchCriteria{{all[i], all[i+1]}}})
			}
		}
		all = next
	}
	return &all[0]
}

// Part downloads one part, decoded.
func (b *Box) Part(ctx context.Context, ref mail.Ref, id string, maxBytes int64) (out *mail.Part, err error) {
	err = b.do(ctx, true, func(c *imapclient.Client) error {
		if err := openRef(c, ref.Folder, ref.UIDValidity, false); err != nil {
			return err
		}
		m, err := fetchOne(c, ref.UID, &goimap.FetchOptions{UID: true, BodyStructure: &goimap.FetchItemBodyStructure{Extended: true}})
		if err != nil {
			return err
		}
		if m.BodyStructure == nil {
			return mail.ErrNoPart
		}
		var path []int
		var sp *goimap.BodyStructureSinglePart
		m.BodyStructure.Walk(func(p []int, part goimap.BodyStructure) bool {
			if s, ok := part.(*goimap.BodyStructureSinglePart); ok && partID(p) == id {
				path, sp = slices.Clone(p), s
			}
			return true
		})
		if sp == nil {
			return mail.ErrNoPart
		}
		if int64(sp.Size) > maxBytes*3/2 {
			return mail.ErrTooLarge
		}
		sec := &goimap.FetchItemBodySection{Part: path, Peek: true}
		if m, err = fetchOne(c, ref.UID, &goimap.FetchOptions{UID: true, BodySection: []*goimap.FetchItemBodySection{sec}}); err != nil {
			return err
		}
		data := mime.DecodeTransfer(m.FindBodySection(sec), sp.Encoding)
		typ := sp.MediaType()
		if strings.HasPrefix(typ, "text/") {
			data = []byte(mime.DecodeCharset(data, sp.Params["charset"]))
		}
		if int64(len(data)) > maxBytes {
			return mail.ErrTooLarge
		}
		name := sp.Filename()
		if name == "" {
			name = "attachment"
		}
		out = &mail.Part{Attachment: mail.Attachment{PartID: id, Filename: mime.SafeFilename(name), Type: mime.CleanText(typ), Size: int64(len(data))}, Data: data}
		return nil
	})
	return out, err
}

// Raw returns the whole message as stored.
func (b *Box) Raw(ctx context.Context, ref mail.Ref, maxBytes int64) (raw []byte, err error) {
	err = b.do(ctx, true, func(c *imapclient.Client) error {
		if err := openRef(c, ref.Folder, ref.UIDValidity, false); err != nil {
			return err
		}
		m, err := fetchOne(c, ref.UID, &goimap.FetchOptions{UID: true, RFC822Size: true})
		if err != nil {
			return err
		}
		if m.RFC822Size > maxBytes {
			return mail.ErrTooLarge
		}
		sec := &goimap.FetchItemBodySection{Peek: true}
		if m, err = fetchOne(c, ref.UID, &goimap.FetchOptions{UID: true, BodySection: []*goimap.FetchItemBodySection{sec}}); err != nil {
			return err
		}
		raw = m.FindBodySection(sec)
		return nil
	})
	return raw, err
}

// SaveDraft stores a message in Drafts and returns where it is.
func (b *Box) SaveDraft(ctx context.Context, raw []byte) (ref mail.Ref, err error) {
	err = b.do(ctx, false, func(c *imapclient.Client) error {
		folder, err := b.roleFolder(c, mail.RoleDrafts)
		if err != nil {
			return err
		}
		d, err := store(c, folder, raw, goimap.FlagDraft, goimap.FlagSeen)
		if err != nil {
			return err
		}
		if d != nil && d.UID != 0 {
			ref = mail.Ref{Folder: folder, UIDValidity: d.UIDValidity, UID: uint32(d.UID)}
			return nil
		}
		p, err := mime.Parse(raw)
		if err != nil {
			return err
		}
		ref, err = findID(c, folder, p.MessageID)
		return err
	})
	return ref, err
}

// SaveSent stores a copy of a sent message.
func (b *Box) SaveSent(ctx context.Context, raw []byte) error {
	return b.do(ctx, false, func(c *imapclient.Client) error {
		folder, err := b.roleFolder(c, mail.RoleSent)
		if err != nil {
			return err
		}
		_, err = store(c, folder, raw, goimap.FlagSeen)
		return err
	})
}

func store(c *imapclient.Client, folder string, raw []byte, flags ...goimap.Flag) (*goimap.AppendData, error) {
	cmd := c.Append(folder, int64(len(raw)), &goimap.AppendOptions{Flags: flags, Time: time.Now()})
	if _, err := cmd.Write(raw); err != nil {
		_ = cmd.Close()
		return nil, err
	}
	if err := cmd.Close(); err != nil {
		return nil, err
	}
	return cmd.Wait()
}

func findID(c *imapclient.Client, folder, messageID string) (mail.Ref, error) {
	if messageID == "" {
		return mail.Ref{}, mail.ErrNotFound
	}
	d, err := open(c, folder, false)
	if err != nil {
		return mail.Ref{}, err
	}
	if d.NumMessages == 0 {
		return mail.Ref{}, mail.ErrNotFound
	}
	uids, err := find(c, &goimap.SearchCriteria{Header: []goimap.SearchCriteriaHeaderField{{Key: "Message-ID", Value: messageID}}})
	if err != nil {
		return mail.Ref{}, err
	}
	if len(uids) == 0 {
		return mail.Ref{}, mail.ErrNotFound
	}
	return mail.Ref{Folder: folder, UIDValidity: d.UIDValidity, UID: uint32(slices.Max(uids))}, nil
}

// FindDraft finds a draft by Message-ID.
func (b *Box) FindDraft(ctx context.Context, messageID string) (ref mail.Ref, err error) {
	err = b.do(ctx, true, func(c *imapclient.Client) error {
		folder, err := b.roleFolder(c, mail.RoleDrafts)
		if err != nil {
			return err
		}
		ref, err = findID(c, folder, messageID)
		return err
	})
	return ref, err
}

type batch struct {
	folder   string
	validity uint32
	uids     goimap.UIDSet
}

func batches(refs []mail.Ref) []*batch {
	var out []*batch
next:
	for _, r := range refs {
		for _, b := range out {
			if b.folder == r.Folder && b.validity == r.UIDValidity {
				b.uids.AddNum(goimap.UID(r.UID))
				continue next
			}
		}
		out = append(out, &batch{r.Folder, r.UIDValidity, goimap.UIDSetNum(goimap.UID(r.UID))})
	}
	return out
}

// existing narrows a set to the messages that are still there.
func existing(c *imapclient.Client, uids goimap.UIDSet) ([]goimap.UID, error) {
	d, err := c.UIDSearch(&goimap.SearchCriteria{UID: []goimap.UIDSet{uids}}, nil).Wait()
	if err != nil {
		return nil, err
	}
	return d.AllUIDs(), nil
}

// SetFlags changes the read and starred marks and returns how many messages
// it found.
func (b *Box) SetFlags(ctx context.Context, refs []mail.Ref, read, starred *bool) (n int, err error) {
	err = b.do(ctx, true, func(c *imapclient.Client) error {
		n = 0
		for _, bt := range batches(refs) {
			if err := openRef(c, bt.folder, bt.validity, true); err != nil {
				return err
			}
			uids, err := existing(c, bt.uids)
			if err != nil {
				return err
			}
			if len(uids) == 0 {
				continue
			}
			for _, f := range []struct {
				flag goimap.Flag
				on   *bool
			}{{goimap.FlagSeen, read}, {goimap.FlagFlagged, starred}} {
				if f.on == nil {
					continue
				}
				op := goimap.StoreFlagsDel
				if *f.on {
					op = goimap.StoreFlagsAdd
				}
				if err := c.Store(goimap.UIDSetNum(uids...), &goimap.StoreFlags{Op: op, Silent: true, Flags: []goimap.Flag{f.flag}}, nil).Close(); err != nil {
					return err
				}
			}
			n += len(uids)
		}
		if n == 0 {
			return mail.ErrNotFound
		}
		return nil
	})
	return n, err
}

// Move moves messages to a folder.
func (b *Box) Move(ctx context.Context, refs []mail.Ref, folder string) (n int, err error) {
	err = b.do(ctx, false, func(c *imapclient.Client) error {
		var err error
		n, err = move(c, refs, folder)
		return err
	})
	return n, err
}

// Trash moves messages to the Trash folder. Nothing is ever expunged from it.
func (b *Box) Trash(ctx context.Context, refs []mail.Ref) (n int, err error) {
	err = b.do(ctx, false, func(c *imapclient.Client) error {
		folder, err := b.roleFolder(c, mail.RoleTrash)
		if err != nil {
			return err
		}
		n, err = move(c, refs, folder)
		return err
	})
	return n, err
}

func move(c *imapclient.Client, refs []mail.Ref, folder string) (int, error) {
	// The library's own fallback runs a plain EXPUNGE, which could remove
	// messages somebody else flagged. Never let it get that far.
	caps := c.Caps()
	if !caps.Has(goimap.CapMove) && !caps.Has(goimap.CapUIDPlus) {
		return 0, mail.ErrNotSupported
	}
	if _, err := open(c, folder, false); err != nil {
		return 0, err
	}
	n := 0
	for _, bt := range batches(refs) {
		if bt.folder == folder {
			continue
		}
		if err := openRef(c, bt.folder, bt.validity, true); err != nil {
			return n, err
		}
		uids, err := existing(c, bt.uids)
		if err != nil {
			return n, err
		}
		if len(uids) == 0 {
			continue
		}
		set := goimap.UIDSetNum(uids...)
		if caps.Has(goimap.CapMove) {
			if _, err := c.Move(set, folder).Wait(); err != nil {
				return n, err
			}
		} else {
			if _, err := c.Copy(set, folder).Wait(); err != nil {
				return n, err
			}
			if err := c.Store(set, &goimap.StoreFlags{Op: goimap.StoreFlagsAdd, Silent: true, Flags: []goimap.Flag{goimap.FlagDeleted}}, nil).Close(); err != nil {
				return n, err
			}
			if err := c.UIDExpunge(set).Close(); err != nil {
				return n, err
			}
		}
		n += len(uids)
	}
	if n == 0 {
		return 0, mail.ErrNotFound
	}
	return n, nil
}
