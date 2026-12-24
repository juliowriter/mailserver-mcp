package providers

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPresetsAreComplete(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range All() {
		if p.ID == "" || p.Name == "" || seen[p.ID] {
			t.Errorf("%q: no ID or name, or used twice", p.ID)
		}
		seen[p.ID] = true
		s := p.Server("example.com")
		if err := s.Validate(); err != nil {
			t.Errorf("%s: %v", p.ID, err)
		}
		// Validate fills in what is missing, so compare with the source.
		if s.IMAPPort != p.IMAPPort || s.SMTPPort != p.SMTPPort || s.IMAPTLS != p.IMAPTLS || s.SMTPTLS != p.SMTPTLS || s.UsernameFormat != p.UsernameFormat {
			t.Errorf("%s: a port, TLS mode or username format is missing", p.ID)
		}
		if p.AppPassword != "none" && p.AppPassword != "optional" && p.AppPassword != "required" {
			t.Errorf("%s: app_password %q", p.ID, p.AppPassword)
		}
		if u, err := url.Parse(p.DocsURL); err != nil || u.Scheme != "https" || u.Host == "" {
			t.Errorf("%s: docs_url %q", p.ID, p.DocsURL)
		}
		if _, err := time.Parse(time.DateOnly, p.VerifiedOn); err != nil {
			t.Errorf("%s: verified_on %q", p.ID, p.VerifiedOn)
		}
		for _, m := range p.MXSuffixes {
			if m != strings.ToLower(strings.Trim(m, ".")) || !strings.Contains(m, ".") {
				t.Errorf("%s: MX suffix %q", p.ID, m)
			}
		}
	}
	if !Public("Yahoo.com") || Public("example.com") {
		t.Error("public domains")
	}
}

type fake struct {
	mx  []string
	srv map[string]*net.SRV
}

func (f fake) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	if f.mx == nil && f.srv == nil {
		<-ctx.Done() // a name server that never answers
		return nil, ctx.Err()
	}
	var out []*net.MX
	for _, h := range f.mx {
		out = append(out, &net.MX{Host: h})
	}
	return out, nil
}

func (f fake) LookupSRV(ctx context.Context, service, _, _ string) (string, []*net.SRV, error) {
	if s := f.srv[service]; s != nil {
		return "", []*net.SRV{s}, nil
	}
	return "", nil, errors.New("no such host")
}

func TestDetect(t *testing.T) {
	ctx := context.Background()
	if f := Detect(ctx, fake{mx: []string{"MX1.PrivateEmail.com."}}, "example.com"); len(f.Presets) != 1 || f.Presets[0].ID != "namecheap-privateemail" {
		t.Errorf("Namecheap: %+v", f)
	}
	for host, want := range map[string]string{"in1-smtp.messagingengine.com.": "fastmail", "mx2.zoho.com.": "zoho-us", "mx.zoho.eu.": "", "mxext1.mailbox.org.": "mailbox-org", "mx3.mail.ovh.net.": "ovhcloud-eu", "mx00.ionos.co.uk.": "ionos-uk", "aspmx1.migadu.com.": "migadu", "mx1.hostinger.com.": "hostinger"} {
		f := Detect(ctx, fake{mx: []string{host}}, "example.com")
		if (want == "" && f.Presets != nil) || (want != "" && (len(f.Presets) != 1 || f.Presets[0].ID != want)) {
			t.Errorf("%s: %+v", host, f.Presets)
		}
	}
	for host, want := range map[string]string{"aspmx.l.google.com.": "Google", "example-com.mail.protection.outlook.com.": "Microsoft", "mx.evilprivateemail.com.": "", "privateemail.com.evil.example.": ""} {
		if f := Detect(ctx, fake{mx: []string{host}}, "example.com"); f.Unsupported != want || f.Presets != nil {
			t.Errorf("%s: %+v", host, f)
		}
	}
	f := Detect(ctx, fake{mx: []string{"mx.example.net."}, srv: map[string]*net.SRV{"imaps": {Target: "imap.example.net.", Port: 993}, "submissions": {Target: "."}}}, "example.com")
	if f.Server == nil || f.Server.IMAPHost != "imap.example.net" || f.Server.IMAPPort != 993 || f.Server.SMTPHost != "" {
		t.Errorf("SRV: %+v", f.Server)
	}
	short, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	if f := Detect(short, fake{}, "example.com"); f.Server != nil || f.Presets != nil || f.Unsupported != "" {
		t.Errorf("slow DNS: %+v", f)
	}
}
