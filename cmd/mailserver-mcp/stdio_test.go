package main

import "testing"

func TestProviderVariable(t *testing.T) {
	t.Setenv("MAILSERVER_MCP_EMAIL", "a@example.com")
	t.Setenv("MAILSERVER_MCP_PROVIDER", "namecheap-privateemail")
	s, _, err := envAccount()
	if err != nil || s.IMAPHost != "mail.privateemail.com" || s.IMAPPort != 993 || s.SMTPHost != "mail.privateemail.com" || s.SMTPPort != 465 {
		t.Fatalf("%+v %v", s, err)
	}
	t.Setenv("MAILSERVER_MCP_SMTP_PORT", "587")
	t.Setenv("MAILSERVER_MCP_IMAP_HOST", "imap.example.com")
	if s, _, err = envAccount(); err != nil || s.SMTPTLS != "starttls" || s.IMAPHost != "imap.example.com" || s.SMTPHost != "mail.privateemail.com" {
		t.Fatalf("explicit settings don't win: %+v %v", s, err)
	}
	t.Setenv("MAILSERVER_MCP_PROVIDER", "nobody")
	if _, _, err = envAccount(); err == nil {
		t.Error("unknown provider accepted")
	}
}
