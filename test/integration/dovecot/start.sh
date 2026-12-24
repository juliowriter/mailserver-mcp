set -e
postconf -e 'myhostname=localhost' 'mydestination=' 'virtual_mailbox_domains=example.com' \
  'virtual_transport=lmtp:unix:private/dovecot-lmtp' 'smtpd_tls_cert_file=/certs/cert.pem' 'smtpd_tls_key_file=/certs/key.pem' \
  'smtpd_sasl_type=dovecot' 'smtpd_sasl_path=private/auth' 'smtpd_tls_auth_only=yes' 'maillog_file=/dev/stdout' \
  'message_size_limit=10240000' 'local_recipient_maps=' 'virtual_mailbox_maps=static:ok'
postconf -M 'submission/inet=submission inet n - n - - smtpd'
postconf -P 'submission/inet/smtpd_tls_security_level=encrypt' 'submission/inet/smtpd_sasl_auth_enable=yes' \
  'submission/inet/smtpd_recipient_restrictions=permit_sasl_authenticated,reject'
dovecot
exec postfix start-fg
