# Dovecot and Postfix set up the way many small mail servers are.
FROM debian:bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    dovecot-imapd dovecot-lmtpd postfix ca-certificates && rm -rf /var/lib/apt/lists/*
RUN useradd -r -u 5000 -d /var/mail/vhosts vmail && mkdir -p /var/mail/vhosts && chown vmail /var/mail/vhosts
COPY dovecot.conf /etc/dovecot/dovecot.conf
COPY start.sh /start.sh
CMD ["/bin/sh", "/start.sh"]
