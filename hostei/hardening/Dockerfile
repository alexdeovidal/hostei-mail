# Exact already-tested binary, no build toolchain/shell/curl/perl in runtime.
ARG BASE
FROM ${BASE}
LABEL org.opencontainers.image.source="https://github.com/alexdeovidal/hostei-mail-server/tree/64f953dd8326d7115c891a177df47ca559603240" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.title="Hostei Mail Server - Community hardened candidate"
COPY --chmod=0644 passwd /etc/passwd
COPY --chmod=0644 group /etc/group
COPY --chown=0:0 --chmod=0755 stalwart /usr/local/bin/stalwart
COPY --chown=2000:2000 config/ /etc/stalwart/
COPY --chown=2000:2000 data/ /var/lib/stalwart/
WORKDIR /var/lib/stalwart
USER 2000:2000
VOLUME ["/etc/stalwart", "/var/lib/stalwart"]
EXPOSE 443 25 110 587 465 143 993 995 4190 8080
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
# Shell/curl healthcheck intentionally absent; monitor /healthz/live externally,
# and test authenticated JMAP/SMTP/IMAP readiness, not just TCP.
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/bin/stalwart"]
CMD ["--config","/etc/stalwart/config.json"]
