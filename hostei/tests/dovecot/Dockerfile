# Synthetic fixture only; never deployed to customer.
FROM debian:bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends dovecot-imapd && rm -rf /var/lib/apt/lists/* && groupadd -g 2000 fixturemail && useradd -u 2000 -g 2000 -M fixturemail && mkdir -p /mail/migrate && chown -R 2000:2000 /mail
COPY fixture.conf /etc/dovecot/fixture.conf
ENTRYPOINT ["dovecot","-F","-c","/etc/dovecot/fixture.conf"]
