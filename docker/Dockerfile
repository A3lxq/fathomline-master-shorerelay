FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        bind9 bind9utils \
        samba samba-common-bin smbclient \
        openssh-server \
        sudo \
        python3 \
        tar \
        libcap2-bin \
    && rm -rf /var/lib/apt/lists/*

# bind9's own postinst normally grants /usr/sbin/named the capability to
# bind port 53 as the unprivileged "bind" user; that file capability
# doesn't always survive a layered container build (observed while
# building this box -- named started cleanly but silently never bound
# :53 at all until this was set explicitly). Set it ourselves instead of
# relying on the package's own postinst having applied it.
RUN setcap 'cap_net_bind_service=+ep' /usr/sbin/named

RUN mkdir -p /srv/shares/dropbox/queue /srv/shares/dropbox/processed /srv/shares/svc-private

COPY docker/share-dropbox/ /srv/shares/dropbox/
COPY docker/share-svc-private/ /srv/shares/svc-private/
COPY docker/smb.conf /etc/samba/smb.conf
COPY docker/zone/named.conf.options /etc/bind/named.conf.options
COPY docker/zone/named.conf.local /etc/bind/named.conf.local
COPY docker/zone/db.fathomline.internal.template /etc/bind/db.fathomline.internal.template
COPY docker/watcher.py /opt/watcher.py
COPY docker/generate_flags.py /opt/generate_flags.py
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh /opt/watcher.py

EXPOSE 53/udp 53/tcp 445 139 22

ENTRYPOINT ["/opt/entrypoint.sh"]
