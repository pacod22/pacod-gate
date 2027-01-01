# One image for all processes. compose.yaml starts one container for each.
# Built from packaging/ with the finished program as packaging/dist/pacod-gate-<architecture>.
# ../../compose.yaml puts a program built from source in the place of this first stage.
FROM scratch AS program
ARG TARGETARCH
COPY dist/pacod-gate-${TARGETARCH} /pacod-gate

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS files
RUN apk add --no-cache libcap-setcap
COPY --from=program /pacod-gate /new/usr/bin/pacod-gate
COPY systemd/pacod-gate.tmpfiles /tmpfiles
# Numbers that never change, because volumes contain them.
RUN set -e; chmod 0755 /new/usr/bin/pacod-gate; \
    mkdir -p /new/etc/ssl/certs; install -d -m 1777 /new/tmp; \
    echo 'pacod-gate:x:5300:' > /new/etc/group; \
    echo 'pacod-gate:x:5300:5300::/var/lib/pacod-gate:/sbin/nologin' > /new/etc/passwd; \
    echo 'pacod-gate-dns:x:5301:5300::/var/lib/pacod-gate:/sbin/nologin' >> /new/etc/passwd; \
    echo 'pacod-gate-dhcp:x:5302:5300::/var/lib/pacod-gate:/sbin/nologin' >> /new/etc/passwd; \
    echo 'pacod-gate-gateway:x:5303:5300::/var/lib/pacod-gate:/sbin/nologin' >> /new/etc/passwd; \
    cat /new/etc/group >> /etc/group; cat /new/etc/passwd >> /etc/passwd; \
    cp /etc/ssl/certs/ca-certificates.crt /new/etc/ssl/certs/; \
    grep '^d ' /tmpfiles | while read -r _ path mode user group _; do \
        install -d -m "$mode" -o "$user" -g "$group" "/new$path"; done; \
    cp /new/usr/bin/pacod-gate /new/usr/bin/pacod-gate-dns; \
    setcap cap_net_bind_service=+ep /new/usr/bin/pacod-gate-dns; \
    cp /new/usr/bin/pacod-gate /new/usr/bin/pacod-gate-dhcp; \
    setcap cap_net_bind_service,cap_net_raw=+ep /new/usr/bin/pacod-gate-dhcp

FROM scratch
COPY --from=files /new/ /
USER 5300:5300
VOLUME /var/lib/pacod-gate
ENTRYPOINT ["/usr/bin/pacod-gate"]
CMD ["control"]
