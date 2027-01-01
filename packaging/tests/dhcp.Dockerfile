# DHCP clients for dhcp.sh, which itself runs without a network.
FROM debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    busybox dhcpcd-base iproute2 isc-dhcp-client procps python3 systemd > /dev/null
