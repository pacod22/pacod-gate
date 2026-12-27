# DHCP clients for dhcp.sh, which itself runs without a network.
FROM debian:13-slim
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    busybox dhcpcd-base iproute2 isc-dhcp-client procps python3 systemd > /dev/null
