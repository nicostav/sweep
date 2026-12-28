#!/bin/sh
# Prepares the shell that assets/demo.tape records. Run it as
#
#     exec unshare -rnm sh assets/demo-setup.sh
#
# Inside the throwaway user+network+mount namespace:
#   - only `lo` exists, so the interface picker shows nothing of the host;
#   - app.example.com resolves to 127.0.0.1 (bind-mounted hosts file);
#   - a deliberately weak TLS server (TLS 1.0/1.1 enabled, self-signed cert)
#     listens on :443 as the scan target; it stops by itself after 10 min;
#   - uid 0 in the namespace means sweep sees "root", so it runs full scans.
# Needs openssl and socat; nothing outside the namespace is touched.
set -eu

tmp=$(mktemp -d)

ip link set lo up
printf '127.0.0.1 localhost\n127.0.0.1 app.example.com\n' > "$tmp/hosts"
mount --bind "$tmp/hosts" /etc/hosts

openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=app.example.com" \
	-keyout "$tmp/key.pem" -out "$tmp/cert.pem" 2>/dev/null
cat "$tmp/cert.pem" "$tmp/key.pem" > "$tmp/both.pem"
# socat forks per connection, so nmap's parallel service probes do not block.
timeout 600 socat -T5 "OPENSSL-LISTEN:443,reuseaddr,fork,cert=$tmp/both.pem,verify=0,cipher=ALL:@SECLEVEL=0,min-proto-version=TLS1" \
	SYSTEM:"printf 'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nok\n'" >/dev/null 2>&1 &
sleep 1

export PATH="$PWD/bin:$PATH" PS1="> "
exec bash --norc
