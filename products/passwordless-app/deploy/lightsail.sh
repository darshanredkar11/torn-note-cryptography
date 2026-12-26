#!/bin/sh
# Runs the app on one small Ubuntu server, such as an Amazon Lightsail instance, with HTTPS.
# Attach a static IP and open port 443 first, then run:   sudo sh lightsail.sh id.example.com
#
# Without a name it uses one made from the server's IP address, by the free service sslip.io. That is
# for trying it out: passkeys are tied to the name for good, and someone else runs that service.
set -eu
DOMAIN=${1:-}
if [ -z "$DOMAIN" ]; then
  # A server that already has a name keeps it, or its passkeys would stop working.
  if [ -f /opt/torn-note/env ]; then
    DOMAIN=$(sed -n 's,^PUBLIC_URL=https://,,p' /opt/torn-note/env)
  else
    DOMAIN=$(curl -fsS https://checkip.amazonaws.com | tr . -).sslip.io
  fi
fi
IMAGE=https://github.com/darshanredkar11/torn-note-cryptography/releases/download/app-latest

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y curl openssl
command -v docker >/dev/null || apt-get install -y docker.io
install -d -m 700 /opt/torn-note

# Every key the server uses comes from this secret. It is made here, once, and never leaves the server.
if [ ! -f /opt/torn-note/env ]; then
  umask 077
  printf 'PUBLIC_URL=https://%s\nTRUST_PROXY=1\nAPP_SECRET=%s\n' "$DOMAIN" "$(openssl rand -hex 32)" > /opt/torn-note/env.new
  mv /opt/torn-note/env.new /opt/torn-note/env
fi

# Also run this by hand to update: sudo torn-note-update
cat > /usr/local/bin/torn-note-update <<UPDATE
#!/bin/sh
set -eu
cd "\$(mktemp -d)"
curl -fsSLO $IMAGE/torn-note-app.tar.gz
curl -fsSLO $IMAGE/torn-note-app.tar.gz.sha256
sha256sum -c torn-note-app.tar.gz.sha256
docker load -i torn-note-app.tar.gz
docker rm -f torn-note 2>/dev/null || true
docker run -d --name torn-note --network torn-note --restart unless-stopped \\
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \\
  -v torn-note:/data --env-file /opt/torn-note/env torn-note-app
rm -rf "\$PWD"
UPDATE
chmod 755 /usr/local/bin/torn-note-update

docker network inspect torn-note >/dev/null 2>&1 || docker network create torn-note
torn-note-update

# Caddy gets and renews the certificate, and is the only thing reachable from outside.
docker rm -f caddy 2>/dev/null || true
docker run -d --name caddy --network torn-note --restart unless-stopped \
  -p 80:80 -p 443:443 -v caddy:/data \
  caddy:2 caddy reverse-proxy --from "$DOMAIN" --to torn-note:8080

echo "Ready in a minute at https://$DOMAIN/app.html"
