#!/bin/sh
# Runs the app on one small Ubuntu server, such as an Amazon Lightsail instance, with HTTPS.
# Paste it as the launch script when you create the server. Change the next line first.
DOMAIN=id.example.com
# Passkeys are tied to this name for good. Point it at the server's static IP address, and open port 443.

set -eu
[ "$DOMAIN" != id.example.com ] || { echo "Set DOMAIN to your own host name first" >&2; exit 1; }
IMAGE=https://github.com/darshanredkar11/torn-note-cryptography/releases/download/app-latest

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y docker.io curl openssl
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
