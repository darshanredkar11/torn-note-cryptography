# Run your own

One container serves the app, its API and this site. It stores everything in one folder.

## What you need

- **A host name with HTTPS.** Browsers only allow passkeys on HTTPS, and not on bare IP addresses. The exception is `localhost`, for trying it out.
- **A disk that survives restarts.** Losing it means losing every account.

Choose the host name carefully. Passkeys are tied to it, so moving to another one later means everyone has to register again.

## Try it on your computer

```sh
git clone https://github.com/darshanredkar11/torn-note-cryptography
cd torn-note-cryptography
docker build -f products/passwordless-app/Dockerfile -t torn-note-app .
docker run --rm -p 8080:8080 torn-note-app
```

Open `http://localhost:8080/app.html`. Accounts disappear when you stop it, because nothing is stored outside the container.

## Put it on a server

```sh
docker run -d --name torn-note --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -v torn-note:/data \
  -e PUBLIC_URL=https://id.example.com \
  -e APP_SECRET=paste-the-output-of-openssl-rand-base64-32 \
  -e TRUST_PROXY=1 \
  torn-note-app
```

Put a web server with a certificate in front. With [Caddy](https://caddyserver.com) that is two lines:

```
id.example.com
reverse_proxy 127.0.0.1:8080
```

## Deploy to AWS with Lightsail

A small Lightsail server fits, because it has a disk that lasts. Amplify Hosting and Lightsail *container services* don't: they have no lasting disk, so accounts would disappear.

1. In Lightsail, create an instance: **Linux**, **OS only**, **Ubuntu 24.04**, with 1 GB of memory.
2. Under **Networking**, attach a static IP and add a firewall rule for **HTTPS**.
3. If you have a domain, add an **A** record from your host name to that IP.
4. Choose **Connect using SSH** and paste this line, ending with your host name:

```sh
curl -fsSLO https://raw.githubusercontent.com/darshanredkar11/torn-note-cryptography/main/products/passwordless-app/deploy/lightsail.sh && sudo sh lightsail.sh id.example.com
```

Without a domain, leave the name off. The server then uses a free name made from its IP address and prints it. That is for trying things out: passkeys are tied to the name, so moving to your own domain later means registering again.

The server makes its own secret, so nothing secret is pasted or sent anywhere. To update later, run `sudo torn-note-update`.

## Deploy from GitHub with Render

The repository includes a `render.yaml`, so this works from a phone.

1. In [Render](https://render.com), choose **New**, then **Blueprint**, and pick your copy of the repository.
2. Confirm. Render builds the container and generates the secret.
3. Open the address Render gives you, followed by `/app.html`.

The blueprint uses an instance without a disk, so accounts are erased whenever it restarts or redeploys. That's fine for a trial. Before inviting people, switch to an instance with a disk mounted at `/data`, and set up your own domain first.

## Settings

| Variable | Needed | Meaning |
|---|---|---|
| `PUBLIC_URL` | In production | The exact address people open, such as `https://id.example.com` |
| `APP_SECRET` | In production | At least 32 random characters. Every key the server uses comes from it |
| `DATA_DIR` | No | Where to store data. `/data` in the container |
| `PORT` | No | Port to listen on. `8080` by default |
| `TRUST_PROXY` | Behind a proxy | Set to `1` so attempt limits count real visitors. Only use it behind exactly one proxy that sets `X-Forwarded-For` |

**Changing `APP_SECRET`** cancels every recovery code, authenticator code and trusted device. Passkeys keep working.

## Back up

Back up the whole data folder and `APP_SECRET`, separately. The folder holds public keys, hashes, encrypted authenticator secrets and the server's halves of notes, also encrypted.

```sh
docker stop torn-note
docker run --rm -v torn-note:/data -v "$PWD":/out busybox tar czf /out/torn-note.tgz /data
docker start torn-note
```

**A backup brings destroyed halves back.** That includes the halves of a device reported stolen after the backup was made, so report it again after a restore. Better, have everyone sign out everywhere. Halves in a backup stop being useful once their day has passed, except through the secret for later days, so delete backups older than 30 days.

## Update

Build the new image, stop the old container, and start the new one with the same volume and settings. Run only one copy at a time: it keeps sign-ins in progress in memory. ## How much it can take

Measured on a small two-core machine:

| | |
|---|---|
| Checking one note | 0.4 ms of processor time |
| Opening a book for a device | 190 ms |
| Stored per device | About 5 KB, however long it's used |

The first limit you'd meet is the disk, which has to confirm every spent note before the server answers.

## Check that it's up

`GET /healthz` answers `{"status":"ok"}`.
