# Deploy

Everything here works from a phone.

| | What you get | Where |
|---|---|---|
| **A. Demo** | The website and a demo. Fingerprint prompts are pretend, and accounts stay in the browser | AWS Amplify |
| **B. Real app** | Real fingerprints, real accounts, several phones | One small AWS Lightsail server |

Amplify can't run the real app. It has no lasting disk, so accounts would disappear.

**For testing only.** The app has not been independently audited.

## A. The demo, on Amplify

1. Download [torn-note-demo.zip](https://github.com/darshanredkar11/torn-note-cryptography/releases/download/app-latest/torn-note-demo.zip). Don't unzip it.
2. In the Amplify console, choose your region, then create an app and choose **Upload code**.
3. Choose the zip, name the app, and choose **Create and Deploy**.
4. Open the address Amplify shows, with `/app.html` at the end.

## B. The real app, on Lightsail

1. In the [Lightsail console](https://lightsail.aws.amazon.com), choose **Create instance**, then your region, **Linux/Unix**, **OS only**, **Ubuntu 24.04**, and the size with 1 GB of memory. AWS charges for it every month until you delete it.
2. Open the instance's **Networking** tab. Attach a **static IP**, then add a firewall rule for **HTTPS**. Do this before step 4.
3. If you own a domain, add an **A** record from a name such as `id.example.com` to that IP.
4. On the **Connect** tab, choose **Connect using SSH**. Paste one of these lines and press Enter.

Without a domain:

```sh
curl -fsSLO https://raw.githubusercontent.com/darshanredkar11/torn-note-cryptography/main/products/passwordless-app/deploy/lightsail.sh && sudo sh lightsail.sh
```

With your domain:

```sh
curl -fsSLO https://raw.githubusercontent.com/darshanredkar11/torn-note-cryptography/main/products/passwordless-app/deploy/lightsail.sh && sudo sh lightsail.sh id.example.com
```

It takes a few minutes and ends by printing your address. Passkeys are tied to that address for good. The free one is run by an outside service, sslip.io, so use it only to try things out: moving to your own domain means everyone registers again.

### Later

| To | Run on the server |
|---|---|
| Update | `sudo torn-note-update` |
| See what the app says | `sudo docker logs torn-note` |
| See why HTTPS doesn't work | `sudo docker logs caddy` |

The server makes its own secret and keeps it in `/opt/torn-note/env`. Never paste that file anywhere. To back up, see [Run your own](https://darshanredkar11.github.io/torn-note-cryptography/docs/run.html#back-up).
