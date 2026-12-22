# Xoveri self-hosted backend

The GitHub Pages site is static, so it cannot store quote requests itself. This API runs on your Linux desktop, stores submissions in a local SQLite database, and uses Tailscale Funnel to provide public HTTPS without opening router ports or buying a domain.

The admin page still requires sign-in. Do not remove authentication from a dashboard containing customer names and email addresses.

## 1. Configure the server

Install Python 3 and Tailscale on the Linux desktop, sign in to Tailscale, and enable HTTPS/Funnel for your tailnet. Create a fresh server-side passcode of at least 16 characters; do not reuse the passcode previously shared in chat. Generate a random session secret of at least 32 characters with a password manager before running the commands below.

Start the API from this project directory. It binds only to `127.0.0.1:8000`:

```sh
export SITE_ORIGIN="https://owenb135.github.io"
export ADMIN_USERNAME="DEV"
read -r -s -p "New admin passcode: " ADMIN_PASSCODE; echo
export ADMIN_PASSCODE
read -r -s -p "Paste the generated session secret: " ADMIN_SESSION_SECRET; echo
export ADMIN_SESSION_SECRET
python3 api_server.py
```

Keep the server process running. The SQLite database is created under `data/` and is excluded from Git.

## 2. Expose only the API through Funnel

In another terminal on the desktop, run:

```sh
tailscale funnel --bg http://127.0.0.1:8000
tailscale funnel status
```

Approve Funnel if prompted. Tailscale will print a public URL similar to `https://desktop-name.tailnet-name.ts.net`. Funnel exposes this HTTPS service, not your Minecraft ports, and does not require router port forwarding.

## 3. Connect the GitHub Pages site

Set the URL printed by Tailscale (without a trailing slash) in `backend-config.js`:

```js
window.XOVERI_API_BASE_URL = "https://desktop-name.tailnet-name.ts.net";
```

Publish the updated site. The API only accepts browser requests from `https://owenb135.github.io`. The admin page is `https://owenb135.github.io/Xoveri/admin.html`.

## Important

- Tailscale is a third-party tunnel provider, but the API and SQLite data remain on your desktop. Without a tunnel or another public HTTPS setup, visitors on the internet cannot reach a server on your home network.
- Keep the desktop awake and online for submissions to work. A static GitHub Pages page cannot report submissions while your server is offline.
- The passcode and session secret are read from environment variables, never from browser code or committed files. Use strong, unique values.
- The admin page's Accept build and Decline links open prefilled email drafts in the device's default email handler. Review and send each draft manually; opening one does not record a response in the dashboard.
- Decline & archive removes a request from the active list after the API confirms it is archived. Deploy both `admin.html` and `api_server.py` to use this feature; existing databases are migrated automatically when the API starts.
- Archived requests appear in a separate, paginated list on the admin page, including the time they were archived.
- Changes on the development PC are not deployed automatically. Publish the updated `admin.html` to GitHub Pages and copy the updated `api_server.py` to the downstairs server, then restart `xoveri-api`.
