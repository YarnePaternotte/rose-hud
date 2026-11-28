# Rose HUD

A full-screen HUD for the Rose voice assistant, for any browser (laptop, tablet, phone).
LinuxFlow on the laptop connects to it and streams what the
assistant does (listening, thinking, speaking, tools); every logged-in browser shows it live.

Python standard library only. The page is plain HTML, CSS and JavaScript, and everything is served
from the container (no CDNs).

## Run it (Docker Compose / Dockge)

```yaml
services:
  hud:
    image: ghcr.io/yarnepaternotte/rose-hud:1.18.0
    container_name: rose-hud
    restart: unless-stopped
    ports:
      - 8774:8774
    environment:
      - HUD_PASSWORD=${HUD_PASSWORD}
```

`.env`: `HUD_PASSWORD=<a long password>`. Then open `http://<host>:8774` and log in. The laptop
needs the same password (`linuxflow hud-password`).

Optional: `HUD_SESSION_DAYS` (30) is how long a browser stays logged in. Changing the password logs
every browser out.

## Safety

- One password, compared in constant time; failed logins are limited to 5 per minute per address.
- The browser cookie is HttpOnly and SameSite=Strict, and the live socket only accepts pages from the
  same host. A strict Content-Security-Policy applies, nothing is cached, and no referrer is sent.
- Nothing is written to disk and nothing the assistant says is logged; events live in memory only.
- Plain HTTP: meant for a home network or a Tailscale tailnet, not the open internet.

## Updates

A version tag (`v1.18.0`) builds and publishes the image (amd64 + arm64) through GitHub Actions.
Change the tag in the compose file and redeploy.

The source of truth is LinuxFlow's `docker/rose-hud/` folder; this repository is a copy of it.

License: MIT.
