# Deploying a relay node

`install.sh` turns a fresh Linux server into a relay node with one command. Run it once on each
server; nodes are independent, so you can add regions one at a time as you need them.

```bash
curl -fsSL https://raw.githubusercontent.com/velpane/velpane-relay/main/deploy/install.sh -o install.sh
sudo bash install.sh --domain relay-xx.example.com --region xx
```

Before running it, point the DNS record of `--domain` at the server (plain DNS, not behind an
HTTP proxy or CDN: TURN needs direct UDP and TCP).

## What it sets up

- **Docker**, if it is not installed yet.
- **Log limits.** Both containers use the `json-file` driver capped at 10 MB x 5 files,
  compressed. On a host without `/etc/docker/daemon.json` the same cap is written there as the
  host-wide default, so containers you add later are capped too. An existing `daemon.json` that
  already limits logs is left alone.
- **Kernel UDP buffers** in `/etc/sysctl.d/99-zz-velpane-relay.conf`. Values are only ever raised, and the file name sorts last so another `99-` file cannot lower them again at boot.
- **Firewall rules** when `ufw` or `firewalld` is active: `3478/udp`, the UDP allocation range,
  and the HTTPS port.
- **The stack** in `/opt/velpane-relay`, started with Docker Compose:

| Container | Role |
| --- | --- |
| `velpane-relay` | The relay. UDP `3478` and the allocation range `49152-65535` on the public address; its TCP listener and its health and control endpoints stay on loopback. |
| `velpane-relay-edge` | Traefik on ports 80 and 443. It obtains and renews the certificate for the relay domain by itself (TLS-ALPN challenge, no extra port), terminates TURN over TLS and hands the stream to the relay with PROXY protocol v2 so the relay still sees real client addresses. |

Re-running the installer with the same options is safe. It rewrites the generated files and
restarts only what changed; the certificate store and anything in `edge/dynamic/sites/` are kept.
A node that joined a control plane stays joined when the token is left out on a re-run; pass a new
token only to move it to another control plane or after the secrets were rotated.

## Standalone or joined

Without a join token the node is a **standalone self-hosted relay**: the installer generates a
static secret and prints the `velpane-relay://` connection string to paste into the client and
host settings.

With a join token the node **joins a control plane**: it validates the short-lived credentials
that control plane issues, and reports usage to it. The token is created on the control-plane
host and bundles its address with the two shared secrets.

```bash
sudo VELPANE_JOIN_TOKEN='vpj1....' bash install.sh --domain relay-xx.example.com --region xx
```

Passing the token in the environment (or typing it at the prompt that appears when it is
omitted) keeps it out of the process list; `--join TOKEN` works too. The installer stores the
secrets in `/opt/velpane-relay/relay.env` with mode `0600`.

Usage reports leave the node over HTTPS: the relay posts them to a loopback listener on the edge,
which forwards them to `https://<control-plane>/internal/v1/usage-batch`. Quota and revocation
directives come back in the response. Nothing on the node needs to be reachable from the control
plane, so a new node only needs outbound HTTPS.

When the installer finishes it prints the region entry to register with the control plane.

## Other HTTPS sites on the same server

The edge owns ports 80 and 443 and routes by host name, so the same server can serve other sites
next to the relay. Drop a routing file into `/opt/velpane-relay/edge/dynamic/sites/`; it is picked
up without a restart and gets its own certificate. `sites/README.txt` on the node has an example.

## Behind an existing SNI gateway

If something else on the server already owns port 443 and routes TLS by server name without
decrypting it (for example an nginx `stream` block with `ssl_preread`), keep it and put the edge
behind it:

```bash
sudo bash install.sh --domain relay-xx.example.com --region xx \
  --https-port 8443 --behind-sni-proxy 172.18.0.0/16
```

`--behind-sni-proxy` takes the source range the gateway connects from (for a container, the
subnet of its Docker network). The edge then listens on `--https-port`, accepts the PROXY protocol
from that range only, and skips port 80. Certificates are still obtained automatically, because
the TLS-ALPN challenge passes through an SNI gateway untouched.

Route the relay domain to the edge in the gateway and enable the PROXY protocol on that route
only. For nginx:

```nginx
server {
    listen 443;
    server_name relay-xx.example.com;
    ssl_preread on;
    proxy_protocol on;
    proxy_pass 172.18.0.1:8443;   # the host, as seen from the gateway's network
    proxy_connect_timeout 5s;
    proxy_timeout 10m;
}
```

The edge requests the certificate when it starts, and the request only succeeds once the gateway
forwards the relay domain. Add the gateway rule before running the installer, or restart the edge
afterwards:

```bash
docker compose -f /opt/velpane-relay/docker-compose.yml restart edge
```

In this mode the edge port is also reachable directly on the host's public address. It serves the
same certificate there and does not accept a PROXY header from outside the trusted range; close
the port in the host firewall if you want the gateway to be the only way in.

## Options

Run `install.sh --help` for the full list. The ones you are most likely to need:

| Option | Default | Purpose |
| --- | --- | --- |
| `--public-ip` | address the domain resolves to | Public IPv4 address announced to clients. Required behind NAT. |
| `--image` | `ghcr.io/velpane/relay:latest` | Relay image, for pinning a version or using a locally loaded image together with `--no-pull`. |
| `--port-min`, `--port-max` | `49152`, `65535` | UDP allocation range. |
| `--acme-email` | none | Contact address for certificate expiry notices. |
| `--log-max-size`, `--log-max-file` | `10m`, `5` | Container log cap. |
| `--skip-daemon-json`, `--skip-sysctl`, `--skip-firewall` | off | Leave that part of the host alone. |
| `--render-only` | off | Write the files and start nothing. |

## Operating a node

```bash
cd /opt/velpane-relay
docker compose ps
docker logs --tail 100 velpane-relay
docker logs --tail 100 velpane-relay-edge
curl -fsS http://127.0.0.1:9090/healthz
docker compose pull && docker compose up -d      # update to the newest image
docker kill --signal SIGUSR1 velpane-relay       # drain: refuse new allocations, keep sessions
```

To remove a node, take its region out of the control plane first, then run
`docker compose down` in `/opt/velpane-relay`.
