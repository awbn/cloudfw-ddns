# cloudfw-ddns

A Cloudflare Worker that updates cloud firewall rules with a dynamic IP address. Compatible with INADYN and dyndns clients.

Use this to restrict firewall access (e.g., SSH) to a home IP that changes periodically. When your IP changes, your router's DDNS client calls this worker, which updates the firewall rules on your cloud provider.

The worker itself is effectively a stateless proxy. It uses the credentials (an API Key) passed in by the DDNS client to call into the provider's firewall API and update the specified rule(s).

## Supported Providers

- **DigitalOcean** Cloud Firewalls (`digitalocean` or `do`)
- **Hetzner** Firewalls (`hetzner` or `hz`)
- **UpCloud** server firewalls (`upcloud` or `uc`)

Adding another provider? Follow the playbook in [`docs/adding-a-provider.md`](docs/adding-a-provider.md).

## How It Works

1. Your router (or other DDNS client) detects an IP change and sends a request to the worker
2. The worker validates the IP (must be public IPv4)
3. The worker authenticates with the cloud provider using the API token supplied by the DDNS client via basic auth
4. Inbound rules are updated to allow only the new IP. For DigitalOcean and Hetzner, **all** inbound rules on the specified firewall are updated. For UpCloud — where a server has a single firewall shared with application traffic — only inbound rules tagged `#ddns` in their comment are updated (see below). Outbound rules always remain unchanged.

## Deployment

```bash
npm install
npx wrangler deploy
```

## Usage

The worker accepts requests on `/update` (and `/nic/update` to retain ddclient compatibility) with the following parameters:

| Parameter | Source | Description |
|-----------|--------|-------------|
| `hostname` | Query string | Firewall name/ID or a Hetzner label selector, or — for UpCloud — a server UUID, hostname, title, or label selector, optionally suffixed with `#<tag>` (see below) |
| `myip` or `ip` | Query string | The new IPv4 address |
| Username | Basic Auth | Provider name (`digitalocean`, `do`, `hetzner`, `hz`, `upcloud`, or `uc`) |
| Password | Basic Auth | API token for the provider |

### Best Practice for Providers that support it: Dedicate a Firewall to DDNS

For DigitalOcean and Hetzner, the worker rewrites **every** inbound rule on the firewall you target, replacing each rule's source with your current IP. So don't point it at a firewall that also carries public application traffic — you'd lock the world out of your app.

The recommended pattern uses these providers' ability to attach **multiple firewalls** to one server, keeping DDNS-managed rules separate from public ones:

1. Create a dedicated firewall (e.g. `ddns-ssh`) holding only the rules that should follow your dynamic IP — typically just SSH (tcp/22). The rules' sources can start as any placeholder; the worker overwrites them.
2. Keep your public/application rules (HTTP/HTTPS from `0.0.0.0/0`, etc.) in a **separate** firewall (e.g. `app-public`).
3. Attach **both** firewalls to the server. Cloud firewall rules are additive, so traffic is permitted if any attached firewall allows it.
4. Point the worker at the dedicated firewall only (`hostname=ddns-ssh`). Your public firewall is never touched.

- **DigitalOcean**: a Droplet can have multiple Cloud Firewalls applied — put SSH in the DDNS firewall and web ports in another.
- **Hetzner**: a server can have multiple firewalls attached — and you can update several DDNS firewalls at once with a [label selector](#hetzner-label-selector).

> [!TIP]
> On UpCloud this separation isn't possible — a server has a single firewall — so the worker instead scopes updates with per-rule tags (see below).

For **UpCloud**, firewall rules live on a server, so `hostname` identifies the server: pass its UUID, or its hostname/title (which is resolved to a UUID) — or a [label selector](#upcloud-label-selector) to update several servers at once. See the UpCloud section below for how rules are selected.

### UpCloud Rule Tags

An UpCloud server has a single firewall — one flat chain of rules — with no separate firewall object to scope a DDNS update to. To avoid rewriting rules that serve public traffic (e.g. HTTPS from `0.0.0.0/0`), the worker only updates inbound IPv4 rules whose **comment** contains the hashtag `#ddns`. Everything else — untagged rules, outbound rules, and IPv6 rules — is left untouched. If a server named directly has no rule with the tag, the request fails with a 400 rather than changing anything (for a label selector, see below).

Tag the rule(s) you want DDNS-managed by adding `#ddns` anywhere in the rule's comment (e.g. `SSH from home #ddns`).

To use a different tag, suffix the `hostname` with `#<tag>`; the worker then matches `#<tag>` instead of `#ddns`:

```bash
# Default: updates inbound IPv4 rules commented with #ddns on server "ssh-box"
curl "https://your-worker.workers.dev/update?hostname=ssh-box&myip=1.2.3.4" \
  -u "uc:ucat_your_api_token"

# Custom tag: updates rules commented with #home instead
curl "https://your-worker.workers.dev/update?hostname=ssh-box%23home&myip=1.2.3.4" \
  -u "uc:ucat_your_api_token"
```

> [!NOTE]
> The `#` character in the `hostname` field is reserved as the tag delimiter, so remember to URL-encode it as `%23` in query strings.

### UpCloud Label Selector

To update several servers at once, target them by [server label](https://upcloud.com/docs/guides/labels/) with the same `l:` / `label:` prefix used for Hetzner. Separate multiple `key=value` terms with commas — a server must match **all** of them. The `#<tag>` suffix still applies, to every matched server.

```bash
# Update #ddns-tagged rules on every server labelled env=prod
curl "https://your-worker.workers.dev/update?hostname=l:env=prod&myip=1.2.3.4" \
  -u "uc:ucat_your_api_token"

# Servers labelled env=prod AND role=bastion; update rules tagged #home
curl "https://your-worker.workers.dev/update?hostname=label:env=prod,role=bastion%23home&myip=1.2.3.4" \
  -u "uc:ucat_your_api_token"
```

The label picks the servers to consider and the tag picks the rules to update on them, so a matched server with no rule for the tag is skipped (and logged). That lets several sites share one label, each with a tag of its own: label every DDNS-managed server `ddns`, tag the rules for your home `#ddns-home` and those for your office `#ddns-office`, and a server with only a home rule is simply left out of the office's updates. Use this to, e.g., allow only inbound connections to port `22` from your home and office sites.

```bash
# The home site's client: every server labelled ddns, rules tagged #ddns-home
curl "https://your-worker.workers.dev/update?hostname=l:ddns%23ddns-home&myip=1.2.3.4" \
  -u "uc:ucat_your_api_token"
```

At least one matched server must carry the tag, or the request fails with a 400, so a mistyped tag never passes as an update that changed nothing. The worker reads every matched server's rules before writing any, so a server it can't read also fails the request **before any server is changed**.

> [!NOTE]
> Each matched server costs one API subrequest to read its rule chain and, if it has a tagged rule, one to write it, plus one to list servers. Cloudflare's free plan allows 50 subrequests per request, so a single update can cover roughly 24 servers there, more when some are skipped.

### Hetzner Label Selector

For Hetzner, you can target multiple firewalls by label instead of name or ID. Prefix the hostname with `l:` or `label:` followed by a label selector. All matching firewalls will be updated.

```bash
# Update all firewalls with label env=prod
curl "https://your-worker.workers.dev/update?hostname=l:env=prod&myip=1.2.3.4" \
  -u "hetzner:your_api_token"

# Equivalent using the full prefix
curl "https://your-worker.workers.dev/update?hostname=label:env=prod&myip=1.2.3.4" \
  -u "hz:your_api_token"
```

> [!NOTE]
> When a label selector matches several firewalls (Hetzner) or servers (UpCloud), they're updated one at a time. If one update fails, the worker carries on with the rest and then returns an error naming each target that failed. Updates are idempotent, so the DDNS client's next retry brings the failed ones up to date. An authentication failure stops the run immediately, since every target uses the same token.

### curl Example

```bash
# DigitalOcean / Hetzner: hostname is the firewall name or ID
curl "https://your-worker.workers.dev/update?hostname=my-firewall&myip=1.2.3.4" \
  -u "digitalocean:dop_v1_your_api_token"

# UpCloud: hostname is the server UUID (or its hostname/title);
# updates inbound IPv4 rules tagged #ddns in their comment
curl "https://your-worker.workers.dev/update?hostname=ssh-box&myip=1.2.3.4" \
  -u "uc:ucat_your_api_token"
```

### INADYN Configuration

```conf
provider default@cloudflare-ddns {
    hostname = my-firewall
    username = digitalocean
    password = dop_v1_your_api_token
    ddns-server = your-worker.workers.dev
    ddns-path = "/update?hostname=%h&ip=%i"
}
```
> [!TIP]
> Some routers may combine the server and path. In that case, enter `your-worker.workers.dev/update?hostname=%h&ip=%i`

### ddclient Configuration

```conf
protocol=dyndns2
server=your-worker.workers.dev
ssl=yes
login=hetzner
password='your_hetzner_api_token'
my-firewall
```

## Monitoring

The worker catches provider errors and returns them as HTTP responses, so Cloudflare's built-in Workers error metrics won't flag a failed update. To get alerted, point the worker at any push/heartbeat monitor — [Healthchecks.io](https://healthchecks.io), an [Uptime Kuma](https://github.com/louislam/uptime-kuma) push monitor, or anything else that accepts an HTTP `POST`.

Three optional Worker secrets configure it. Set any combination of them; with none set, the worker pings nothing.

| Secret | What it holds |
|--------|---------------|
| `HEARTBEAT_URL` | The URL to ping when an update succeeds |
| `HEARTBEAT_FAIL_URL` | The URL to ping when an update fails |
| `HEARTBEAT_TARGETS` | Per-client URLs, for clients that need a monitor of their own (see [One monitor per client](#one-monitor-per-client)) |

```bash
npx wrangler secret put HEARTBEAT_URL
npx wrangler secret put HEARTBEAT_FAIL_URL
npx wrangler secret put HEARTBEAT_TARGETS   # optional; paste the JSON on one line
```

### Which URL is pinged

Each update is matched against `HEARTBEAT_TARGETS` first. A client listed there uses only its own entry; every other client uses `HEARTBEAT_URL` and `HEARTBEAT_FAIL_URL`. The two kinds work side by side, so you can list the clients you want watched separately and leave the rest on the shared pair.

| The update… | Client listed in `HEARTBEAT_TARGETS` | Any other client |
|-------------|--------------------------------------|------------------|
| succeeds | its `url` | `HEARTBEAT_URL` |
| fails (firewall not found, provider error) | its `fail_url` | `HEARTBEAT_FAIL_URL` |
| is refused by the provider (a bad, expired or revoked token) | its `fail_url` | nothing |
| is rejected before reaching a provider (wrong path, missing fields, unknown provider, invalid IP) | nothing | nothing |

A URL that isn't set sends nothing for that outcome. A listed client never falls back to the shared pair: if its entry has no `fail_url`, its failures send nothing.

**Why a refused token is only reported for listed clients:** anyone can send a wrong token, so reporting every refusal would let any caller mark your monitor down. A listed client is reported because a caller would also need its exact provider and hostname. For other clients, a token that expires or is revoked shows only as the success ping going overdue (see the tip below).

Each URL is requested verbatim with `POST`; the worker never rewrites it. The request body carries a short summary — provider, hostname, IP, and the error, never the token — cut to 1,000 characters. Some services show it (Healthchecks.io lists it in the check's event log); others ignore it.

| Service | Success URL | Failure URL |
|---------|-------------|-------------|
| Healthchecks.io | `https://hc-ping.com/<uuid>` | `https://hc-ping.com/<uuid>/fail` |
| Uptime Kuma 2.0+ (push monitor) | `https://<kuma-host>/api/push/<token>?status=up&msg=OK` | `https://<kuma-host>/api/push/<token>?status=down&msg=update+failed` |

Uptime Kuma 1.x accepts only `GET` on its push URLs, so the worker's `POST` fails there (the worker logs `Heartbeat ping failed: 404`); use Kuma 2.0 or later.

### One monitor per client

With several DDNS clients — two sites, or one site updating firewalls at several providers — the shared pair mixes them: one client's failure is followed by another's success, and a client that stops updating is hidden by the others. `HEARTBEAT_TARGETS` gives a client its own monitor. It's a JSON object, each key `<provider>:<hostname>`:

- `<provider>` is the provider's full name — `digitalocean`, `hetzner` or `upcloud` — even when the client sends an alias (`do`, `hz`, `uc`).
- `<hostname>` is the `hostname` exactly as the client sends it: a firewall name, an ID, or a label selector.

```json
{
  "upcloud:l:site=home": { "url": "https://hc-ping.com/<uuid-a>", "fail_url": "https://hc-ping.com/<uuid-a>/fail" },
  "hetzner:office-firewall": { "url": "https://hc-ping.com/<uuid-b>", "fail_url": "https://hc-ping.com/<uuid-b>/fail" }
}
```

If the value isn't valid JSON of that shape, the worker logs an error (never the value, which holds your monitors' URLs) and treats every client as unlisted. Worker secrets are text of up to 5 KB, which is room for about two dozen clients.

> [!TIP]
> To also be alerted when updates **stop arriving** (router offline, DDNS client misconfigured, token expired), have your client send a periodic update even when the IP hasn't changed — e.g. inadyn's `forced-update` or ddclient's `max-interval` — and set the monitor's expected interval a little longer than that.

## API Responses

| Status | Body | Meaning |
|--------|------|---------|
| 200 | `success` | Firewall updated |
| 400 | Error details | Missing fields, invalid provider, invalid IP, or update failure |
| 401 | `unauthorized` | Invalid API token |
| 500 | `Internal server error` | Unexpected error |

## Development

```bash
npm install
npm run dev        # Start local dev server
npm test           # Run tests
```

Test the flow against the local dev server (note: this WILL update the firewall rule):

```bash
curl "http://localhost:8787/update?hostname=my-firewall&ip=1.2.3.4" \
  -u "digitalocean:dop_v1_your_api_token"
```

## Provider API Tokens

**DigitalOcean**: Generate a personal access token at https://cloud.digitalocean.com/account/api/tokens. Must have at least `firewall:read` and `firewall:update` scopes.

**Hetzner**: Generate an API token in your Hetzner Cloud project under Security > API Tokens

**UpCloud**: Create an API token (value begins with `ucat_`) in the UpCloud Control Panel under your account's API access settings. The worker uses UpCloud's Bearer-token authentication.
