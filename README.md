<div align="center">
  <img src="https://blossom.primal.net/b3e94cf20227a173e9015e1f3dbb4de5650999128f6ca85a9bddb4e3e5f6e43f.jpg" alt="fastr logo" width="300" />
</div>

# fastr

> A Nostr relay that goes *brrrrrrrrrrrrrrrrrrrrrrrrr*.

**⚠️ Alpha software — expect bugs.**

---

**fastr** is a Nostr relay that makes you reconsider every life choice that led you to running anything else. Your relay is slow. Your memory usage is embarrassing. Your disk is screaming. You already knew this in your heart. We just made it impossible to ignore.

---

## Benchmarks

The current comparison uses 10,000 base events, eight clients, and a shared
eight-CPU / 8 GiB limit. Every query validates event bodies, exact result
sets, and completion; single-filter queries also validate ordering.

See [relay benchmarks](docs/BENCHMARKS.md) for measured results, limitations,
and the Podman command.

---

## How it works

### Storage

```
data/
  data.n       BASED event blobs, append-only
  index.o      92-byte records: offset, created_at, expiry, kind, id, pubkey
  tags.s       49-byte records: tag name, value hash, event offset
  dtags.t      74-byte records: d-tag hash + kind + pubkey (addressable events)
  vanished.r   32-byte pubkey records (NIP-62)
  recipient.r  32-byte gift-wrap IDs deleted by recipient authority
```

**Query path:** scan index records newest-first with cheapest-first filter
gates, reading fields straight from the `mmap` — no per-record decode. An
in-memory prefix-max of `created_at` stops the scan as soon as nothing older
can still crack the top-N (O(limit) for chronological ingest, not O(n)), and
full-length id lookups skip the scan entirely via an id→slot map. A filter
that names full author keys and no ids reads those authors' in-memory posting
lists instead, while the authors hold at most an eighth of the index. A tag
filter reads the chain of records that carry its values, under the same
limit. A scan bounded by `since` or `until` passes over blocks of 1,024 slots
whose time range rules them out.
[Performance notes](docs/PERFORMANCE.md) list the other cases that scan.
Matching blobs are `mmap`-sliced and transcoded to JSON.

**Write path:** append blob, append index record.

### BASED

**B**inary **A**ppend **S**tore for **E**vent **D**ata. A compact format for Nostr events, designed for this workload specifically:

```
[id:        32 bytes]
[pubkey:    32 bytes]
[sig:       64 bytes]
[created_at: 8 bytes, LE i64]
[kind:       2 bytes, LE u16]
[tag_data_len: LEB128 varint]
  [tag_count: LEB128 varint]
  per tag:
  [nfields:   u8]
  per field:  [len_flag][data]
[content:    len_flag + data]
```

`len_flag` packs length and a hex flag into one byte. When `is_hex` is set, a 64-char hex string is stored as 32 binary bytes.

The first 138 bytes (id + pubkey + sig) are contiguous.

Transcoding to JSON wire format is one pass, zero heap allocations. The event never becomes a struct. It arrives as bytes, it leaves as bytes, it is bytes all the way down.

### The rest

**Hex:** Scalar lookup tables. Matters because half of Nostr is hex strings of other Nostr things.

**WebSocket batching:** All events for a REQ get encoded into one batch with EOSE appended, handed to the write task as one message. N events = one TCP write.

**Fanout:** `try_send` to subscribers. Slow clients drop events, the writer doesn't wait.

**Compaction:** Every 6 hours, when tombstones exceed 1,000, a background task rebuilds the files.

**Plugins:** [Compiled read/write policies](docs/PLUGINS.md), composed in source and rebuilt with the relay.

---

## Supported NIPs

| NIP | Description |
|-----|-------------|
| 01 | Basic protocol |
| 09 | Event deletion |
| 11 | Relay info document |
| 17 | Private direct messages (gift wraps) |
| 40 | Event expiration |
| 42 | Client authentication |
| 45 | Event counts |
| 62 | Request to vanish |
| 70 | Protected events |
| 77 | Negentropy sync (server + pull client) |

A valid WebSocket upgrade takes precedence over the NIP-11
`Accept: application/nostr+json` header.

fastr implements the unassigned [deletion-protection proposal](https://github.com/nostr-protocol/nips/pull/2531).
An eligible event signed with exactly one `["no_delete"]` tag survives
same-author deletion requests and author-based vanish purges, including
request-first publication, restart, and compaction. Recipient gift-wrap
deletion, signed expiration, and independent relay policies still apply.
Malformed markers or protected expiration tags receive `invalid:`;
ineligible kinds and protected expiration timestamps above `9223372036854775807`
receive `restricted:`. Existing stored markers are verified before gaining
protection. The proposal has no assigned NIP number, so it is not listed in
NIP-11's `supported_nips`.

---

## Build & run

GRASP Git hosting supports profiles 01, 02, 03, 05, 06, and 08.
See [configuration, coverage, and optional recommendations](docs/GRASP.md).

fastr is written in [Odin](https://odin-lang.org). One package per directory:

```text
src/          Relay packages: storage, Nostr, WebSocket, sync, Git, crypto
cmd/fastr/    Relay entry point and embedded web assets
cmd/genevent/ Signed-event generator
cmd/wsq/      WebSocket query client
tests/        Unit tests, smoke tests, fixtures, and shared test client
tests/bench/  Relay comparison runner, container, and query microbenchmark
deploy/       Service definitions, installer, and production container
docs/         Benchmark results, performance notes, and ideas
vendor/       Downloaded dependencies (just vendor)
```

Unit tests and fixtures live in `tests/unit/<package>/`. The test runner
combines them with source files in a temporary directory, preserving access
to private declarations. Run one suite with `bash tests/run.sh store`;
additional arguments are passed to `odin test`.

Build commands run from the repository root and still write
binaries there. See [benchmark results](docs/BENCHMARKS.md) and
[performance notes](docs/PERFORMANCE.md).

Install [Odin dev-2026-11a](https://github.com/odin-lang/Odin/releases/tag/dev-2026-11a) and put `odin` on your `PATH`.
Building the native dependencies also requires CMake, Clang with C++26 support,
`curl`, `openssl`, and `unzip`.

```sh
just vendor   # one-time: build libsecp256k1 and simdjson
just build    # -> ./fastr
just test     # run all package test suites
```

TLS uses system OpenSSL. Build with `odin build cmd/fastr -define:FASTR_TLS=false`
to omit both `libssl` and `libcrypto`. That build serves plaintext and cannot
connect to `wss://` sync peers. The production container includes TLS, Git,
and curl.

```sh
./fastr                           # serve on 0.0.0.0:8080
./fastr import ./data events.jsonl # bulk import
```

Accepts bare event objects or `["EVENT", {...}]` envelopes, because the world is chaotic and we accept both.

### Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `FASTR_PORT` | `8080` | Listen port |
| `FASTR_ADDR` | `0.0.0.0` | Bind address |
| `FASTR_DATA_DIR` | `./data` | Data directory |
| `FASTR_MAX_CONNECTIONS` | `1024` | Max concurrent connections, including incomplete TLS handshakes |
| `FASTR_MAX_SUBSCRIPTIONS` | `20` | Max subscriptions per connection |
| `FASTR_MAX_FILTERS` | `32` | Max filters per subscription |
| `FASTR_MAX_FILTER_VALUES` | `4096` | Max values in one filter field (`ids`, `authors`, `kinds`, `#x`). ngit puts every PR and issue id of a repository into one filter |
| `FASTR_MAX_LIMIT` | `500` | Max events returned per REQ |
| `FASTR_MAX_MESSAGE_BYTES` | `2097152` | Max WebSocket message size (2 MiB) |
| `FASTR_MAX_CONTENT_LENGTH` | `51200` | Max event `content` length in characters |
| `FASTR_MAX_CONTENT_LENGTH_PER_KIND` | `444:1572864,445:1572864,1059:1572864` | Per-kind `content` limits as `kind:chars` pairs; entries replace the default for their kind. Marmot Welcomes (444, delivered in 1059 gift wraps) and group messages (445) get 1.5 MiB by default |
| `FASTR_COMPACT_INTERVAL` | `21600` | Compaction interval in seconds |
| `FASTR_WHITELIST` | unset | Comma-separated `npub1...` or 64-character hex keys allowed to read and publish over WebSocket after NIP-42 authentication |
| `FASTR_GIFT_WRAPS_REQUIRE_AUTH` | `false` | Set to `true` or `1` to require NIP-42 authentication as a tagged recipient to read kind 1059 |
| `FASTR_SYNC_PEERS` | unset | Comma-separated `ws(s)://` relay URLs to pull-sync from (NIP-77). Empty = disabled |
| `FASTR_SYNC_INTERVAL` | `3600` | Seconds between sync passes |
| `FASTR_NAME` | `fastr` | NIP-11 relay `name`. Set to empty to omit the field |
| `FASTR_DESCRIPTION` | `A high-performance Nostr relay` | NIP-11 relay `description`. Set to empty to omit the field |
| `FASTR_PUBKEY` | unset | NIP-11 admin contact pubkey, as `npub1...` or 64-char hex |
| `FASTR_SELF` | unset | NIP-11 `self`: the relay's own pubkey, as `npub1...` or 64-char hex |
| `FASTR_CONTACT` | admin npub | NIP-11 `contact` (e.g. `mailto:`, URL, npub). Defaults to `FASTR_PUBKEY` encoded as an `npub1...`; set to empty to omit |
| `FASTR_ICON` | `<relay url>/icon.png` | NIP-11 icon URL; the relay serves a built-in icon at `/icon.png`. Set to empty to omit |
| `FASTR_BANNER` | `<relay url>/banner.png` | NIP-11 banner URL; the relay serves a built-in banner at `/banner.png`. Set to empty to omit |
| `FASTR_TOS_URL` | `<relay url>/tos.txt` | NIP-11 `terms_of_service` URL; the relay serves its ToS at `/tos.txt` (override the text with `FASTR_TOS_FILE`). Set to empty to omit |
| `FASTR_SOFTWARE` | `https://github.com/arx-ccn/fastr` | NIP-11 `software` URL. Set to empty to omit the field |
| `FASTR_VERSION` | build version | NIP-11 `version` string. Set to empty to omit the field |

`FASTR_WHITELIST` works without GRASP. Set `FASTR_URL` to the URL clients use
for NIP-42. Unset `FASTR_WHITELIST` to disable this check. An empty list or an
invalid key stops startup.

The whitelist checks the authenticated client, not the event author. Local
JSONL imports and NIP-11 remain available. `FASTR_SYNC_PEERS` is disabled
while the whitelist is active. With private GRASP enabled, WebSocket clients
must pass both checks. Git endpoints follow the [GRASP access rules](docs/GRASP.md#private-service).

By default, clients can read the outer event of stored and new kind-1059 gift
wraps, including recipient tags and ciphertext, without authenticating as a
recipient. Other read rules still apply. [NIP-17](https://github.com/nostr-protocol/nips/blob/master/17.md#relays)
recommends recipient-only reads to protect that metadata. Unset, empty,
`false`, and `0` select public reads. Unrecognized values stop startup.

---

## Deploy

### Quick install

```sh
just vendor && just build
sudo ./deploy/install.sh
```

Auto-detects systemd, OpenRC, dinit, runit, FreeBSD rc.d, or macOS launchd.

---

### systemd

```sh
install -m 755 fastr /usr/local/bin/fastr
useradd -r -s /usr/sbin/nologin fastr
install -d -o fastr -g fastr /var/lib/fastr/data
cp deploy/fastr.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now fastr
```

### OpenRC (Alpine Linux, Gentoo, Artix)

```sh
install -m 755 fastr /usr/local/bin/fastr
adduser -S -D -H -s /sbin/nologin fastr
install -d -o fastr -g fastr /var/lib/fastr/data
install -m 755 deploy/fastr.openrc /etc/init.d/fastr
rc-update add fastr default
rc-service fastr start
```

### dinit (Artix, Chimera Linux)

```sh
install -m 755 fastr /usr/local/bin/fastr
useradd -r -s /usr/sbin/nologin fastr
install -d -o fastr -g fastr /var/lib/fastr/data
install -m 644 deploy/fastr.dinit /etc/dinit.d/fastr
install -m 644 deploy/fastr.env /etc/dinit.d/fastr.env
dinitctl enable fastr
```

### runit (Void Linux)

```sh
install -m 755 fastr /usr/local/bin/fastr
useradd -r -s /usr/sbin/nologin fastr
install -d -o fastr -g fastr /var/lib/fastr/data
mkdir -p /etc/sv/fastr
install -m 755 deploy/fastr.runit /etc/sv/fastr/run
ln -s /etc/sv/fastr /var/service/fastr
```

### FreeBSD

```sh
install -m 755 fastr /usr/local/bin/fastr
pw useradd fastr -s /usr/sbin/nologin -d /nonexistent -c "fastr nostr relay"
install -d -o fastr -g fastr /var/db/fastr/data
install -m 555 deploy/fastr.rc /usr/local/etc/rc.d/fastr
sysrc fastr_enable="YES"
service fastr start
```

### macOS

```sh
install -m 755 fastr /usr/local/bin/fastr
sudo install -m 644 deploy/fastr.plist /Library/LaunchDaemons/com.arx-ccn.fastr.plist
sudo launchctl load -w /Library/LaunchDaemons/com.arx-ccn.fastr.plist
```

### Containers

```sh
podman build --network=host -f deploy/Dockerfile -t fastr .
podman run -d \
  -p 127.0.0.1:8080:8080 \
  -v fastr-data:/data \
  --name fastr \
  fastr
```

Or with Compose:

```sh
podman compose -f deploy/docker-compose.yml up -d
```

`--network=host` may be needed at build time to fetch the Odin toolchain and libsecp256k1. The container itself runs without it, as a non-root user.

---

### TLS

On Linux, fastr serves HTTPS, WSS, and GRASP Git HTTPS on the same listener.
Leave the TLS settings unset to keep plaintext or terminate TLS at a reverse
proxy. A TLS listener does not accept plaintext.

#### Use your own certificate

Set both `FASTR_TLS_CERT_FILE` and `FASTR_TLS_KEY_FILE`. The certificate file
starts with the leaf followed by any intermediate certificates. The PEM key
must be unencrypted and readable by the relay user. Set `FASTR_URL` to the
public WSS URL if it differs from the bind address and port.

After renewal, replace the files or atomically switch their parent symlink to
the new pair, then send `SIGHUP`. If the replacement fails validation, fastr
keeps the current certificate. Reloads do not disconnect existing clients.

#### Let fastr renew the certificate

For a source build, install Go 1.26 or later and run `just build-acme`. Keep
`fastr-acme` next to `fastr`; the container already includes it. The relay
starts the worker itself. Do not configure manual PEM paths in this mode.

Replace `relay.example.com` with your hostname. Point its DNS records at the
relay and make the listener reachable on public TCP 443 at every advertised
address. ACME uses TLS-ALPN-01, so it does not need port 80. Set
`FASTR_ACME_ACCEPT_TOS=1` only after accepting your CA's terms.

```sh
podman run -d --name fastr \
  -p 443:8080 -v fastr-data:/data \
  -e FASTR_ACME_DOMAIN=relay.example.com \
  -e FASTR_ACME_ACCEPT_TOS=1 \
  fastr
```

The default directory is Let's Encrypt production. Set `FASTR_ACME_DIRECTORY`
to an absolute HTTPS directory URL to use another CA or staging. Keep the data
directory across restarts: it holds the ACME account key, certificate, and
retry deadline. In managed mode the default `FASTR_URL` is `wss://<hostname>`.

For systemd, install [`deploy/fastr-tls.conf`](deploy/fastr-tls.conf) as
`/etc/systemd/system/fastr.service.d/tls.conf`, then set your TLS environment
variables in a drop-in. This lets the existing non-root service bind TCP 443
and makes `systemctl reload fastr` send `SIGHUP`. In managed mode, reload
requests early renewal without bypassing the retry deadline.

#### Keep a reverse proxy

**nginx:**

```nginx
server {
    listen 443 ssl;
    server_name relay.example.com;

    ssl_certificate     /etc/ssl/certs/relay.example.com.pem;
    ssl_certificate_key /etc/ssl/private/relay.example.com.key;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

**Caddy** (handles cert renewal automatically):

```caddy
relay.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

---

## Honest footnote

strfry is respectable battle-tested software with years of production scars. If you want safe and proven, run strfry. If you want speed, run fastr.

This is young software, but the numbers are real. The "three years on the biggest relays" achievement is still loading. Beat us by 25% *with the same features* and we'll rename the project to slowstr. We're not even joking.

---

## License

AGPLv3
