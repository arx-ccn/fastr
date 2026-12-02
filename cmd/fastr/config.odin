// Relay configuration, loaded from environment variables at startup.
// Shared read-only across all connections.
package main

import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "core:strconv"
import "core:strings"

import "../../src/nostr"
import "../../src/policy"
import secp "../../src/secp256k1"
import "../../src/tls"
import "../../src/ws"

VERSION :: "0.1.0"

@(private)
Tls_Files :: struct {
	cert, key: string,
}

@(private)
Acme_Config :: struct {
	domain, directory: string,
}

@(private)
Config_Use :: enum {
	Serve,
	Import,
}

Config :: struct {
	// Address/port to bind the TCP listener. Default: 0.0.0.0:8080
	listen_host:                 string,
	listen_port:                 u16,
	tls_files:                   Maybe(Tls_Files),
	acme:                        Maybe(Acme_Config),
	// Maximum concurrent WebSocket connections. Default: 1024
	max_connections:             int,
	// Maximum active subscriptions per connection. Default: 20
	max_subscriptions_per_conn:  int,
	// Maximum filters per REQ message. Default: 32 (ngit sends ~14 per fetch)
	max_filters_per_req:         int,
	// Maximum events returned per filter. Default: 500
	max_limit:                   int,
	// Maximum incoming WebSocket message size in bytes. Default: 2 MiB
	max_message_bytes:           int,
	// Maximum subscription ID length in characters (NIP-01: max 64). Default: 64
	max_subid_length:            int,
	// Maximum number of values in a single filter field. Default: 4096
	// (ngit puts every PR and issue id of a repo into one filter)
	max_filter_values:           int,
	// Directory where the store files live. Default: "./data"
	data_dir:                    string,
	// Relay WebSocket URL used for NIP-42 AUTH verification.
	// Default: derived from listen address. Override with FASTR_URL.
	relay_url:                   string,
	// Seconds between background compaction runs. 0 = disabled. Default: 21600 (6h).
	compact_interval:            u64,
	// Seconds between periodic store-stats log lines. 0 = disabled. Default: 3600 (1h).
	stats_interval:              u64,
	// Maximum records in a single negentropy session. Default: 500_000.
	max_neg_records:             int,
	// Maximum number of tags allowed on an incoming event. Default: 2000.
	max_event_tags:              int,
	// Per-kind content length overrides: MARMOT_KINDS defaults, then
	// FASTR_MAX_CONTENT_LENGTH_PER_KIND (comma-separated `kind:bytes` pairs,
	// which win per kind). NIP-11 reports the kind-1 limit.
	max_content_length_per_kind: map[u16]int,
	// Global default content length limit in bytes. Default: 50 KiB.
	max_content_length:          int,
	// NIP-11 administrative contact pubkey as 64-char lowercase hex.
	// FASTR_PUBKEY accepts npub or hex. "" = absent from the info document.
	pubkey:                      string,
	// NIP-11 contact string (e.g. mailto:, https://, npub). FASTR_CONTACT
	// overrides it verbatim; when unset it defaults to `pubkey` as an npub.
	// "" = absent.
	contact:                     string,
	// NIP-11 icon URL. FASTR_ICON. "" = absent from the info document.
	icon:                        string,
	// NIP-11 banner URL. FASTR_BANNER. "" = absent from the info document.
	// Default: the embedded banner the relay serves itself at /banner.png.
	banner:                      string,
	// NIP-11 terms_of_service URL. FASTR_TOS_URL. "" = absent.
	// Default: the ToS the relay serves itself at /tos.txt.
	tos_url:                     string,
	// Terms-of-service text served verbatim at /tos.txt. Defaults to the
	// embedded DEFAULT_TOS; FASTR_TOS_FILE points at a file to override it.
	tos_text:                    string,
	// NIP-13 minimum proof-of-work difficulty (leading zero bits) required on
	// incoming events. FASTR_MIN_POW. 0 = disabled. Also reported in NIP-11.
	min_pow_difficulty:          int,
	// FASTR_WHITELIST restricts WebSocket access to NIP-42 identities.
	whitelist:                   map[[32]u8]struct{},
	gift_wrap_read:              policy.Gift_Wrap_Read,
	// GRASP-01 git hosting. FASTR_GRASP_ENABLED ("1"/"true"). Off by default.
	grasp_enabled:               bool,
	// Directory holding the hosted bare repos. FASTR_GRASP_DIR. Default: "./repos".
	grasp_dir:                   string,
	// Ceiling on a push body / single inflated git object in bytes.
	// FASTR_GRASP_MAX_PACK_BYTES. Default: 256 MiB.
	grasp_max_pack_bytes:        int,
	// Public base URLs identifying this GRASP service, comma-separated
	// (e.g. "https://relay.example.com"). FASTR_GRASP_URL. Defaults to the
	// HTTP form of relay_url. 30617s must list the service under one of
	// these in both `clone` and `relays` tags.
	grasp_urls:                  []string,
	// NIP-11 repo_acceptance_criteria string. FASTR_GRASP_ACCEPTANCE.
	grasp_acceptance:            string,
	grasp_curation:              string,
	// Seconds an unclaimed refs/nostr/<event-id> ref survives before GC.
	// FASTR_GRASP_NOSTR_REF_TTL. Default: 1200 (20 minutes per GRASP-01).
	grasp_nostr_ref_ttl:         i64,
	grasp_sync:                  bool,
	grasp_sync_plus:             bool,
	grasp_archive:               bool,
	grasp_private:               bool,
	grasp_whitelist:             map[[32]u8]struct{},
	grasp_secret:                [32]u8,
	// Relay-to-relay pull sync. FASTR_SYNC_PEERS: comma-separated ws(s)://
	// relay URLs. Empty = disabled (default).
	sync_peers:                  []string,
	// Seconds between sync passes. FASTR_SYNC_INTERVAL. Default: 3600 (1h).
	sync_interval:               u64,
}

@(private = "file")
env_int :: proc(key: string, default: int) -> int {
	val, found := os.lookup_env(key, context.temp_allocator)
	if !found {
		return default
	}
	n, ok := strconv.parse_int(val)
	return n if ok else default
}

@(private = "file")
env_u64 :: proc(key: string, default: u64) -> u64 {
	val, found := os.lookup_env(key, context.temp_allocator)
	if !found {
		return default
	}
	n, ok := strconv.parse_u64(val)
	return n if ok else default
}

// Standard dotenv behavior: load KEY=value lines from a .env file (default
// "./.env"; FASTR_ENV_FILE overrides the path, "" disables loading). A missing
// file is fine. Existing environment variables always win. Blank lines and
// `#` comments are skipped, `export ` prefixes and quoted values are accepted.
@(private)
load_dotenv :: proc(path: string, allocator: mem.Allocator) {
	data, err := os.read_entire_file_from_path(path, allocator)
	if err != nil {
		return
	}
	for line_raw in strings.split(string(data), "\n", allocator) {
		line := strings.trim_space(line_raw)
		if line == "" || strings.has_prefix(line, "#") {
			continue
		}
		line = strings.trim_prefix(line, "export ")
		eq := strings.index_byte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.trim_space(line[:eq])
		if !valid_env_key(key) {
			continue
		}
		value := strings.trim_space(line[eq + 1:])
		if len(value) >= 2 &&
		   (value[0] == '"' || value[0] == '\'') &&
		   value[len(value) - 1] == value[0] {
			value = value[1:len(value) - 1]
		} else if i := strings.index(value, " #"); i >= 0 {
			value = strings.trim_space(value[:i]) // inline comment
		}
		if _, found := os.lookup_env(key, context.temp_allocator); !found {
			os.set_env(key, value)
		}
	}
}

@(private = "file")
valid_env_key :: proc(key: string) -> bool {
	if key == "" {
		return false
	}
	for c in key {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

load_config :: proc(allocator := context.allocator, use := Config_Use.Serve) -> Config {
	// Dotenv first so every FASTR_* lookup below sees file values (unless the
	// variable is already set in the environment).
	env_file, env_file_found := os.lookup_env("FASTR_ENV_FILE", context.temp_allocator)
	if !env_file_found {
		env_file = ".env"
	}
	if env_file != "" {
		load_dotenv(env_file, context.temp_allocator)
	}

	gift_wrap_read: policy.Gift_Wrap_Read
	raw := os.get_env("FASTR_GIFT_WRAPS_REQUIRE_AUTH", context.temp_allocator)
	switch raw {
	case "true", "1":
		gift_wrap_read = .Recipient
	case "", "false", "0":
		gift_wrap_read = .Public
	case:
		fmt.panicf("FASTR_GIFT_WRAPS_REQUIRE_AUTH: expected true, false, 1, or 0, got %q", raw)
	}

	port := env_int("FASTR_PORT", 8080)
	if port < 0 || port > 65535 {
		port = 8080
	}
	host, host_found := os.lookup_env("FASTR_ADDR", allocator)
	if !host_found {
		host = "0.0.0.0"
	}

	cert, cert_set := os.lookup_env("FASTR_TLS_CERT_FILE", allocator)
	key, key_set := os.lookup_env("FASTR_TLS_KEY_FILE", allocator)
	tls_files: Maybe(Tls_Files)
	if cert_set || key_set {
		tls_files = Tls_Files{cert, key}
	}
	acme := read_acme_config(use, tls_files, allocator)
	relay_url, url_found := os.lookup_env("FASTR_URL", allocator)
	if !url_found {
		if managed, enabled := acme.?; enabled {
			relay_url = fmt.aprintf("wss://%s", managed.domain, allocator = allocator)
		} else {
			scheme := "wss" if cert != "" && key != "" else "ws"
			relay_url = fmt.aprintf("%s://%s:%d", scheme, host, port, allocator = allocator)
		}
	}

	data_dir, dir_found := os.lookup_env("FASTR_DATA_DIR", allocator)
	if !dir_found {
		data_dir = "./data"
	}

	pubkey := ""
	if raw, found := os.lookup_env("FASTR_PUBKEY", context.temp_allocator); found && raw != "" {
		pubkey = parse_pubkey("FASTR_PUBKEY", raw, allocator)
	}

	// FASTR_CONTACT overrides the NIP-11 contact verbatim (set it to "" to omit
	// the field). When unset it defaults to the admin pubkey encoded as an npub.
	contact, contact_found := os.lookup_env("FASTR_CONTACT", allocator)
	if !contact_found {
		contact = ""
		if pubkey != "" {
			if npub, ok := nostr.hex_to_npub(pubkey, allocator); ok {
				contact = npub
			} else {
				contact = pubkey
			}
		}
	}

	// FASTR_ICON overrides the icon URL; set it to "" to omit the field.
	// Default: the embedded icon the relay serves itself at /icon.png.
	icon, icon_found := os.lookup_env("FASTR_ICON", allocator)
	if !icon_found {
		icon = default_asset_url(relay_url, "/icon.png", allocator)
	}

	// FASTR_BANNER overrides the banner URL; set it to "" to omit the field.
	// Default: the embedded banner the relay serves itself at /banner.png.
	banner, banner_found := os.lookup_env("FASTR_BANNER", allocator)
	if !banner_found {
		banner = default_asset_url(relay_url, "/banner.png", allocator)
	}

	// FASTR_TOS_URL overrides the terms_of_service URL; set it to "" to omit.
	// Default: the ToS the relay serves itself at /tos.txt.
	tos_url, tos_url_found := os.lookup_env("FASTR_TOS_URL", allocator)
	if !tos_url_found {
		tos_url = default_asset_url(relay_url, "/tos.txt", allocator)
	}

	// FASTR_TOS_FILE points at a text file whose contents replace the default
	// ToS served at /tos.txt. Panics at startup if the path is unreadable so
	// configuration mistakes surface immediately.
	tos_text := DEFAULT_TOS
	if path, found := os.lookup_env("FASTR_TOS_FILE", context.temp_allocator);
	   found && path != "" {
		data, read_err := os.read_entire_file_from_path(path, allocator)
		if read_err != nil {
			fmt.panicf("FASTR_TOS_FILE: cannot read %q: %v", path, read_err)
		}
		tos_text = string(data)
	}

	min_pow := env_int("FASTR_MIN_POW", 0)
	if min_pow < 0 {
		min_pow = 0
	}

	grasp_enabled := false
	if raw, found := os.lookup_env("FASTR_GRASP_ENABLED", context.temp_allocator); found {
		grasp_enabled = raw == "1" || raw == "true"
	}
	grasp_dir, grasp_dir_found := os.lookup_env("FASTR_GRASP_DIR", allocator)
	if !grasp_dir_found {
		grasp_dir = "./repos"
	}

	grasp_urls_raw, grasp_urls_found := os.lookup_env("FASTR_GRASP_URL", allocator)
	if !grasp_urls_found || strings.trim_space(grasp_urls_raw) == "" {
		grasp_urls_raw = default_asset_url(relay_url, "", allocator)
	}
	grasp_urls := strings.split(grasp_urls_raw, ",", allocator)

	grasp_acceptance, grasp_acceptance_found := os.lookup_env("FASTR_GRASP_ACCEPTANCE", allocator)
	if !grasp_acceptance_found || strings.trim_space(grasp_acceptance) == "" {
		grasp_acceptance_found = false
		grasp_acceptance = "open: any repository announcement listing this service is accepted"
	}
	grasp_curation := os.get_env("FASTR_GRASP_CURATION", allocator)
	archive := env_int("FASTR_GRASP_ARCHIVE", 0) == 1
	private := env_int("FASTR_GRASP_PRIVATE", 0) == 1
	if !grasp_acceptance_found && archive {
		grasp_acceptance = "archive: any repository announcement with a safe identifier is accepted"
	}
	if !grasp_acceptance_found && private {
		grasp_acceptance = strings.concatenate(
			{"whitelisted authenticated users only; ", grasp_acceptance},
			allocator,
		)
	}
	whitelist, configured := parse_whitelist("FASTR_WHITELIST", allocator)
	if configured {
		validate_whitelist(whitelist)
	}
	grasp_whitelist, _ := parse_whitelist("FASTR_GRASP_WHITELIST", allocator)
	secret: [32]u8
	if private && grasp_enabled {
		raw := os.get_env("FASTR_GRASP_SECRET", context.temp_allocator)
		key, ok := grasp_hex_key(raw)
		if !ok || key == ([32]u8{}) || len(grasp_whitelist) == 0 {
			panic(
				"private GRASP requires FASTR_GRASP_SECRET (32-byte hex) and FASTR_GRASP_WHITELIST",
			)
		}
		secret = key
	}

	return Config {
		listen_host = host,
		listen_port = u16(port),
		tls_files = tls_files,
		acme = acme,
		max_connections = env_int("FASTR_MAX_CONNECTIONS", 1024),
		max_subscriptions_per_conn = env_int("FASTR_MAX_SUBSCRIPTIONS", 20),
		max_filters_per_req = env_int("FASTR_MAX_FILTERS", 32),
		max_limit = env_int("FASTR_MAX_LIMIT", 500),
		max_message_bytes = env_int("FASTR_MAX_MESSAGE_BYTES", ws.DEFAULT_MAX_MESSAGE_BYTES),
		max_subid_length = clamp(env_int("FASTR_MAX_SUBID_LENGTH", 64), 1, 64),
		max_filter_values = env_int("FASTR_MAX_FILTER_VALUES", 4096),
		data_dir = data_dir,
		relay_url = relay_url,
		compact_interval = env_u64("FASTR_COMPACT_INTERVAL", 21600),
		stats_interval = env_u64("FASTR_STATS_INTERVAL", 3600),
		max_neg_records = env_int("FASTR_MAX_NEG_RECORDS", 500_000),
		max_event_tags = env_int("FASTR_MAX_EVENT_TAGS", 2000),
		max_content_length = env_int("FASTR_MAX_CONTENT_LENGTH", 50 * 1024),
		max_content_length_per_kind = parse_kind_limits(
			"FASTR_MAX_CONTENT_LENGTH_PER_KIND",
			allocator,
		),
		pubkey = pubkey,
		contact = contact,
		icon = icon,
		banner = banner,
		tos_url = tos_url,
		tos_text = tos_text,
		min_pow_difficulty = min_pow,
		whitelist = whitelist,
		gift_wrap_read = gift_wrap_read,
		grasp_enabled = grasp_enabled,
		grasp_dir = grasp_dir,
		grasp_max_pack_bytes = env_int("FASTR_GRASP_MAX_PACK_BYTES", 256 * 1024 * 1024),
		grasp_urls = grasp_urls,
		grasp_acceptance = grasp_acceptance,
		grasp_curation = grasp_curation,
		grasp_nostr_ref_ttl = i64(env_int("FASTR_GRASP_NOSTR_REF_TTL", 1200)),
		grasp_sync = archive || env_int("FASTR_GRASP_SYNC", 1) == 1,
		grasp_sync_plus = env_int("FASTR_GRASP_SYNC_PLUS", 1) == 1,
		grasp_archive = archive,
		grasp_private = private,
		grasp_whitelist = grasp_whitelist,
		grasp_secret = secret,
		sync_peers = parse_sync_peers(allocator),
		sync_interval = env_u64("FASTR_SYNC_INTERVAL", 3600),
	}
}

@(private = "file")
read_acme_config :: proc(
	use: Config_Use,
	files: Maybe(Tls_Files),
	allocator: mem.Allocator,
) -> Maybe(Acme_Config) {
	domain, configured := os.lookup_env("FASTR_ACME_DOMAIN", context.temp_allocator)
	if use == .Import {
		if domain == "" {
			return nil
		}
		return Acme_Config{domain = strings.to_lower(domain, allocator)}
	}
	tos, tos_set := os.lookup_env("FASTR_ACME_ACCEPT_TOS", context.temp_allocator)
	directory, directory_set := os.lookup_env("FASTR_ACME_DIRECTORY", context.temp_allocator)
	if !configured {
		if tos_set || directory_set {
			fmt.eprintln("fastr: ACME settings require FASTR_ACME_DOMAIN")
			os.exit(1)
		}
		return nil
	}
	when !tls.ENABLED {
		fmt.eprintln("fastr: inbound TLS is disabled in this build")
		os.exit(1)
	}
	if files != nil {
		fmt.eprintln("fastr: ACME and manual TLS certificates are mutually exclusive")
		os.exit(1)
	}
	if !valid_acme_domain(domain) {
		fmt.eprintln("fastr: FASTR_ACME_DOMAIN must be a DNS hostname")
		os.exit(1)
	}
	if tos != "1" {
		fmt.eprintln("fastr: FASTR_ACME_ACCEPT_TOS=1 is required")
		os.exit(1)
	}
	if !directory_set {
		directory = "https://acme-v02.api.letsencrypt.org/directory"
	} else if !valid_acme_directory(directory) {
		fmt.eprintln(
			"fastr: FASTR_ACME_DIRECTORY must be an absolute HTTPS URL without userinfo or a fragment",
		)
		os.exit(1)
	}
	return Acme_Config{strings.to_lower(domain, allocator), strings.clone(directory, allocator)}
}

@(private)
valid_acme_domain :: proc(domain: string) -> bool {
	if len(domain) > 253 ||
	   strings.index_byte(domain, '.') < 0 ||
	   domain[len(domain) - 1] == '.' ||
	   net.parse_address(domain) != nil {
		return false
	}
	remaining := domain
	for label in strings.split_iterator(&remaining, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label) - 1] == '-' {
			return false
		}
		for b in transmute([]u8)label {
			if !(b >= 'a' && b <= 'z' ||
				   b >= 'A' && b <= 'Z' ||
				   b >= '0' && b <= '9' ||
				   b == '-') {
				return false
			}
		}
	}
	return true
}

@(private = "file")
url_hex :: proc(b: u8) -> bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
}

@(private = "file")
valid_url_host :: proc(host: string) -> bool {
	if host == "" {
		return false
	}
	// RFC 3986 registered name, with raw UTF-8 for IDNs as in net/url.
	for b in transmute([]u8)host {
		if b >= 0x80 || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' {
			continue
		}
		if strings.index_byte("-._~!$&'()*+,;=", b) < 0 {
			return false
		}
	}
	return true
}

@(private)
valid_acme_directory :: proc(url: string) -> bool {
	if len(url) <= len("https://") || !strings.equal_fold(url[:len("https://")], "https://") {
		return false
	}
	for b, i in transmute([]u8)url {
		if b <= ' ' || b == 0x7f || b == '#' || b == '\\' {
			return false
		}
		if b == '%' && (i + 2 >= len(url) || !url_hex(url[i + 1]) || !url_hex(url[i + 2])) {
			return false
		}
	}
	authority := url[len("https://"):]
	if end := strings.index_any(authority, "/?"); end >= 0 {
		authority = authority[:end]
	}
	if authority == "" || strings.index_byte(authority, '@') >= 0 {
		return false
	}
	port := ""
	if authority[0] == '[' {
		end := strings.index_byte(authority, ']')
		if end < 2 ||
		   net.parse_address(authority[1:end]) == nil ||
		   strings.index_byte(authority[1:end], ':') < 0 {
			return false
		}
		port = authority[end + 1:]
	} else {
		end := strings.index_byte(authority, ':')
		host := authority
		if end >= 0 {
			host, port = authority[:end], authority[end:]
		}
		if !valid_url_host(host) {
			return false
		}
	}
	if port == "" {
		return true
	}
	if port[0] != ':' || len(port) == 1 {
		return false
	}
	number: u32
	for b in transmute([]u8)port[1:] {
		if b < '0' || b > '9' {
			return false
		}
		number = number * 10 + u32(b - '0')
		if number > u32(max(u16)) {
			return false
		}
	}
	return number != 0
}

// Parse FASTR_SYNC_PEERS: comma-separated relay URLs, whitespace-trimmed,
// empties dropped. URL validity is checked per peer at startup.
@(private = "file")
parse_sync_peers :: proc(allocator := context.allocator) -> []string {
	raw, found := os.lookup_env("FASTR_SYNC_PEERS", context.temp_allocator)
	if !found || strings.trim_space(raw) == "" {
		return nil
	}
	parts := strings.split(raw, ",", allocator)
	out := make([dynamic]string, 0, len(parts), allocator)
	for part in parts {
		url := strings.trim_space(part)
		if url != "" {
			append(&out, url)
		}
	}
	return out[:]
}

// Default terms-of-service text served at /tos.txt when FASTR_TOS_FILE is unset.
DEFAULT_TOS :: `fastr relay - Terms of Service

Do whatever you want. Seriously.

This relay is provided as-is, with no warranty of any kind. We are not
responsible for what you publish, fetch, or do with it - that's on you, and
whatever laws apply to you.

That said: this is our relay, and we reserve the right to remove any content we
consider immoral, illegal, or otherwise unwelcome, and to block any pubkey, at
our sole discretion and without notice.

Don't like it? Run your own relay. It's free software and it goes brrr.`

// Default URL for an asset the relay serves itself (e.g. "/icon.png",
// "/banner.png", "/tos.txt"): derive the HTTP URL from the relay's WebSocket
// URL (ws -> http, wss -> https). `path` must start with '/'.
@(private = "file")
default_asset_url :: proc(
	relay_url: string,
	path: string,
	allocator := context.allocator,
) -> string {
	url := relay_url
	scheme := "http"
	switch {
	case strings.has_prefix(url, "wss://"):
		scheme = "https"
		url = url[6:]
	case strings.has_prefix(url, "ws://"):
		url = url[5:]
	case strings.has_prefix(url, "https://"):
		scheme = "https"
		url = url[8:]
	case strings.has_prefix(url, "http://"):
		url = url[7:]
	}
	url = strings.trim_suffix(url, "/")
	return fmt.aprintf("%s://%s%s", scheme, url, path, allocator = allocator)
}

// Accept npub or hex. Return lowercase hex for NIP-11 and whitelist parsing.
@(private = "file")
parse_pubkey :: proc(key, raw: string, allocator := context.allocator) -> string {
	if strings.has_prefix(raw, "npub1") {
		hex, ok := nostr.npub_to_hex(raw, allocator)
		if !ok {
			fmt.panicf("%s: invalid npub %q", key, raw)
		}
		return hex
	}
	if len(raw) != 64 {
		fmt.panicf("%s: expected npub or 64 hex chars, got %q", key, raw)
	}
	for i in 0 ..< len(raw) {
		c := raw[i]
		switch c {
		case '0' ..= '9', 'a' ..= 'f':
		// ok
		case 'A' ..= 'F':
		// lowercased below
		case:
			fmt.panicf("%s: bad hex character %q in %q", key, rune(c), raw)
		}
	}
	return strings.to_lower(raw, allocator)
}

@(private = "file")
parse_whitelist :: proc(
	key: string,
	allocator := context.allocator,
) -> (
	map[[32]u8]struct{},
	bool,
) {
	raw, found := os.lookup_env(key, context.temp_allocator)
	if !found {
		return nil, false
	}
	allowed := make(map[[32]u8]struct{}, allocator)
	for item_raw in strings.split_iterator(&raw, ",") {
		item := strings.trim_space(item_raw)
		if item == "" {
			continue
		}
		hex := parse_pubkey(key, item, context.temp_allocator)
		pk, ok := grasp_hex_key(hex)
		assert(ok)
		allowed[pk] = {}
	}
	return allowed, true
}

@(private = "file")
validate_whitelist :: proc(allowed: map[[32]u8]struct{}) {
	if len(allowed) == 0 {
		fmt.panicf("FASTR_WHITELIST: expected at least one pubkey; unset to disable")
	}
	ctx := secp.context_create(secp.CONTEXT_NONE)
	assert(ctx != nil, "secp256k1 context_create failed")
	defer secp.context_destroy(ctx)
	for pk in allowed {
		key := pk
		parsed: secp.Xonly_Pubkey = ---
		if secp.xonly_pubkey_parse(ctx, &parsed, &key[0]) != 1 {
			fmt.panicf("FASTR_WHITELIST: invalid x-only pubkey %x", key)
		}
	}
}

// Return the effective max content length for a given event kind.
content_limit_for_kind :: proc(cfg: ^Config, kind: u16) -> int {
	if limit, ok := cfg.max_content_length_per_kind[kind]; ok {
		return limit
	}
	return cfg.max_content_length
}

// Marmot (MLS over Nostr) Welcomes (444) and group messages (445) carry
// MLS commits and ratchet trees that grow with group size, so they get a
// larger content limit than the global default. KeyPackages keep it.
// Welcomes reach relays inside NIP-59 gift wraps (1059), so 1059 gets the
// same limit; NIP-17 DMs share that kind and inherit it.
MARMOT_KINDS :: [?]u16{444, 445, 1059}
MARMOT_CONTENT_LENGTH :: 1536 * 1024

// Build per-kind limits: Marmot defaults, then `kind:bytes,kind:bytes,...`
// from an env var (env entries replace defaults for the same kind).
// Panics at startup if any token is malformed so configuration mistakes
// surface immediately.
parse_kind_limits :: proc(key: string, allocator := context.allocator) -> map[u16]int {
	raw, found := os.lookup_env(key, context.temp_allocator)
	m := make(map[u16]int, allocator)
	for kind in MARMOT_KINDS {
		m[kind] = MARMOT_CONTENT_LENGTH
	}
	if !found || raw == "" {
		return m
	}
	it := raw
	for entry_raw in strings.split_iterator(&it, ",") {
		entry := strings.trim_space(entry_raw)
		if entry == "" {
			continue
		}
		colon := strings.index_byte(entry, ':')
		if colon < 0 {
			fmt.panicf("%s: missing ':' separator in entry %q", key, entry)
		}
		kind_str := strings.trim_space(entry[:colon])
		limit_str := strings.trim_space(entry[colon + 1:])
		kind, kind_ok := strconv.parse_uint(kind_str)
		if !kind_ok || kind > uint(max(u16)) {
			fmt.panicf("%s: bad kind in entry %q", key, entry)
		}
		limit, limit_ok := strconv.parse_int(limit_str)
		if !limit_ok {
			fmt.panicf("%s: bad byte limit in entry %q", key, entry)
		}
		m[u16(kind)] = limit
	}
	return m
}
