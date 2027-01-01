# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.105.0] - 2027-01-01

### Changed

- A vault backup is written whole or not at all, and is owner-only even when
  it replaces a file others could read. Its destination must be a regular
  file: a symlink is replaced, not followed.
- On macOS the vault lock and the ignored-by field record the short host name,
  without `.local` or a domain.
- `opca` export commands expand `~` in an output path.
- The log line for a failed `op` call gives its exit code and time, not `op`'s
  message, which is in the error reported.
- The ACME broker logs, under its own name rather than `wslib_*`, each address
  it listens on, connections cut off when it stops, and an API key it could not
  use and replaced, which opCA refuses until it is enrolled or paired again.
  A log filter on `wslib_tls`, `wslib_service` or `wslib_http_server` misses
  them.

### Security

- The desktop app and `opca` now bundle OpenSSL 4.1.1, up from 3.5.5, which had
  known vulnerabilities. The broker still uses the system's OpenSSL.
- The TLS, HTTP and AWS libraries are updated past their published advisories.

## [0.104.0] - 2026-11-17

### Added

- An external certificate can be deleted, in any status, from its row on the
  External tab, its page or `opca cert delete --external -s <serial>`. Its
  1Password item is archived.

### Changed

- The interface icons come from `@wired-square/icons`, Wired Square's own
  set, replacing glyphs adapted from Feather and Lucide. The kit's copy,
  clear and colour-scheme glyphs are replaced the same way.
- CI reads the `mirror.wiredsquare.com` cargo and npm mirror without a
  token: it is public.
- The release build signs the opca-acme app with the Wired Square
  code-signing leaf from organisation secrets instead of 1Password.
  `scripts/build-acme-app.sh` reads it from `WIRED_SQUARE_SIGNING_CERT` and
  `WIRED_SQUARE_SIGNING_KEY` when set, and the root from
  `WIRED_SQUARE_APPS_ROOT`.
- `scripts/build-acme-app.sh` signs and packs the app archive with
  `wslib-appliance-xtask` 0.2.8 instead of ApplianceOS's scripts, so it no
  longer needs an ApplianceOS checkout, OpenSSL or `jq`.
- `npm run release:rebuild` keeps the existing draft release and its notes
  instead of creating another draft.

### Fixed

- Inspect on the Certificates, CSR and CRL pages accepts pasted PEM whose
  lines are indented.
- An external certificate imported under a title other than its CN opens
  in the app: its page, private key and CSR generation look up the item by
  that title, and `opca cert list` shows that title.
- `opca cert import --external` refuses a certificate this CA signed instead
  of importing it as one of its own.

## [0.103.0] - 2026-11-07

### Added

- opCA can pause an ACME broker and resume it, from its ⋮, its page or
  `opca broker pause|resume <id>` (`POST /v1/pause` and `/v1/resume`). A
  paused broker refuses new orders and finalising with a 503 until resumed,
  across restarts, while revocation, the CRL and its subordinate's renewal
  carry on, and its own page says it is paused. opCA records the state each
  broker last reported (schema v21), and a paused broker needs attention on
  the dashboard and in the Lambda.
- The ACME broker serves its subordinate's certificate and its leaves' CRL,
  DER, at `/ca.crt` and `/crl` on a plain-HTTP `pki` listener (`pki_listen`,
  `[::]:80`, in `broker.toml`; 8080 in the app, its host port read from
  `APPLIANCE_LISTENER_PKI_PORT`), cached for the CRL's remaining life, and
  over HTTPS on the ACME listener too. Both answer 404 before enrolment and
  once the subordinate is revoked.
- The ACME broker signs a CRL of its revoked, unexpired leaves with the
  subordinate's key, valid for 4 days and signed again daily, at once after
  any revocation, and when the subordinate changes. Its number only rises; a
  box backup carries it, and a restore keeps the higher one.
- Certificates the ACME broker issues point at its CRL and its CA certificate
  (`http://<host>:<pki port>/crl` and `/ca.crt`, the port left out when it
  is 80), on the port the console maps.
- The dashboard's ACME Servers tile lists each issued certificate due for
  renewal: past two-thirds of its life, with no later certificate for the same
  names, until 14 days after it expires. Each shows its broker and the days
  left, and opens the broker's page.
- opCA can have a broker revoke one of its leaves:
  `POST /v1/issued/{serial}/revoke` with an RFC 5280 reason, answered with the
  revoked row once the CRL is signed afresh. A leaf of another subordinate is
  a 404, and one already revoked is answered as it stands.
- Once connected, opCA syncs its ACME brokers in the background: each active
  broker is asked for its status and what it issued, the database is stored
  once if any answered, and the dashboard and ACME pages refresh. It is
  skipped while the lock is held elsewhere, and a broker that doesn't answer
  is only logged.
- The ACME Servers page revokes an issued certificate from its right-click
  menu, or its ⋮, with a reason picker, and shows it revoked at once; an
  unreachable broker leaves the dialog open with the error and changes
  nothing. `opca broker revoke-cert <id> <serial> [--reason …]` does the same.
- Clicking an ACME server opens its own page, with Back to list: its domains,
  state, subordinate expiry, last contact and URL, its Status, Renew and
  Revoke, and the certificates it issued, revoked from their right-click menu
  or ⋮. It replaces the row that expanded on ACME Servers.
- The `opca-acme` app's page shows the CA certificate and CRL URLs, and the
  CRL's last and next update.
- `contrib/acme-client/` is a lego container, configured from `.env`, that
  orders a certificate from the ACME broker or any RFC 8555 server over
  http-01, tls-alpn-01 or a lego DNS provider, renews it on an interval and
  runs a hook after each issue. `ACME_ONCE=1` makes one pass for cron. Its
  POSIX `sh` entrypoint can be copied into another app's image.
- The CA's init and Configuration tabs set a default lifetime per
  certificate type (Web Server, VPN Server, VPN Client, Device), blank
  meaning Certificate Days, and the Database page lists them. New certificates
  are pre-filled with their type's lifetime.
- The ACME broker ships as the `opca-acme` ApplianceOS app (arm64): a
  signed image with the `api` (9443) and `acme` (8443) listeners and a `data`
  volume, its `host` and `domains` set as app options. Until `host` is set it
  stays healthy and says it needs one. Its box backups are hot, through the
  console's backup hook: `acme.db` and the enrolment, never the subordinate
  key, restored all or nothing. `scripts/build-acme-app.sh` builds the image
  and packs it with a signed index for a test install.
- The `opca-acme` app has a page, opened from the console's Apps list, for
  every role: the broker's state, host, domains and subordinate, then what it
  has issued, newest first, with each certificate's names, serial, validity
  and status (valid, expiring in its last third, expired, or revoked with the
  reason), filtered by revocation. It is read-only: revoke in opCA. It sits
  in the appliance shell: the console's masthead and brand, its app switcher,
  and the scheme the console chose.
- While the broker is enrolling, an admin can issue a new pairing URI from
  the `opca-acme` app's page, as `opca-acme pairing` does. It replaces the
  code before it, a locked-out one included, and is shown masked, with Reveal
  and Copy, until the page is reloaded. Other roles see that an admin can
  issue one.
- Each release carries the `opca-acme` app for arm64 and amd64, signed as the
  `wired-square` source every ApplianceOS image ships, so it installs from
  Apps › Install with no source to add. `scripts/build-acme-app.sh --source
  wired-square` signs with the leaf in 1Password, never writing its key out,
  and refuses a leaf that isn't a code-signing leaf of the shipped root.
- The ACME broker answers ACME (RFC 8555) itself at `/acme/directory`:
  accounts, key changes and deactivation, orders validated in the background
  over http-01, dns-01 or tls-alpn-01, finalising, certificate download, and
  revocation by the account or the certificate's own key, which opCA sees on
  its next sync. Wildcards need dns-01, IP addresses are refused, and names
  outside the permitted domains are refused at the order. A stale nonce is
  refused in Let's Encrypt's words, so acme.sh retries it after a restart.
- The ACME broker keeps its own issuance store, `acme.db` in its state
  directory: ACME accounts, orders, authorisations, challenges and the
  certificates it issues, each with a cursor for opCA to sync from. Statuses
  move only as RFC 8555 draws them.
- The dashboard asks for renewal of certificates that expire within 30 days,
  opening the Expiring Soon list.
- The ACME broker lists what it has issued at `GET /v1/issued?after=<cursor>`,
  a page at a time, and its status counts the certificates issued and
  revoked. The cursor moves on revocation too, so a revoked certificate comes
  back to a client that has already synced it.
- The `opca-acme` app's page and status show the opCA API's URL and the ACME
  directory, on the host ports the console mapped, once `host` is set.
- The `opca-acme` app answers `GET /apps/opca-acme/api/status` and
  `GET /apps/opca-acme/api/issued?before=<cursor>&revoked=<bool>` (newest
  first, a page at a time) on its console socket, for any caller the console
  vouches for in `appliance-identity`; without one, 401.
- The ACME broker can issue from a CSR for an order. The CSR must verify,
  name exactly the order's DNS names, all within the permitted domains, and
  not reuse the account key. The leaf is `serverAuth` only, lasts the
  configured days (never past the cap or the subordinate), and is served with
  the subordinate.
- The ACME broker can validate http-01, dns-01 and tls-alpn-01 challenges
  itself. http-01 follows up to 10 redirects, only to ports 80 and 443, and
  reads at most 1 KiB.
- The ACME broker serves its own ACME listener on `acme_listen`, with a
  certificate for `host` that it issues from the subordinate: on each new
  chain, at start, and two-thirds through its 30 days. A renewal reaches the
  open listener at once, and revocation or a reopen stops it.
- `scripts/build-broker-deb.sh --platform linux/arm64|linux/amd64` builds the
  ACME broker's `.deb` for either architecture.
- `scripts/build-acme-app.sh` builds the app's page first, so it needs npm
  and the Wired Square mirror; the image serves it gzipped, under
  `/apps/opca-acme/`.
- opCA keeps the list of certificates each ACME broker has issued, synced
  whenever it talks to the broker, and the ACME Servers page shows it per
  broker with each certificate's names, expiry and state. A failed sync is
  logged and never fails the call. The CA database moves to schema v19;
  older dumps import unchanged.
- `opca ca init` takes `--web-server-days` (default 90), `--vpn-server-days`
  and `--vpn-client-days` (365) and `--device-days`, and `opca database
  config-set` takes `web_server_days`, `vpn_server_days`, `vpn_client_days`
  and `device_days` (`=0` falls back to `days`).

### Changed

- A prerelease tag (`v1.2.3-dev.4`) builds the desktop app and the ACME
  broker's `.deb`, not the `opca-acme` app archives, as a draft prerelease.
- The `opca-acme` app serves its page, API and backup hooks through the
  appliance chassis (`wslib-appliance-server`), at the fixed base
  `/apps/opca-acme/`. `hooks.sock` answers only the console's uid
  (`APPLIANCE_CONSOLE_UID`, root by default), hanging up on any other peer,
  and `app.sock` serves any other as nobody. A malformed `appliance-identity`
  is a 400, and `healthz` carries neither the state nor the ports.
- The ACME broker no longer needs step-ca, and the `.deb` no longer depends on
  it. `step_ca` in `broker.toml` is now refused, the status reports
  `acme_down` in place of `step_ca_down`, and the versions no longer name
  step-ca. The ACME directory moves to `/acme/directory`.
- Certificates take their type's default lifetime from the CA config, else
  the CA's `days`, and server types stay capped at 825 days. A new CA issues
  Web Server certificates for 90 days and VPN Server and VPN Client ones for
  365. The CA database moves to schema v20, which sets an existing CA's Web
  Server lifetime to 90 days (or its `days` if lower) and leaves the other
  types on `days`.
- The ACME broker ignores a CSR's subject, as Let's Encrypt does, so CSRs
  carrying O, C or ST (TrueNAS's) are no longer refused. The leaf's subject
  is a lone CN: the CSR's if it is one of its names, else the first name of at
  most 64 octets, else empty with the SAN critical.
- Releases land on `main` only through a PR. `npm run release:patch` (or
  `:minor`, `:major`) runs `release.js prepare` on a feature branch: it bumps
  the version, dates the `[Unreleased]` notes and commits the bump to the
  branch, with no tag, push or prompt. Merging the PR makes `release.yml` tag
  the new version and build its draft release. `release:rebuild` runs on a
  clean `main` and only moves the current tag and pushes it.
- The ACME broker's page shows issued certificates' serials in upper-case
  hex, as `openssl x509 -serial` prints them, rather than as 39-digit
  decimals. The subordinate's serial stays decimal, as opCA shows it.

### Fixed

- The macOS Intel build is produced again; 0.102.4 shipped without one.
- A broker re-enrolled after `enrol --reopen` no longer sends opCA the certificates its earlier
  subordinate issued, in the issued list or the status counts.

## [0.102.4] - 2026-10-28

### Added

- A certificate can be published to the public store as `certs/<CN>.pem`, for
  a server that made its own key to fetch. A CN names its latest certificate,
  and publishing one unpublishes the others with that CN. Revoked, expired and
  CA certificates are refused. Renewing a published certificate publishes the
  renewal; if that upload fails, the renewal stands and the failure is
  reported. The CA database records when each was published (schema v18).
- A subordinate CA can be signed from a CSR for a list of permitted domains:
  path length 0, `serverAuth` only, and critical name constraints that permit
  those domains and exclude every IP address. It lasts 90 days unless asked
  otherwise, and never past the root. The CSR's own names are not copied, and
  a CSR naming a host outside the domains is refused.
- The CA database records each subordinate in a new `brokers` table (schema
  v17), ready for the ACME broker that will hold it. One signed by hand has no
  broker URL.
- The notification Lambda warns about an ACME broker whose subordinate expires
  within 30 days, or that opCA hasn't reached in over 35 days or ever. Revoked
  brokers and subordinates signed by hand are skipped.
- A subordinate is renewed from a fresh CSR and keeps its record and domains;
  renewing it for other domains needs the change confirmed. Revoking it, by its
  own command or from the certificate list, puts it on the CRL and marks its
  record revoked. Renew and Rekey on the certificate list refuse a subordinate.
- `opca subordinate sign`, `renew`, `revoke` and `list`.
- `opca cert publish <serial|CN>`, and a Published column in `opca ca list`.
  `opca cert renew` says where it republished, or why it couldn't.
- The certificate detail shows a Published badge and when, and offers Publish
  for a valid certificate with a CN that isn't a CA. After a renew, the new
  certificate's page says where the renewal was published, or why publishing it
  failed, and Publish retries it. Bulk renew logs a failed republish in the
  Activity Log.
- The CSR page's Sign tab offers Subordinate CA, asking for the permitted
  domains in place of a common name and alternative names, and now asks for
  the certificate type first. The certificate detail shows a certificate's
  permitted and excluded names.
- `opca-acme-api`, the versioned wire types of the API between opCA and an
  ACME broker: enrolment, status, renewal CSR, chain push, revoke, and the
  error body.
- `opca-acme-broker`, a daemon that holds an opCA subordinate CA on a LAN host
  and issues ACME certificates through step-ca, configured by
  `/etc/opca-acme/broker.toml`. On its first start it makes the subordinate's
  EC P-256 key (unencrypted, owner-only) and CSR, its API certificate and a
  one-time pairing code, and logs the `opca-enrol://` pairing URI, which pins
  the API key. Later starts reuse them.
- Enrolment: `GET /v1/enrolment` offers the broker's CSR, host and configured
  domains, and `POST /v1/enrolment` takes the pairing code, the signed chain,
  opCA's operator key pin and the issuance settings. Input that doesn't fit the
  broker's key, the subordinate's name constraints or the configured domains,
  or whose domains don't cover the broker's host, is refused before the code is
  tried, so it costs no attempt. The enrolment survives restarts.
- Once enrolled, the API admits only opCA: the TLS handshake needs a client
  certificate that chains to the enrolled root and carries the operator key
  pinned at enrolment, so the root's other certificates are refused. The switch
  needs no restart. The broker then serves `GET /v1/status`, `POST /v1/csr` (a
  fresh CSR over the same key), `PUT /v1/chain` (a renewed chain from the same
  root, checked as at enrolment) and `POST /v1/revoke`, and the enrolment
  routes answer 404. A revoked broker stays revoked and answers only status and
  revoke.
- The broker runs step-ca 0.28.1 or newer as its child, configured from the
  enrolment: the subordinate as the intermediate, one ACME provisioner with the
  enrolled challenges and leaf lifetimes, and a name policy allowing only the
  permitted domains and their subdomains. A new chain reloads it in place, a
  revoke stops it, and if it dies it is restarted after 10 seconds.
  `broker.toml` takes `step_ca` (default `/usr/bin/step-ca`) and `acme_listen`
  (default `[::]:443`), and the status reports whether step-ca is issuing, and
  its version.
- `opca-acme`, the broker's command line, run as root or as the broker's user;
  from root it switches to that user first. `pairing` issues a new pairing code
  and prints its URI. `status` shows the mode, the code, the subordinate's
  serial and expiry, and whether the broker and step-ca are running.
  `enrol --reopen` (root only) archives the enrolment and step-ca's state,
  replaces the subordinate key, issues a new code and has the running broker
  wait for enrolment again, keeping its API key.
- The broker ships as a `.deb` with each release: both binaries, an
  `opca-acme` system user, a hardened systemd unit (`systemctl reload`
  re-reads the state) and a commented `broker.toml`, depending on
  `step-ca (>= 0.28.1)`. It isn't started on install: set `host`, then
  `systemctl enable --now opca-acme-broker`. See `docs/acme-broker.md`.
- opCA enrols an ACME broker from its pairing string. It checks the broker's
  key against the pin before sending the code, shows the broker's host, key and
  domains, then signs the subordinate and hands it over. Domains set on the
  broker can't be changed in opCA. If the broker doesn't take the subordinate,
  enrolling again sends the same one rather than signing another. The first
  broker call creates a `CA_Operator` item holding the key opCA presents to its
  brokers; the client certificate for it lasts a day and isn't recorded.
- Brokers are renewed one at a time or all together: each makes a fresh CSR
  over its key, and opCA signs it and pushes the chain. A broker asking for
  other domains is renewed only once they are confirmed, and one that can't be
  reached is reported, never skipped. Revoking a broker puts its subordinate on
  the CRL, regenerates the CRL and tells the broker to stop issuing. The
  revocation stands if the broker can't be reached; revoking again tells it.
- An ACME Servers page lists brokers with their state, domains, subordinate
  expiry and last contact, and enrols, renews, revokes and checks them. A
  dashboard tile flags a broker whose subordinate expires within 30 days, that
  hasn't been heard from in over 35 days, or that was signed but never
  delivered.
- `opca broker enrol`, `list`, `status`, `renew` (one, or `--all`) and
  `revoke`.
- `contrib/cert-fetch.sh`, for a server to fetch its published certificate
  under a timer: it installs the certificate only if it chains to the CA, is
  not on the CA's verified CRL, has not expired, matches the server's key and
  outlasts the installed one, then runs an optional reload command. Any
  failure keeps the installed file, exits non-zero and posts to Slack, like
  `openvpn-crl-fetch.sh`.
- `docs/cert-delivery.md`: setting up a server to fetch its published
  certificate, from its own key and CSR to a systemd timer or cron job.

### Changed

- Building needs Rust 1.99, pinned by `rust-toolchain.toml` and declared as the
  crates' `rust-version`; CI installs the same toolchain.
- The crates are on the Rust 2024 edition, with Cargo's resolver 3, which
  picks dependency versions that build on the declared `rust-version`.
- The Connect page asks for the account first, then the vault. Each has a
  Browse button, and vaults are listed only when you press it, for the account
  in the field; a Recent logins dropdown fills both fields.
- Tauri is updated to 2.12.
- The MCP dev harness's page code now comes from `@wired-square/mcp-bridge`
  0.1.0, beside `wslib-mcp` 0.2.0, instead of copies kept in step by tests.
- Holding a quit until 1Password work finishes now comes from `wslib-tauri`
  0.1.0's quit guard; the app menu reads "Quit opCA" as before.
- Inspect reads a certificate's, CSR's or CRL's signature algorithm, key and
  CA flag from the parsed structure rather than OpenSSL's text. Ed25519 keys
  now say "Ed25519" with no bit count, and subjects and issuers are written in
  RFC 4514 form (`EMAIL=` in place of `emailAddress=`, special characters
  escaped). The text dump is unchanged.
- DKIM records are split into 255-octet TXT strings by `wslib-dns`, which
  splits only between characters and escapes quotes and backslashes.
- The colour scheme follows macOS unless you pick light or dark: the header
  and Connect page offer system, light and dark.
- Copyable detail values use the row's width again, instead of wrapping short
  values such as "CA" mid-word.
- The frontend's colour tokens now use the kit's `--app-*` names and reach the
  page through the kit's adopted-stylesheet theme and `data-app-scheme`; the
  saved dark or light choice carries over.
- Dialogs are now the kit's native modal dialogs, closed with Escape or their
  own buttons; the corner × and closing on a click outside are gone.
- A copyable detail value is now the kit's copy button, and says "Copied" only
  once the clipboard has taken the value.
- The text dump, PEM, DNS record, SAN and log copy buttons are now their
  section's label, and likewise say "Copied" only once the clipboard has the
  value.
- The stored-item tags (certificate, chain, private key, CRL, DKIM fields) say
  "Copied", and record the copy in the audit log, only once the clipboard has
  the value; a refused write records nothing.
- Search fields are the kit's search input, with a labelled clear button.
- 1Password access now goes through `wslib-1password`. Item fields reach `op`
  on stdin when an item is created, every call names the vault by id, a title
  two items share fails naming both ids, and a signed-out `op` is reported
  rather than read as an empty vault. Storing the CA database, the CRL and the
  OpenVPN item takes one `op` call where it took two, and the OpenVPN and DKIM
  pages read their item once instead of once per field.
- The MCP dev harness now comes from `wslib-mcp` 0.1.0 on the private
  `wired-square` cargo registry, replacing the `wslib-ai-mcp` git dependency.
  It adds a read-only `console` tool for the page's errors and warnings.
- Action menus and pickers are now the kit's, drawn in the platform's top
  layer; a disabled menu item can now be reached with the arrow keys.
- Table selection and its tickboxes are now the kit's.
- The harness's Tauri event bridge now comes from `wslib-mcp`'s `tauri-bridge`
  feature, replacing opCA's own.
- Builds fetch `wslib-mcp` from the registry instead of over SSH; CI reads it
  through the registry mirror and no longer loads the `wslib-ai-rs` deploy key.
- CSRs are now built by `wslib-crypto-ca` 0.1 from the `wired-square`
  registry, signed through the `rustls-openssl` provider, and a CSR's SANs are
  read without OpenSSL FFI.
- Dates and the UTC / Local / Relative toggle are now the kit's; the strings
  shown are unchanged.
- Action outcomes, page errors and a page that fails to render are now the
  kit's notices and screen boundary. A failure reads as one sentence, such as
  "Save failed: vault locked", and stays until that action next succeeds; the
  Dismiss button on single-action outcomes is gone.
- Certificates are now issued by `wslib-crypto-ca`, with one profile per
  certificate type; the extensions issued are unchanged. A SHA-1-signed CSR can
  still be read, but signing it is refused, as the provider has no SHA-1.
- CRLs are now built and read by `wslib-crypto-ca` instead of OpenSSL FFI. The
  CRL now writes the Authority Key Identifier before the CRL Number, and
  carries one even when an imported CA certificate has no subject key
  identifier. The stored CRL issuer keeps its one-line `CN=…, C=…` form.
- `openssl` is now 0.10.81, and subject text is read with `to_string` instead
  of the deprecated `as_utf8`, so the workspace builds without warnings.
- DKIM keys published in DNS are now read with `wslib-dns-mail`'s DKIM
  parser and compared decoded, so a key split by whitespace still matches.
- CRL metadata in the CRL inspector is read by `wslib-crypto-ca` rather than
  through an OpenSSL-parsed CRL. The text dump stays on OpenSSL.
- Certificate and CA keys are now generated by `wslib-crypto`; DKIM keys stay
  on OpenSSL.
- Local CA database backups are written through `wslib-file-atomic`, still
  replaced whole and readable by their owner alone.
- The frontend now depends on `@wired-square/kit` 0.2.0, fetched from the
  `mirror.wiredsquare.com` npm mirror, and loads its stylesheets ahead of
  opca's own.
- The ACME broker admits only opCA's operator through `wslib-tls` 0.2.3's
  pinned client auth instead of its own verifier.
- The ACME Servers page's table now looks like the certificate list: state
  and concerns as status pills, the broker's name over its URL, and the UTC /
  Local toggle on the dates. Long dates wrap rather than scrolling the table
  sideways.

### Fixed

- Verifying a DKIM record now reports "No TXT record found" when none is
  published, instead of a DNS lookup failure; a lookup that fails (SERVFAIL,
  REFUSED, timeout) is reported as a DNS error. Lookups go through `wslib-dns`.
- A CSR whose EC key carries explicit curve parameters, as macOS LibreSSL's
  `openssl req -newkey ec` makes, is now refused with "EC keys must use a named
  curve" instead of a signature error.
- `settings.json` is now replaced atomically and readable by its owner alone.
- The vault lock now excludes a second holder. `op` allows two items one title,
  so creating `CA_Lock` never failed: the lock 1Password created first now wins
  and a loser deletes its own copy, and release and stale-lock breaking address
  the lock by id, so duplicates no longer fail with "More than one item matches".
- A vault backup no longer carries `CA_Lock`, and a restore skips one an older
  backup carries, so restoring a backup the app took no longer locks the new
  vault for five minutes.
- Opening or restoring an older backup that carries `CA_Lock` no longer counts
  the lock as a certificate in its item counts.
- An `op` call 1Password refuses as racing another write (409 Conflict) is
  made once more, so lock contention no longer fails the holder's own write.
- Uploads to an `rsync://` or `sftp://` public store are now world-readable
  (0644), so a web server running as another user can serve the CA
  certificate, CRL and published certificates. Private-store and backup uploads
  are set owner-only (0600).
- Quitting while a change holds the vault lock now waits for it to finish,
  rather than exiting between its steps and leaving `CA_Lock` held until it
  goes stale. A restore in progress holds a quit the same way. A quit waits at
  most until the lock's TTL runs out.
- Saving a blank store in the CA's Stores settings now clears it; before, the
  old store stayed and the save looked as if it worked.
- Saving a blank field in the CA's Configuration settings now clears it;
  before, the old value stayed.
- Apple Development is no longer offered when signing a CSR, and the CA refuses
  to sign one: Apple issues these certificates, and opCA's was a `clientAuth`
  certificate Apple can't use. Creating the key and CSR is unchanged.
- Selecting an OpenVPN template no longer flashes "Loading template..." in
  place of the editor.
- Selecting two OpenVPN templates in quick succession no longer shows the
  first one's content under the second's name, and the editor stays loading
  until the selected one arrives.
- Light theme: detail rows inside a dialog, such as the Enrol ACME Broker
  review, now show their alternating stripes.
- A certificate's alternative names use the row's width, like its subject,
  instead of wrapping a short name such as "DNS:test cert" mid-word.

## [0.102.3] - 2026-10-10

### Added

- **Code Signing certificate type** (`codesigning`) for signing things like
  RAUC update bundles: a critical `codeSigning` extended key usage,
  `digitalSignature` key usage only, and no SAN.

## [0.102.2] - 2026-10-07

### Added

- **OpenVPN › Templates tab** for listing, editing, creating and deleting
  client-profile templates, showing how many profiles use each one.

### Changed

- OpenVPN templates are now stored in the CA database instead of on the
  1Password `OpenVPN` item. The first time a CA is opened, its existing
  templates are imported automatically; the Templates tab then confirms the
  import and offers to archive the old template fields in 1Password (restorable
  from 1Password's Archive) or keep them for older versions of opCA. The
  TLS-auth key, DH parameters and server settings stay in 1Password.
- `opca openvpn generate --setup` no longer replaces an existing template of
  the same name, and creates the same starter template as the app.
- Release downloads are named `opCA_<version>_<Platform>_<CPU>`, e.g.
  `opCA_0.102.2_macOS_arm64.dmg` or `opCA_0.102.2_Windows_x64.exe`.

### Removed

- The Linux `.rpm` package, and the unused macOS `.app.tar.gz` downloads.
- The OpenVPN Configuration tab's template Refresh (sync from 1Password), which
  the database store makes unnecessary.

## [0.102.1] - 2026-09-30

### Added

- **Automatic local database backups**, on by default. Every database save also
  writes the dump to this computer (newest 30 kept per vault), recording which
  account and vault it came from. Toggle it and see the backups under
  **Database → Local Backups**.
- **Database recovery**: when a vault's CA database can't be read, opCA offers
  to restore it from a local backup, showing how old each backup is and
  confirming before overwriting. Backups from a different vault or CA are
  refused, and the unreadable copy is kept locally.

### Changed

- The MCP dev harness now comes from the private `wslib-ai-rs` (`wslib-ai-mcp` v0.1.1), the
  renamed `lib-wiredai-rs`. CI loads the `LIBWS_AI_DEPLOYMENT_KEY` deploy key.

### Fixed

- A CA database larger than 64 KiB was **silently truncated** when saved to
  1Password, leaving a `CA_Database` that couldn't be loaded. Documents are now
  passed to `op` as a file, and a failed write to `op` is reported instead of
  ignored.
- Quitting or closing the window while a 1Password operation is running no longer
  cuts it short: opCA says it's finishing and quits once the operation is done.
  Quitting mid-save is what truncated the database above.

## [0.102.0] - 2026-09-25

### Added

- **Pre-signed CRL batches (opt-in, core and CLI).** With `crl_batch_enabled` on
  (`opca database config-set --conf crl_batch_enabled=true`), generating the CRL, and every
  revoke, signs five CRLs a week apart, each valid for 10 days, and uploads them to
  `pending-crl/crl-batch.pem` in the private store, so they can be released while the app is
  closed. A failed upload is reported rather than skipped. The first CRL is stored as usual;
  `opca crl info` shows the batch's cover. Needs a private store. Database schema v15.

- **CRL batches in the app.** A **Pre-signed CRL batches** toggle on the CA page's Stores tab,
  refused without a private store (as `opca database config-set` now is). The CRL page shows
  the batch's numbers, due CRL, signed-until and how many are still unreleased; the dashboard
  adds a CRL Batch tile that warns once fewer than two are left, and judges the CRL expiry
  warning by the batch's signed-until.

- **Notification Lambda releases CRL batches.** While the CA has batches on, it publishes the
  CRL that is due after verifying the whole batch against the CA certificate, never rolls
  back, and warns when fewer than two CRLs are left or the batch can't be read. New
  `PENDING_CRL_KEY` setting; IAM policy in `docs/crl-batches.md`.

- **`contrib/openvpn-crl-fetch.sh`** fetches the published CRL for an OpenVPN server. It
  verifies the CRL and swaps it in atomically, keeps the old file on any failure, and alerts
  through Slack or a non-zero exit when a fetch fails or the CRL expires within 3 days.
  systemd and cron examples are in `docs/crl-batches.md`.

- **Start a new CA from the connect screen.** **New CA in a new vault…** creates the
  1Password vault, refusing a name that is already taken, then opens CA initialisation.
- **CA Days** on the CA initialisation form sets the CA certificate's own lifetime,
  separately from issued certificates. New CAs default to 10 years for the CA,
  365 days for certificates (was 3650, over Apple's 825-day limit for TLS server
  certificates) and 30 days for the CRL.
- **EC keys, by default.** New certificates and CSRs get an EC P-256 key and a new CA an
  EC P-384 key; RSA 2048 and 4096 stay available from the new **Key Type** field (and
  `--key` on `opca ca init`, `cert create` and `csr create`). Apple developer CSRs default
  to RSA 2048, the only kind Apple accepts.
- **Rekey to a different key type.** Rekeying, single or bulk, now confirms first and
  offers a Key Type, defaulting to keeping the current one, so an RSA certificate can move
  to EC in place (`opca cert rekey --key`).
- **IP address, email and URI SANs** alongside DNS names, in the app and via `--alt`. The
  SAN field says what it recognised as you type (DNS name, IPv4/IPv6 address, email, URI)
  or why an entry is invalid, and won't add an invalid one. A certificate whose Common Name
  is an IP address gets it as an IP SAN.
- **Delete CSRs** from the CSR list, or with `opca csr delete -n <cn>`. Deleting a pending
  CSR archives its 1Password item, private key included. Pending CSRs older than 30 days
  are marked **stale**.
- **Passphrase-encrypted key copy.** The private-key copy dialog can encrypt the key with a
  passphrase (typed or generated) before it reaches the clipboard, for certificates and
  DKIM keys alike.
- **Developers:** `npm run tauri:dev` starts a local MCP server for driving the app window by
  CSS selector, and `npm run harness:walk` uses it to check every popover's layout in both
  themes. It is compiled into development builds only. Building now needs SSH access to the
  private `lib-wiredai-rs`. `query`, `click` and `wait_for` can also match by visible text,
  and `query` reports each match's form state.
- **Choose a certificate's lifetime.** **Create Certificate** and CSR signing have a
  **Validity (days)** field, prefilled with the default; a server certificate over 825 days
  is allowed with a warning that Apple devices will reject it. `--days` does the same on
  `opca cert create`, `cert renew`, `cert rekey` and `csr sign`. The dashboard and the CA
  configuration flag a CA-wide certificate lifetime over 825 days.
- **Delete revoked and expired certificates** from the certificate list (singly or in bulk),
  the certificate page, or with `opca cert delete -s <serial>` (or `-n <cn>` when only one of
  that name's certificates is revoked or expired). The 1Password item is archived and the
  certificate leaves the list; a revoked serial stays on the CRL until it expires. A valid
  certificate must be revoked first, and the CA certificate cannot be deleted.
- `opca ca init --create-vault` creates the vault first, refusing a name that is already taken.
- The connect screen's vault field lists the chosen account's vaults alongside saved logins.

### Changed

- The default OpenVPN client template includes `remote-cert-tls server`, so clients only
  accept a certificate issued as a server certificate. Only templates created from now on
  get it: add the line to an existing template and regenerate its profiles to pick it up.
- Creating a vault from the vault picker now also refuses a name that is already taken.
- **Web Server** is the default type on **Create Certificate**.
- Copying a certificate's private key is immediate: the key is kept from when the page
  loaded, in memory only, and dropped when you leave the page.
- EC leaf certificates no longer claim Key Encipherment, which ECDSA keys can't do.
- Web server and VPN server certificates are issued for at most 825 days, the limit macOS
  and iOS enforce on TLS server certificates, even when the CA's certificate lifetime is
  longer. Other types still get the CA's full lifetime.
- **Developers:** the Cargo workspace and frontend moved from `rust/` to the repository
  root, so build and `npm` commands run from there.

### Fixed

- `rsync://` uploads could silently skip replacing a file of the same size uploaded within
  the same second.
- CRLs now carry a CRL Number and an Authority Key Identifier, both required by RFC 5280.
  The number matches the one shown on the CRL page and goes up by one per CRL.
- Notification Lambda: an EC CA always reported "CRL validation failed", the Lambda crashed
  instead of alerting once the CRL's Next Update had passed, and a CRL about to expire did
  not raise the warning icon. Redeploy the Lambda to pick these up.
- A CA initialised in the app could not issue its first certificate ("UNIQUE constraint
  failed"): it reused the CA certificate's serial. The app now starts serials at 1, as
  `opca ca init` does.
- `opca cert export -n` and `opca cert info -n` could not find any certificate: they looked
  the item up by bare Common Name rather than its `CRT_<serial>_<cn>` title. They now resolve
  the name through the CA database, preferring the valid certificate among renewals.
- A CA with no private store failed every database sync with "Unsupported storage
  scheme": an unset or cleared store read back as an empty store, not as unset. The same
  applied to the public and backup stores.
- A CA initialised in the app with a blank subject field could not issue certificates
  ("string too short"): the blank read back as an empty value rather than unset. Blank
  fields are now treated as unset, including on existing CAs, and the CRL number starts
  at 1.
- Light theme: checkboxes followed the macOS appearance and rendered black in dark mode,
  and detail rows and the Activity Log lost their alternating stripes.
- The vault lock always recorded its holder as `unknown`, so "vault is locked by …"
  could not say who held it.
- A missing CA or vault surfaced as a raw `op` error: current `op` says "isn't an item"
  and "isn't a vault" rather than "not found".
- The CA page on a vault with no CA no longer tries to load one, saving several seconds.
- Initialising a CA in the app always failed: opening the CA page on an empty vault
  dropped the connection ("Not connected"), and the form had no Common Name to send. It
  now has a required **Common Name** field.
- After initialising a CA the app no longer reloads into a half-disconnected state that
  showed the initialisation form again; it opens the new CA's certificate.
- Opening the DKIM page no longer re-uploads the CA database when no DKIM key changed.
- **Disconnect** in the sidebar now releases the vault lock and the backend's connection,
  as the header's button already did.
- A new CA got a 2048-bit RSA key rather than the intended 4096; it now gets the chosen
  key type (EC P-384 unless set).
- Signing a CSR kept only its DNS SANs, silently dropping IP addresses. VPN client
  certificates now keep the SANs in their CSR.
- `opca cert create --serial` no longer fails trying to generate a zero-bit key.
- Row action (⋮) menus open upward when there is no room below, instead of running off
  the bottom of the window, and can be driven with the arrow keys.
- The vault picker in **Send to Vault** and **Add VPN Profile** is no longer cut off by the
  dialog, and closes when you click outside it.
- Opening a certificate no longer re-uploads the CA database every time when its stored
  bundle lacks some of the details the list is missing.
- Error messages across the app no longer start with `Error:`.
- If connecting fails straight after **New CA in a new vault…** creates the vault, the form
  switches to that vault so trying again connects, rather than refusing the name as taken.
- CA initialisation and configuration fields are labelled for screen readers.
- The Database page's Activity Log no longer carries entries from a previously connected
  vault.
- CLI certificate warnings no longer read `Warning: Warning:`.
- An OpenVPN profile whose certificate was deleted now shows its Client or Server type.
- Creating a vault now refuses a name that differs from an existing one only in the case
  of non-ASCII letters (`Café` vs `CAFÉ`).
- Opening the OpenVPN page on a CA with no OpenVPN templates no longer asks 1Password for
  them on every visit.
- The Dashboard's Revoked tile counts what the CRL carries, so a deleted revoked certificate
  still counts until it expires.
- Revoking in the app, singly or in bulk, now regenerates and stores the CRL, as
  `opca cert revoke` does; a bulk revoke regenerates it once. Uploading it to the public
  store is still a separate step.

### Removed

- The deprecated Python implementation (`python/`). Its final source remains at commit
  `8a75b1f` (release 0.99.7) and on PyPI.

## [0.101.0] - 2026-08-02

### Added

- **Per-user AWS credentials.** The 1Password item holding your AWS access key
  is now chosen in **CA → Stores** and stored locally on your machine, keyed by
  1Password account. Operators who share a CA each select their own key, and
  those working across several tenants keep a separate selection per tenant.
  The CLI equivalent is `opca aws list|show|use|clear`.
- **AWS region** is now configurable per CA (`ca_aws_region`, schema v13),
  settable in **CA → Stores** or via `opca database config-set ca_aws_region`.
  It applies to both `s3://` stores and Route53. Previously the region was
  hard-coded to `ap-southeast-2`, which remains the fallback.
- **Re-signing the CA now asks for confirmation.** It previously took two
  ordinary clicks with no warning, while `re_sign_ca` overwrites the certificate
  in 1Password with no snapshot — opCA cannot undo it. The dialog says so
  plainly, and since re-signing does not publish, the CA page now offers to
  upload the new certificate afterwards, as the CRL page does after Generate.
- **Actions that change the vault now report a final status.** The sidebar
  indicator only shows work in flight, so these previously left no trace at all
  on success. A result banner — green and self-clearing, or red and persistent
  so the error stays readable — now covers CRL generate and upload, the
  Dashboard's regenerate/upload CRL, revoke, ignore and unignore (from both the
  certificate list and its detail page), DKIM key deletion, and the CA's Save
  Configuration and Save Stores, which changed nothing on screen at all.
- **The connect screen's Account field now has a picker**, listing the accounts
  configured in the local `op` CLI by email and sign-in address so the address
  need not be recalled and typed. Picking one fills in the sign-in address;
  where two accounts share an address — a personal and a work account both on
  `my.1password.com`, say — it fills in that account's UUID instead, since `op`
  cannot resolve the shared address on its own.

### Changed

- **CA → Certificate** puts Re-sign and Upload in the page header beside the
  title, matching the CRL page, and reports both through the same result banner
  instead of two inline messages.
- OPCA no longer reads `~/.config/op/plugins/aws.json`, so `op plugin init aws`
  is no longer a prerequisite. That file holds one machine-global default and
  OPCA always took its first entry, which failed outright when that entry
  belonged to a different 1Password account than the one OPCA was signed in to.
  Items created by the shell plugin still work — the field labels are the same.

### Removed

- The unused `aws-config` dependency, which was the only thing pulling
  `aws-sdk-sts`, `aws-sdk-sso` and `aws-sdk-ssooidc` into the build — the AWS
  CLI-style credential chain (shared-config profiles, SSO, assume-role). OPCA
  builds its SDK clients from explicit credentials, so none of it was reachable;
  dropping it makes an accidental fallback to `~/.aws` impossible.
- The last AWS CLI dependency. `notification/aws_lambda_test.py` no longer
  shells out to `op plugin run -- aws configure export-credentials`; it reads
  the credential selected in OPCA with `op item get`, matching the app. The
  deployed Lambda is unaffected — it uses its execution role. `op` is now the
  only external CLI the project requires.

### Fixed

- **The GUI and the CLI now agree on which AWS credential you have selected.**
  The selection is stored per 1Password account, but the account was identified
  by whichever string was passed to `op --account` — a shorthand, a sign-in
  address and a UUID all naming one account gave three separate entries, and the
  GUI and CLI do not pass the same one. So an item picked in **CA → Stores**
  could be invisible to `opca aws show`, and vice versa. Every form now resolves
  to one account, and existing entries merge the first time the settings file is
  read — no need to re-pick. `opca aws show` also names the account by email and
  sign-in address rather than echoing back whatever you typed.
- A page whose data fails to load no longer blanks the window. The failure is
  caught and shown in the content area with a **Try again**, leaving the sidebar
  and header usable so you can navigate elsewhere. Several pages — OpenVPN, the
  Database activity log, Log — rendered nothing at all on a failed load.
- Re-opening the **Revoke Certificate** dialog after a failed revoke no longer
  shows the previous error.
- The Dashboard's **Regenerate & Upload CRL** left a stale "CRL expired" row on
  screen when the generate succeeded but the upload failed, giving no hint that
  a new CRL had already been written to the vault. It now refreshes either way
  and says which half succeeded.
- The **Add VPN Profile** dialog reported its result twice, and the page's copy
  was hardcoded to "VPN profile generated" — wrong for several profiles at once,
  and wrong again when profiles were registered without being generated.
- Screen readers were not told about the Dashboard's action errors or the vault
  backup's partial-failure warning (the case where a generated password fails
  to store), as neither carried `role="alert"`.
- `op` calls returning more than about 64 KiB (e.g. `op item list` on a large
  account) deadlocked and failed with a 30-second timeout. The runner polled
  for exit without draining the child's stdout, so the pipe buffer filled and
  `op` blocked writing; both pipes are now drained concurrently.

## [0.100.0] - 2026-06-10

### Added

- **Send to Vault** is unified across every entry point — the per-row **⋮** menu,
  the **multi-select** bulk-action bar, the single-generate result, and the
  bulk-generate result — into one shared block that **remembers the destination
  vault** for the session. Sending one or many profiles copies them all to one
  vault and reports any per-profile failures inline (the dialog stays open on a
  partial failure so the list is visible).
- **OpenVPN → Profiles** now shows an **Expiring Soon** status (orange) for a
  profile whose pinned cert is still valid but within 30 days of expiry —
  previously such a profile showed a green **Current** badge with no warning.
  This holds even when the cert has been **ignored** (ignore suppresses the
  alert, not the displayed status), matching the certificate list.

- **Bulk certificate operations.** The **Certificates → Local** list now has
  multi-select checkboxes (plus a select-all-visible header) and a bulk action
  bar to **Rekey / Renew / Revoke / Ignore** many certificates in a single
  vault-lock cycle. Buttons are gated to the selection (Renew/Revoke only when
  every selected cert is valid; Ignore only for expired/expiring, not-ignored
  certs), and the run reports a per-certificate success/failure summary. The
  status indicator shows live per-item progress (e.g. "Rekeying 3/7…").
- **OpenVPN profile lifecycle status.** The **OpenVPN → Profiles** list now
  shows a derived **Status** column — **Current**, **Needs Regen** (with the
  replacement cert serial), **Revoked**, or **Expired** — computed by comparing
  each profile's pinned cert serial against the live CA database. So after a
  bulk rekey/renew, the affected profiles flag themselves for regeneration, a
  revoked or expired cert's profile is obvious, and you can **multi-select and
  bulk Regenerate** (against the CN's current valid cert). A **Delete** action
  (kebab + bulk) removes a profile from the list (the `.ovpn` document stays in
  the vault). The Created column is now date-only.
- **Add VPN Profile** now takes **multiple certificates at once** — the picker is
  a searchable multi-select that only offers the current cert per CN (replaced
  and already-profiled CNs are filtered out), and one profile is recorded per
  selected cert (with a per-cert summary). The picker dropdown is portalled so a
  long fleet is no longer clipped by the dialog. A **Generate Profile** tickbox
  (on by default) controls whether the `.ovpn` document is produced now or the
  entry is just registered for later generation (it shows as Needs Regen until
  generated). The action button is now **Add**.
- The **OpenVPN → Profiles** table is **sortable** — click any column header to
  sort (Serial and Created default to newest-first), defaulting to CN ascending.
- The **Certificates → Local** list now has a per-row **⋮ actions menu** with
  Rekey, Renew, Revoke and Ignore/Unignore, so certificates can be actioned
  without opening them first. The menu's items mirror each cert's state (Renew
  and Revoke only on valid certs; Ignore only on expired/expiring certs that
  aren't already ignored or superseded; Unignore on ignored certs).
- **Ignore** now opens a unified dialog that **requires a reason**, used
  identically from the list and the certificate detail page; **Revoke** uses a
  shared styled confirmation dialog in both places.
- A kebab action on a legacy certificate whose **TYPE** shows "—" now
  opportunistically backfills its type from 1Password while it's already being
  touched, so the column fills in (rekey/renew enrich the source cert before
  acting; revoke/ignore/unignore enrich and refresh the list afterwards).
- The **OpenVPN → Profiles** list now has a per-row **⋮ actions menu** with
  **Send to Vault** and **Regenerate**, replacing the select-row-then-send panel
  below the table. Send to Vault opens a dialog that **remembers the destination
  vault** for the session once a send succeeds (with a **Remove** to clear it);
  Regenerate re-creates the `.ovpn` from the row's CN/serial/template.
- The certificate **detail** page now puts **Stored Items** at the top and makes
  the Serial, Common Name, Title, Subject, Issuer and SAN fields
  **click-to-copy** (each SAN copies individually, with a **Copy all** for the
  whole list). Its Rekey/Renew/Revoke/Ignore actions now live in a **⋮ menu**
  next to "Back to list" rather than a row of buttons at the bottom.
- After a **renew** or **rekey**, opCA now navigates straight to the newly
  issued certificate's detail page (it lives at a new serial) with a "New
  certificate" banner linking back to the predecessor. The new cert's
  certificate and private key are surfaced there via the existing copy-on-click
  indicators — the banner makes clear whether the private key is new (rekey) or
  unchanged (renew).
- When the renewed/rekeyed cert is a **VPN client** cert, the detail page offers
  a one-click **Regenerate VPN profile** using the template previously recorded
  for that CN (read from the local `openvpn_profile` table — no 1Password
  round-trip). If the CN has no recorded profile, it links to the OpenVPN page
  instead — and that link now opens the OpenVPN **Add-profile modal** with the
  cert **pre-selected by serial**, ready to generate.
- The OpenVPN **Add-profile** modal's certificate picker lists each valid VPN
  client *and server* certificate with a **coloured serial badge** (green =
  valid, orange = expiring soon) and its expiry date, so renewal duplicates —
  two valid certs sharing a CN — can be told apart and the current one
  identified. The profile's Client/Server type is inferred from the chosen cert.
- The OpenVPN page is now **Profiles-first**: the Profiles view is the landing
  tab, with **All / Client / Server** filter chips and a **+ Add** button that
  opens a modal to generate a profile (pick a cert, pick a template — the
  template defaults to the one last used for that CN). Server configuration (DH
  parameters, TLS-auth key) and template editing move to a separate
  **Configuration** tab.

### Changed

- Renewing or rekeying a certificate now **auto-ignores its predecessor**
  (`ignored_reason` = `renewed`/`rekeyed`, note `replaced by <new_serial>`),
  flushed by the existing database save — no extra 1Password calls. The
  predecessor shows the usual "Ignored" banner and can be un-ignored.
- **Ignoring a certificate is now purely a "don't notify about problems" flag**
  — it no longer changes the cert's status or classification. An ignored cert
  keeps its true status everywhere: the list shows `Valid`/`Expiring Soon`/
  `Expired` with an `ignored` chip, and `valid_certs` counts valid-but-ignored
  certs. Only the *alert* consumers subtract ignored certs — the dashboard's
  expiring/expired counts (and the expired action item), and the notification
  Lambda (`notification/aws_lambda.py`, via `AND ignored_at IS NULL`). Valid and
  revoked counts stay real. The cert detail page's **Ignore** action is now
  offered for **expiring-soon** certs as well as expired ones, so you can
  silence an acknowledged upcoming expiry.
- Certificates page: the default filter is now **Valid**; certificates inside
  the expiry-warning window show an orange **Expiring Soon** badge (including
  ignored ones); and the **Valid** filter lists every cert that passes
  validation — fully-valid, expiring-soon, and valid-but-ignored alike.
- The dashboard **Valid** count is now the real number of certs that pass
  validation (`certs_valid + certs_expires_warning`) — expiring-window certs are
  still valid, so they're counted as valid (and also surfaced in the Expiring
  Soon count).
- Dashboard count tiles (Total / Valid / Expiring Soon / Expired / Revoked) are
  now clickable and open the Certificates page pre-filtered to that status (and
  briefly flash when pressed). The certs page gains a matching **Expiring Soon**
  filter.
- VPN profiles are now stored as **`VPN_{serial}_{cn}`** (was `VPN_{cn}`),
  mirroring the cert's own `CRT_{serial}_{cn}` item: a renewed cert (new serial)
  gets a distinct profile rather than clobbering the previous one, while
  regenerating the *same* cert overwrites its document and upserts the
  `openvpn_profile` row.
- The OpenVPN **Profiles** tab now lists from the local database (no 1Password
  round-trip) with **Type** (Client/Server), **CN**, **Serial**, **Template**,
  and **Created** columns. The type is derived from the cert each profile was
  generated from.
- OpenVPN **templates** are now served from the local database (mirrored from the
  `OpenVPN` 1Password item) instead of a lazy `op` fetch, so the template
  dropdown is populated immediately — fixing the empty dropdown when arriving via
  the cert detail page's deep-link. The mirror seeds itself on first use (reading
  every template from a single item fetch rather than one `op` call per template)
  and the Configuration tab gains a **Refresh** that re-syncs from 1Password.
- The post-renew **"New certificate"** and **"VPN profile"** banners on the cert
  detail page are now pinned so they stay visible while scrolling the
  certificate/key content.
- The `renew_cert`/`rekey_cert` Tauri commands now return `{ serial, pem }` for
  the new certificate (previously just the PEM). New `get_vpn_profile_for_cn`
  command looks up a CN's recorded VPN profile from the database.

### Changed

- **Opening a just-renewed/rekeyed certificate no longer re-reads it from
  1Password.** The detail page's "Fetching details from vault…" step exists to
  pull the certificate PEM (not kept in the local DB); for a freshly-issued cert
  we now reuse the PEM captured during the renew/rekey, so the detail page shows
  it immediately instead of spending an `op` round-trip re-downloading what we
  just created. (Certs with an intermediate chain still fetch, to retrieve the
  chain PEM.)
- **The private-store (S3) database backup now uploads off the connection
  lock.** `store_ca_database` persists only the canonical 1Password document
  synchronously; the slower private-store copy (AWS creds fetch + PUT) runs in a
  background task that holds a dedicated lock rather than the shared connection
  mutex, so it no longer blocks reads (the cert/profile lists) or delays the
  screen refresh after an action. It's triggered once per mutation and skipped
  when the database is unchanged.

### Fixed

- **The side-nav activity status no longer blanks mid-operation.** A finishing
  background task (e.g. the database save after a backfill) emitted an
  "idle" status that cleared whatever foreground op was running — so a rekey
  showed "Acquiring lock…" → *nothing* → "Rekeying certificate…". In-flight
  operations are now tracked as a stack: the most recent is shown, a finishing
  background task only removes its own entry, and the indicator blanks only when
  nothing is actually running.
- **Mutating operations no longer upload the CA database to the private store
  twice.** `store_ca_database` already syncs the private store (S3) as part of
  every persist, yet the frontend also fired a second `upload_ca_database` after
  create/import/rekey/renew/revoke. Each upload holds the connection lock, so
  the duplicate doubled the post-action stall (and blocked the OpenVPN Profiles
  list behind it). The redundant frontend upload is removed; manual sync from
  the Database page is unchanged.
- **The OpenVPN Profiles list now fills the available height.** A leftover
  `max-height` (from when a send panel sat below the table) capped it at ~280px,
  leaving the lower half of the screen empty; the table now grows and scrolls
  like the other lists.
- **The Certificates header no longer shifts when switching tabs.** Moving to
  the Inspect tab previously hid the whole action bar, collapsing the header to
  the title height and nudging the tabs/table up; the Import button now stays
  visible on every tab so the header keeps a constant height.
- **Mutation actions (rekey, renew, revoke, …) now show "Acquiring lock…" and
  "Releasing lock…" statuses.** Acquiring and releasing the vault lock each
  write to 1Password (a few seconds) and previously ran with no indicator, so
  the spinner only appeared once the operation itself started and an
  unexplained pause followed it. Both lock steps now drive the side-nav status,
  bracketing the operation's own label.
- **The OpenVPN Profiles list showed a "Loading profiles…" delay** even though
  profiles come straight from the in-memory database. The Configuration tab's
  server-parameters resource (which reads from 1Password) was fetched eagerly on
  mount and, sharing the single connection lock, stalled the DB-only Profiles
  query behind it. That resource is now loaded lazily — only when the
  Configuration tab is opened — so the Profiles list renders immediately.
- **The Certificates status filter now sticks for the session.** Changing it
  (e.g. to "Expiring Soon") and navigating away then back to the Certificates
  page keeps the selection rather than resetting to "Valid". An explicit
  `?filter=` deep-link (e.g. from the Dashboard) still takes precedence.
- **Generated VPN profiles disappeared on restart.** The profile record was
  added to the in-memory database but never persisted, so it was lost when the
  CA database was reloaded from 1Password on the next launch (only the `.ovpn`
  document survived). Generating a profile now calls `store_ca_database()` after
  recording the row — mirroring the DKIM commands — so the Profiles list is
  retained across restarts.
- **VPN profile generation used the wrong certificate when two valid certs
  shared a CN** (e.g. after renewing a VPN client before the old cert expired):
  the template's `op://.../$OPCA_USER/...` references resolved `OPCA_USER` to the
  bare CN, which 1Password matched to the older, legacy-named item. Generation
  now selects the chosen cert by **serial** and points `OPCA_USER` at that cert's
  exact stored item title, so the profile always carries the selected cert's
  key/certificate. The picker disambiguates duplicates and the chosen serial is
  recorded on the profile (schema **v11** adds `openvpn_profile.serial`).

- **Compatibility with 1Password CLI 2.34.0**: `op read` no longer accepts
  `[type]` field-type qualifiers (e.g. `[text]`) inside `op://` secret
  references, which had broken the OpenVPN params page (DH and TA key-size
  lookups failed with `invalid character in secret reference: '['`).
  `Op::mk_url` now strips the qualifier transparently — the SET syntax used
  by `op item create/edit` is unaffected.
- **Private-key copy reliability in the desktop app**: the Copy buttons on
  the Certificate, External Certificate, and DKIM Key detail pages now go
  through Tauri's clipboard-manager plugin, so the copy still succeeds after
  the native confirmation dialog (previously failed with `NotAllowedError`
  in the Tauri webview because the user-activation gesture was consumed by
  the dialog). All other in-app clipboard copies migrate to the same plugin
  for consistency.

## [0.99.15] - 2026-05-07

### Added

- CSR list detail view: when viewing a Pending CSR, an **Import Signed Cert** action accepts the externally-signed certificate plus an optional upstream CA chain. The CSR's stored private key is paired with the new certificate and the result becomes an external certificate.
- External certificates tab: per-row **Generate CSR** action produces a fresh CSR (new key, same subject and SANs) from an existing external certificate, ready to send to an external CA for re-signing.
- New **Inspect** tab on the CSR page: paste any CSR PEM to see structured fields (subject, key type/size, SANs, signature algorithm, public-key SHA-256 fingerprint) plus the full `openssl req -text -noout` style dump.
- External certificates now have a detail view (mirrors the local cert detail page): subject, issuer, validity, key info, SANs, certificate PEM with copy. Click any row in the External tab.
- **Stored Items** row on certificate detail pages indicates whether the Certificate, Private Key, and Chain are stored alongside the cert. The indicators double as copy buttons — green with a copy icon when present, struck-through grey when absent, italic grey while the bundle is loading. Database-backed (schema v9 migration adds `has_private_key` and `has_chain` to the certificate tables) so availability is shown immediately on subsequent loads; legacy rows backfill lazily on first detail-page open.
- **Copy Private Key** lands on the clipboard without ever rendering on screen. A native Tauri confirmation dialog (with a heavy security warning) gates every copy. The backend refuses to export keys belonging to CA certificates outright — both via the `cert_type` column and by checking the X.509 BasicConstraints of the retrieved bundle. The corresponding indicator on a CA cert renders with a padlock and is non-interactive while keeping the green "stored" colour.
- **Copy Chain** action on certificate detail pages — copies the issuer chain PEM via the same indicator pattern.
- CRL page now has **Detail** and **Inspect** tabs. Detail loads the local SQLite metadata immediately and lazily fetches the CRL document from 1Password to populate the Stored Items indicator. Inspect prefills the live CRL PEM but accepts any pasted CRL — decodes into structured fields (issuer, last/next update, CRL number, signature algorithm, revoked count) plus the full `openssl crl -text -noout` style dump.
- Server-side audit logging for every clipboard copy of a certificate, private key, chain, CRL document, or CA certificate — entries appear in the Log page alongside the existing CA operations.
- CA Certificate tab now has the same **Stored Items** row as the cert detail pages: Certificate (green, copyable via the indicator) and Private Key (green, padlock — never copyable).
- New **Inspect** tab on the Certificates page: paste any certificate PEM to see structured fields (subject, issuer, serial, validity, key info, signature algorithm, SANs, public-key SHA-256 fingerprint, CA flag) plus the full `openssl x509 -text -noout` style dump.
- DKIM keys page now follows the same shape as the certificate detail pages. Clicking a row navigates to a per-key detail view at `/dkim/<domain>/<selector>`. Verify DNS, Deploy to Route53, and Delete actions live on the detail page; the keys list is just a clickable table.
- DKIM keys are now mirrored in a `dkim_key` SQLite table (schema v10) so the keys list renders without a vault round-trip. The first list call after upgrade syncs from 1Password; subsequent calls are local. The Refresh button re-syncs.
- DKIM detail page exposes a **Stored Items** row with Selector, Public Key, Private Key, and DNS Record indicators — green/copyable when present, padlock-blocked otherwise. Selector copies as `<selector>._domainkey` (the DNS host record name). Private-key copy goes through the Tauri confirm dialog and the same audit-logged backend path as cert keys.
- DKIM detail page shows a **Key Pair** match status (Matched / Mismatch / —) so out-of-band tampering with the stored public key is visible.

### Compatibility

- The DKIM `dkim_key` table (schema v10) is populated by the new client. If a vault is touched by a mix of old (≤ 0.99.14) and new clients during rollout, an older client may create or delete a DKIM key without updating the table. The keys list on the new client reconciles fully with 1Password on Refresh — additions are picked up and stale rows for deleted items are removed. No manual intervention is required beyond clicking Refresh once after a mixed-client period.

### Changed

- `CRL` detail now uses a fast/slow split: the local SQLite metadata renders immediately, and the actual CRL document loads from 1Password in the background. The previous combined fetch held the page hostage to the vault round-trip.
- The CSR / CRL / Certificate Inspect commands share a single `inspect_helpers` module — RDN-string formatting, public-key summaries, and signature-algorithm extraction are no longer duplicated across the three handlers.

### Fixed

- Inspect-tab placeholder on the Certificates page rendered the literal text `…` instead of an ellipsis character — JSX bare-string attributes don't process JS escapes.

## [0.99.14] - 2026-04-20

### Added

- Log viewer page: view, scroll, and copy application log contents directly from the UI
- SFTP storage backend (`sftp://[user@]host[:port]/path`) as a cross-platform alternative to rsync; `scp://` is accepted as an alias
- Consistent logging across all storage backends (rsync, S3, SFTP)
- System-level logging for all Tauri command entry points (mutating operations at info, locks at info, external calls at debug) with `[tauri]` prefix
- Dashboard CA and CRL status bubbles now show expiry and graduated warnings (critical / prominent / expired), with a timezone toggle anchored in the top-right of each bubble
- Dashboard action-items panel surfaces one-click fixes: regenerate (and optionally upload) the CRL when it nears expiry, jump to expired certificates, and review pending CSRs
- Pending CSRs bubble replaces the Vault bubble on the dashboard
- DKIM info and create views can toggle the DNS record between single-string and Route53-style 255-byte quoted chunks; Copy copies the visible form
- Expired certificates with a same-CN replacement (newer Valid cert, e.g. after renew or rekey) are now automatically marked as Superseded and drop out of the dashboard's expired-cert count. The cert detail page links to the replacement
- Certificates can also be manually ignored from the cert detail page for cases where there's no replacement (retired services etc.); each ignore records who set it, when, and an optional note
- Cert list filter gains "Superseded" and "Ignored" options; the Expired/Valid/Revoked filters now hide both ignored and superseded rows

### Fixed

- Fixed duplicate log output caused by appending to default log targets instead of replacing them
- Log directory now uses Tauri's platform-appropriate `LogDir` target instead of a hardcoded macOS path
- Dashboard refresh now rescans for passage-of-time certificate expirations and persists the updated statuses to 1Password immediately, instead of waiting for an unrelated write operation
- DKIM DNS verification no longer appends the system resolver's search domain to the query name; DKIM names are now looked up as absolute FQDNs

### Changed

- DKIM Route53 deployment now uses the native AWS SDK instead of shelling out to `aws` CLI via `op plugin run`
- S3 storage backend now uses `aws-sdk-s3` instead of `rust-s3`, unifying all AWS access on a single SDK

## [0.99.13] - 2026-04-01

### Added

- Frontend test infrastructure with Vitest, SolidJS testing library, and Tauri API mocks

### Fixed

- `vault_item_count` now propagates JSON parse errors instead of silently returning zero
- `read_lock` in vault lock now propagates real errors (auth, network) instead of swallowing them
- Fix timer leaks in frontend components: clipboard "Copied" feedback and navigation timeouts now clean up on unmount
- Replace `setTimeout(0)` focus hack in VaultPicker with `autofocus` attribute

### Changed

- Replace `innerHTML` SVG icon strings with a JSX `Icon` component, eliminating XSS-prone pattern
- Replace bare mutex `.unwrap()` with `.expect()` diagnostic messages across all Tauri command handlers
- Remove unused `CONFIG_ATTRS` constant from database module
- Enable Content Security Policy for the Tauri webview, restricting resource loading to self-origin and Google Fonts
- Extract all runtime `<style>` blocks from 20 components into dedicated CSS files, removing `unsafe-inline` from CSP
- Consolidate shared CSS patterns (detail grids, forms, status badges, data tables) into global.css
- Deduplicate per-page table classes into shared `data-table` classes
- Replace inline style attributes with CSS utility classes
- Replace `any` types with `Resource<DatabaseInfo>` in Database page components
- Improve accessibility: focus indicators on all interactive elements, aria-labels on icon-only buttons, `role="alert"` on error messages, modal dialog semantics, and operation status live region
- Self-host all fonts (DM Sans, JetBrains Mono, Ubuntu) via @fontsource, removing Google Fonts CDN dependency
- Tighten CSP to `'self'` only with no external domain allowances

## [0.99.12] - 2026-04-01

### Changed

- Bump GitHub Actions (`setup-node`, `upload-artifact`) from v5 to v6 for Node.js 24 compatibility

## [0.99.11] - 2026-04-01

### Added

- DKIM: show expected and found DNS records when verification detects a mismatch
- DKIM: native DNS TXT lookups via hickory-resolver, replacing `dig` shell-out
- DKIM: key info now opens in a modal dialog instead of rendering inline
- DKIM: key table grows to fill available vertical space instead of fixed 240px height
- Certificate rekey operation: renew a certificate with a newly generated private key, preserving subject attributes and SANs
- Allow rekeying revoked and expired certificates to issue a new key and certificate with the same subject details
- Relative time display mode: the UTC/Local timezone toggle now cycles through a third "Relative" mode that shows expiry dates as live countdowns (e.g. "2y 3mo", "4h 12m 30s") and past dates as time ago (e.g. "3 months ago")
- Search input on list views: Certificates, CSR, DKIM, OpenVPN profiles, and Database activity log now support client-side text search across all visible columns
- Vault backup: optional "Generate" button creates a strong random password (URL-safe base64, 32 bytes)
- Vault backup: optional "Store password in 1Password" saves the encryption password as a Password item in the current vault
- Vault backup: optional "Transfer backup to store" uploads the encrypted backup to the configured backup store (rsync/S3)
- Vault backup: display MD5 hash of the backup file on success
- Vault backup: include MD5 hash in the 1Password password item when storing the encryption password
- Vault backup: vault picker to choose an alternate vault for 1Password password storage
- Vault restore: display MD5 hash of the selected backup file before restoring
- macOS: `NSLocalNetworkUsageDescription` in Info.plist for local network permission prompt on first launch

### Changed

- Certificate naming: items are now named `CRT_{serial}_{cn}` instead of just the CN, making each item uniquely identifiable
- Certificate renewal and revocation no longer rename the original 1Password item
- Renewal guard now checks certificate status (rejects revoked) instead of comparing title to serial
- OpenVPN: Profiles tab is now the default view and appears first in the tab bar
- Bump GitHub Actions (`checkout`, `setup-node`, `upload-artifact`) from v4 to v5 for Node.js 24 compatibility

### Fixed

- Certificate creation failed for non-Device types — the create form sent display labels (e.g. "Web Server") instead of parser-compatible values (e.g. "webserver")
- Rsync backup store connection test now handles daemon module syntax (`host::module`) correctly — previously the module name was included in the hostname, causing DNS resolution failure
- Suppress unused variable warning for `mode` parameter on Windows in `write_bytes`
- Move `std::io::Write` import into `#[cfg(unix)]` block in vault backup to fix unused import warning on Windows

## [0.99.10] - 2026-03-17

### Changed

- S3 credential fetching rewritten to read the 1Password AWS plugin config (`~/.config/op/plugins/aws.json`) and fetch credentials directly via `op item get`, replacing `op plugin run` which could hang in non-interactive/GUI contexts
- Pass 1Password account through to storage backend calls

### Fixed

- Subprocess stdin set to null when no input is provided, preventing potential hangs from inherited stdin

### Added

- `test` and `test:e2e` npm scripts in `rust/package.json`

## [0.99.9] - 2026-03-17

### Added

- CA certificate re-sign: extend CA validity with the same key pair via `ca resign` CLI command or the "Re-sign Certificate" button on the CA Certificate tab — re-signs with new `not_before`/`not_after` dates without regenerating keys or reissuing certificates
- Graduated CA expiry warnings: critical (<30 days), prominent (<6 months), and cert-lifetime-exceeds-CA tiers, displayed in CLI after `ensure_ca` and on the Tauri dashboard
- Warn-but-allow policy when issuing or renewing certificates that would outlive the CA
- 6-month caution tier for certificate expiry categorisation in the database (`certs_expires_warning` / `ext_certs_expires_warning`)
- File-based logging via `tauri-plugin-log` — timestamped debug logs written to `~/Library/Logs/opCA/opca.log` with 5 MB rotation, covering all `op` CLI calls, CA operations, and storage backends
- Structured `log` crate integration across `opca-core`: `op` command execution, CA operations, storage backends, and S3 uploads all emit debug/info/error log messages instead of raw `eprintln!`
- Rust CLI (`opca-cli` crate): complete command-line interface replacing the deprecated Python CLI, with all 8 command groups (ca, cert, crl, csr, database, dkim, openvpn, vault) and 35 subcommands using clap v4
- Update notification: checks GitHub releases on startup and displays a badge in the sidebar and login view when a newer version is available
- Sidebar operation status: shows the currently active op CLI operation (with spinner) at the bottom of the sidebar

### Fixed

- CA initialisation now correctly passes Common Name and CA certificate validity (`--ca-days`) through `CaConfig` to the certificate bundle, fixing `ca init` failures
- `store_ca_database` uses `StoreAction::Auto` instead of hardcoded `Edit`, fixing document creation during `ca init` and `database rebuild`
- `op` CLI stdin pipe now closed after writing, preventing 30-second timeouts on `document create` operations
- macOS production build performance: reduced `op` CLI process spawns per operation by eliminating redundant `item_exists` probes, fingerprint re-downloads, and `StoreAction::Auto` lookups
- Certificate backfill now returns detail to the UI immediately and persists the database to 1Password in the background
- Added AMFI/OCSP cache warmup at startup (`op --version`) so first real `op` call is not penalised by macOS code-signature verification
- Added 30-second timeout on `op` CLI calls to prevent indefinite hangs
- Added macOS hardened-runtime entitlements (`disable-library-validation`, `automation.apple-events`, `inherit`) for reliable child-process IPC in signed builds
- Store connection test now fetches AWS credentials once and reuses them across all S3 stores, and spawns `op plugin run` directly with a 5-minute timeout to handle slow AMFI verification in hardened-runtime builds

## [0.99.8] - 2026-03-15

### Added

- Complete rewrite from Python CLI/TUI to Rust desktop application using Tauri 2 and SolidJS
- Native desktop UI replacing the Textual TUI with a SolidJS frontend
- 1Password integration via `op` CLI with `CommandRunner` trait for testability
- Certificate management: create, renew, revoke, import with chain and encrypted key support
- CA initialisation and restoration from 1Password vault backup
- CSR signing, CRL generation, DKIM key management, and OpenVPN profile support
- Database service with SQLite and schema migrations
- Vault locking for safe concurrent access
- Storage backends: S3 and rsync for certificate distribution
- Route53 DNS integration for ACME challenges
- GitHub Actions CI/CD with builds for macOS (Apple Silicon + Intel), Linux, and Windows
- Apple code signing and notarisation support

## [0.99.7] - 2026-03-15

### Added

- Schema version gate: the Python implementation now refuses to load a database with a schema version newer than it supports (v7), preventing data corruption when the Rust rewrite evolves the schema
- Empty vault gating: sidebar items and keyboard shortcuts for screens that require a CA are disabled until a CA is initialised or restored
- Empty vault badge in the screen header when connected to a vault with no CA
- Vault Backup tab is disabled on an empty vault; the screen defaults to Restore
- Certificate import: passphrase field for encrypted private keys with automatic decryption and re-export as unencrypted PKCS8 PEM
- Certificate import: certificate chain field for intermediate CA certificates, stored as `certificate_chain` in 1Password
- `certificate_chain` field on CertificateBundle for holding intermediate CA PEM data
- `chain_item` key in DEFAULT_OP_CONF for the 1Password field label
- Database schema v7: certificate metadata columns (cert_type, not_before, key_type, key_size, issuer, SAN) on certificate_authority and external_certificate tables
- Database schema v7: csr_pem column on csr table
- Database schema v7: crl_metadata, openvpn_template, and openvpn_profile tables with CRUD helpers
- CommandQueue service for batching and debouncing 1Password write operations
- Certificate metadata extraction (key type, key size, SAN) in CA format_db_item()
- VaultLock: advisory locking via a 1Password Secure Note (CA_Lock) to serialise mutating operations across CLI and TUI
- Stale-database detection on store_ca_database() using download fingerprint comparison
- TuiContext.locked_mutation() context manager for TUI screens that acquires the vault lock and refreshes the CA database

### Changed

- Certificate import screen now calls CA services directly instead of shelling out via capture_handler(), improving error handling and chain support
- Certificate import stores chain data via store_certbundle() when provided
- Database migration steps v4→v5 and v5→v6 now use inline schemas to avoid forward-compatibility issues with later table definitions
- CLI commands (ca init/import, cert create/renew/revoke/import, crl create) now acquire the vault lock before mutating operations
- TUI screens (cert create/renew/revoke, CRL generate, CA config save/init) now use locked_mutation()

### Fixed

- TUI no longer shows raw Python log lines (e.g. vault_lock INFO messages) in the terminal; StreamHandlers are removed on startup and restored on exit
- Vault restore no longer prints raw Python log lines in the TUI (demoted to debug level; progress is shown via LogPanel callback)
- count_certs() no longer crashes when fetchone() returns None on a replaced database connection
- TUI e2e test helper connect_and_get_dashboard now waits for the Dashboard's _show_welcome worker to complete
