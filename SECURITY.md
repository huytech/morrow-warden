# Security policy

Morrow Warden is an early private MVP. Do not expose the control-plane API directly to the internet without TLS, authentication at the reverse proxy and network restrictions.

Report security issues privately to the repository owner. Do not include live tokens, server credentials, firewall rules or customer logs in public issues.

The agent must remain in observe-only mode until the management route, protected ports and nftables compatibility have been verified on the target server.

## Standalone dashboard

- The Go API and Next.js process bind to loopback addresses only.
- Nginx is the only public listener and terminates TLS on port 8443.
- Admin passwords use scrypt with a unique salt; the installer stores only the hash.
- Sessions are signed, HttpOnly, SameSite=Strict, Secure cookies with a 12-hour lifetime.
- Five failed sign-ins from one IP trigger a 15-minute in-memory block.
- The generated IP certificate is self-signed and requires a first-visit browser trust exception.
- Resetting the password also rotates the session secret and revokes existing browser sessions.

## Backups and upgrades

- The installer creates a root-only backup before changing an existing installation.
- `morrow-warden-backup` archives configuration, credentials, audit data and the Nginx site with mode `0600`.
- The backup command retains the ten newest archives under `/var/backups/morrow-warden`.
- Store writes use an atomic replacement, file sync and a previous-snapshot backup for startup recovery.
