# Security policy

Morrow Warden is an early private MVP. Do not expose the control-plane API directly to the internet without TLS, authentication at the reverse proxy and network restrictions.

Report security issues privately to the repository owner. Do not include live tokens, server credentials, firewall rules or customer logs in public issues.

The agent must remain in observe-only mode until the management route, protected ports and nftables compatibility have been verified on the target server.
