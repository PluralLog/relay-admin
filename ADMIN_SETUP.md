# PluralLog Admin API Integration

## Adding admin endpoints to your relay server

### 1. Copy `admin.py` into your `plurallog_relay/` directory

The file is already in this repo at `plurallog_relay/admin.py`.

### 2. Add two lines to `app.py`

In `create_app()`, after the line `_register_routes(app)`, add:

```python
from .admin import register_admin_routes
register_admin_routes(app, db, volumes)
```

### 3. Set the admin token environment variable

```bash
# Generate a strong random token
export PLURALLOG_ADMIN_TOKEN=$(python3 -c "import secrets; print(secrets.token_urlsafe(48))")

# Or in docker-compose.yml:
environment:
  - PLURALLOG_ADMIN_TOKEN=${PLURALLOG_ADMIN_TOKEN}
```

If `PLURALLOG_ADMIN_TOKEN` is not set, all admin endpoints return 403.
The token is checked via constant-time comparison to prevent timing attacks.

### 4. Configure the admin dashboard

The admin dashboard is a separate Next.js project. Configure it with:

```bash
RELAY_URL=http://plurallog-relay:8443   # internal URL to the relay server
ADMIN_TOKEN=<same token as above>      # the PLURALLOG_ADMIN_TOKEN value
ADMIN_PASSWORD_HASH=<bcrypt hash>      # password for dashboard login, "DefaultPassword" in example
```

This can be done through an env file or through shell vars. Example:

```RELAY_URL=https://localhost:8443 ADMIN_TOKEN=TOKEN ADMIN_PASSWORD_HASH="\$2y\$10\$4aHJ3Hy0nCHT8HviASeBEeiDZAav0e2F9fsxjByeNvYSp0ERnv36a" npm run dev```

Where the hashed password is "DefaultPassword".

Note that the hash is escaped when passed as an env variable. For some environments, nod doing this will cause a bug as the has will be parsed incorrectly. Similar can be said for the relay URL, if it's hosted on localhost use localhost, if it's hosted on the loopback use that. 

Devs: For running the actual dashboard, you may need to add "export NODE_TLS_REJECT_UNAUTHORIZED='0'" if you're using an unsigned cert - this will disable cert checking. Otherwise you'll recevie a 502 error. 

The dashboard's server-side API routes proxy to the relay server — the
admin token should never reach the browser. You may need an isolated VPC for this.

## Privacy boundaries
Largely for those wanting to make modifications to either this or the dashboard.

Admin endpoints expose ONLY metadata the server already stores in plaintext:
- User IDs, handles, client types, protocol versions, feature sets
- Volume names, version counters, sizes, timestamps  
- Sharing relationship IDs, statuses, permission flags

Admin endpoints NEVER expose:
- Encrypted volume payloads
- VEK blobs or any key material  
- Public keys (signing or exchange)
- Session tokens
- Any user-generated content


