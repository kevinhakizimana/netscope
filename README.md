# NetScope

Open source network inventory and IP planning for small infrastructure teams. Created by **Kevin Hakizimana**.

## Current alpha scope

- Organization-scoped accounts with Argon2 password hashes, short-lived JWT sessions, role checks, one-time invitation tokens, teams, and audit history.
- Sites, searchable and paginated device inventory, interface/VLAN assignment, topology link CRUD, and topology JSON export.
- IPv4 and IPv6 CIDR calculator, subnet subdivision, overlap prevention, parent/child subnet relationships, and utilization estimates.
- IP search, allocation states, device binding, lifecycle history, and a site-wide uniqueness constraint across nested subnets.
- Manual TCP and ICMP reachability checks, bounded targets/timeouts, stored check history, and transition-based device alerts.
- DHCP/DNS configuration notes clearly marked as **documentation only**. NetScope does not configure, lease addresses from, or validate a live DHCP/DNS service.
- Responsive React dashboard, API explorer, and PostgreSQL data storage.

## Run locally

Requirements: Python 3.12+, Node.js 22+, npm, and PostgreSQL 14+.

1. Create a PostgreSQL database and a least-privilege account for NetScope.
2. Copy `api/.env.example` to `api/.env`, set `DATABASE_URL` and a random `JWT_SECRET` of at least 32 characters, then install and start the API:

   ```powershell
   cd api
   py -3 -m venv .venv
   .venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   uvicorn main:app --reload
   ```

3. In a second terminal, set `VITE_API_URL=http://localhost:8000` in `web/.env.local`, then run:

   ```powershell
   cd web
   npm ci
   npm run dev
   ```

4. Create an account with the dashboard registration flow or `POST /api/v1/auth/register` in the API docs at `http://localhost:8000/docs`.

## Checks

```powershell
cd api
pytest -q
python -m py_compile main.py models.py security.py database.py ipam.py
cd ..\web
npm run build
```

The automated tests cover IPv4/IPv6 arithmetic and SQLite-backed API workflows for registration, organization scope, invitation acceptance, teams, audit history, nested subnet subdivision, IP status history, VLAN assignment, interfaces, and topology export. Production PostgreSQL behavior still needs verification against a PostgreSQL service.

## Security and operational notes

- Set `JWT_SECRET` outside source control and rotate it if exposed. Use HTTPS behind a trusted reverse proxy for deployed instances.
- Account passwords must be at least 12 characters. Authentication tokens expire after the configured short lifetime.
- Organization membership is checked for each protected resource. The SQL account should not be a database superuser.
- TCP checks target IP literals already stored on a device; checks have short timeouts and only create outbound TCP connections to the requested port.
- No DHCP or DNS changes are sent to infrastructure. Their records are reference notes only.
- Schema creation currently uses SQLAlchemy `create_all` at API startup. Set `AUTO_CREATE_SCHEMA=false` when an operator manages schema externally. A versioned PostgreSQL migration system is still pending.
- Invitation tokens are stored as SHA-256 digests and shown once. Email delivery is not configured; administrators must share the returned token through an approved channel.
- ICMP uses the system `ping` utility when installed and permitted. Checks are manual; there is no scheduler or SNMP polling yet.

## License

MIT. See [LICENSE](LICENSE).
