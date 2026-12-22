# Database roles

On Postgres, triggers refuse every change to the audit trail. A trigger does
not bind the role that owns the table, or a superuser: either can switch it
off. So Corvin uses two roles.

| Role | Used by | What it can do |
|---|---|---|
| The owner (`corvin` in Docker Compose) | `python -m scripts.migrate`, backups, an administrator | Everything: it creates and changes the tables |
| The app's role (`corvin_app`) | The web app, the reminder worker and the other scripts | Read and add audit events, never change or delete one. Read, add and change its working tables. Delete only what erasing an incident removes: that incident's keys and encrypted event text |

The exact list, table by table, is `APP_PRIVILEGES` in
[`app/db_roles.py`](../app/db_roles.py).

Two checks keep it that way:

- `python -m scripts.migrate` signs in as the app's role when it is done, and
  fails if that role could switch the protection off.
- The app checks its own role every time it starts. With `APP_ENV=production`
  it refuses to start if the role could, if that cannot be checked, if the
  database is not Postgres, or if the owner's login is in its environment. Otherwise it logs a warning.

"Could" covers being a superuser; owning the audit tables, the functions their
triggers call, the schema or the database, directly or through another role;
creating roles, tables or functions; and setting `session_replication_role`.

## With Docker Compose

`docker compose up` does all of it. The `migrate` service signs in as the
owner, updates the tables, creates `corvin_app` and exits. The app and the
worker start after it, with the app's login only.

Before real use, put two long random passwords in `.env`. Use hex, because
they become part of a URL:

```sh
python -c 'import secrets; print(secrets.token_hex(24))'
```

```sh
CORVIN_DB_OWNER_PASSWORD=...
CORVIN_DB_APP_PASSWORD=...
```

With `APP_ENV=production`, `migrate` refuses the owner password published in
`docker-compose.yml`.

**Upgrading an existing installation.** The data and its owner stay as they
are; `docker compose up --build -d` adds the new role. Postgres reads
`POSTGRES_PASSWORD` only when it first creates the database, so change the
owner's password there as well as in `.env`:

```sh
docker compose exec db psql -U corvin -c '\password corvin'
```

Changing the app's password later works the same way, with
`\password corvin_app`.

## With your own Postgres

Keep the role that owns the tables today as the owner, and pick a new name for
the app's role. Then, for every deployment, run this before starting the app,
somewhere the app cannot read its environment (a deployment job, for example):

```sh
MIGRATION_DATABASE_URL=postgresql+psycopg://corvin_owner:...@db.example.eu/corvin \
DATABASE_URL=postgresql+psycopg://corvin_app:...@db.example.eu/corvin \
python -m scripts.migrate
```

Give the app `DATABASE_URL` only. If you run the shipped image as a single
container with both set, its entrypoint migrates and then drops the owner's
login before it starts the app.

If the owner may not create roles, as on many managed services, `migrate` says
so. Have an administrator create the role once and run it again:

```sql
CREATE ROLE corvin_app LOGIN PASSWORD '...';
```

Use `scripts.migrate` rather than `alembic upgrade head`: only the first gives
the app's role its privileges on a new table.

## What this does not cover

- **The owner and the database's administrators** can still change anything.
  The hash chain and the signed checkpoints kept elsewhere show it
  ([audit-signer.md](audit-signer.md)).
- **Adding false events.** Whoever controls the app can add events in its
  name. They cannot change or remove the earlier ones.
- **Deleting encrypted event text.** The app's role needs this for erasure.
  Verification reports any deletion that no recorded erasure explains.
- **SQLite** has no roles and no such triggers. It is for development: with
  `APP_ENV=production` the app refuses to start on it.
