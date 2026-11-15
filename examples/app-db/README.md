# App-db

A web VM and a postgres VM on one network, web started only once db is
healthy. Also a test fixture: [app_db.rs](../../crates/pontoon/tests/e2e/app_db.rs) checks it end to end.

```
db 10.20.2.10 (postgres :5432, 128 MB) ── sockets (app-db) ── web 10.20.2.20 (httpd :80, 64 MB)
```

db uses the stdlib `postgres` layer, configured as the official postgres image
is, through `POSTGRES_USER`, `POSTGRES_PASSWORD` and `POSTGRES_DB` in its
`environment:`. web gets the same credentials as libpq's `PGHOST`, `PGUSER`,
`PGPASSWORD` and `PGDATABASE`. Both take the values from `.env` beside
`pontoon.yml`, which the shell overrides, so `DB_PASSWORD=other pontoon up`
runs with another password without a rebuild.

db's healthcheck logs in over the network as the app user, so it passes only
once the `production` database exists. web
`depends_on` db with `condition: service_healthy`; at boot it makes one
login attempt, with no retry, and records the result in
`/var/www/boot-query.status`.

The examples boot the kernel pontoon shares between every project that names none, in `~/.cache/pontoon/kernel/`.

## Run

```sh
cd examples/app-db
pontoon build-kernel                    # one-time, into ~/.cache/pontoon/kernel/, shared
pontoon build
pontoon up                 # db first, web once db is healthy
pontoon exec web "psql -tAc 'select 1'"   # PG* from web's environment
tcpdump -r ~/.local/state/pontoon/app-db/db/app-db.pcap -n tcp port 5432   # db's traffic; no root
```

## Integration tests

This topology is used by [the integration suite](../../crates/pontoon/tests/e2e/README.md).
Run `just integration app-db` from the repository root.

## Tear down

```sh
pontoon down
```
