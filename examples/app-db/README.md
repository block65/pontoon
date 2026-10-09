# App-db

A web VM and a postgres VM on one bridge, web started only once db is
healthy. Also a test fixture: `test_app_db.py` checks it end to end.

```
host 10.20.2.254 ── bridge (app-db) ─┬─ db  10.20.2.10 (postgres :5432, 128 MB)
                                     └─ web 10.20.2.20 (httpd :80, 64 MB)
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

The examples share the kernel built in `../single/vm/build/`.

## Run

```sh
cd examples/app-db
pontoon build-kernel                    # one-time, into ../single/vm/build/, shared
pontoon build
sudo pontoon network up    # create the bridge and both TAPs
pontoon up                 # db first, web once db is healthy
pontoon exec web "psql -tAc 'select 1'"   # PG* from web's environment
tcpdump -r ~/.local/state/pontoon/app-db/db/app-db.pcap -n tcp port 5432   # db's traffic; no root
```

## Check

From the repository root, with the network up as in Run:

```sh
just examples app-db
```

The check runs the example as project `app-db` with vsock CIDs from 110. It
asserts both VMs are healthy; both TAPs are enslaved to the example's bridge;
the guests' MACs are distinct and as pontoon assigns them; web reads back a
row written on db; web started only after db was healthy, from pontoon's `up`
output, web's QEMU start time against postgres's ready timestamp, and web's
single boot-time login; the pcap QEMU writes for db's NIC (`capture: true`,
read without root) holds web's frames to db:5432, MAC to MAC; each VM keeps
at least 15 MB available with postgres serving; the password reaches both
guests and `pontoon exec` but no host process's command line, and the file
that carried it is gone from the host after boot; and a new `DB_PASSWORD`
takes effect on `up` after `stop`, and on `restart`, without a build, while
`up` on the running VMs only reports the change.

## Tear down

```sh
pontoon down
sudo pontoon network down
```
