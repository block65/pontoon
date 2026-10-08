# App-db

A web VM and a postgres VM on one bridge, web started only once db is
healthy. The second rung of the example ladder, and a test fixture:
`test_app_db.py` checks it end to end.

```
host 10.20.2.254 ── bridge (app-db) ─┬─ db  10.20.2.10 (postgres :5432, 128 MB)
                                     └─ web 10.20.2.20 (httpd :80, 64 MB)
```

db uses the stdlib `postgres` layer. Its healthcheck logs in over the network
as the app user, so it passes only once the `production` database exists. web
`depends_on` db with `condition: service_healthy`; at boot it makes one
login attempt, with no retry, and records the result in
`/var/www/boot-query.status`.

The examples share the kernel built in `../single/vm/build/`.

## Run

```sh
cd examples/app-db
(cd ../single && pontoon build-kernel)   # one-time, shared
pontoon build
sudo pontoon network up    # create the bridge and both TAPs
pontoon up                 # db first, web once db is healthy
pontoon exec web "PGPASSWORD=supersecret psql -h 10.20.2.10 -U app -d production -tAc 'select 1'"
pontoon capture db tcp port 5432   # db's traffic, from the pcap QEMU writes; no root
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
read without root) holds web's frames to db:5432, MAC to MAC; and each VM keeps at least 15 MB available with postgres serving.

## Tear down

```sh
pontoon down
sudo pontoon network down
```
