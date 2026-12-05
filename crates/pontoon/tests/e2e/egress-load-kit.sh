#!/bin/sh
# The egress load tests (L1 to L8) from a kit `just e2e-load-kit` packed, on
# a host with neither cargo nor docker. Needs read-write /dev/kvm,
# /dev/vhost-vsock, qemu-system-x86_64, and passt for L8.
#
# usage: ./run.sh [TEST...]      all of them, or the named ones: l1 ... l8
#
# PONTOON_E2E_LOAD_NET   the first three octets of the VMs' /24 (default 10.20.14)
# PONTOON_E2E_LOAD_PORT  the test server's port on 127.0.0.1, TCP and UDP (default: a free one)
#
# Everything it makes is under a directory of its own in /tmp, removed at
# the end, and logs under this directory's target/examples/egress-load/.
set -eu
kit=$(cd "$(dirname "$0")" && pwd)
filters=
for name in "$@"; do filters="$filters egress_load::${name}_"; done
[ -n "$filters" ] || filters=egress_load::
export PONTOON_E2E=1 PONTOON_E2E_PREBUILT=1 PONTOON_E2E_ROOT="$kit"
export PONTOON_BIN="$kit/bin/pontoon" XDG_CACHE_HOME="$kit/cache"
# shellcheck disable=SC2086
exec "$kit/bin/e2e" --ignored --nocapture --test-threads 1 $filters
