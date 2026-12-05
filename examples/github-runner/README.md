# GitHub runner

The stdlib `github-runner` layer: an ephemeral GitHub Actions runner on
Debian, one job per boot. The host mints a just-in-time runner config for
each VM and passes it as `GH_RUNNER_JIT`; the runner takes one job and exits,
and the VM resets, which ends its QEMU. The host then runs `pontoon down`
and starts the next. Without `GH_RUNNER_JIT` the VM stays up for debugging.

Here the `fake-run` layer replaces the runner's `run.sh` with a stand-in, so
the lifecycle can be checked without GitHub. A deployment names
`github-runner` and a layer of its own job tooling.

```
uplink 10.20.14.0/24 (egress: true)
runner .10 ── switch ── .254 passt ── internet
 /home/pontoon: a 4 GB scratch disk, empty each boot
```

## Run

```sh
cd examples/github-runner
pontoon build
pontoon up                                       # no GH_RUNNER_JIT: stays up
pontoon exec -u pontoon runner '/opt/actions-runner/bin/Runner.Listener --version'
pontoon down
GH_RUNNER_JIT=fake-jit-config pontoon up         # the stand-in runs, then the VM ends
pontoon ps                                       # runner exited
grep github-runner: ~/.local/state/pontoon/github-runner/runner/console.log
```

A host loop for real jobs:

```sh
while :; do
    GH_RUNNER_JIT=$(mint-jit-config) pontoon up runner    # generate-jitconfig, host-side
    while pontoon ps | grep -q '\[runner\] running'; do sleep 5; done
    pontoon down runner
done
```
