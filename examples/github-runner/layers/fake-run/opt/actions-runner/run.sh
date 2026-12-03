#!/bin/sh
# Stand-in for the runner: started as pontoon, in its home, with the JIT
# config as its argument and no longer in its environment.
sleep 3
[ "$1" = --jitconfig ] && [ "$2" = fake-jit-config ] \
    && [ -z "${GH_RUNNER_JIT:-}" ] \
    && [ "$(id -un)" = pontoon ] && [ "$HOME" = /home/pontoon ] \
    && [ "$(pwd)" = /opt/actions-runner ] || exit 3
exit 0
