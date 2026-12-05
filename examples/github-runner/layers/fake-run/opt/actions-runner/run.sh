#!/bin/sh
# Stand-in for the runner: started as pontoon, in its home, with the JIT
# config as its argument and no longer in its environment, and the tool
# cache where setup-java looks: Temurin 21 in place, and writable by jobs.
sleep 3
[ "$1" = --jitconfig ] && [ "$2" = fake-jit-config ] \
    && [ -z "${GH_RUNNER_JIT:-}" ] \
    && [ "$(id -un)" = pontoon ] && [ "$HOME" = /home/pontoon ] \
    && [ "$(pwd)" = /opt/actions-runner ] \
    && [ "${RUNNER_TOOL_CACHE:-}" = /opt/hostedtoolcache ] \
    && [ -w "$RUNNER_TOOL_CACHE/Java_Temurin-Hotspot_jdk" ] \
    && set -- "$RUNNER_TOOL_CACHE"/Java_Temurin-Hotspot_jdk/21.*/x64.complete \
    && [ -f "$1" ] && "${1%.complete}/bin/java" -version 2>/dev/null || exit 3
exit 0
