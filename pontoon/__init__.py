"""Pontoon — QEMU microVM orchestrator with composable layers and MCP server."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("pontoon")
except PackageNotFoundError:
    __version__ = "0.0.0-dev"
