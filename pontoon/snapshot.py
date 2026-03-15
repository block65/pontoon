"""Snapshot and restore support (stub — not implemented in MVP).

Future implementation will use QEMU savevm/loadvm or an external snapshot
mechanism to achieve <2s cold boot times. For now, VMs boot from initramfs
(~30s cold boot).
"""

from __future__ import annotations


def create_snapshot(vm_name: str) -> None:
    raise NotImplementedError("snapshot/restore not implemented in MVP")


def restore_snapshot(vm_name: str) -> None:
    raise NotImplementedError("snapshot/restore not implemented in MVP")
