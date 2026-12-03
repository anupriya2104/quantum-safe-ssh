"""Quantum-safe SSH: QKD (ETSI GS QKD 014) key exchange with post-quantum hybrid fallback."""


def register() -> None:
    """Add qkd-etsi014-sha256 to paramiko (see qssh.kex_qkd.register)."""
    from .kex_qkd import register as _register
    _register()
