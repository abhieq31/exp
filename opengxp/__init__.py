"""OpenGxP: LIMS, QMS, controlled documents, batch records, and a validation
trace matrix on one SQLite kernel.

The kernel keeps versioned records, role-gated workflows, electronic signatures,
and an append-only hash-chained audit trail. The design is inspired by
regulated record-keeping practice. It is not a compliance claim.
"""
from .core import GxP, GxPError, RecordType, Transition
from .modules import install

__all__ = ["GxP", "GxPError", "RecordType", "Transition", "install", "open_system"]


def open_system(path=":memory:", audit_key=None):
    """Return a kernel with every module registered.

    ``audit_key`` (at least 16 bytes, or a string of that length) HMACs the
    audit chain. It is kept in process memory and is not written to the database.
    """
    system = GxP(path, audit_key=audit_key)
    install(system)
    return system
