import tempfile
from pathlib import Path

from infra_kb import store

_DIR = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
DB = Path(_DIR.name) / "kb.sqlite"
_kb = None


def kb() -> store.KnowledgeBase:
    """Build the store once per test run from the bundled sample data and share it."""
    global _kb
    if _kb is None:
        store.build(store.DEFAULT_DATA, DB)
        _kb = store.KnowledgeBase(DB)
    return _kb
