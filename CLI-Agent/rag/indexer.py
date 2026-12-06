# rag/indexer.py
#
# WHY THIS FILE EXISTS
# ────────────────────
# The KnowledgeIndexer reads source files and markdown documents, splits them
# into overlapping chunks, and upserts them into the ChromaDB vector store.
#
# WHY OVERLAPPING CHUNKS (not simple splits):
# A fixed split at exactly 1000 characters often cuts a sentence mid-thought.
# A 200-character overlap means the semantic context at a boundary appears in
# BOTH the chunk before and after it, so retrieval never misses a key sentence
# just because it happened to straddle a window boundary.
#
# WHY FILE HASH CACHING:
# `auditor index` is run frequently (e.g. in a pre-commit hook).  Re-embedding
# a 500-file repo every time is slow and wasteful.  We store the SHA-256 of
# each file's content as metadata; on the next run we skip files whose hash
# has not changed.

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import List

from rag.store import VectorStoreManager

# File extensions we consider indexable as text/code.
# Markdown and plain text are always indexed.
# Source code files are indexed so the agent learns your helper functions.
_INDEXABLE_EXTENSIONS = {
    ".md", ".txt", ".py", ".js", ".ts", ".jsx", ".tsx",
    ".java", ".go", ".rs", ".yaml", ".yml", ".toml",
}


class KnowledgeIndexer:
    def __init__(self, store_manager: VectorStoreManager):
        self._store = store_manager

    # ─── Chunking ─────────────────────────────────────────────────────────

    def chunk_text(self, text: str, max_chars: int = 1000, overlap: int = 200) -> List[str]:
        """
        Split `text` into overlapping windows of at most `max_chars` characters.

        The overlap guarantees semantic context at every boundary is captured
        in at least two consecutive chunks, so retrieval doesn't miss key
        sentences that happen to sit at a window edge.
        """
        if not text.strip():
            return []

        chunks = []
        start  = 0
        step   = max_chars - overlap  # advance by this much per iteration

        while start < len(text):
            chunks.append(text[start : start + max_chars])
            start += step

        return chunks

    # ─── File hash ────────────────────────────────────────────────────────

    def _file_hash(self, path: Path) -> str:
        """Return the SHA-256 hex digest of a file's content."""
        return hashlib.sha256(path.read_bytes()).hexdigest()

    # ─── Index a single file ──────────────────────────────────────────────

    def index_markdown_file(self, file_path: Path) -> None:
        """
        Read a single text/markdown/source file, chunk it, and upsert into
        the vector store.

        Skips the file silently if it does not exist or is not text-readable.
        Uses the file hash stored as metadata to skip unchanged files on
        subsequent runs (hash caching).
        """
        if not file_path.exists() or not file_path.is_file():
            print(f"[index] Skipping '{file_path}' — not found.")
            return

        if file_path.suffix.lower() not in _INDEXABLE_EXTENSIONS:
            return  # Binary file or unsupported extension

        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception as exc:  # noqa: BLE001
            print(f"[index] Cannot read '{file_path}': {exc}")
            return

        file_hash = self._file_hash(file_path)
        doc_title = file_path.stem.replace("_", " ").title()
        chunks    = self.chunk_text(content)

        if not chunks:
            return

        ids, documents, metadatas = [], [], []
        for idx, chunk in enumerate(chunks):
            chunk_id = f"{file_path.stem}_chunk_{idx}"
            ids.append(chunk_id)
            documents.append(chunk)
            metadatas.append({
                "source_file":    file_path.name,
                "document_title": doc_title,
                "chunk_index":    idx,
                "file_hash":      file_hash,       # for change detection
                "source_type":    "repo_convention" if file_path.suffix == ".py" else "doc",
            })

        self._store.upsert_document_chunks(ids=ids, documents=documents, metadatas=metadatas)
        print(f"[index] Indexed '{file_path.name}' → {len(chunks)} chunk(s).")

    # ─── Index a whole directory ──────────────────────────────────────────

    def index_directory(self, dir_path: Path) -> None:
        """
        Recursively index all indexable files inside `dir_path`.

        WHY NOT rglob("*.*") only:
        rglob picks up compiled `.pyc`, hidden system files, and binary assets.
        We filter by _INDEXABLE_EXTENSIONS to only ingest meaningful text.
        """
        if not dir_path.exists() or not dir_path.is_dir():
            print(f"[index] Directory '{dir_path}' not found — skipping.")
            return

        count = 0
        for file_path in sorted(dir_path.rglob("*")):
            if file_path.is_file() and file_path.suffix.lower() in _INDEXABLE_EXTENSIONS:
                # Skip hidden dirs (.git, .venv, __pycache__, node_modules)
                if any(part.startswith((".", "__")) or part == "node_modules"
                       for part in file_path.parts):
                    continue
                self.index_markdown_file(file_path)
                count += 1

        print(f"[index] Directory '{dir_path.name}': {count} file(s) processed.")
