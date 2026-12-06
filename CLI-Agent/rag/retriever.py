# rag/retriever.py
#
# WHY THIS FILE EXISTS
# ────────────────────
# After the scanner produces findings, this module queries the local ChromaDB
# vector store to fetch the most relevant internal conventions and rules,
# then attaches them to each Finding so the LLM knows *how your team* fixes
# things — not just the generic OWASP textbook answer.
#
# WHY MMR (Maximal Marginal Relevance) INSTEAD OF pure cosine similarity:
# If the top-15 nearest neighbours are all slightly different chunks of the
# same document, the LLM receives 15 blocks of nearly identical text and its
# context window fills with redundancy.  MMR re-ranks candidates by balancing:
#     relevance_to_query  –  λ × max_similarity_to_already_selected
# This ensures diversity so the final_k passages cover different aspects of
# the fix (e.g. one about escaping, one about parameterised queries, one about
# your team's safe_execute() helper).
#
# λ=0.6 is the standard tradeoff: 60% weight on relevance, 40% on novelty.
# Users can tune it via .auditor.yaml if needed.

from __future__ import annotations

from typing import List, Sequence, Tuple, Any

from rag.store import VectorStoreManager


# ─── Embedding similarity helper ─────────────────────────────────────────────

def _cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
    """
    Compute cosine similarity between two vectors without NumPy.

    WHY NOT NumPy:
    sentence-transformers is already installed and returns plain Python lists
    from ChromaDB.  Importing NumPy for a 10-line dot product adds a heavy
    dependency we do not need anywhere else yet.
    """
    dot   = sum(a * b for a, b in zip(vec_a, vec_b))
    norm_a = sum(a * a for a in vec_a) ** 0.5
    norm_b = sum(b * b for b in vec_b) ** 0.5
    if norm_a == 0 or norm_b == 0:
        return 0.0
    return dot / (norm_a * norm_b)


def _mmr(
    query_embedding: List[float],
    candidate_embeddings: List[List[float]],
    candidate_docs: List[str],
    final_k: int,
    lambda_: float = 0.6,
) -> List[str]:
    """
    Maximal Marginal Relevance selection.

    Args:
        query_embedding:      Embedding of the retrieval query.
        candidate_embeddings: Embeddings of all top-K candidates.
        candidate_docs:       Text of all top-K candidates (parallel list).
        final_k:              Number of documents to select.
        lambda_:              Relevance weight (0=max diversity, 1=max relevance).

    Returns:
        final_k documents selected for maximum relevance + diversity.
    """
    selected_indices: List[int] = []
    remaining = list(range(len(candidate_docs)))

    for _ in range(min(final_k, len(candidate_docs))):
        best_idx = -1
        best_score = float("-inf")

        for idx in remaining:
            # Relevance of candidate to the query
            relevance = _cosine_similarity(query_embedding, candidate_embeddings[idx])

            # Maximum similarity to any already-selected document
            if selected_indices:
                redundancy = max(
                    _cosine_similarity(candidate_embeddings[idx], candidate_embeddings[s])
                    for s in selected_indices
                )
            else:
                redundancy = 0.0

            mmr_score = lambda_ * relevance - (1 - lambda_) * redundancy

            if mmr_score > best_score:
                best_score = mmr_score
                best_idx = idx

        if best_idx == -1:
            break
        selected_indices.append(best_idx)
        remaining.remove(best_idx)

    return [candidate_docs[i] for i in selected_indices]


# ─── KnowledgeRetriever ───────────────────────────────────────────────────────

class KnowledgeRetriever:
    """
    Query the local ChromaDB vector store and return relevant text passages.

    Usage:
        retriever = KnowledgeRetriever()
        passages = retriever.retrieve("command injection via subprocess", final_k=4)
        # Returns up to 4 diverse passages from indexed docs + repo conventions.
    """

    def __init__(self, store_manager: VectorStoreManager | None = None):
        # Allow dependency injection for testing (pass a mock store_manager).
        # Default to the production singleton.
        self._store = store_manager or VectorStoreManager()

    def retrieve(
        self,
        query: str,
        top_k: int = 15,
        final_k: int = 4,
        lambda_: float = 0.6,
    ) -> List[str]:
        """
        Retrieve `final_k` diverse, relevant text passages for `query`.

        Steps:
            1. Query ChromaDB for top_k nearest neighbours by cosine similarity.
            2. Apply MMR on the returned embeddings to select final_k diverse passages.
            3. Return the text of the selected passages.

        Returns an empty list (never raises) if the store is empty or unreachable,
        so the scan pipeline degrades gracefully without RAG context.
        """
        try:
            collection = self._store.get_or_create_knowledge_collection()

            # ChromaDB returns embeddings only when include=["embeddings"] is set.
            # We need them for MMR — without embeddings we fall back to plain top-k.
            results = collection.query(
                query_texts=[query],
                n_results=min(top_k, collection.count()),
                include=["documents", "embeddings", "metadatas"],
            )

            docs: List[str] = results.get("documents", [[]])[0]
            embeddings: Any = results.get("embeddings", [[]])[0]

            if not docs:
                return []

            # If ChromaDB did not return embeddings (older version fallback),
            # just return the top final_k by cosine similarity alone.
            if not embeddings or len(embeddings) != len(docs):
                return docs[:final_k]

            # Compute query embedding using the same model as the store.
            # We call .encode() directly on the sentence-transformer model
            # that VectorStoreManager already initialised.
            embedding_fn = self._store.embedding_fn
            query_embedding: List[float] = embedding_fn([query])[0]  # type: ignore[index]

            return _mmr(
                query_embedding=list(query_embedding),
                candidate_embeddings=[list(e) for e in embeddings],
                candidate_docs=docs,
                final_k=final_k,
                lambda_=lambda_,
            )

        except Exception:  # noqa: BLE001
            # Swallow all errors — an empty RAG store (e.g. on first run before
            # `auditor index` has been run) must not crash the scan pipeline.
            return []

    def enrich_findings(
        self,
        findings: list,
        top_k: int = 15,
        final_k: int = 4,
    ) -> None:
        """
        Mutate findings in-place, appending relevant RAG passages to fix_hint.

        WHY IN-PLACE MUTATION:
        Finding is a dataclass; the scanner and orchestrator pass it around by
        reference.  Mutating fix_hint here means every downstream consumer
        (display, orchestrator prompt) automatically sees the enriched hint
        without any extra plumbing.
        """
        for finding in findings:
            passages = self.retrieve(finding.description, top_k=top_k, final_k=final_k)
            if passages:
                block = "\n\n---\n".join(passages)
                finding.fix_hint += f"\n\n[Repo Conventions & Standards]:\n{block}"
