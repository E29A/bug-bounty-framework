"""Application services for fetching and parsing policy records."""

from __future__ import annotations

import hashlib
from email.message import Message

from bbf.errors import SafetyError, ValidationError
from bbf.policy.parser import extract_policy
from bbf.policy.repository import PolicyRepository
from bbf.policy.retrieval import PolicyFetchError, PolicyRetriever, RedirectRecord, RetrievedPolicy
from bbf.models import utc_now


def fetch_policy(url: str, repository: PolicyRepository,
                 retriever: PolicyRetriever | None = None) -> tuple[str, RetrievedPolicy]:
    retriever = retriever or PolicyRetriever()
    try:
        result = retriever.fetch(url)
    except PolicyFetchError as exc:
        failure_id = repository.record_failure(url, exc)
        raise PolicyFetchError(
            f"{exc} (failure recorded as policy {failure_id}); use policy import with a manually "
            "supplied document or provide another supported policy URL"
        ) from exc
    policy_id = repository.record_retrieval(result)
    return policy_id, result


def parse_stored_policy(repository: PolicyRepository, policy_id: str) -> dict:
    metadata, content = repository.document_text(policy_id)
    digest = hashlib.sha256(content).hexdigest()
    if digest != metadata.get("content_sha256"):
        raise SafetyError("Stored policy document hash does not match retrieval metadata")
    message = Message()
    message["content-type"] = metadata["content_type"]
    charset = message.get_content_charset() or "utf-8"
    try:
        text = content.decode(charset, errors="replace")
    except LookupError as exc:
        raise ValidationError(f"Stored policy uses unsupported character encoding {charset}") from exc
    redirect_history = tuple(RedirectRecord(**item) for item in metadata["redirect_history"])
    retrieved = RetrievedPolicy(
        original_url=metadata["original_url"], final_url=metadata["final_url"],
        retrieved_at=metadata["retrieved_at"], http_status=metadata["http_status"],
        content_type=metadata["content_type"], content_sha256=digest,
        content=content, text=text, redirect_history=redirect_history,
    )
    extraction = extract_policy(retrieved)
    repository.save_extraction(policy_id, extraction)
    repository.audit({"event": "policy_parsed", "policy_id": policy_id,
                      "timestamp": utc_now(), "content_sha256": digest,
                      "candidate_count": len(extraction["candidates"])})
    return extraction
