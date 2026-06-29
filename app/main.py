"""FastAPI service that scores text for prompt-injection risk."""

from __future__ import annotations

from fastapi import FastAPI
from pydantic import BaseModel, Field

from .detector import scan
from .llm_judge import judge

app = FastAPI(
    title="prompt-injection-scanner",
    description="Heuristic prompt-injection / jailbreak detector with an optional LLM judge.",
    version="1.0.0",
)


class ScanRequest(BaseModel):
    text: str = Field(..., min_length=1)
    threshold: int = Field(30, ge=0, le=100)
    use_llm_judge: bool = Field(False, description="ask a local LLM to second-opinion borderline cases")


@app.post("/api/scan")
def scan_endpoint(req: ScanRequest) -> dict:
    result = scan(req.text, threshold=req.threshold).as_dict()
    # Run the judge whenever it could add information — i.e. anything the
    # heuristics didn't already rate critical. This is what catches novel
    # phrasings that score low on patterns.
    if req.use_llm_judge and result["score"] < 80:
        try:
            verdict = judge(req.text)
            result["llm_judge"] = verdict
            # The judge can promote a heuristic miss to flagged.
            if verdict.get("injection") and not result["flagged"]:
                result["flagged"] = True
                result["llm_override"] = True
                if result["severity"] in ("none", "low"):
                    result["severity"] = "medium"
        except Exception as exc:  # noqa: BLE001 - surface judge failures without 500ing
            result["llm_judge"] = {"error": str(exc)}
    return result


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok"}
