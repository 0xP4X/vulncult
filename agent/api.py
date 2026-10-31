"""
Agent API Endpoint
==================

FastAPI endpoint to trigger autonomous verification.
"""

from fastapi import APIRouter, HTTPException, BackgroundTasks
from pydantic import BaseModel
from typing import Optional
import asyncio
import os

from server.settings import NVIDIA_API_KEY

router = APIRouter(prefix="/api/v1/agent", tags=["verification-agent"])

# Initialize NVIDIA client if API key is available
_nvidia_client = None
if NVIDIA_API_KEY:
    try:
        from openai import AsyncOpenAI
        _nvidia_client = AsyncOpenAI(
            base_url="https://integrate.api.nvidia.com/v1",
            api_key=NVIDIA_API_KEY,
        )
    except ImportError:
        pass


class VerifyFindingRequest(BaseModel):
    run_id: str
    check_id: str
    target_url: str
    lab_session_paths: Optional[list[str]] = None


class VerifyFindingResponse(BaseModel):
    verified: bool
    final_status: str  # confirmed | failed | error
    proof: dict
    evidence_chain: list[dict]
    error: Optional[str] = None


@router.post("/verify-finding", response_model=VerifyFindingResponse)
async def verify_finding(
    request: VerifyFindingRequest,
    background_tasks: BackgroundTasks,
):
    """
    Trigger autonomous verification of a finding in the lab.

    This agent actually executes the verification chain:
    1. Plants canary via session.upload_progress
    2. Enumerates session files via LFI
    3. Confirms canary execution

    Returns real evidence, not generated text.
    """
    # Import here to avoid circular imports
    from scanner.models import Run
    from agent.verification_agent import verify_finding_in_lab

    # Get the run and check
    run = await Run.objects.filter(id=request.run_id).afirst()
    if not run:
        raise HTTPException(404, "Run not found")

    check_data = next((c for c in run.report.get("checks", []) if c.get("id") == request.check_id), None)
    if not check_data:
        raise HTTPException(404, "Check not found in run")

    # Only allow on loopback targets (safety)
    from verifier import parse_target
    target = parse_target(request.target_url, "configured")
    if not target.is_loopback:
        return VerifyFindingResponse(
            verified=False,
            final_status="error",
            proof={},
            evidence_chain=[],
            error="Agent only operates on loopback lab targets for safety",
        )

    # Execute verification in background
    result = await verify_finding_in_lab(
        check=check_data,
        target_url=request.target_url,
        lab_session_paths=request.lab_session_paths,
    )

    # Store result back to run if verified
    if result.get("verified"):
        # Update the check with verification evidence
        checks = run.report.get("checks", [])
        for c in checks:
            if c.get("id") == request.check_id:
                c["status"] = "confirmed"
                c["evidence"] = {**c.get("evidence", {}), "agent_verification": result["proof"]}
                break
        run.report["checks"] = checks
        await run.asave()

    return VerifyFindingResponse(**result)


@router.get("/status/{run_id}/{check_id}")
async def verification_status(run_id: str, check_id: str):
    """Get verification status for a finding"""
    from scanner.models import Run

    run = await Run.objects.filter(id=run_id).afirst()
    if not run:
        raise HTTPException(404, "Run not found")

    check = next((c for c in run.report.get("checks", []) if c.get("id") == check_id), None)
    if not check:
        raise HTTPException(404, "Check not found")

    agent_evidence = check.get("evidence", {}).get("agent_verification")
    if not agent_evidence:
        return {"verified": False, "status": "not_attempted"}

    return {
        "verified": check.get("status") == "confirmed",
        "status": check.get("status"),
        "proof": agent_evidence,
    }


class AnalyzeFindingRequest(BaseModel):
    """Request for NVIDIA-powered finding analysis"""
    run_id: str
    check_id: str
    context: Optional[dict] = None


class AnalyzeFindingResponse(BaseModel):
    """Response from NVIDIA analysis"""
    analysis: str
    recommendations: list[str]
    risk_assessment: str
    confidence: float


@router.post("/analyze-finding", response_model=AnalyzeFindingResponse)
async def analyze_finding(request: AnalyzeFindingRequest):
    """
    Use NVIDIA LLM to analyze a finding and provide intelligent recommendations.

    This endpoint uses NVIDIA's Nemotron models to:
    1. Analyze the finding context
    2. Provide remediation recommendations
    3. Assess risk level
    4. Suggest next steps
    """
    if not _nvidia_client:
        raise HTTPException(503, "NVIDIA API not configured")

    from scanner.models import Run

    run = await Run.objects.filter(id=request.run_id).afirst()
    if not run:
        raise HTTPException(404, "Run not found")

    check = next((c for c in run.report.get("checks", []) if c.get("id") == request.check_id), None)
    if not check:
        raise HTTPException(404, "Check not found in run")

    # Build context for the LLM
    finding_context = {
        "check_id": check.get("id"),
        "title": check.get("title"),
        "status": check.get("status"),
        "severity": check.get("severity"),
        "summary": check.get("summary"),
        "evidence": check.get("evidence"),
        "recommendation": check.get("recommendation"),
        "module": check.get("module"),
        "target": run.target,
        "path": run.report.get("path"),
        "profile": run.report.get("profile"),
    }

    if request.context:
        finding_context.update(request.context)

    prompt = f"""You are a senior application security engineer analyzing a vulnerability finding.

Finding Details:
- Check ID: {finding_context['check_id']}
- Title: {finding_context['title']}
- Status: {finding_context['status']}
- Severity: {finding_context['severity']}
- Module: {finding_context['module']}
- Summary: {finding_context['summary']}
- Evidence: {finding_context['evidence']}
- Current Recommendation: {finding_context['recommendation']}

Target Context:
- Target: {finding_context['target']}
- Path: {finding_context['path']}
- Scan Profile: {finding_context['profile']}

Provide a concise analysis in this JSON format:
{{
  "analysis": "Technical explanation of the finding and its implications",
  "recommendations": ["Specific actionable remediation steps"],
  "risk_assessment": "Critical|High|Medium|Low|Informational with justification",
  "confidence": 0.0-1.0
}}

Focus on practical remediation, not generic advice. Be specific about the technology stack if identifiable."""

    try:
        response = await _nvidia_client.chat.completions.create(
            model="nvidia/nemotron-3-ultra",
            messages=[
                {"role": "system", "content": "You are a senior application security engineer. Provide concise, actionable analysis."},
                {"role": "user", "content": prompt},
            ],
            temperature=0.3,
            max_tokens=1024,
            response_format={"type": "json_object"},
        )

        import json
        result = json.loads(response.choices[0].message.content)

        return AnalyzeFindingResponse(
            analysis=result.get("analysis", ""),
            recommendations=result.get("recommendations", []),
            risk_assessment=result.get("risk_assessment", "Informational"),
            confidence=result.get("confidence", 0.5),
        )
    except Exception as e:
        raise HTTPException(500, f"Analysis failed: {str(e)}")


@router.get("/models")
async def list_models():
    """List available NVIDIA models"""
    if not _nvidia_client:
        return {"available": False, "models": []}

    # NVIDIA API doesn't have a models endpoint, return known models
    return {
        "available": True,
        "models": [
            {"id": "nvidia/nemotron-3-ultra", "name": "Nemotron 3 Ultra", "description": "Most capable model for complex reasoning"},
            {"id": "nvidia/nemotron-3-8b", "name": "Nemotron 3 8B", "description": "Faster model for simpler tasks"},
        ]
    }