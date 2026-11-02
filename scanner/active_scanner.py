"""
Active exploit scanner — Nuclei-like active vulnerability testing.

This module executes exploit templates against targets to confirm
exploitability. It integrates with the existing orchestrator
architecture and produces evidence-backed findings.
"""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any

from httpx import AsyncClient, RequestError
from verifier import parse_target

from scanner.exploit_templates import ExploitTemplate, load_templates

logger = logging.getLogger(__name__)

DEFAULT_HEADERS = {
    "User-Agent": "VulnCult-ActiveScanner/1.0",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.8",
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "keep-alive",
}

class ExploitScanner:
    """Execute exploit templates against targets with safety controls."""

    def __init__(
        self,
        client: AsyncClient,
        rate_limit: int = 10,
        timeout: float = 10.0,
        scope: str = "public",
    ) -> None:
        self.client = client
        self.rate_limit = rate_limit
        self.timeout = timeout
        self.scope = scope
        self.templates = load_templates()

    async def scan(self, target_url: str) -> list[dict[str, Any]]:
        """
        Run all applicable exploit templates against a target.

        Returns a list of findings (evidence-backed).
        """
        findings = []
        target = parse_target(target_url, self.scope)

        if not target.is_loopback and self.scope == "configured":
            logger.warning("Skipping active scan of non-loopback target %s (scope=configured)", target_url)
            return findings

        for template in self.templates:
            try:
                result = await self._execute_template(template, target_url)
                if result:
                    findings.extend(result)
            except Exception as e:
                logger.error("Error scanning with template %s on %s: %s", template.id, target_url, e)
                continue

        return findings

    async def _execute_template(self, template: ExploitTemplate, target_url: str) -> list[dict[str, Any]]:
        """Execute a single template against a target."""
        rendered = template.render(target_url)

        # Build HTTP request
        async with self.client.stream(
            method=template.method,
            url=f"{rendered['protocol']}://{rendered['host']}:{rendered.get('port', '')}{rendered['path']}",
            headers={**DEFAULT_HEADERS, **template.headers, **rendered.get('headers', {})},
            timeout=self.timeout,
            content=rendered.get('body'),
        ) as response:
            # Capture full response for evidence
            request = response.request
            request_headers = dict(request.headers)
            request_body = request.content.decode(errors='ignore')

            # Stream response body incrementally to avoid memory blowup
            chunks = []
            async for chunk in response.aiter_bytes():
                chunks.append(chunk)

            response_headers = dict(response.headers)
            response_text = b''.join(chunks).decode(errors='ignore')

            response_data = {
                "url": target_url,
                "template_id": template.id,
                "severity": template.severity,
                "status_code": response.status_code,
                "headers": response_headers,
                "body": response_text,
                "request_headers": request_headers,
                "request_body": request_body,
                "timestamp": asyncio.get_event_loop().time(),
            }

            matched, extracted = template.evaluate_matchers(response_data)

            if matched:
                finding = {
                    "id": f"{template.id}-{_}",
                    "title": template.info.get("name", template.id),
                    "description": template.info.get("description", ""),
                    "severity": template.severity,
                    "status": "confirmed",
                    "module": "exploits",
                    "cve": template.metadata.get("cve"),
                    "cvss": template.metadata.get("cvss"),
                    "epss": template.metadata.get("epss"),
                    "references": template.references,
                    "evidence": extracted,
                    "target": target_url,
                    "template_used": template.id,
                    "timestamp": response_data["timestamp"],
                    "request": {
                        "method": template.method,
                        "url": f"{rendered['protocol']}://{rendered['host']}:{rendered.get('port', '')}{rendered['path']}",
                        "headers": dict(template.headers),
                        "body": rendered.get('body'),
                    },
                    "response": {
                        "status_code": response.status_code,
                        "headers": response_headers,
                        "body": response_text,
                    },
                }
                return [finding]

        return []

    def get_template_info(self, template_id: str) -> dict[str, Any] | None:
        """Get information about a specific template."""
        for t in self.templates:
            if t.id == template_id:
                return {
                    "id": t.id,
                    "info": t.info,
                    "severity": t.severity,
                    "protocol": t.protocol,
                    "tags": t.tags,
                    "references": t.references,
                    "description": t.info.get("description", ""),
                }
        return None

    def list_templates(self) -> list[dict[str, Any]]:
        """List all available exploit templates."""
        return [
            {
                "id": t.id,
                "name": t.info.get("name", t.id),
                "severity": t.severity,
                "description": t.info.get("description", ""),
                "cve": t.metadata.get("cve"),
                "tags": t.tags,
            }
            for t in self.templates
        ]


async def run_exploit_scan(
    target_url: str,
    rate_limit: int = 10,
    timeout: float = 10.0,
    scope: str = "public",
) -> list[dict[str, Any]]:
    """Convenience function to run exploit scanner."""
    client = AsyncClient()
    scanner = ExploitScanner(client, rate_limit, timeout, scope)
    try:
        return await scanner.scan(target_url)
    finally:
        await client.aclose()


async def get_template_details(template_id: str) -> dict[str, Any] | None:
    """Get details for a specific template."""
    client = AsyncClient()
    scanner = ExploitScanner(client)
    try:
        return scanner.get_template_info(template_id)
    finally:
        await client.aclose()


async def list_all_templates() -> list[dict[str, Any]]:
    """List all available exploit templates."""
    client = AsyncClient()
    scanner = ExploitScanner(client)
    try:
        return scanner.list_templates()
    finally:
        await client.aclose()