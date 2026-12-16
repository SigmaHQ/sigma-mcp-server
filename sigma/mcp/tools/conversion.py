"""MCP tools for converting Sigma rules to SIEM queries."""

from __future__ import annotations

from typing import Any

import anyio.to_thread

from sigma.mcp.conversion import (
    convert_rules,
    list_conversion_targets as _list_conversion_targets,
)
from sigma.mcp.server import mcp
from sigma.mcp.tools.pipelines import _deadline


@mcp.tool()
async def list_conversion_targets() -> dict[str, Any]:
    """List the installed pySigma backends that can convert Sigma rules.

    Only backends installed in the server's Python environment are available.
    Call this first to get a backend ``id``, its output formats, correlation
    methods and the installed pipelines allowed for it.

    Returns:
        Dict with ``targets``: one entry per installed backend with its ``id``,
        ``name``, ``description``, ``formats``, ``default_format``,
        ``correlation_methods``, ``default_correlation_method``,
        ``requires_pipeline`` and ``pipelines`` (installed pipeline ids allowed
        for that backend).  With no backend installed, ``targets`` is empty and
        ``message`` explains how to install one.
    """
    return await anyio.to_thread.run_sync(_list_conversion_targets)


@mcp.tool()
async def convert_rule(
    rule_yaml: str,
    target: str,
    pipelines: list[str] | None = None,
    pipeline_yamls: list[str] | None = None,
    output_format: str = "default",
    correlation_method: str | None = None,
) -> dict[str, Any]:
    """Convert Sigma rules to queries using an installed pySigma backend.

    Use ``list_conversion_targets`` first to find a backend ``id`` and its
    supported output formats and pipelines.  Each rule is converted separately;
    a rule that fails conversion is reported in its own result without
    stopping the other rules.  Rules that reference other rules (correlation
    rules) need all referenced rules in the same YAML, separated by ``---``.

    Args:
        rule_yaml: One or more Sigma rules in YAML (multiple documents and
            correlation rules are allowed).
        target: Backend identifier from ``list_conversion_targets``.
        pipelines: Identifiers of installed processing pipelines to apply.
        pipeline_yamls: Processing pipelines as complete YAML documents.
        output_format: Output format supported by the backend; ``default``
            uses the backend's default format.
        correlation_method: Correlation method supported by the backend;
            ``null`` uses the backend's default method.

    Returns:
        Dict with ``target``, ``output_format``, ``pipeline_order``, ``rules``
        and ``note``.  Each rule has ``title``, ``id``, ``kind`` (``rule`` or
        ``correlation``), ``status`` (``ok`` or ``failed``), ``error``,
        ``queries`` and, on success, ``output`` (result of the backend's
        output-format finalization).  On invalid input the dict holds only
        ``error``.  Validation limits of ``apply_pipeline`` apply to the
        pipelines, and the call stops after ``SIGMA_MCP_TOOL_TIME_LIMIT``
        seconds, counting the rest in ``skipped_rules``.
    """
    return await anyio.to_thread.run_sync(
        convert_rules,
        rule_yaml,
        target,
        list(pipelines or []),
        list(pipeline_yamls or []),
        output_format,
        correlation_method,
        _deadline(),
    )
