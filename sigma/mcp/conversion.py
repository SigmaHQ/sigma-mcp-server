"""Converting Sigma rules to queries for backends installed in the server.

Backends and named pipelines come from the server's own Python environment,
never from paths sent by clients.  Pipelines supplied as YAML are parsed with
the safe policy in :mod:`sigma.mcp.pipelines`.  Conversion uses pySigma's
backend interface and converts each rule separately so one failing rule does
not hide the output of the others.
"""

from __future__ import annotations

import inspect
import json
import time
from collections.abc import Mapping
from typing import Any, cast

import yaml
from sigma.collection import SigmaCollection
from sigma.conversion.base import Backend
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaError, SigmaRuleNotFoundError
from sigma.plugins import InstalledSigmaPlugins
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule

from sigma.mcp.pipelines import (
    MAX_APPLY_WORK,
    ParsedPipeline,
    PipelineParseError,
    combine_pipelines,
    parse_pipeline,
    rule_value_count,
    too_many_items,
)
from sigma.mcp.validation import too_many_values

CONVERSION_NOTE = (
    "Each rule was converted with the target backend; `queries` holds its converted "
    "queries and `output` the result of the backend's output-format finalization. "
    "A failed rule does not stop conversion of the other rules."
)
NO_BACKENDS_MESSAGE = (
    "No conversion backends are installed in this server. Install one in the same "
    "Python environment, for example with `pip install pysigma-backend-splunk` or "
    "`uvx --with pysigma-backend-splunk sigma-mcp-server`, then call "
    "list_conversion_targets again."
)


class _ConversionInputError(Exception):
    """Invalid conversion arguments; the message is meant for the client."""


def _discover_plugins() -> InstalledSigmaPlugins:
    """Discover the backends and pipelines installed in this environment."""
    return InstalledSigmaPlugins.autodiscover(
        include_backends=True,
        include_pipelines=True,
        include_validators=False,
    )


def _pipeline_instance(generator: Any) -> ProcessingPipeline | None:
    instance = generator() if callable(generator) else generator
    return instance if isinstance(instance, ProcessingPipeline) else None


def _available_pipelines(
    plugins: InstalledSigmaPlugins,
) -> list[tuple[str, str, ProcessingPipeline]]:
    """Return instantiating ``(id, name, pipeline)`` for usable pipelines."""
    usable: list[tuple[str, str, ProcessingPipeline]] = []
    for pipeline_id, generator in sorted(plugins.pipelines.items()):
        try:
            pipeline = _pipeline_instance(generator)
        except Exception:  # noqa: BLE001 - one broken plugin must not hide the rest
            continue
        if pipeline is not None:
            usable.append((pipeline_id, pipeline.name or pipeline_id, pipeline))
    return usable


def list_conversion_targets() -> dict[str, Any]:
    """List the installed conversion backends and the pipelines they accept.

    Returns:
        Dict with ``targets``: one entry per installed backend with its ``id``,
        ``name``, ``description``, ``formats`` and ``default_format``, its
        ``correlation_methods`` and whether it ``requires_pipeline``, plus the
        ids of installed ``pipelines`` allowed for that backend.  With no
        backend installed, ``targets`` is empty and ``message`` explains how
        to install one.
    """
    plugins = _discover_plugins()
    available_pipelines = _available_pipelines(plugins)
    targets: list[dict[str, Any]] = []
    for backend_id, backend_cls in sorted(plugins.backends.items()):
        backend: Any = cast(Any, backend_cls)
        formats = getattr(backend, "formats", None) or {}
        correlation_methods = getattr(backend, "correlation_methods", None) or {}
        description = inspect.cleandoc(backend.__doc__ or "").split("\n\n", 1)[0]
        targets.append(
            {
                "id": backend_id,
                "name": getattr(backend, "name", backend_id),
                "description": description,
                "formats": dict(formats),
                "default_format": getattr(backend, "default_format", "default"),
                "correlation_methods": dict(correlation_methods),
                "default_correlation_method": (
                    getattr(backend, "default_correlation_method", None)
                    if correlation_methods
                    else None
                ),
                "requires_pipeline": bool(getattr(backend, "requires_pipeline", False)),
                "pipelines": sorted(
                    pipeline_id
                    for pipeline_id, _name, pipeline in available_pipelines
                    if not pipeline.allowed_backends
                    or backend_id in pipeline.allowed_backends
                ),
            }
        )
    reply: dict[str, Any] = {"targets": targets}
    if not targets:
        reply["message"] = NO_BACKENDS_MESSAGE
    return reply


def _check_allowed(pipeline: ProcessingPipeline, target: str, label: str) -> None:
    if pipeline.allowed_backends and target not in pipeline.allowed_backends:
        allowed = ", ".join(sorted(pipeline.allowed_backends))
        raise _ConversionInputError(
            f"Pipeline '{label}' is not allowed for backend '{target}' "
            f"(allowed backends: {allowed})."
        )


def _resolve_pipelines(
    plugins: InstalledSigmaPlugins,
    target: str,
    pipeline_names: list[str],
    pipeline_yamls: list[str],
) -> tuple[list[ParsedPipeline], list[dict[str, Any]]]:
    """Resolve named and inline pipelines and return their display order."""
    parsed: list[ParsedPipeline] = []
    entries: list[tuple[str, ProcessingPipeline]] = []
    for name in pipeline_names:
        generator = plugins.pipelines.get(name)
        if generator is None:
            available = ", ".join(sorted(plugins.pipelines)) or "none"
            raise _ConversionInputError(
                f"Unknown pipeline '{name}'. Installed pipelines: {available}. "
                "Use list_conversion_targets to see the pipelines for each backend."
            )
        try:
            pipeline = _pipeline_instance(generator)
        except Exception as exc:  # noqa: BLE001 - plugin code can raise anything
            raise _ConversionInputError(
                f"Pipeline '{name}' could not be loaded: {exc}"
            ) from exc
        if pipeline is None:
            raise _ConversionInputError(
                f"Pipeline '{name}' is not a processing pipeline."
            )
        _check_allowed(pipeline, target, name)
        parsed.append(ParsedPipeline(pipeline=pipeline, labels=[]))
        entries.append((name, pipeline))
    for position, pipeline_yaml in enumerate(pipeline_yamls, start=1):
        try:
            parsed_pipeline = parse_pipeline(pipeline_yaml)
        except PipelineParseError as exc:
            raise _ConversionInputError(
                f"Pipeline {position} is invalid: {exc}"
            ) from exc
        name = parsed_pipeline.pipeline.name or f"pipeline {position}"
        _check_allowed(parsed_pipeline.pipeline, target, name)
        parsed.append(parsed_pipeline)
        entries.append((name, parsed_pipeline.pipeline))
    indexed = sorted(enumerate(entries, start=1), key=lambda item: item[1][1].priority)
    order = [
        {
            "position": position,
            "name": name,
            "priority": pipeline.priority,
        }
        for position, (name, pipeline) in indexed
    ]
    return parsed, order


def _json_safe(value: Any) -> Any:
    """Convert conversion output into JSON-serializable data."""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, Mapping):
        return {str(key): _json_safe(item) for key, item in value.items()}
    try:
        json.dumps(value)
    except (TypeError, ValueError):
        return str(value)
    return value


def _conversion_error(exc: BaseException) -> dict[str, Any]:
    return {
        "message": str(exc) or type(exc).__name__,
        "transformation": None,
        "exception": type(exc).__name__,
    }


def convert_rules(
    rule_yaml: str,
    target: str,
    pipelines: list[str] | None = None,
    pipeline_yamls: list[str] | None = None,
    output_format: str = "default",
    correlation_method: str | None = None,
    deadline: float | None = None,
) -> dict[str, Any]:
    """Convert the rules in *rule_yaml* with the installed backend *target*.

    Args:
        rule_yaml: One or more Sigma rules in YAML (multiple documents and
            correlation rules are allowed).
        target: Identifier of an installed backend, as returned by
            :func:`list_conversion_targets`.
        pipelines: Identifiers of installed processing pipelines to apply.
        pipeline_yamls: Processing pipelines as YAML documents.
        output_format: Output format supported by the backend; ``default``
            uses the backend's default format.
        correlation_method: Correlation method for correlation rules; ``None``
            uses the backend's default method.
        deadline: :func:`time.monotonic` value after which no further rule is
            converted; the remaining ones are counted in ``skipped_rules``.

    Returns:
        Dict with ``target``, ``output_format``, ``pipeline_order``, ``rules``
        and ``note``; or ``error`` when the backend, format, pipeline or rules
        are invalid or the input exceeds the pipeline limits.  Each rule has
        ``title``, ``id``, ``kind`` (``rule`` or ``correlation``), ``status``
        (``ok`` or ``failed``), ``error``, ``queries`` and, when conversion
        succeeded, ``output``.  Rules referenced only by correlation rules may
        have an empty ``queries`` list.
    """
    plugins = _discover_plugins()
    backend_cls = plugins.backends.get(target)
    if backend_cls is None:
        installed = ", ".join(sorted(plugins.backends))
        if installed:
            return {
                "error": (
                    f"Unknown conversion target '{target}'. Installed backends: "
                    f"{installed}. Use list_conversion_targets to see them."
                )
            }
        return {"error": f"Target '{target}' is not available. {NO_BACKENDS_MESSAGE}"}
    backend: Any = cast(Any, backend_cls)
    formats = getattr(backend, "formats", None) or {}
    format_name = output_format or getattr(backend, "default_format", "default")
    if format_name not in formats:
        available = ", ".join(sorted(formats)) or "none"
        return {
            "error": (
                f"Unknown output format '{format_name}' for backend '{target}'. "
                f"Available formats: {available}."
            )
        }
    correlation_methods = getattr(backend, "correlation_methods", None)
    if correlation_method is not None:
        if not correlation_methods:
            return {"error": f"Backend '{target}' does not support correlation rules."}
        if correlation_method not in correlation_methods:
            available = ", ".join(sorted(correlation_methods))
            return {
                "error": (
                    f"Unknown correlation method '{correlation_method}' for backend "
                    f"'{target}'. Available correlation methods: {available}."
                )
            }
    try:
        parsed_pipelines, order = _resolve_pipelines(
            plugins, target, list(pipelines or []), list(pipeline_yamls or [])
        )
    except _ConversionInputError as exc:
        return {"error": str(exc)}
    too_many = too_many_values(rule_yaml)
    if too_many is not None:
        return {"error": too_many["description"]}
    try:
        collection = SigmaCollection.from_yaml(rule_yaml)
    except SigmaRuleNotFoundError as exc:
        return {
            "error": (
                f"The rule could not be parsed: {exc} Put the referenced rules "
                "into the same YAML, separated by '---'."
            )
        }
    except SigmaError as exc:
        return {"error": f"The rule could not be parsed: {exc}"}
    except yaml.YAMLError as exc:
        return {"error": f"The rule is not valid YAML: {exc}"}
    if not collection.rules:
        return {"error": "The YAML contains no Sigma rule."}
    try:
        collection.resolve_rule_references()
    except SigmaError as exc:
        return {"error": f"The rule references could not be resolved: {exc}"}
    rules = [
        rule
        for rule in collection.rules
        if isinstance(rule, (SigmaRule, SigmaCorrelationRule))
    ]
    item_count = sum(len(item.pipeline.items) for item in parsed_pipelines)
    items_error = too_many_items(item_count)
    if items_error is not None:
        return {"error": items_error}
    work = item_count * sum(rule_value_count(rule) for rule in rules)
    if work > MAX_APPLY_WORK:
        return {
            "error": (
                f"{item_count} transformations on these rules mean {work} "
                f"value operations; at most {MAX_APPLY_WORK} are accepted per call. "
                "Apply the pipelines to fewer rules or values at once."
            )
        }
    combined: ProcessingPipeline | None = None
    if parsed_pipelines:
        combined = combine_pipelines(parsed_pipelines).pipeline
    try:
        converter: Backend = backend(
            processing_pipeline=combined,
            collect_errors=True,
        )
        converter.init_processing_pipeline(format_name)
    except Exception as exc:  # noqa: BLE001 - plugin code can raise anything
        return {
            "error": (
                f"Backend '{target}' could not be initialized for output format "
                f"'{format_name}': {exc}"
            )
        }
    results: list[dict[str, Any]] = []
    for rule in rules:
        if deadline is not None and time.monotonic() >= deadline:
            break
        outcome: dict[str, Any] = {
            "title": rule.title,
            "id": str(rule.id) if rule.id else None,
            "kind": "correlation" if isinstance(rule, SigmaCorrelationRule) else "rule",
            "status": "ok",
            "error": None,
            "queries": [],
        }
        errors_before = len(converter.errors)
        queries: list[Any] = []
        try:
            if isinstance(rule, SigmaCorrelationRule):
                queries = converter.convert_correlation_rule(
                    rule, format_name, correlation_method
                )
            else:
                queries = converter.convert_rule(rule, format_name)
        except Exception as exc:  # noqa: BLE001 - report conversion failures per rule
            outcome["status"] = "failed"
            outcome["error"] = _conversion_error(exc)
        if outcome["status"] == "ok" and len(converter.errors) > errors_before:
            _failed_rule, failed_with = converter.errors[-1]
            outcome["status"] = "failed"
            outcome["error"] = _conversion_error(failed_with)
            queries = []
        outcome["queries"] = _json_safe(queries)
        if outcome["status"] == "ok":
            try:
                output = converter.finalize(queries, format_name)
            except (
                Exception
            ) as exc:  # noqa: BLE001 - report output finalization failures
                outcome["status"] = "failed"
                outcome["error"] = _conversion_error(exc)
            else:
                outcome["output"] = _json_safe(output)
        results.append(outcome)
    reply: dict[str, Any] = {
        "target": target,
        "output_format": format_name,
        "pipeline_order": order,
        "rules": results,
        "note": CONVERSION_NOTE,
    }
    if len(results) < len(rules):
        reply["skipped_rules"] = len(rules) - len(results)
        reply["message"] = (
            f"The time limit was reached after {len(results)} of {len(rules)} rules; "
            "the remaining rules were not converted. Convert fewer rules at once."
        )
    return reply
