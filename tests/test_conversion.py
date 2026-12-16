"""Tests for converting Sigma rules with installed pySigma backends."""

from __future__ import annotations

import time
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest
from fastmcp.client import Client
from sigma.backends.test.backend import (
    MandatoryPipelineTestBackend,
    TextQueryTestBackend,
)
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaError
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule

from sigma.mcp import conversion
from sigma.mcp.main import mcp

RULE = """
title: Test
id: 11111111-1111-4111-8111-111111111111
logsource: {product: windows, category: process_creation}
detection:
  selection: {Image|endswith: '\\\\cmd.exe'}
  condition: selection
"""

LINUX_RULE = """
title: Linux Rule
id: 22222222-2222-4222-8222-222222222222
logsource: {product: linux, category: process_creation}
detection:
  selection: {Image|endswith: '\\\\sh'}
  condition: selection
"""

CORRELATION = """
title: Base
id: 33333333-3333-4333-8333-333333333333
logsource: {product: windows, category: process_creation}
detection:
  selection: {Image|endswith: '\\\\cmd.exe'}
  condition: selection
---
title: Corr
id: 44444444-4444-4444-8444-444444444444
correlation:
  type: event_count
  rules: [33333333-3333-4333-8333-333333333333]
  group-by: [HostName]
  timespan: 5m
  condition: {gte: 3}
"""

CUSTOM_PIPELINE = """
name: custom
priority: 10
transformations:
  - id: map_field
    type: field_name_mapping
    mapping: {Image: process.name}
"""

FAIL_PIPELINE = """
name: fail
transformations:
  - id: fail_linux
    type: rule_failure
    message: Linux logs are not collected
    rule_conditions: [{type: logsource, product: linux}]
"""


class _PlainBackend(TextQueryTestBackend):
    correlation_methods = {}


class _ExplodingBackend(TextQueryTestBackend):
    def convert_rule(
        self,
        rule: SigmaRule,
        output_format: str | None = None,
        callback: (
            Callable[[SigmaRule | SigmaCorrelationRule, str | None, int, Any, Any], Any]
            | None
        ) = None,
    ) -> list[Any]:
        raise RuntimeError("convert boom")


class _FinalizeFailingBackend(TextQueryTestBackend):
    def finalize(self, queries: Any, output_format: str) -> Any:
        raise SigmaError("finalize boom")


class _InitFailingBackend(TextQueryTestBackend):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        raise RuntimeError("init boom")


def _plugins(
    backends: dict[str, Any] | None = None,
    pipelines: dict[str, Any] | None = None,
) -> Any:
    return SimpleNamespace(backends=backends or {}, pipelines=pipelines or {})


@pytest.fixture
def fake_plugins(monkeypatch: pytest.MonkeyPatch) -> Any:
    def install(
        backends: dict[str, Any] | None = None,
        pipelines: dict[str, Any] | None = None,
    ) -> Any:
        plugins = _plugins(
            backends={"test": TextQueryTestBackend} if backends is None else backends,
            pipelines=pipelines,
        )
        monkeypatch.setattr(conversion, "_discover_plugins", lambda: plugins)
        return plugins

    return install


class TestListTargets:
    def test_no_backends(self, fake_plugins: Any) -> None:
        fake_plugins(backends={})
        data = conversion.list_conversion_targets()
        assert data["targets"] == []
        assert "pip install pysigma-backend-splunk" in data["message"]

    def test_lists_targets_and_filters_pipelines(self, fake_plugins: Any) -> None:
        def broken() -> Any:
            raise RuntimeError("boom")

        fake_plugins(
            backends={
                "test": TextQueryTestBackend,
                "mandatory": MandatoryPipelineTestBackend,
            },
            pipelines={
                "compat": lambda: ProcessingPipeline(
                    name="compat", allowed_backends=frozenset({"test"})
                ),
                "any": lambda: ProcessingPipeline(name="any"),
                "instance": ProcessingPipeline(name="instance"),
                "broken": broken,
                "not_pipeline": lambda: "nope",
            },
        )
        data = conversion.list_conversion_targets()
        targets = {target["id"]: target for target in data["targets"]}
        assert list(targets) == ["mandatory", "test"]
        test = targets["test"]
        assert test["name"] == "Test backend"
        assert test["formats"]["default"] == "Default format"
        assert test["default_format"] == "default"
        assert test["correlation_methods"] == {"test": "Test correlation method"}
        assert test["default_correlation_method"] == "test"
        assert test["requires_pipeline"] is False
        assert test["pipelines"] == ["any", "compat", "instance"]
        mandatory = targets["mandatory"]
        assert mandatory["requires_pipeline"] is True
        assert mandatory["pipelines"] == ["any", "instance"]


class TestConvertRules:
    def test_converts_rule(self, fake_plugins: Any) -> None:
        fake_plugins()
        data = conversion.convert_rules(RULE, "test")
        assert data["target"] == "test"
        assert data["output_format"] == "default"
        assert data["pipeline_order"] == []
        assert data["note"] == conversion.CONVERSION_NOTE
        (rule,) = data["rules"]
        assert rule["title"] == "Test"
        assert rule["id"] == "11111111-1111-4111-8111-111111111111"
        assert rule["kind"] == "rule"
        assert rule["status"] == "ok"
        assert rule["error"] is None
        assert rule["queries"] == ['Image endswith "\\cmd.exe"']
        assert rule["output"] == ['Image endswith "\\cmd.exe"']

    def test_empty_output_format_uses_default(self, fake_plugins: Any) -> None:
        fake_plugins()
        data = conversion.convert_rules(RULE, "test", output_format="")
        assert data["output_format"] == "default"
        assert data["rules"][0]["status"] == "ok"

    @pytest.mark.parametrize(
        ("output_format", "expected"),
        [
            ("list_of_dict", [{"query": 'Image endswith "\\cmd.exe"'}]),
            ("str", 'Image endswith "\\cmd.exe"'),
            ("bytes", 'Image endswith "\\cmd.exe"'),
        ],
    )
    def test_output_formats(
        self, fake_plugins: Any, output_format: str, expected: Any
    ) -> None:
        fake_plugins()
        data = conversion.convert_rules(RULE, "test", output_format=output_format)
        rule = data["rules"][0]
        assert rule["status"] == "ok"
        assert rule["queries"] == ['Image endswith "\\cmd.exe"']
        assert rule["output"] == expected

    def test_unknown_target(self, fake_plugins: Any) -> None:
        fake_plugins()
        data = conversion.convert_rules(RULE, "missing")
        assert "Installed backends: test" in data["error"]
        assert "list_conversion_targets" in data["error"]

    def test_no_backends_target(self, fake_plugins: Any) -> None:
        fake_plugins(backends={})
        data = conversion.convert_rules(RULE, "test")
        assert "not available" in data["error"]
        assert "No conversion backends are installed" in data["error"]

    def test_unknown_output_format(self, fake_plugins: Any) -> None:
        fake_plugins()
        data = conversion.convert_rules(RULE, "test", output_format="nope")
        assert "Unknown output format 'nope'" in data["error"]
        assert "Available formats" in data["error"]

    def test_unknown_correlation_method(self, fake_plugins: Any) -> None:
        fake_plugins()
        data = conversion.convert_rules(RULE, "test", correlation_method="nope")
        assert "Unknown correlation method 'nope'" in data["error"]

    def test_correlation_method_without_support(self, fake_plugins: Any) -> None:
        fake_plugins(backends={"plain": _PlainBackend})
        data = conversion.convert_rules(RULE, "plain", correlation_method="test")
        assert data["error"] == "Backend 'plain' does not support correlation rules."

    def test_per_rule_failure_does_not_stop_others(self, fake_plugins: Any) -> None:
        fake_plugins()
        data = conversion.convert_rules(
            RULE + "\n---" + LINUX_RULE, "test", pipeline_yamls=[FAIL_PIPELINE]
        )
        assert data["pipeline_order"] == [
            {"position": 1, "name": "fail", "priority": 0}
        ]
        ok, failed = data["rules"]
        assert ok["status"] == "ok"
        assert ok["queries"] == ['Image endswith "\\cmd.exe"']
        assert failed["status"] == "failed"
        assert failed["error"] == {
            "message": "Linux logs are not collected",
            "transformation": None,
            "exception": "SigmaTransformationError",
        }
        assert failed["queries"] == []
        assert "output" not in failed

    def test_custom_and_named_pipeline_order(self, fake_plugins: Any) -> None:
        fake_plugins(
            pipelines={
                "compat": lambda: ProcessingPipeline(
                    name="compat",
                    priority=20,
                    allowed_backends=frozenset({"test"}),
                )
            }
        )
        data = conversion.convert_rules(
            RULE, "test", pipelines=["compat"], pipeline_yamls=[CUSTOM_PIPELINE]
        )
        assert data["pipeline_order"] == [
            {"position": 2, "name": "custom", "priority": 10},
            {"position": 1, "name": "compat", "priority": 20},
        ]
        assert data["rules"][0]["queries"] == ["'process.name' endswith \"\\cmd.exe\""]

    def test_unknown_named_pipeline(self, fake_plugins: Any) -> None:
        fake_plugins()
        data = conversion.convert_rules(RULE, "test", pipelines=["missing"])
        assert "Unknown pipeline 'missing'" in data["error"]
        assert "Installed pipelines: none" in data["error"]

    def test_named_pipeline_not_allowed(self, fake_plugins: Any) -> None:
        fake_plugins(
            pipelines={
                "splunk_only": lambda: ProcessingPipeline(
                    name="splunk_only", allowed_backends=frozenset({"splunk"})
                )
            }
        )
        data = conversion.convert_rules(RULE, "test", pipelines=["splunk_only"])
        assert "not allowed for backend 'test'" in data["error"]
        assert "allowed backends: splunk" in data["error"]

    def test_named_pipeline_load_failure(self, fake_plugins: Any) -> None:
        def broken() -> Any:
            raise RuntimeError("boom")

        fake_plugins(pipelines={"broken": broken})
        data = conversion.convert_rules(RULE, "test", pipelines=["broken"])
        assert "Pipeline 'broken' could not be loaded: boom" in data["error"]

    def test_named_pipeline_not_a_pipeline(self, fake_plugins: Any) -> None:
        fake_plugins(pipelines={"bad": lambda: "nope"})
        data = conversion.convert_rules(RULE, "test", pipelines=["bad"])
        assert data["error"] == "Pipeline 'bad' is not a processing pipeline."

    def test_invalid_inline_pipeline(self, fake_plugins: Any) -> None:
        fake_plugins()
        data = conversion.convert_rules(RULE, "test", pipeline_yamls=["- nope"])
        assert data["error"].startswith("Pipeline 1 is invalid:")

    def test_inline_pipeline_not_allowed(self, fake_plugins: Any) -> None:
        fake_plugins()
        pipeline = "name: other\nallowed_backends: [splunk]\ntransformations: []"
        data = conversion.convert_rules(RULE, "test", pipeline_yamls=[pipeline])
        assert "Pipeline 'other' is not allowed for backend 'test'" in data["error"]

    def test_too_many_values(
        self, fake_plugins: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_plugins()
        monkeypatch.setattr(
            conversion,
            "too_many_values",
            lambda rule_yaml: {"description": "too many values"},
        )
        data = conversion.convert_rules(RULE, "test")
        assert data == {"error": "too many values"}

    def test_invalid_rule_yaml(self, fake_plugins: Any) -> None:
        fake_plugins()
        data = conversion.convert_rules("title: [", "test")
        assert data["error"].startswith("The rule is not valid YAML:")

    def test_empty_yaml(self, fake_plugins: Any) -> None:
        fake_plugins()
        data = conversion.convert_rules("", "test")
        assert data["error"] == "The YAML contains no Sigma rule."

    def test_missing_referenced_rule(self, fake_plugins: Any) -> None:
        fake_plugins()
        data = conversion.convert_rules(
            """
title: Corr
id: 44444444-4444-4444-8444-444444444444
correlation:
  type: event_count
  rules: [33333333-3333-4333-8333-333333333333]
  group-by: [HostName]
  timespan: 5m
  condition: {gte: 3}
""",
            "test",
        )
        assert "referenced rules" in data["error"]

    def test_too_many_items(
        self, fake_plugins: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_plugins()
        monkeypatch.setattr(
            conversion, "too_many_items", lambda count: "too many items"
        )
        data = conversion.convert_rules(RULE, "test", pipeline_yamls=[CUSTOM_PIPELINE])
        assert data == {"error": "too many items"}

    def test_too_much_work(
        self, fake_plugins: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_plugins()
        monkeypatch.setattr(conversion, "MAX_APPLY_WORK", 0)
        data = conversion.convert_rules(RULE, "test", pipeline_yamls=[CUSTOM_PIPELINE])
        assert "value operations" in data["error"]

    def test_backend_init_failure(self, fake_plugins: Any) -> None:
        fake_plugins(backends={"broken": _InitFailingBackend})
        data = conversion.convert_rules(RULE, "broken")
        assert "could not be initialized" in data["error"]
        assert "init boom" in data["error"]

    def test_backend_convert_exception(self, fake_plugins: Any) -> None:
        fake_plugins(backends={"broken": _ExplodingBackend})
        data = conversion.convert_rules(RULE, "broken")
        (rule,) = data["rules"]
        assert rule["status"] == "failed"
        assert rule["error"] == {
            "message": "convert boom",
            "transformation": None,
            "exception": "RuntimeError",
        }
        assert rule["queries"] == []

    def test_backend_finalize_failure(self, fake_plugins: Any) -> None:
        fake_plugins(backends={"broken": _FinalizeFailingBackend})
        data = conversion.convert_rules(RULE, "broken")
        (rule,) = data["rules"]
        assert rule["status"] == "failed"
        assert rule["error"]["message"] == "finalize boom"
        assert rule["error"]["exception"] == "SigmaError"
        assert rule["queries"] == ['Image endswith "\\cmd.exe"']

    def test_correlation_rule(self, fake_plugins: Any) -> None:
        fake_plugins()
        data = conversion.convert_rules(CORRELATION, "test", correlation_method="test")
        base, corr = data["rules"]
        assert base["kind"] == "rule"
        assert base["status"] == "ok"
        assert base["queries"] == []
        assert corr["kind"] == "correlation"
        assert corr["status"] == "ok"
        assert corr["queries"]
        assert "aggregate window=5min" in corr["queries"][0]
        assert corr["output"]

    def test_correlation_without_backend_support(self, fake_plugins: Any) -> None:
        fake_plugins(backends={"plain": _PlainBackend})
        data = conversion.convert_rules(CORRELATION, "plain")
        base, corr = data["rules"]
        assert base["status"] == "ok"
        assert corr["kind"] == "correlation"
        assert corr["status"] == "failed"
        assert corr["error"]["exception"] == "SigmaConversionError"
        assert "is not supported by backend" in corr["error"]["message"]

    def test_deadline_skips_remaining_rules(self, fake_plugins: Any) -> None:
        fake_plugins()
        data = conversion.convert_rules(
            RULE + "\n---" + LINUX_RULE, "test", deadline=time.monotonic() - 1
        )
        assert data["rules"] == []
        assert data["skipped_rules"] == 2
        assert "time limit" in data["message"]


class TestJsonSafe:
    def test_values(self) -> None:
        assert conversion._json_safe(b"abc") == "abc"
        assert conversion._json_safe((1, 2)) == [1, 2]
        assert conversion._json_safe({"a": b"x"}) == {"a": "x"}
        assert conversion._json_safe(3) == 3
        assert conversion._json_safe(object()).startswith("<")


class TestTools:
    @pytest.mark.anyio
    async def test_list_conversion_targets_tool(self, fake_plugins: Any) -> None:
        fake_plugins()
        async with Client(mcp) as client:
            result = await client.call_tool("list_conversion_targets", {})
        data = result.structured_content
        assert [target["id"] for target in data["targets"]] == ["test"]

    @pytest.mark.anyio
    async def test_list_conversion_targets_no_backends(self, fake_plugins: Any) -> None:
        fake_plugins(backends={})
        async with Client(mcp) as client:
            result = await client.call_tool("list_conversion_targets", {})
        data = result.structured_content
        assert data["targets"] == []
        assert "pip install" in data["message"]

    @pytest.mark.anyio
    async def test_convert_rule_tool(self, fake_plugins: Any) -> None:
        fake_plugins()
        async with Client(mcp) as client:
            result = await client.call_tool(
                "convert_rule", {"rule_yaml": RULE, "target": "test"}
            )
        data = result.structured_content
        assert data["target"] == "test"
        rule = data["rules"][0]
        assert rule["status"] == "ok"
        assert rule["output"] == ['Image endswith "\\cmd.exe"']

    @pytest.mark.anyio
    async def test_convert_rule_tool_error(self, fake_plugins: Any) -> None:
        fake_plugins()
        async with Client(mcp) as client:
            result = await client.call_tool(
                "convert_rule", {"rule_yaml": RULE, "target": "missing"}
            )
        assert "error" in result.structured_content

    @pytest.mark.anyio
    async def test_convert_rule_tool_time_limit(
        self, fake_plugins: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_plugins()
        monkeypatch.setenv("SIGMA_MCP_TOOL_TIME_LIMIT", "0.000001")
        async with Client(mcp) as client:
            result = await client.call_tool(
                "convert_rule", {"rule_yaml": RULE, "target": "test"}
            )
        assert result.structured_content["skipped_rules"] == 1
