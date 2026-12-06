"""Ether: Reactive process supervisor and graph telemetry engine for security tools."""

import tomllib
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from ether.common.exceptions import EtherError
from ether.common.scope import EngagementScope, ScopeValidator
from ether.common.session_sealer import SessionSealer
from ether.config import EtherSettings
from ether.core.executor import Executor, LogSpooler, sanitize_subprocess_env
from ether.core.pipeline import PipelineEngine
from ether.core.session import ExecutionSession
from ether.gateway.gate import ActionGateway, ActionValidationError, GatePolicy
from ether.graph.analytics import GraphAnalyticsEngine
from ether.graph.crypto import CryptoEngine
from ether.graph.store import GraphStore
from ether.graph.timeline import ActionTimelineRepository
from ether.graph.write_queue import WriteQueue
from ether.registry.adapter import ToolAdapter
from ether.registry.registry import ToolRegistry
from ether.schemas.base import BaseFinding
from ether.sdk import Ether
from ether.services.execution import SupervisedExecutionService


def _package_version() -> str:
    try:
        return version("ether-core")
    except PackageNotFoundError:
        # A source checkout can be imported before a wheel or editable install exists.
        pyproject = Path(__file__).resolve().parents[2] / "pyproject.toml"
        try:
            with pyproject.open("rb") as stream:
                project = tomllib.load(stream).get("project", {})
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
            return "0+unknown"
        if isinstance(project, dict) and project.get("name") == "ether-core":
            source_version = project.get("version")
            if isinstance(source_version, str):
                return source_version
        return "0+unknown"


__version__ = _package_version()

__all__ = [
    "ActionGateway",
    "ActionTimelineRepository",
    "ActionValidationError",
    "BaseFinding",
    "CryptoEngine",
    "EngagementScope",
    "Ether",
    "EtherError",
    "EtherSettings",
    "ExecutionSession",
    "Executor",
    "GatePolicy",
    "GraphAnalyticsEngine",
    "GraphStore",
    "LogSpooler",
    "PipelineEngine",
    "ScopeValidator",
    "SessionSealer",
    "SupervisedExecutionService",
    "ToolAdapter",
    "ToolRegistry",
    "WriteQueue",
    "__version__",
    "sanitize_subprocess_env",
]
