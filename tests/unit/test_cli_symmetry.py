"""Unit tests verifying CLI and MCP parameter symmetry and harmonization."""

import json

import pytest

from ether.cli.commands.telemetry import handle_telemetry_snapshot
from ether.cli.context import CliContext
from ether.cli.router import build_parser, main, normalize_cli_args


@pytest.mark.fast
@pytest.mark.parametrize(
    ("action", "operands", "extra_options"),
    [
        ("list-nodes", [], []),
        ("prune", [], []),
        ("export", [], ["--encrypt", "--passphrase", "test phrase"]),
        ("export", ["out.json"], ["--encrypt", "--passphrase", "test phrase"]),
        ("import", ["in.json"], ["--passphrase", "test phrase"]),
        ("search", ["fixture query"], []),
        ("belief", [], []),
        ("attack-path", ["first", "second"], []),
        ("blast-radius", ["first"], []),
        ("crown-jewels", [], []),
        ("tree", [], []),
    ],
)
def test_graph_session_option_placement(action, operands, extra_options):
    parser = build_parser()
    common = ["--data-dir", "/fixture", "--db", ":memory:", "-j"]
    session = ["-s", "selected"]
    trailing = [*operands, *extra_options]
    expected = parser.parse_args(
        normalize_cli_args([*common, "graph", action, *session, *trailing])
    )
    assert (getattr(expected, "session_id_opt", None) or expected.session_id) == "selected"
    if action == "export":
        assert expected.output == (operands[0] if operands else None)
        assert expected.passphrase == "test phrase"
    for argv in (
        [*session, *common, "graph", action, *trailing],
        ["graph", *session, *common, action, *trailing],
        ["graph", action, *trailing, *common, "--session=selected"],
    ):
        assert parser.parse_args(normalize_cli_args(argv)) == expected


@pytest.mark.fast
def test_run_session_option_placement_preserves_tool_flags():
    parser = build_parser()
    common = ["--data-dir", "/fixture", "--db", ":memory:", "-j"]
    command = ["run", "fixture", "192.0.2.1", "--flags=-s tool-argument"]
    before = parser.parse_args(normalize_cli_args([*common, "-s", "selected", *command]))
    after = parser.parse_args(normalize_cli_args([*command, *common, "--session=selected"]))
    assert before == after
    assert before.session_id == "selected"
    assert before.flags == "-s tool-argument"


from ether.graph.store import GraphStore
from ether.schemas.network import NetworkHost


@pytest.mark.fast
def test_cli_positional_keyword_symmetry():
    parser = build_parser()

    # 1. run command: positional vs keyword
    argv1 = normalize_cli_args(["run", "nmap", "127.0.0.1"])
    args1 = parser.parse_args(argv1)
    argv2 = normalize_cli_args(["run", "--tool", "nmap", "--target", "127.0.0.1"])
    args2 = parser.parse_args(argv2)
    assert args1.tool == args2.tool == "nmap"
    assert args1.target == args2.target == "127.0.0.1"

    # 2. session list: positional vs keyword
    argv3 = normalize_cli_args(["session", "list", "ws-456"])
    args3 = parser.parse_args(argv3)
    argv4 = normalize_cli_args(["session", "list", "--workspace-id", "ws-456"])
    args4 = parser.parse_args(argv4)
    assert args3.workspace_id == args4.workspace_id == "ws-456"

    # 3. graph list-nodes: positional vs keyword
    argv5 = normalize_cli_args(["graph", "list-nodes", "sess-789"])
    args5 = parser.parse_args(argv5)
    argv6 = normalize_cli_args(["graph", "list-nodes", "--session-id", "sess-789"])
    args6 = parser.parse_args(argv6)
    assert args5.session_id == args6.session_id == "sess-789"

    # 4. graph export: positional vs keyword
    argv7 = normalize_cli_args(["graph", "export", "sess-101", "out.json"])
    args7 = parser.parse_args(argv7)
    argv8 = normalize_cli_args(
        ["graph", "export", "--session-id", "sess-101", "--output", "out.json"]
    )
    args8 = parser.parse_args(argv8)
    assert args7.session_id == args8.session_id == "sess-101"
    assert args7.output == args8.output == "out.json"

    # 5. tool info: positional vs keyword
    argv9 = normalize_cli_args(["tool", "info", "subfinder"])
    args9 = parser.parse_args(argv9)
    argv10 = normalize_cli_args(["tool", "info", "--name", "subfinder"])
    args10 = parser.parse_args(argv10)
    assert args9.name == args10.name == "subfinder"


@pytest.mark.fast
def test_cli_parser_budget_alias():
    parser = build_parser()
    # Test --max-tokens
    args1 = parser.parse_args(["telemetry", "snapshot", "sess-123", "--max-tokens", "2500"])
    assert args1.max_tokens == 2500
    assert args1.budget is None

    # Test --budget alias
    args2 = parser.parse_args(["telemetry", "snapshot", "sess-123", "--budget", "1800"])
    assert args2.budget == 1800


@pytest.mark.asyncio
async def test_telemetry_snapshot_budget_and_max_tokens_parity(tmp_path):
    db_file = tmp_path / "test_store.db"
    store = GraphStore(str(db_file))
    await store.initialize()
    ws_id = await store.create_workspace("TestWS")
    sess_id = await store.create_session(ws_id, "TestSess")

    # Add finding
    host = NetworkHost.create(ip="10.0.0.5")
    await store.upsert_finding(sess_id, host)

    from ether.gateway.gate import GatePolicy

    context = CliContext(
        data_dir=str(tmp_path),
        db_path=str(db_file),
        tools_dir=None,
        is_json=True,
        verbose=False,
        policy=GatePolicy.SAFE,
    )

    class ArgsBudget:
        session_id = sess_id
        budget = 3000
        max_tokens = 4000
        entity_id = None

    class ArgsMaxTokens:
        session_id = sess_id
        budget = None
        max_tokens = 3000
        entity_id = None

    # Both should execute without error
    ret1 = await handle_telemetry_snapshot(ArgsBudget(), context)
    ret2 = await handle_telemetry_snapshot(ArgsMaxTokens(), context)
    assert ret1 == 0
    assert ret2 == 0


@pytest.mark.fast
def test_cli_invalid_pin_falls_back_to_default(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("ETHER_SESSION_ID", raising=False)
    argv = ["--data-dir", str(tmp_path), "--db", str(tmp_path / "graph.db"), "--json", "status"]
    assert main(argv) == 0
    default_id = json.loads(capsys.readouterr().out)["session_id"]

    pin = tmp_path / "active_session"
    pin.write_bytes(b"\xff")
    assert main(argv) == 0
    assert json.loads(capsys.readouterr().out)["session_id"] == default_id

    pin.write_text("missing-session\n", encoding="utf-8")
    assert main(argv) == 0
    assert json.loads(capsys.readouterr().out)["session_id"] == default_id


@pytest.mark.fast
@pytest.mark.parametrize("command", ["status", "ps", "report"])
def test_cli_dual_session_forms_select_the_same_session(tmp_path, capsys, command):
    argv = ["--data-dir", str(tmp_path), "--db", str(tmp_path / "graph.db"), "--json", command]
    for session_args in (
        ["selected"],
        ["-s", "selected"],
        ["--session-id=selected"],
        ["selected", "--session-id", "selected"],
    ):
        assert main(argv + session_args) == 0
        assert json.loads(capsys.readouterr().out)["session_id"] == "selected"


@pytest.mark.fast
@pytest.mark.parametrize("command", ["status", "ps", "report"])
def test_cli_conflicting_session_ids_return_usage_error(tmp_path, capsys, command):
    argv = ["--data-dir", str(tmp_path), command, "positional", "-s", "option"]
    assert main(argv) == 2
    assert "Conflicting session IDs provided: 'positional' vs 'option'." in capsys.readouterr().err


@pytest.mark.fast
@pytest.mark.parametrize("command", [("ps",), ("graph", "tree"), ("report",)])
def test_cli_session_selection_precedence(tmp_path, monkeypatch, capsys, command):
    argv = ["--data-dir", str(tmp_path), "--db", str(tmp_path / "graph.db"), "--json"]
    assert main(argv + ["session", "create", "Pinned"]) == 0
    pinned_id = json.loads(capsys.readouterr().out)["session_id"]
    assert main(argv + ["session", "use", pinned_id]) == 0
    capsys.readouterr()

    monkeypatch.delenv("ETHER_SESSION_ID", raising=False)
    assert main(argv + list(command)) == 0
    assert json.loads(capsys.readouterr().out)["session_id"] == pinned_id

    monkeypatch.setenv("ETHER_SESSION_ID", " environment-session ")
    assert main(argv + list(command)) == 0
    assert json.loads(capsys.readouterr().out)["session_id"] == "environment-session"

    assert main(argv + list(command) + ["explicit-session"]) == 0
    assert json.loads(capsys.readouterr().out)["session_id"] == "explicit-session"


@pytest.mark.fast
@pytest.mark.parametrize(
    "command",
    [
        ("session", "close"),
        ("graph", "export"),
        ("telemetry", "snapshot"),
        ("telemetry", "diff"),
        ("drift", "export-baseline"),
    ],
)
def test_cli_explicit_only_commands_require_session_id(tmp_path, monkeypatch, capsys, command):
    monkeypatch.setenv("ETHER_SESSION_ID", "environment-session")

    with pytest.raises(SystemExit) as exc:
        main(["--data-dir", str(tmp_path), *command])

    assert exc.value.code == 2
    assert "session_id" in capsys.readouterr().err
