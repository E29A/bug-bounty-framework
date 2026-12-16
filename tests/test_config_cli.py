import json

from bbf.cli import main, parser
from bbf.errors import ValidationError
from bbf.intake import record_program
from bbf.scope import load_manifest


def test_invalid_program_url(tmp_path):
    try:
        record_program("file:///etc/passwd", "test", tmp_path)
    except ValidationError:
        pass
    else:
        raise AssertionError("invalid URL should fail")


def test_cli_intake_records_metadata_without_network(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["bbf", "--workspace", str(tmp_path), "intake",
                                     "https://example.org/program", "--name", "Example"])
    try:
        main()
    except SystemExit as exc:
        assert exc.code == 0
    destination = __import__("pathlib").Path(capsys.readouterr().out.strip())
    record = json.loads(destination.read_text())
    assert record["program_url"] == "https://example.org/program"
    assert record["policy_sources"][0]["url"] == record["program_url"]


def test_invalid_yaml_fails_actionably(tmp_path):
    path = tmp_path / "bad.yml"
    path.write_text("[broken", encoding="utf-8")
    try:
        load_manifest(path)
    except ValidationError as exc:
        assert "Cannot read scope manifest" in str(exc)
    else:
        raise AssertionError("invalid YAML should fail")


def test_findings_cli_parses_validation_and_statistics(tmp_path, monkeypatch, capsys):
    args = parser().parse_args(["findings", "validate", "FND-example", "--status", "confirmed",
                                "--reviewer", "Reviewer", "--notes", "manual validation"])
    assert args.findings_command == "validate"
    monkeypatch.setattr("sys.argv", ["bbf", "--workspace", str(tmp_path), "findings", "statistics"])
    try:
        main()
    except SystemExit as exc:
        assert exc.code == 0
    import json

    result = json.loads(capsys.readouterr().out)
    assert result["total"] == 0
    assert result["confirmed"] == 0


def test_reports_cli_commands_parse_exact_revision_approval():
    args = parser().parse_args(["reports", "approve", "RPT-example", "--revision", "3",
                                "--approver", "Reviewer", "--reason", "Reviewed exact output"])
    assert args.reports_command == "approve"
    assert args.revision == 3
    export = parser().parse_args(["reports", "export", "RPT-example", "--output-dir", "./out"])
    assert export.reports_command == "export"


def test_workflow_and_finding_author_cli_commands_parse():
    start = parser().parse_args(["workflow", "start", "--name", "Demo",
                                 "--program-url", "https://platform.example/program",
                                 "--policy-url", "https://policy.example/program"])
    assert start.workflow_command == "start"
    author = parser().parse_args(["findings", "author", "FND-example", "--author", "Reviewer",
                                  "--reproduction-step", "Verify this request",
                                  "--reproduction-evidence", "evidence-123"])
    assert author.reproduction_evidence == ["evidence-123"]
