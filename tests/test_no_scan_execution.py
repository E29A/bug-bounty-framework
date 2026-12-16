import ast
from pathlib import Path


def test_source_has_no_process_or_security_tool_execution_path():
    source_root = Path(__file__).parents[1] / "src" / "bbf"
    for path in source_root.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = ({alias.name for alias in node.names} if isinstance(node, ast.Import)
                         else {node.module or ""})
                if any(name == "subprocess" or name.startswith("subprocess.") for name in names):
                    assert path.name == "tools.py", f"process execution import outside controlled adapter: {path}"
            if isinstance(node, ast.Call):
                function = node.func
                if isinstance(function, ast.Attribute):
                    assert function.attr not in {"system", "popen", "spawn", "execv", "execve"}, \
                        f"process execution call in {path}"
                    if function.attr == "Popen":
                        assert path.name == "tools.py", f"process execution outside adapters: {path}"
                        assert not any(keyword.arg == "shell" and isinstance(keyword.value, ast.Constant)
                                       and keyword.value.value is True for keyword in node.keywords), \
                            "shell execution is forbidden"
                    if (function.attr == "run" and isinstance(function.value, ast.Name)
                            and function.value.id == "subprocess"):
                        assert path.name == "tools.py", f"process execution outside adapters: {path}"
                        assert not any(keyword.arg == "shell" and isinstance(keyword.value, ast.Constant)
                                       and keyword.value.value is True for keyword in node.keywords), \
                            "shell execution is forbidden"
                if isinstance(function, ast.Name):
                    assert function.id not in {"exec", "eval"}, f"dynamic code execution in {path}"
