import ast
from pathlib import Path
from typing import List

from scanner.base import BaseScanner, Finding


class SecurityNodeVisitor(ast.NodeVisitor):
    """
    Walks Python ASTs to find specific dangerous node configurations (anti patterns).
    """
    def __init__(self, file_relative_path: str):
        self.findings: List[Finding] = []
        self.file_path = file_relative_path
    
    def visit_Call(self, node: ast.Call):
        """ Triggered whenever the parser encounters an actie function call. """
        
        #pattern 1 : Check for dangerous dynamic excecution via eval()
        if isinstance(node.func, ast.Name) and node.func.id == "eval":
            self.findings.append(
                Finding(
                    file=self.file_path,
                    line=node.lineno,
                    col=node.col_offset,
                    severity="CRITICAL",
                    cwe_id="CWE-95",
                    description=(
                        "Direct call to eval() detected. This permits arbitrary remote "
                        "code execution if input is untrusted."
                    ),
                    fix_hint=(
                        "Replace eval() with literal_eval() from the built-in 'ast' "
                        "module, or rewrite using safe dictionary lookups."
                    ),
                )
            )

        #pattern 2 : check for command ijection vulnerabilities via subprocess.run(...,shell=TRUE)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "run":
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess":
                # Inspect keyword arguments for the presence of shell=True
                for kwarg in node.keywords:
                    if (
                        kwarg.arg == "shell"
                        and isinstance(kwarg.value, ast.Constant)
                        and kwarg.value.value is True
                    ):
                        self.findings.append(
                            Finding(
                                file=self.file_path,
                                line=node.lineno,
                                col=node.col_offset,
                                severity="HIGH",
                                cwe_id="CWE-78",
                                description=(
                                    "Subprocess executed with shell=True. This introduces "
                                    "a servere OS command injection vulnerability."
                                ),
                                fix_hint=(
                                    "Remove shell=True and pass the command arguements as "
                                    "a structured list: e.g., ['ls','-la'] instead of 'ls -la'."
                                ),
                            )
                        )

        # Propogate downwards to keep exploring deeper nested elements in this syntax tree.
        self.generic_visit(node)

class PythonScanner(BaseScanner):
    def scan_file(
        self,
        file_path: str | Path,
        root_path: str | Path | None = None,
    ) -> List[Finding]:
        path = Path(file_path).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"Python source file not found: '{path}'.")

        code_content = path.read_text(encoding="utf-8")
        tree = ast.parse(code_content, filename=str(path))

        try:
            relative_path = path.relative_to(Path.cwd().resolve()).as_posix()
        except ValueError:
            scan_root = Path(root_path).resolve() if root_path else path.parent
            if scan_root.is_file():
                scan_root = scan_root.parent
            relative_path = path.relative_to(scan_root).as_posix()
            if scan_root.name:
                relative_path = f"{scan_root.name}/{relative_path}"

        visitor = SecurityNodeVisitor(relative_path)
        visitor.visit(tree)
        return visitor.findings

    def scan(self, repo_path: str) -> List[Finding]:
        return self._scan(repo_path, fail_on_error=False)

    def scan_strict(self, repo_path: str) -> List[Finding]:
        return self._scan(repo_path, fail_on_error=True)

    def _scan(self, repo_path: str, fail_on_error: bool) -> List[Finding]:
        all_findings: List[Finding] = []
        target_path = Path(repo_path).resolve()
        scan_root = target_path if target_path.is_dir() else target_path.parent
        paths = target_path.rglob("*.py") if target_path.is_dir() else [target_path]

        for path in paths:
            if any(
                part in path.parts
                for part in ("node_modules", "tests", ".venv", ".git")
            ):
                continue
            try:
                all_findings.extend(self.scan_file(path, root_path=scan_root))
            except Exception as exc:  # noqa: BLE001
                message = f"Could not scan '{path}': {exc}"
                if fail_on_error:
                    raise RuntimeError(message) from exc
                print(f"Skipping file '{path}' due to parsing error: {exc}")

        return all_findings