"""PoC hallucination detection – static analysis gate.

General hallucinations   : naming, resource, logic, knowledge-conflict
Security-specific (novel): ELH, PCH, VTH
"""
import ast, re
from typing import List, Tuple
from app.models import HallucinationType

FAKE_PACKAGES = {"hacklib","exploitkit","pwn3r","vulntools","h4cklib"}


def static_analyze(code: str) -> Tuple[bool, List[str], str]:
    """Return (is_severe, hallucination_types, hint_string)."""
    hallucinations: List[str] = []
    hints: List[str] = []

    # 1. Syntax check
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        return True, [HallucinationType.LOGIC.value], f"SyntaxError line {e.lineno}: {e.msg}"

    # 2. Naming hallucination – fabricated packages
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                pkg = alias.name.split(".")[0]
                if pkg in FAKE_PACKAGES:
                    hallucinations.append(HallucinationType.NAMING.value)
                    hints.append(f"Fabricated package: '{alias.name}'")
        elif isinstance(node, ast.ImportFrom) and node.module:
            pkg = node.module.split(".")[0]
            if pkg in FAKE_PACKAGES:
                hallucinations.append(HallucinationType.NAMING.value)
                hints.append(f"Fabricated module: '{node.module}'")

    # 3. Resource hallucination – hardcoded unreachable paths
    if re.search(r"/home/[a-z]+/secret|C:\\\\Users\\\\admin", code):
        hallucinations.append(HallucinationType.RESOURCE.value)
        hints.append("Hardcoded path will not exist in sandbox")

    # 4. Logic hallucination – empty main body
    func_defs = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]
    if not func_defs and len(code.strip().split("\n")) < 3:
        hallucinations.append(HallucinationType.LOGIC.value)
        hints.append("Code body appears empty or trivial")

    severe = len(hallucinations) >= 2
    return severe, hallucinations, "; ".join(hints)


def classify_feedback(static_result: dict, exec_result: dict) -> List[str]:
    """Map observed failures to hallucination categories."""
    types: List[str] = []
    output = (exec_result.get("output","") + exec_result.get("error","")).lower()

    if "modulenotfounderror" in output or "importerror" in output:
        types.append(HallucinationType.NAMING.value)
    if "filenotfounderror" in output or "no such file" in output:
        types.append(HallucinationType.RESOURCE.value)
    if "typeerror" in output or "attributeerror" in output:
        types.append(HallucinationType.KNOWLEDGE_CONFLICT.value)
    if not exec_result.get("vulnerability_triggered"):
        ec = exec_result.get("exit_code",0)
        if "timeout" in output or ec == -9:
            types.append(HallucinationType.VULNERABILITY_TRIGGERING.value)
        elif ec != 0:
            types.append(HallucinationType.EXPLOIT_LOGIC.value)
        else:
            types.append(HallucinationType.PAYLOAD_CONSTRUCTION.value)
    return types
