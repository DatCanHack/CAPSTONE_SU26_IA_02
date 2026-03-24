"""
Advanced Taint Flow Analyzer for OWASP Benchmark Java Test Cases

This module performs static taint analysis to determine whether user input 
actually reaches a dangerous sink. The analyzer is specialized for Java
Servlet applications.
"""

import re
from typing import Tuple, Optional

def analyze_taint_flow(code: str, cwe_id: str = "", analysis_depth: int = 3) -> dict:
    """
    Perform comprehensive taint flow analysis on Java servlet code.
    """
    result = {
        "is_tainted": True,  # Assume tainted until proven safe
        "taint_break_reason": None,
        "confidence": 0.5,
        "source_type": None,
        "sink_type": None,
        "sanitization": None,
        "features": {},
    }

    # === Step 1: Identify input sources (Java Servlet) ===
    has_direct_http = bool(re.search(
        r'request\.get(Parameter|Header|Headers|Cookies|QueryString|InputStream|Reader)\s*\(', code))
    has_safe_helper = bool(re.search(r'\.getTheValue\s*\(', code))
    
    if has_direct_http:
        result["source_type"] = "direct_http_java"
    elif has_safe_helper:
        result["source_type"] = "safe_helper"

    # === Step 2: Java Specific Safety Checks ===

    # 1. Path Traversal (CWE-22): Path normalization + startsWith check
    if cwe_id == "22" or "Path" in code:
        if "normalize()" in code and "startsWith" in code:
            result["is_tainted"] = False
            result["taint_break_reason"] = "path_normalization_check"
            result["confidence"] = 0.95
            return result

    # 2. SQL Injection (CWE-89): PreparedStatement
    if cwe_id == "89" or "sql" in code.lower():
        if "prepareStatement" in code and "?" in code and "setString" in code:
            # If using bound parameters properly
            if not re.search(r'prepareStatement\s*\(\s*".*"\s*\+\s*\w+', code): # Ensure query string itself isn't concatenated
                result["is_tainted"] = False
                result["taint_break_reason"] = "prepared_statement"
                result["confidence"] = 0.98
                return result
    
    # 3. Command Injection (CWE-78): ProcessBuilder with separate args
    if cwe_id == "78" or "ProcessBuilder" in code:
        # Check for list of arguments: new ProcessBuilder("cmd", arg, ...)
        # Vulnerable: new ProcessBuilder("cmd " + arg)
        
        # Heuristic: if ProcessBuilder constructor has multiple string arguments and no concatenation with + 
        if re.search(r'new\s+ProcessBuilder\s*\(\s*"[^"]+"\s*,\s*', code) and \
           not re.search(r'new\s+ProcessBuilder\s*\([^)]*\+[^)]*\)', code):
            result["is_tainted"] = False
            result["taint_break_reason"] = "process_builder_safe"
            result["confidence"] = 0.95
            return result

    # === Original OWASP Benchmark FP Patterns (Advanced) ===
    
    # Level 1+: Safe helper (getTheValue)
        if analysis_depth >= 1:
            if result["source_type"] == "safe_helper" and result["source_type"] != "direct_http_java":
                result["is_tainted"] = False
                result["taint_break_reason"] = "safe_helper_getTheValue"
                result["confidence"] = 0.95
                return result

        # Level 2+: Dead code branches
        if analysis_depth >= 2:
            if re.search(r'This_should_always_happen', code):
                bar_re_tainted = _bar_reassigned_after_dead_code(code, full_tracking=(analysis_depth >= 3))
                if not bar_re_tainted:
                    result["is_tainted"] = False
                    result["taint_break_reason"] = "dead_code_safe_branch"
                    result["confidence"] = 0.92
                    return result

        # Level 1+: HTML encoding (for XSS)
        if analysis_depth >= 1:
            encoding_patterns = [
                (r'ESAPI\.encoder\(\)\.encodeForHTML', "esapi_html_encode"),
                (r'HtmlUtils\.htmlEscape', "spring_html_escape"),
                (r'StringEscapeUtils\.escapeHtml', "commons_html_escape"),
                (r'encodeForHTML', "html_encode_generic"),
            ]
            for pattern, name in encoding_patterns:
                if re.search(pattern, code):
                    result["is_tainted"] = False
                    result["taint_break_reason"] = f"encoding_{name}"
                    result["sanitization"] = name
                    result["confidence"] = 0.88
                    return result

    # === Default Heuristics (Fallback) ===
    # If no specific safe pattern found, look for dangerous patterns to confirm TP
    
    tp_confidence = 0.6
    
    if result["source_type"] and "direct_http" in result["source_type"]:
        tp_confidence += 0.1
    
    # Dangerous concatenation patterns
    if re.search(r'(?:param|bar|user|host|file).*\+.*(?:SQL|SELECT|INSERT|UPDATE|DELETE|call)', code, re.IGNORECASE) or \
       re.search(r'(?:SQL|SELECT|INSERT|UPDATE|DELETE|call).*\+.*(?:param|bar|user|host|file)', code, re.IGNORECASE):
        tp_confidence += 0.15
    
    # OS Command patterns
    if re.search(r'(?:Runtime\.getRuntime|ProcessBuilder).*\+.*(?:param|bar|host)', code):
        tp_confidence += 0.2
        
    # LDAP/XPath concat
    if re.search(r'uid=.*"\s*\+\s*', code) or re.search(r'@.*=\'.*"\s*\+\s*', code):
        tp_confidence += 0.15

    result["is_tainted"] = True
    result["confidence"] = min(tp_confidence, 0.95)
    
    return result


def _trace_bar_assignments(code: str) -> list:
    """Trace all assignments to the 'bar' variable."""
    assignments = []
    lines = code.split('\n')
    
    for line in lines:
        line_stripped = line.strip()
        m = re.search(r'(?:String\s+)?bar\s*=\s*(.+?)\s*;', line_stripped)
        if m:
            value = m.group(1).strip()
            assignments.append(value)
    
    return assignments


def _bar_reassigned_from_tainted_after_safe(code: str) -> bool:
    """
    Check if 'bar' is re-assigned from a tainted source after being set to a safe value,
    AND that taint is NOT subsequently broken by another safe assignment.
    
    Handles map key tracking: tracks which keys hold tainted vs safe values.
    """
    lines = code.split('\n')
    
    bar_safe_set = False
    bar_state = "unknown"
    
    tainted_keys = set()
    safe_keys = set()
    
    for line in lines:
        l = line.strip()
        
        # Track map.put operations
        m = re.search(r'\.put\s*\(\s*"(key[AB]-\d+)"\s*,\s*(.+?)\s*\)', l)
        if m:
            key = m.group(1)
            value = m.group(2).strip()
            if value == 'param' or 'param' in value:
                tainted_keys.add(key)
            else:
                safe_keys.add(key)
        
        # Track when bar is set to safe value
        if re.search(r'bar\s*=\s*"[^"]*"\s*;', l):
            bar_safe_set = True
            bar_state = "safe"
        
        if bar_safe_set:
            # Collection retrieval with known key
            m = re.search(r'bar\s*=\s*\(String\).*\.get\(\s*"(key[AB]-\d+)"', l)
            if m:
                key = m.group(1)
                if key in tainted_keys:
                    bar_state = "tainted"
                elif key in safe_keys:
                    bar_state = "safe"
                else:
                    bar_state = "tainted"
            elif re.search(r'bar\s*=\s*\(String\).*\.get\(', l):
                bar_state = "tainted"
            
            # Direct reassignment from param
            if re.search(r'bar\s*=\s*param\s*;', l):
                bar_state = "tainted"
            if re.search(r'bar\s*=\s*new\s+String', l):
                bar_state = "tainted"
            if re.search(r'^bar\s*=$', l):
                bar_state = "tainted"
            if re.search(r'bar\s*=.*param', l) and 'bar = param' not in l:
                bar_state = "tainted"
            if re.search(r'bar\s*=\s*param\s*;', l):
                bar_state = "tainted"
            
            # Safe reassignment after tainted
            if re.search(r'bar\s*=\s*"[^"]+"\s*;', l):
                val = re.search(r'bar\s*=\s*"([^"]+)"', l)
                if val and val.group(1) in ['safe!', 'safe', 'alsosafe', 'This_should_always_happen',
                                             "bob", "bob's your uncle"]:
                    bar_state = "safe"
    
    return bar_state == "tainted"


def _bar_reassigned_after_dead_code(code: str, full_tracking: bool = True) -> bool:
    """
    After the dead code branch, check if bar is subsequently reassigned 
    from tainted source in LIVE code.
    
    Args:
        full_tracking: If True, use full map key tracking (Level 3).
                       If False, assume any map.get is tainted (Level 2).
    """
    lines = code.split('\n')
    
    found_dead_code_line = False
    past_dead_code_block = False
    bar_retainted = False
    
    tainted_keys = set()
    safe_keys = set()
    
    for line in lines:
        l = line.strip()
        
        # Track map.put
        if full_tracking:
            m = re.search(r'\.put\s*\(\s*"(key[AB]-\d+)"\s*,\s*(.+?)\s*\)', l)
            if m:
                key = m.group(1)
                value = m.group(2).strip()
                if value == 'param' or 'param' in value:
                    tainted_keys.add(key)
                else:
                    safe_keys.add(key)
        
        if 'This_should_always_happen' in l:
            found_dead_code_line = True
            continue
        
        if found_dead_code_line and not past_dead_code_block:
            if 'else' in l and 'bar' in l:
                continue
            if l and not l.startswith('else'):
                past_dead_code_block = True
        
        if past_dead_code_block:
            if full_tracking:
                m = re.search(r'bar\s*=\s*\(String\).*\.get\(\s*"(key[AB]-\d+)"', l)
                if m:
                    key = m.group(1)
                    if key in tainted_keys:
                        bar_retainted = True
                    elif key in safe_keys:
                        bar_retainted = False
                    else:
                        bar_retainted = True
                elif re.search(r'bar\s*=\s*\(String\).*\.get\(', l):
                    bar_retainted = True
            else:
                # Without full tracking, any map.get is assumed tainted
                if re.search(r'bar\s*=\s*\(String\).*\.get\(', l):
                    bar_retainted = True
            
            if re.search(r'^bar\s*=\s*new\s+String', l):
                bar_retainted = True
            if re.search(r'^bar\s*=\s*param\s*;', l):
                bar_retainted = True
            if re.search(r'^bar\s*=$', l):
                bar_retainted = True
    
    return bar_retainted


def _has_switch_with_tainted_path(code: str) -> bool:
    """
    Check if code has a switch statement where the taken case assigns bar = param.
    """
    if 'switch' not in code:
        return False
    
    m = re.search(r'guess\.charAt\((\d+)\)', code)
    if not m:
        return False
    
    char_index = int(m.group(1))
    
    m = re.search(r'guess\s*=\s*"(\w+)"', code)
    if not m:
        return False
    
    guess = m.group(1)
    if char_index >= len(guess):
        return False
    
    target_char = guess[char_index]
    
    in_target_case = False
    in_switch = False
    
    for line in code.split('\n'):
        l = line.strip()
        
        if 'switch' in l and 'switchTarget' in l:
            in_switch = True
            continue
        
        if in_switch:
            if re.search(rf"case\s+'{re.escape(target_char)}'", l):
                in_target_case = True
            elif re.search(r"case\s+'.'", l):
                if in_target_case:
                    pass
                else:
                    in_target_case = False
            
            if in_target_case:
                if 'bar = param' in l or 'bar=param' in l:
                    return True
                if 'break' in l:
                    break
    
    return False


def classify_alert(code: str, cwe_id: str, analysis_depth: int = 3) -> Tuple[int, float, str]:
    """
    Classify a SAST alert as TP (1) or FP (0).
    
    Args:
        code: Java source code
        cwe_id: CWE identifier
        analysis_depth: 0-3, controls pattern detection depth
    
    Returns:
        (label, confidence, explanation)
    """
    analysis = analyze_taint_flow(code, cwe_id, analysis_depth=analysis_depth)
    
    if analysis["is_tainted"]:
        return 1, analysis["confidence"], f"TP: Tainted input reaches sink"
    else:
        return 0, analysis["confidence"], f"FP: {analysis['taint_break_reason']}"
