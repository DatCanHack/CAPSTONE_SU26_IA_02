import re
from pprint import pprint

text = """## CODE_ANALYSIS
The code retrieves a user's name from an HTTP request parameter,... 

## CWE_MATCH
The code exhibits...

## FIX_CHECK
No known mitigations are present...

## CONTEXT_EVAL
The framework...

## VERDICT
TRUE_POSITIVE

## CONFIDENCE
0.95"""

keys = ["CODE_ANALYSIS", "CWE_MATCH", "FIX_CHECK", "CONTEXT_EVAL", "VERDICT", "CONFIDENCE"]
fields = {}

for key in keys:
    pattern = rf"(?i)(?:#|\*)*\s*{key}\s*(?:#|\*|:)*\s*\n*(.*?)(?=(?:#|\*)*\s*(?:{'|'.join(keys)})\s*(?:#|\*|:)*\s*\n*|\Z)"
    match = re.search(pattern, text, re.DOTALL)
    if match:
        fields[key] = match.group(1).strip()
    else:
        fields[key] = ""

pprint(fields)
