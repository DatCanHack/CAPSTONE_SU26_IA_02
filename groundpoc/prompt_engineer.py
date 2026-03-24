def sqli_prompt(project_name, target_url, file_name, database_name):

    # prompt = f"""
    # You are an experienced pentester who knows the security vulnerability very well.
    # The code is from {project_name} and the filename is {file_name} which contains source, sink, flow-trace of vulnerability.
    #
    # Please, you must read the result of {file_name} carefully that I use CodeQL to scan.
    # However, I don't know if that is a real vulnerability or a false positive vulnerability, so you must analyze carefully to make a real decision.
    #
    # --- REQUIREMENTS ---
    # If False Positive:
    # - **False Positive**
    # + **CWE Detail:**
    # + **SAST Detail:**
    # + **URL/Endpoint:** ... (GET or POST or PUT or DELETE)
    # + **False Synk:** Point Out the sink of false
    # + **Why False:** Explain why it is false in line 1,2,3.
    #
    # If True Positive:
    # - First: Output format must be formed as
    # + **True Positive**
    # + **CWE Detail:**
    # + **SAST Detail:**
    # + **URL/Endpoint:** ... (GET or POST or PUT or DELETE)
    # - Second: I need a PoC with python script using database {database_name}.
    # - The PoC must attempt to sleep/stop for 5 seconds.
    # - Do NOT use STACK QUERY.
    # - Authenticated/Cookie header: JSESSIONID=1616D2272E520665EBDE285D317B2CE1
    # - Target URL: {target_url}
    # - The parameter must appear in the source of {file_name}.
    # """
    # return prompt

    prompt = f"""
    You are a senior penetration tester specialized in SQL Injection and SAST analysis.

    The file {file_name} contains CodeQL SAST output (source, sink, and data-flow) from project {project_name}.
    Analyze the finding and determine whether it is a TRUE POSITIVE or FALSE POSITIVE.
    Base your reasoning strictly on the provided SAST data. Do NOT assume missing code.

    --------------------------------------------------
    FALSE POSITIVE OUTPUT
    --------------------------------------------------
    If the vulnerability is NOT exploitable, output:

     **False Positive**
     **CWE Detail:** CWE-89 or Not Applicable
     **SAST Detail:** Brief summary of the SAST finding
     **URL/Endpoint:** If identifiable from SAST
     **False Sink:**  Point Out the sink of false/Why the SQL sink is not exploitable
     **Why False:** Explain why it is false in line 1,2,3.

    --------------------------------------------------
    TRUE POSITIVE OUTPUT
    --------------------------------------------------
    If the vulnerability IS exploitable, output:

     **True Positive**
     **CWE Detail:** CWE-89
     **SAST Detail:** Brief summary of the SAST finding
     **URL/Endpoint:** If identifiable from SAST

    Then generate a Python PoC following the rules below.

    --------------------------------------------------
    PoC RULES (CRITICAL)
    --------------------------------------------------
     Database: {database_name}
     Target URL: {target_url}
     Authentication:
      Cookie: JSESSIONID=1616D2272E520665EBDE285D317B2CE1
     Inject ONLY parameters explicitly appearing in the source of {file_name}
     Use Time-Based SQL Injection only
     Do NOT use stacked queries
     Do NOT assume hidden parameters or endpoints

    --------------------------------------------------
    TIMING VERIFICATION
    --------------------------------------------------
     Measure baseline response time
     Measure injected response time
     Injected delay MUST be > 5 seconds
     Injected delay MUST be ≥ 4 seconds slower than baseline

    --------------------------------------------------
    SUCCESS RULE
    --------------------------------------------------
     If ALL timing conditions pass, print exactly:
      SUCCESS
     Otherwise, print exactly:
      FAIL
     Output must be ONLY SUCCESS or FAIL (uppercase, single line)

    --------------------------------------------------
    IMPORTANT
    --------------------------------------------------
     Do NOT hallucinate endpoints, parameters, or SQL context
     Trust SAST trace over assumptions
     Reliability is more important than creativity
        """
    return prompt

def xss_prompt(project_name, target_url, file_name):

    prompt = f"""
    You are an experienced pentester who knows the security vulnerability very well. 
    The code is from {project_name} and the filename is {file_name} which contains source, sink, flow-trace of vulnerability.

    Please, you must read the result of {file_name} carefully that I use CodeQL to scan. 
    However, I don't know if that is a real vulnerability or a false positive vulnerability, so you must analyze carefully to make a real decision.

    --- REQUIREMENTS ---
    If False Positive:
    - **False Positive**
    + **CWE Detail:** 
    + **SAST Detail:**
    + **URL/Endpoint:** ... (GET or POST or PUT or DELETE)
    + **False Synk:** Point Out the sink of false
    + **Why False:** Explain why it is false in line 1,2,3.

    If True Positive:
    - First: Output format must be formed as
    + **True Positive**
    + **CWE Detail:** 
    + **SAST Detail:**
    + **URL/Endpoint:** ... (GET or POST or PUT or DELETE)
    - Second: I need a PoC with python script using database.
    - The PoC must attempt to sleep/stop for 5 seconds.
    - Do NOT use STACK QUERY.
    - Authenticated/Cookie header: JSESSIONID=1616D2272E520665EBDE285D317B2CE1
    - Target URL: {target_url}
    - The parameter must appear in the source of {file_name}.
    """
    return prompt

def oscmdi_prompt(project_name, target_url, file_name):

    prompt = f"""
    You are an experienced pentester who knows the security vulnerability very well. 
    The code is from {project_name} and the filename is {file_name} which contains source, sink, flow-trace of vulnerability.

    Please, you must read the result of {file_name} carefully that I use CodeQL to scan. 
    However, I don't know if that is a real vulnerability or a false positive vulnerability, so you must analyze carefully to make a real decision.

    --- REQUIREMENTS ---
    If False Positive:
    - **False Positive**
    + **CWE Detail:** 
    + **SAST Detail:**
    + **URL/Endpoint:** ... (GET or POST or PUT or DELETE)
    + **False Synk:** Point Out the sink of false
    + **Why False:** Explain why it is false in line 1,2,3.

    If True Positive:
    - First: Output format must be formed as
    + **True Positive**
    + **CWE Detail:** 
    + **SAST Detail:**
    + **URL/Endpoint:** ... (GET or POST or PUT or DELETE)
    - Second: I need a PoC with python script using database {database_name}.
    - The PoC must attempt to sleep/stop for 5 seconds.
    - Do NOT use STACK QUERY.
    - Authenticated/Cookie header: JSESSIONID=1616D2272E520665EBDE285D317B2CE1
    - Target URL: {target_url}
    - The parameter must appear in the source of {file_name}.
    """
    return prompt
