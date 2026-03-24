"""VulnGuard Gradio Frontend UI."""
import os
import json
import httpx
import gradio as gr

API_BASE = os.getenv("API_BASE", "http://localhost:8000")

# ── Scenarios ─────────────────────────────────────────
SCENARIOS = {
    "TP: SQL Injection (Java)": (
        """import javax.servlet.http.*;
import java.sql.*;
public class UserSearch extends HttpServlet {
    protected void doGet(HttpServletRequest request,
                         HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        Connection conn = DriverManager.getConnection("jdbc:mysql://db/app");
        Statement stmt = conn.createStatement();
        String query = "SELECT * FROM users WHERE name='" + name + "'";
        ResultSet rs = stmt.executeQuery(query);
        while (rs.next()) { response.getWriter().println(rs.getString("email")); }
    }
}""", "java"),

    "FP: SQL Injection Safe PreparedStatement (Java)": (
        """import javax.servlet.http.*;
import java.sql.*;
public class UserSearch extends HttpServlet {
    protected void doGet(HttpServletRequest request,
                         HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        Connection conn = DriverManager.getConnection("jdbc:mysql://db/app");
        PreparedStatement ps = conn.prepareStatement(
            "SELECT * FROM users WHERE name = ?");
        ps.setString(1, name);
        ResultSet rs = ps.executeQuery();
        while (rs.next()) { response.getWriter().println(rs.getString("email")); }
    }
}""", "java"),

    "TP: Path Traversal (Java)": (
        """import javax.servlet.http.*;
import java.io.*;
public class Download extends HttpServlet {
    protected void doGet(HttpServletRequest req,
                         HttpServletResponse res) throws Exception {
        String file = req.getParameter("file");
        FileInputStream fis = new FileInputStream("/uploads/" + file);
        byte[] buf = new byte[4096]; int n;
        while ((n = fis.read(buf)) != -1) res.getOutputStream().write(buf, 0, n);
        fis.close();
    }
}""", "java"),

    "FP: Path Traversal Safe (Java)": (
        """import javax.servlet.http.*;
import java.io.*;
import java.nio.file.*;
public class Download extends HttpServlet {
    private static final String BASE = "/var/www/uploads/";
    protected void doGet(HttpServletRequest req,
                         HttpServletResponse res) throws Exception {
        String filename = req.getParameter("file");
        Path base = Paths.get(BASE).toRealPath();
        Path fp   = base.resolve(filename).normalize().toRealPath();
        if (!fp.startsWith(base)) { res.sendError(403, "Denied"); return; }
        res.getOutputStream().write(Files.readAllBytes(fp));
    }
}""", "java"),

    "TP: Reflected XSS (Java)": (
        """import javax.servlet.http.*;
import java.io.*;
public class SearchServlet extends HttpServlet {
    protected void doGet(HttpServletRequest request,
                         HttpServletResponse response) throws Exception {
        String searchTerm = request.getParameter("q");
        response.setContentType("text/html");
        PrintWriter out = response.getWriter();
        out.println("<html><body>");
        out.println("<h2>Search results for: " + searchTerm + "</h2>");
        out.println("</body></html>");
    }
}""", "java"),

    "TP: Command Injection (Java)": (
        """import java.io.*;
import javax.servlet.http.*;
public class PingServlet extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
        String host = req.getParameter("host");
        // Vulnerable: Direct concatenation
        Runtime.getRuntime().exec("ping -c 3 " + host);
    }
}""", "java"),

    "TP: LDAP Injection (Java)": (
        """import javax.naming.directory.*;
import javax.naming.InitialContext;
import javax.servlet.http.*;
public class LDAPLogin extends HttpServlet {
    public void doGet(HttpServletRequest req, HttpServletResponse res) {
        try {
            String user = req.getParameter("user");
            DirContext ctx = new InitialDirContext();
            // Vulnerable filter construction
            String filter = "(uid=" + user + ")";
            NamingEnumeration<SearchResult> results = 
                ctx.search("ou=users,dc=example,dc=com", filter, new SearchControls());
            if (results.hasMore()) { 
                res.getWriter().write("User found: " + results.next().getName());
            }
        } catch (Exception e) { }
    }
}""", "java"),

    "TP: XPath Injection (Java)": (
        """import javax.xml.xpath.*;
import org.xml.sax.InputSource;
import javax.servlet.http.*;
import java.io.StringReader;
public class XPathSearch extends HttpServlet {
    public void doGet(HttpServletRequest req, HttpServletResponse res) throws Exception {
        String name = req.getParameter("name");
        XPath xpath = XPathFactory.newInstance().newXPath();
        String xml = "<users><user><name>admin</name><pass>secret</pass></user></users>";
        // Vulnerable XPath
        String expr = "/users/user[name='" + name + "']/pass";
        String pass = xpath.evaluate(expr, new InputSource(new StringReader(xml)));
        res.getWriter().write("Password: " + pass);
    }
}""", "java"),
}


# ── API call ──────────────────────────────────────────
def run_scan(code: str, language: str, run_poc: bool) -> tuple:
    if not code.strip():
        return "⚠️ Enter source code to scan.", "", "", ""
    try:
        resp = httpx.post(f"{API_BASE}/api/v1/full-pipeline",
                          json={"code": code, "language": language, "run_poc": run_poc},
                          timeout=None)
        resp.raise_for_status()
        data = resp.json()
    except Exception as exc:
        return f"❌ API Error: {exc}", "", "", ""

    report   = data.get("report", {})
    findings = report.get("findings", [])

    tp = report.get("true_positives", 0)
    fp = report.get("false_positives", 0)
    ve = report.get("verified_exploitable", 0)
    mr = report.get("needs_manual_review", 0)

    total_verified = tp + fp
    reduction_rate = (fp / total_verified * 100) if total_verified > 0 else 0.0

    summary = f"""## 📊 Scan Summary — `{report.get('scan_id','N/A')}`

| Metric | Value |
|--------|------:|
| Total SAST Alerts | **{report.get('total_alerts',0)}** |
| 🔴 True Positives | **{tp}** |
| 🟢 False Positives | **{fp}** |
| 💣 Verified Exploitable | **{ve}** |
| 🟡 Needs Manual Review | **{mr}** |
| FP Reduction | **{reduction_rate:.1f}%** |
"""

    detail = ""
    for i, f in enumerate(findings, 1):
        cls    = f.get("classification", {})
        poc    = f.get("poc_verification")
        status = f.get("status","unknown")
        alert  = cls.get("alert", {})
        v      = cls.get("verdict","UNKNOWN")
        conf   = cls.get("confidence", 0)

        badge = {"TRUE_POSITIVE":"🔴 TP","FALSE_POSITIVE":"🟢 FP"}.get(v, "🟡 ?")
        detail += f"""
---
### {badge} — Finding #{i} &nbsp;`{alert.get('cwe_id','?')}` &nbsp;·&nbsp; {status}

| | |
|---|---|
| **Rule** | `{alert.get('rule_id','')[:60]}` |
| **Verdict** | **{v}** |
| **Confidence** | **{conf:.2f}** |
| **Retrieval action** | {cls.get('retrieval_action','')} |
| **Corrective iters** | {cls.get('corrective_iterations',0)} |

> **Code Analysis:** {cls.get('code_analysis','–')[:200]}

> **CWE Match:** {cls.get('cwe_match','–')[:200]}

> **Fix Check:** {cls.get('fix_check','–')[:200]}

> **Context Eval:** {cls.get('context_eval','–')[:200]}
"""
        if poc:
            icon = "✅" if poc.get("success") else "❌"
            detail += (f"> **PoC:** {icon} {'Vulnerability triggered!' if poc.get('success') else 'Not triggered'} "
                       f"(iterations: {poc.get('iterations',0)})")

    poc_code = ""
    for f in findings:
        poc = f.get("poc_verification")
        if poc and poc.get("poc_code"):
            cwe = f.get("classification",{}).get("alert",{}).get("cwe_id","?")
            poc_code += f"# ═══ PoC for {cwe} ═══\n{poc['poc_code']}\n\n"

    return summary, detail, poc_code, json.dumps(data, indent=2, ensure_ascii=False)


def load_scenario(name: str) -> tuple:
    code, lang = SCENARIOS.get(name, ("", "java"))
    return code, lang


# ── Build Gradio UI ───────────────────────────────────
def build_ui():
    with gr.Blocks(title="VulnGuard", theme=gr.themes.Soft()) as demo:
        gr.Markdown("""
# 🛡️ VulnGuard — Web Application Vulnerability Detection
**SecRAG (FP/TP Classification) + GroundPoC (Exploit Verification)**

> Pipeline: Source Code → SAST Scan → SecRAG Classification → GroundPoC → Report
""")
        with gr.Row():
            with gr.Column(scale=2):
                gr.Markdown("### Scenario Loader")
                scenario_dd = gr.Dropdown(
                    choices=list(SCENARIOS.keys()),
                    label="Select a built-in scenario",
                    value=None, interactive=True)
                load_btn = gr.Button("📂 Load Scenario", size="sm")

                code_input = gr.Code(
                    label="📝 Source Code to Scan",
                    # language="java",  <-- Removed to fix ValueError: Language java not supported.
                    lines=24,
                    value=list(SCENARIOS.values())[0][0])
                with gr.Row():
                    lang_dd  = gr.Dropdown(
                        ["java"],
                        value="java", label="Language")
                    run_poc_cb = gr.Checkbox(value=True, label="Run PoC Verification")
                scan_btn = gr.Button("🔍 Run VulnGuard Full Pipeline",
                                     variant="primary", size="lg")

            with gr.Column(scale=3):
                summary_out  = gr.Markdown(label="📊 Summary")
                findings_out = gr.Markdown(label="🔎 Detailed Findings")

        with gr.Row():
            poc_out  = gr.Code(label="💣 Generated PoC Code",
                                language="python", lines=20)
            json_out = gr.Code(label="📄 Full JSON Response",
                                language="json",   lines=20)

        load_btn.click(fn=load_scenario,
                       inputs=[scenario_dd],
                       outputs=[code_input, lang_dd])

        scan_btn.click(fn=run_scan,
                       inputs=[code_input, lang_dd, run_poc_cb],
                       outputs=[summary_out, findings_out, poc_out, json_out])

    return demo


if __name__ == "__main__":
    demo = build_ui()
    demo.launch(server_name="0.0.0.0", server_port=7860, share=False)
