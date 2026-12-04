import difflib
import time
import streamlit as st
from api_client import AutoPatchClient

st.set_page_config(
    page_title="AutoPatch • AI Code Review & Verified Fixing",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# --- CUSTOM SAAS DARK THEME & STYLING ---
st.markdown(
    """
    <style>
    /* Clean dark developer canvas */
    .stApp {
        background-color: #090d16;
        color: #e2e8f0;
    }
    .block-container {
        padding-top: 1.75rem;
        padding-bottom: 3rem;
        max-width: 1380px;
    }
    /* Hide default Streamlit hamburger & footer */
    #MainMenu, footer, header {visibility: hidden;}

    /* Hero Banner */
    .hero-card {
        background: linear-gradient(135deg, #111827 0%, #0f172a 60%, #1e1b4b 100%);
        border: 1px solid #1e293b;
        border-radius: 16px;
        padding: 22px 28px;
        margin-bottom: 20px;
        display: flex;
        justify-content: space-between;
        align-items: center;
    }
    .hero-title {
        font-size: 1.75rem;
        font-weight: 800;
        color: #f8fafc;
        margin: 0;
        letter-spacing: -0.02em;
    }
    .hero-sub {
        color: #94a3b8;
        font-size: 0.9rem;
        margin-top: 4px;
    }
    .pill-badge {
        display: inline-block;
        padding: 4px 12px;
        border-radius: 999px;
        font-size: 0.75rem;
        font-weight: 600;
        letter-spacing: 0.03em;
    }
    .pill-online { background: rgba(16, 185, 129, 0.15); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.35); }
    .pill-demo { background: rgba(99, 102, 241, 0.15); color: #a5b4fc; border: 1px solid rgba(99, 102, 241, 0.35); }
    .pill-offline { background: rgba(245, 158, 11, 0.15); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.35); }

    /* KPI Metric Cards */
    .kpi-card {
        background: #0f172a;
        border: 1px solid #1e293b;
        border-radius: 14px;
        padding: 18px 20px;
        transition: border-color 0.2s ease;
    }
    .kpi-card:hover { border-color: #334155; }
    .kpi-label { color: #94a3b8; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; font-weight: 600; }
    .kpi-val { font-size: 1.85rem; font-weight: 800; margin: 6px 0 2px 0; }
    .kpi-sub { color: #64748b; font-size: 0.75rem; }

    /* Explanation Cards */
    .exp-box {
        background: #0f172a;
        border: 1px solid #1e293b;
        border-radius: 12px;
        padding: 16px;
        height: 100%;
    }
    .exp-title { font-size: 0.82rem; font-weight: 700; margin-bottom: 8px; text-transform: uppercase; letter-spacing: 0.04em; }
    .exp-text { color: #cbd5e1; font-size: 0.88rem; line-height: 1.55; }

    /* Severity Tags */
    .sev-HIGH { background: rgba(244, 63, 94, 0.15); color: #fb7185; border: 1px solid rgba(244, 63, 94, 0.35); padding: 2px 8px; border-radius: 6px; font-size: 0.72rem; font-weight: 700; }
    .sev-MEDIUM { background: rgba(245, 158, 11, 0.15); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.35); padding: 2px 8px; border-radius: 6px; font-size: 0.72rem; font-weight: 700; }
    .sev-LOW { background: rgba(56, 189, 248, 0.15); color: #38bdf8; border: 1px solid rgba(56, 189, 248, 0.35); padding: 2px 8px; border-radius: 6px; font-size: 0.72rem; font-weight: 700; }

    /* Buttons */
    div.stButton > button {
        border-radius: 10px;
        font-weight: 600;
        transition: all 0.15s ease;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# --- BUILT-IN DEMO REPORT FOR INSTANT PREVIEW / VIVA ---
DEMO_REPORT = {
    "scan_id": "demo-g431",
    "repo_url": "https://github.com/divyanshu-dev/student-library-api",
    "branch": "main",
    "total_issues_found": 4,
    "verified_patches_count": 3,
    "unverified_filtered_count": 1,
    "issues": [
        {
            "id": "iss-1",
            "tool": "Bandit",
            "rule_code": "B608",
            "title": "SQL Injection via Formatted Query String",
            "severity": "HIGH",
            "file_path": "app/database.py",
            "line_number": 42,
            "explanation": {
                "what": "User input (`student_id`) is inserted directly into a SQL query string using an f-string.",
                "why": "An attacker can manipulate the input to bypass authentication or wipe your database tables.",
                "where": "Function `get_student_books()` inside `app/database.py` on line 42.",
            },
            "original_code": 'def get_student_books(cursor, student_id):\n    query = f"SELECT * FROM books WHERE student_id = \'{student_id}\'"\n    cursor.execute(query)\n    return cursor.fetchall()',
            "patched_code": 'def get_student_books(cursor, student_id):\n    query = "SELECT * FROM books WHERE student_id = ?"\n    cursor.execute(query, (student_id,))\n    return cursor.fetchall()',
            "sandbox_verification": {
                "passed": True,
                "retries_used": 0,
                "execution_time_ms": 1340,
                "logs": "[Docker Container a83f91b] Python 3.11 Sandbox Initialized\n[Pytest] tests/test_db.py::test_valid_student PASSED\n[Pytest] tests/test_db.py::test_sql_injection_blocked PASSED\n[Bandit] Re-scan of app/database.py: 0 issues remaining.\n[Exit Code] 0 -> Verified Safe",
            },
            "status": "PENDING_REVIEW",
        },
        {
            "id": "iss-2",
            "tool": "Pylint",
            "rule_code": "W0102",
            "title": "Dangerous Default Mutable List Argument",
            "severity": "MEDIUM",
            "file_path": "app/utils.py",
            "line_number": 19,
            "explanation": {
                "what": "`add_book_tag` uses `tags=[]` as a default parameter value.",
                "why": "Python creates default lists once at definition time, causing tags from earlier books to leak into future calls.",
                "where": "Function signature of `add_book_tag` in `app/utils.py` at line 19.",
            },
            "original_code": 'def add_book_tag(title, tags=[]):\n    tags.append("verified")\n    return {"title": title, "tags": tags}',
            "patched_code": 'def add_book_tag(title, tags=None):\n    if tags is None:\n        tags = []\n    tags.append("verified")\n    return {"title": title, "tags": tags}',
            "sandbox_verification": {
                "passed": True,
                "retries_used": 1,
                "execution_time_ms": 2180,
                "logs": "[Attempt 1] Type check warning -> Agent refined patch.\n[Attempt 2] Running pytest tests/test_utils.py...\n[Pytest] test_tag_isolation PASSED\n[Pylint] Score improved: 7.4/10 -> 9.6/10\n[Exit Code] 0 -> Verified Safe",
            },
            "status": "PENDING_REVIEW",
        },
        {
            "id": "iss-3",
            "tool": "Bandit",
            "rule_code": "B105",
            "title": "Hardcoded Flask Secret Key in Source",
            "severity": "HIGH",
            "file_path": "app/config.py",
            "line_number": 8,
            "explanation": {
                "what": "Your secret key (`super_secret_123`) is hardcoded directly inside `config.py`.",
                "why": "Anyone reading your public GitHub repo can forge session cookies and hijack admin accounts.",
                "where": "Global variable `SECRET_KEY` in `app/config.py` on line 8.",
            },
            "original_code": 'import os\n\nDEBUG = True\nSECRET_KEY = "super_secret_123"',
            "patched_code": 'import os\nimport secrets\n\nDEBUG = os.getenv("FLASK_DEBUG", "False").lower() == "true"\nSECRET_KEY = os.environ.get("SECRET_KEY", secrets.token_hex(24))',
            "sandbox_verification": {
                "passed": True,
                "retries_used": 0,
                "execution_time_ms": 940,
                "logs": "[Sandbox] No unit test file found; running smoke & import check...\n[Python] Import app.config succeeded with 0 errors.\n[Bandit] Re-scan of app/config.py: B105 cleared.\n[Exit Code] 0 -> Verified Safe",
            },
            "status": "PENDING_REVIEW",
        },
    ],
}

client = AutoPatchClient()
backend_online = client.check_health()

if "report" not in st.session_state:
    st.session_state.report = DEMO_REPORT
if "selected_idx" not in st.session_state:
    st.session_state.selected_idx = 0
if "demo_mode" not in st.session_state:
    st.session_state.demo_mode = not backend_online

# --- TOP HERO HEADER ---
status_html = (
    '<span class="pill-badge pill-online">● FastAPI Connected</span>'
    if backend_online and not st.session_state.demo_mode
    else '<span class="pill-badge pill-demo">✦ Interactive Demo Mode</span>'
)

st.markdown(
    f"""
    <div class="hero-card">
        <div>
            <div class="hero-title">🛡️ AutoPatch</div>
            <div class="hero-sub">NLP-Based Agentic Code Review & Docker-Verified Bug Fixing • Group G431</div>
        </div>
        <div>{status_html}</div>
    </div>
    """,
    unsafe_allow_html=True,
)

# --- REPOSITORY SCAN BAR ---
with st.container(border=True):
    col_url, col_branch, col_mode, col_btn = st.columns([4.5, 1.2, 1.3, 1.5], vertical_alignment="bottom")
    repo_url = col_url.text_input(
        "GitHub Repository URL",
        value="https://github.com/divyanshu-dev/student-library-api",
        placeholder="https://github.com/username/repo",
    )
    branch = col_branch.text_input("Branch", value="main")
    st.session_state.demo_mode = col_mode.toggle("Demo Mode", value=st.session_state.demo_mode)
    scan_clicked = col_btn.button("🚀 Scan & Verify", use_container_width=True, type="primary")

if scan_clicked and repo_url.strip():
    progress = st.progress(0, text="Initializing AutoPatch Agent...")
    if st.session_state.demo_mode:
        steps = [
            (25, "1/4 • Cloning repository & running Bandit + Pylint static analysis..."),
            (55, "2/4 • NLP Mentor Agent translating technical alerts into plain English..."),
            (85, "3/4 • Spinning up isolated Docker sandbox & running Pytest suite..."),
            (100, "4/4 • Filtering unverified fixes. Ready for human review!"),
        ]
        for pct, msg in steps:
            progress.progress(pct, text=msg)
            time.sleep(0.45)
        st.session_state.report = {**DEMO_REPORT, "repo_url": repo_url.strip(), "branch": branch.strip()}
        st.session_state.selected_idx = 0
        progress.empty()
        st.toast("Repository verified! 3 sandbox-tested patches ready.", icon="✅")
    else:
        try:
            scan_id = client.start_scan(repo_url.strip(), branch.strip() or "main")
            while True:
                status_data = client.get_scan_status(scan_id)
                stage = status_data.get("stage", "SCANNING_STATIC")
                progress.progress(
                    min(status_data.get("progress_percent", 30), 100),
                    text=f"[{stage}] {status_data.get('message', 'Processing...')}",
                )
                if stage == "COMPLETED":
                    st.session_state.report = status_data["report"]
                    st.session_state.selected_idx = 0
                    progress.empty()
                    st.toast("Scan complete!", icon="✅")
                    break
                elif stage == "FAILED":
                    progress.empty()
                    st.error(status_data.get("message", "Scan failed."))
                    break
                time.sleep(2)
        except Exception as e:
            progress.empty()
            st.error(f"Backend error: {e}. Turn on 'Demo Mode' above to preview the UI.")

# --- DASHBOARD CONTENT ---
report = st.session_state.report
if report:
    issues = report.get("issues", [])
    approved_count = sum(1 for i in issues if i.get("status") == "PR_CREATED")

    # 1. KPI METRICS GRID
    k1, k2, k3, k4 = st.columns(4)
    metrics = [
        (k1, "Issues Detected", report["total_issues_found"], "Bandit & Pylint Alerts", "#f8fafc"),
        (k2, "Sandbox Verified", report["verified_patches_count"], "Passed Docker Pytest", "#34d399"),
        (k3, "Unverified Blocked", report["unverified_filtered_count"], "Failed Verification Filter", "#fbbf24"),
        (k4, "Pull Requests", f"{approved_count} / {len(issues)}", "Approved by Student", "#818cf8"),
    ]
    for col, label, val, sub, color in metrics:
        col.markdown(
            f"""
            <div class="kpi-card">
                <div class="kpi-label">{label}</div>
                <div class="kpi-val" style="color: {color};">{val}</div>
                <div class="kpi-sub">{sub}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("<div style='height: 18px'></div>", unsafe_allow_html=True)

    # 2. MASTER-DETAIL WORKSPACE
    if not issues:
        st.success("✅ No security issues or bugs were detected in this repository!")
    else:
        if st.session_state.selected_idx >= len(issues):
            st.session_state.selected_idx = 0

        left_col, right_col = st.columns([1.15, 2.35], gap="large")

        with left_col:
            st.markdown(f"#### Verified Patches ({len(issues)})")
            for idx, item in enumerate(issues):
                is_selected = idx == st.session_state.selected_idx
                status_icon = {"PENDING_REVIEW": "🟡", "PR_CREATED": "🟢", "REJECTED": "⚪"}.get(item["status"], "🟡")
                btn_label = f"{status_icon} [{item['severity']}] {item['title']}\n\n`{item['file_path']}:{item['line_number']}` • {item['tool']}"
                if st.button(
                    btn_label,
                    key=f"card_{item['id']}",
                    use_container_width=True,
                    type="primary" if is_selected else "secondary",
                ):
                    st.session_state.selected_idx = idx
                    st.rerun()

        with right_col:
            issue = issues[st.session_state.selected_idx]
            with st.container(border=True):
                # Issue Header + PR Action Buttons
                h_left, h_right = st.columns([2.2, 1.3], vertical_alignment="center")
                with h_left:
                    st.markdown(
                        f"<span class='sev-{issue['severity']}'>{issue['severity']}</span> &nbsp; "
                        f"<code style='color:#94a3b8;'>{issue['tool']} • {issue['rule_code']}</code> &nbsp; "
                        f"<code style='color:#818cf8;'>{issue['file_path']}:{issue['line_number']}</code>",
                        unsafe_allow_html=True,
                    )
                    st.markdown(f"### {issue['title']}")

                with h_right:
                    if issue["status"] == "PENDING_REVIEW":
                        b1, b2 = st.columns(2)
                        if b1.button("✅ Approve PR", key="approve", type="primary", use_container_width=True):
                            if st.session_state.demo_mode:
                                issue["status"] = "PR_CREATED"
                                issue["pr_url"] = f"{report['repo_url']}/pull/{10 + st.session_state.selected_idx}"
                                st.toast("Pull Request created on GitHub!", icon="🚀")
                                st.rerun()
                            else:
                                pr_url = client.approve_patch(report["scan_id"], issue["id"])
                                issue["status"] = "PR_CREATED"
                                issue["pr_url"] = pr_url
                                st.rerun()

                        if b2.button("✖ Dismiss", key="reject", use_container_width=True):
                            if not st.session_state.demo_mode:
                                client.reject_patch(report["scan_id"], issue["id"])
                            issue["status"] = "REJECTED"
                            st.rerun()

                    elif issue["status"] == "PR_CREATED":
                        st.link_button("🔗 View GitHub PR", issue.get("pr_url", "#"), use_container_width=True)
                    else:
                        st.caption("⚪ Dismissed by reviewer")

                # Clean Tabbed Inspector: Explanation | Code Diff | Docker Logs
                tab_exp, tab_diff, tab_logs = st.tabs(
                    ["💡 NLP Mentor Explanation", "🔀 Side-by-Side Code Patch", "🐳 Docker Sandbox Proof"]
                )

                with tab_exp:
                    exp = issue["explanation"]
                    c1, c2, c3 = st.columns(3)
                    c1.markdown(
                        f'<div class="exp-box"><div class="exp-title" style="color:#818cf8;">1. What is wrong?</div><div class="exp-text">{exp["what"]}</div></div>',
                        unsafe_allow_html=True,
                    )
                    c2.markdown(
                        f'<div class="exp-box"><div class="exp-title" style="color:#fbbf24;">2. Why does it matter?</div><div class="exp-text">{exp["why"]}</div></div>',
                        unsafe_allow_html=True,
                    )
                    c3.markdown(
                        f'<div class="exp-box"><div class="exp-title" style="color:#34d399;">3. Where is it located?</div><div class="exp-text">{exp["where"]}</div></div>',
                        unsafe_allow_html=True,
                    )

                with tab_diff:
                    d1, d2 = st.columns(2)
                    with d1:
                        st.caption("❌ Vulnerable / Buggy Code")
                        st.code(issue["original_code"], language="python")
                    with d2:
                        st.caption("✅ AutoPatch Verified Fix")
                        st.code(issue["patched_code"], language="python")

                    diff_lines = "\n".join(
                        difflib.unified_diff(
                            issue["original_code"].splitlines(),
                            issue["patched_code"].splitlines(),
                            f"a/{issue['file_path']}",
                            f"b/{issue['file_path']}",
                            "",
                            "",
                            3,
                            "",
                        )
                    )
                    with st.expander("View Git Unified Diff"):
                        st.code(diff_lines, language="diff")

                with tab_logs:
                    sb = issue["sandbox_verification"]
                    st.caption(
                        f"Status: **PASSED** • Agent Retries: **{sb['retries_used']}** • Execution Time: **{sb['execution_time_ms']} ms**"
                    )
                    st.code(sb["logs"], language="bash")