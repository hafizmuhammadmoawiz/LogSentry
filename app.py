"""LogSentry — responsive, lightweight Streamlit dashboard."""
from collections import Counter
from datetime import datetime
import pandas as pd
import streamlit as st

from logsentry import build_alerts, parse_authlog_line, parse_log_line

st.set_page_config(
    page_title="LogSentry | SOC",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Local CSS only: no remote font imports, external scripts, or animation libraries.
st.markdown("""
<style>
:root{--bg:#0b1220;--panel:#18253a;--line:rgba(160,183,215,.13);--text:#edf3fc;--muted:#9baac0;--violet:#7464f4;--cyan:#55c9d8;--green:#4bd6ad;--red:#ff647c;--amber:#f2b84b;--blue:#5d9cf5}
.stApp{background:radial-gradient(ellipse at 8% 0%,rgba(34,128,145,.14),transparent 32%),radial-gradient(ellipse at 92% 5%,rgba(91,82,170,.12),transparent 30%),var(--bg);color:var(--text)}
[data-testid="stHeader"]{background:rgba(11,18,32,.94)}.block-container{max-width:1680px;padding:2.35rem clamp(1rem,2.2vw,2.4rem) 2.8rem}[data-testid="stHorizontalBlock"]{gap:1rem!important;align-items:stretch}[data-testid="column"]{min-width:0!important}
[data-testid="stSidebar"]{background:linear-gradient(180deg,#121d30,#0e1828);border-right:1px solid var(--line)}
h1,h2,h3{letter-spacing:-.035em;color:#f0f5ff}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:0 0 16px;padding:12px 16px;border:1px solid var(--line);border-radius:14px;background:linear-gradient(100deg,#17253b,#18243a)}
.brand{font-size:1.05rem;font-weight:850;letter-spacing:.02em}.brand-mark{display:inline-grid;place-items:center;width:30px;height:30px;margin-right:9px;border-radius:9px;background:linear-gradient(135deg,#6659e9,#3d82c8);color:white}
.top-meta{font-size:.74rem;color:#aebbd0}
.hero{position:relative;overflow:hidden;padding:clamp(20px,2.5vw,30px);border:1px solid rgba(125,151,218,.18);border-radius:17px;background:linear-gradient(110deg,#192c49,#1c2945 58%,#29284d);box-shadow:0 12px 32px rgba(0,0,0,.18);animation:fadeUp .48s ease-out both}
.hero:after{content:"";position:absolute;right:-65px;top:-145px;width:260px;height:260px;border:1px solid rgba(124,112,255,.28);border-radius:50%;box-shadow:0 0 0 22px rgba(124,112,255,.045),0 0 0 48px rgba(124,112,255,.025);pointer-events:none}
.kicker{color:#9aa5ff;font-size:.68rem;font-weight:850;letter-spacing:.18em;text-transform:uppercase}.hero-title{font-size:clamp(1.7rem,3.3vw,2.55rem);font-weight:850;line-height:1.08;margin:.55rem 0;color:#f7f9ff}.hero-sub{color:#b6c4d9;max-width:850px;font-size:clamp(.84rem,1.1vw,.98rem);line-height:1.6}
.live-dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:#51d9b6;margin-right:8px;animation:glow 2s infinite}
.section-title{font-size:1.18rem;font-weight:800;margin:23px 0 11px;color:#eef3fc}.section-note{font-size:.75rem;color:var(--muted);font-weight:500}
.metric-card{position:relative;z-index:0;overflow:hidden;min-height:132px;margin-bottom:16px;padding:17px 18px 16px;border:1px solid rgba(150,178,216,.13);border-radius:13px;background:linear-gradient(145deg,#1b2a40,#172438);box-shadow:0 5px 16px rgba(0,0,0,.16);animation:fadeUp .55s ease-out both;transition:transform .28s cubic-bezier(.2,.8,.2,1),box-shadow .28s ease,border-color .28s ease,background .28s ease;will-change:transform}
.metric-card:hover{z-index:3;transform:translateY(-6px);border-color:rgba(118,137,255,.55);background:linear-gradient(145deg,#223550,#1b2b44);box-shadow:0 15px 28px rgba(0,0,0,.28),0 0 0 1px rgba(118,137,255,.08)}
.metric-card:before{content:"";position:absolute;left:0;right:0;top:0;height:2px;background:var(--card-accent,#7b83ff)}
.metric-top{display:flex;justify-content:space-between;align-items:center;gap:8px}.metric-label{font-size:.7rem;font-weight:800;letter-spacing:.08em;color:#a9b8ce;text-transform:uppercase}.metric-icon{font-size:1.05rem;color:#9ca8ff}.metric-value{font-size:clamp(1.55rem,2.5vw,2rem);font-weight:850;color:#f4f7ff;margin:8px 0 1px}.metric-foot{font-size:.68rem;color:#91a2ba}.metric-spark{height:3px;margin-top:10px;border-radius:8px;background:linear-gradient(90deg,#7b83ff,transparent);opacity:.65}
.panel{min-width:0;padding:18px 18px;border-radius:14px;background:linear-gradient(145deg,#17263b,#152237);border:1px solid rgba(150,178,216,.13);box-shadow:0 6px 18px rgba(0,0,0,.13);transition:transform .25s ease,border-color .25s ease,box-shadow .25s ease}
.panel:hover{transform:translateY(-3px);border-color:rgba(115,139,244,.35);box-shadow:0 12px 25px rgba(0,0,0,.22)}
.pill{display:inline-block;padding:5px 10px;border-radius:99px;font-size:.66rem;font-weight:850;letter-spacing:.07em;color:#7de6d0;background:rgba(69,210,180,.10);border:1px solid rgba(69,210,180,.22)}.pill-danger{color:#ff9bab;background:rgba(255,100,124,.10);border-color:rgba(255,100,124,.24)}
.muted{font-size:.76rem;color:var(--muted)}.donut-wrap{display:flex;align-items:center;justify-content:center;gap:clamp(14px,2vw,30px);min-height:210px;flex-wrap:wrap}.donut{width:178px;height:178px;border-radius:50%;display:grid;place-items:center;box-shadow:0 10px 28px rgba(0,0,0,.22);animation:fadeUp .7s ease both}.donut-hole{width:118px;height:118px;border-radius:50%;background:#17263b;display:flex;flex-direction:column;align-items:center;justify-content:center;border:1px solid rgba(160,183,215,.12)}.donut-hole strong{font-size:2rem;color:#f4f7ff;text-shadow:0 0 18px rgba(112,170,255,.22)}.donut-hole span{font-size:.62rem;letter-spacing:.12em;color:#9baac0}.donut-legend{display:grid;gap:15px;min-width:135px;padding:12px 14px;border:1px solid rgba(160,183,215,.12);border-radius:12px;background:rgba(10,20,34,.42)}.donut-legend div{display:grid;grid-template-columns:10px 1fr auto;align-items:center;gap:8px;color:#b9c6d8;font-size:.8rem}.donut-legend i{width:10px;height:10px;border-radius:50%;box-shadow:0 0 10px currentColor}.donut-legend b{color:#f4f7ff}
.stButton>button,.stDownloadButton>button{min-height:2.45rem;border-radius:9px;border:1px solid rgba(125,139,245,.35);background:linear-gradient(100deg,#5149b5,#3d70a5);color:#fff;font-weight:750;transition:transform .2s ease,box-shadow .2s ease}
.stButton>button:hover,.stDownloadButton>button:hover{transform:translateY(-2px);box-shadow:0 8px 20px rgba(100,112,235,.2);color:white}
div[data-testid="stDataFrame"]{border:1px solid var(--line);border-radius:10px;overflow:hidden}[data-testid="stFileUploader"]{border:1px dashed rgba(130,153,221,.35);border-radius:11px;padding:7px}
@keyframes fadeUp{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:translateY(0)}}@keyframes glow{0%{box-shadow:0 0 0 0 rgba(81,217,182,.45)}70%{box-shadow:0 0 0 8px rgba(81,217,182,0)}100%{box-shadow:0 0 0 0 rgba(81,217,182,0)}}
@media(max-width:850px){.block-container{padding:1.8rem .85rem 2rem}[data-testid="stHorizontalBlock"]{flex-wrap:wrap;gap:.85rem!important}[data-testid="column"]{min-width:calc(50% - .5rem)!important;flex:1 1 calc(50% - .5rem)!important}.hero{border-radius:13px}.metric-card{min-height:108px;padding:13px}}
@media(max-width:520px){.metric-card{margin-bottom:10px}.donut-wrap{gap:12px}.donut{width:150px;height:150px}.donut-hole{width:98px;height:98px}[data-testid="stHorizontalBlock"]{gap:.7rem!important}[data-testid="column"]{min-width:100%!important;flex:1 1 100%!important}.hero-title{font-size:1.7rem}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{animation:none!important;transition:none!important}}
</style>
""", unsafe_allow_html=True)


def parse_upload(raw_text: str, fmt: str, year: int):
    records, skipped = [], []
    parser = parse_log_line if fmt == "custom" else lambda line: parse_authlog_line(line, year)
    lines = raw_text.splitlines()
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line:
            skipped.append({"Line": number, "Reason": "Empty line", "Content": ""})
            continue
        record, error = parser(line)
        if error:
            skipped.append({"Line": number, "Reason": error, "Content": line})
        else:
            records.append(record)
    return records, skipped, len(lines)


def metric_card(label, value, icon, note, delay):
    st.markdown(f"""
    <div class="metric-card" style="animation-delay:{delay}ms">
      <span class="metric-icon">{icon}</span>
      <div class="metric-label">{label}</div>
      <div class="metric-value">{value:,}</div>
      <div class="metric-foot">{note}</div>
    </div>""", unsafe_allow_html=True)


with st.sidebar:
    st.markdown("## 🛡️ LogSentry")
    st.markdown('<span class="pill"><span class="live-dot"></span> SOC WORKSPACE READY</span>', unsafe_allow_html=True)
    st.markdown("---")
    format_label = st.selectbox("LOG FORMAT", ["Custom", "Linux auth.log"])
    year = st.number_input("SYSLOG YEAR", min_value=2000, max_value=2100, value=2026,
                           disabled=format_label == "Custom")
    uploaded = st.file_uploader("UPLOAD AUTHENTICATION LOG", type=["log", "txt"])
    st.markdown("---")
    st.markdown("**Detection policy**")
    st.caption("5 or more failed attempts within 2 minutes.")
    st.caption("Only inspect systems you own or are authorized to assess.")

st.markdown("""
<div class="hero">
  <div class="kicker"><span class="live-dot"></span> SECURITY OPERATIONS CENTER</div>
  <div class="hero-title">LogSentry Security Dashboard</div>
  <div class="hero-sub">A clear command view of authentication activity. Upload a log, explore login trends, investigate flagged sources and export actionable security intelligence.</div>
</div>
""", unsafe_allow_html=True)

if uploaded is None:
    st.markdown('<div class="section-title">Your security workspace</div>', unsafe_allow_html=True)
    st.info("Choose a format in the sidebar and upload `sample_auth.log` or `sample_authlog.log` to start.")
    c1, c2, c3 = st.columns(3)
    for col, num, title, desc in [
        (c1, "01", "INGEST", "Upload custom or Linux SSH authentication logs."),
        (c2, "02", "ANALYZE", "Explore login trends and detect rapid repeated failures."),
        (c3, "03", "RESPOND", "Review flagged sources and export evidence.")
    ]:
        with col:
            st.markdown(f'<div class="panel"><span class="pill">WORKFLOW {num}</span><h3 style="margin:12px 0 5px">{title}</h3><div class="muted">{desc}</div></div>', unsafe_allow_html=True)
    st.stop()

raw_text = uploaded.getvalue().decode("utf-8", errors="replace")
if not raw_text.strip():
    st.warning("The uploaded file is empty.")
    st.stop()

fmt = "custom" if format_label == "Custom" else "authlog"
records, skipped, total_lines = parse_upload(raw_text, fmt, int(year))
if not records:
    st.error("No valid records found. Check that the selected format matches the uploaded file.")
    if skipped:
        st.dataframe(pd.DataFrame(skipped), use_container_width=True, hide_index=True)
    st.stop()

frame = pd.DataFrame([{
    "Timestamp": r["timestamp"], "Username": r["username"],
    "IP address": r["ip"], "Status": r["status"]
} for r in records])
counts = Counter(frame["Status"])
failed = counts.get("FAILED", 0)
success = counts.get("SUCCESS", 0)
alerts = build_alerts(records)
ip_alerts = [a for a in alerts if a["rule_name"] == "failed_login_burst_by_ip"]
user_alerts = [a for a in alerts if a["rule_name"] == "failed_login_burst_by_username"]

st.markdown('<div class="section-title">Threat & activity overview <span class="section-note">/ parsed authentication telemetry</span></div>', unsafe_allow_html=True)
m1, m2, m3, m4 = st.columns(4, gap="medium")
with m1: metric_card("TOTAL LOGINS", len(records), "◈", f"{total_lines} source lines", 0)
with m2: metric_card("SUCCESSFUL", success, "✓", "Accepted authentication events", 60)
with m3: metric_card("FAILED LOGINS", failed, "⚠", f"{failed / len(records) * 100:.1f}% of valid events", 120)
with m4: metric_card("ACTIVE ALERTS", len(alerts), "⌁", f"{len(ip_alerts)} IP · {len(user_alerts)} user alerts", 180)

st.markdown('<div style="height:10px"></div>', unsafe_allow_html=True)

# Second row of compact SOC indicators, matching the multi-card reference layout.
secondary = st.columns(4, gap="medium")
with secondary[0]: metric_card("VALID RECORDS", len(records), "✓", "Successfully parsed events", 240)
with secondary[1]: metric_card("SKIPPED LINES", len(skipped), "↷", "Malformed or unsupported events", 300)
with secondary[2]: metric_card("UNIQUE SOURCES", frame["IP address"].nunique(), "◎", "Distinct IP addresses", 360)
with secondary[3]: metric_card("UNIQUE USERS", frame["Username"].nunique(), "♙", "Distinct account names", 420)

st.markdown(f'<div class="muted" style="margin:10px 2px">SOURCE: {uploaded.name} &nbsp; · &nbsp; FORMAT: {format_label} &nbsp; · &nbsp; SKIPPED: {len(skipped)} lines</div>', unsafe_allow_html=True)

st.markdown('<div class="section-title">Security analytics</div>', unsafe_allow_html=True)
failed_frame = frame[frame["Status"] == "FAILED"].copy()
if not failed_frame.empty:
    failed_frame["Minute"] = failed_frame["Timestamp"].dt.floor("min")
    trend = failed_frame.groupby("Minute").size().rename("Failed logins").to_frame()
else:
    trend = pd.DataFrame({"Failed logins": []}, index=pd.DatetimeIndex([], name="Minute"))

chart_col, outcome_col = st.columns([1.45, 1], gap="large")
with chart_col:
    st.markdown('<div class="panel">', unsafe_allow_html=True)
    st.markdown("**Failed login activity · minute by minute**")
    if trend.empty:
        st.success("No failed login attempts found.")
    else:
        st.line_chart(trend, color="#45dfc0", use_container_width=True)
    st.caption("Each point represents failed attempts in a minute.")
    st.markdown('</div>', unsafe_allow_html=True)
with outcome_col:
    st.markdown('<div class="panel">', unsafe_allow_html=True)
    st.markdown("**Login outcome distribution**")
    total_outcomes = max(failed + success, 1)
    failed_pct = failed / total_outcomes * 100
    st.markdown(f"""
    <div class="donut-wrap">
      <div class="donut" style="background:conic-gradient(#ff647c 0 {failed_pct:.2f}%,#4bd6ad {failed_pct:.2f}% 100%)">
        <div class="donut-hole"><strong>{failed + success}</strong><span>LOGINS</span></div>
      </div>
      <div class="donut-legend">
        <div><i style="background:#ff647c"></i><span>Failed</span><b>{failed}</b></div>
        <div><i style="background:#4bd6ad"></i><span>Successful</span><b>{success}</b></div>
      </div>
    </div>
    """, unsafe_allow_html=True)
    st.caption("Login outcome distribution · failed vs successful.")
    st.markdown('</div>', unsafe_allow_html=True)

st.markdown('<div class="section-title">Source intelligence</div>', unsafe_allow_html=True)
ip_col, alert_col = st.columns([1.1, 1], gap="large")
with ip_col:
    st.markdown("**Top source IPs · failed attempts**")
    if not failed_frame.empty:
        ip_counts = failed_frame.groupby("IP address").size().sort_values(ascending=False).head(8)
        st.bar_chart(ip_counts, color="#45dfc0", horizontal=True, use_container_width=True)
    else:
        st.info("No failed source activity to chart.")
with alert_col:
    st.markdown("**Flagged IP addresses**")
    if ip_alerts:
        flagged = pd.DataFrame([{
            "IP address": a["ip"], "Failures": a["count"],
            "Detection rule": a["rule_name"], "Alert time": a["time"]
        } for a in ip_alerts])
        st.dataframe(flagged, use_container_width=True, hide_index=True)
        st.markdown('<span class="pill pill-danger">INVESTIGATION REQUIRED</span>', unsafe_allow_html=True)
    else:
        st.success("No IP-based brute-force alerts detected.")

st.markdown('<div class="section-title">Alert centre</div>', unsafe_allow_html=True)
if alerts:
    alert_table = pd.DataFrame([{
        "Time": a["time"], "IP address": a["ip"] or "—",
        "Username": a["user"] or "—", "Count": a["count"],
        "Detection rule": a["rule_name"]
    } for a in alerts])
    st.dataframe(alert_table, use_container_width=True, hide_index=True)
    csv_col, json_col, _ = st.columns([1, 1, 4])
    with csv_col:
        st.download_button("↓ Export CSV", alert_table.to_csv(index=False).encode("utf-8"),
                           "alerts.csv", "text/csv", use_container_width=True)
    with json_col:
        st.download_button("↓ Export JSON", pd.DataFrame(alerts).to_json(orient="records", indent=2).encode("utf-8"),
                           "alerts.json", "application/json", use_container_width=True)
else:
    st.info("No threshold-based security alerts were generated.")

with st.expander(f"Parsed records · {len(records)}"):
    display = frame.copy()
    display["Timestamp"] = display["Timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
    st.dataframe(display, use_container_width=True, hide_index=True)
with st.expander(f"Skipped / unrecognized lines · {len(skipped)}"):
    if skipped:
        st.dataframe(pd.DataFrame(skipped), use_container_width=True, hide_index=True)
    else:
        st.success("No lines were skipped.")

st.markdown("---")
st.markdown('<div class="muted">LOGSENTRY · EDUCATIONAL SECURITY ANALYTICS · Alerts are indicators for investigation, not proof of compromise. Only analyze systems you own or are authorized to assess.</div>', unsafe_allow_html=True)
