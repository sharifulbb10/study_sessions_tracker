import hashlib
import html
import secrets
import time
import streamlit as st
import psycopg
import requests
from streamlit_cookies_controller import CookieController
import pandas as pd
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, available_timezones

st.set_page_config(page_title="Study Tracker", page_icon="📚", layout="centered")

# Theme-agnostic styling: colors come from the active (light/dark) theme.
st.markdown(
    """
<style>
[data-testid="stMainBlockContainer"], .block-container { padding-top: 2rem; max-width: 720px; }
div.stButton > button, div[data-testid="stFormSubmitButton"] > button {
    min-height: 3rem; font-weight: 600;
}
.timer-card {
    border: 1px solid rgba(128, 128, 128, 0.3);
    border-radius: 20px;
    padding: 1.6rem 1rem 1.4rem;
    margin: 0.5rem 0 1rem;
    text-align: center;
}
.timer-label { opacity: 0.7; font-size: 0.95rem; margin-bottom: 0.2rem; }
.timer {
    font-size: 3.4rem; font-weight: 700; letter-spacing: 0.04em;
    font-variant-numeric: tabular-nums; line-height: 1.2;
}
</style>
""",
    unsafe_allow_html=True,
)

# ---------- Login (Neon Auth, email + password) ----------
AUTH_URL = st.secrets["NEON_AUTH_URL"].rstrip("/")
APP_ORIGIN = st.secrets.get("APP_ORIGIN", "http://localhost:8501").rstrip("/")


def auth_call(path, payload):
    """POST to the Neon Auth REST API. Returns (json, error_message)."""
    try:
        body = dict(payload)
        if path == "sign-up/email":
            body["callbackURL"] = APP_ORIGIN  # only sign-up needs it
        r = requests.post(
            f"{AUTH_URL}/{path}",
            json=body,
            headers={"Origin": APP_ORIGIN},
            timeout=15,
        )
    except requests.RequestException:
        return None, "Could not reach the sign-in service. Try again."
    try:
        data = r.json()
    except ValueError:
        data = {}
    if not r.ok:
        msg = (data or {}).get("message") or f"Request failed ({r.status_code})"
        if "callback" in msg.lower() or "origin" in msg.lower():
            msg += f" (app origin sent: {APP_ORIGIN})"
        return None, msg
    return data, None


def db():
    return psycopg.connect(st.secrets["DATABASE_URL"])


COOKIE_NAME = "study_session"
SESSION_DAYS = 30
cookies = CookieController()


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create_login_session(email, name):
    """Store a hashed random token in the DB; the raw token goes in the browser cookie."""
    token = secrets.token_urlsafe(32)
    with db() as c:
        c.execute("DELETE FROM app_sessions WHERE expires_at < now()")
        c.execute(
            """INSERT INTO app_sessions (token_hash, email, name, expires_at)
               VALUES (%s, %s, %s, now() + make_interval(days => %s))""",
            (_hash(token), email, name, SESSION_DAYS),
        )
    return token


def current_token():
    """Read the login token: from the request if the server sees it, else from the browser."""
    return st.context.cookies.get(COOKIE_NAME) or cookies.get(COOKIE_NAME)


def restore_login_session():
    token = current_token()
    if not token:
        return None
    with db() as c:
        return c.execute(
            "SELECT email, name FROM app_sessions WHERE token_hash=%s AND expires_at > now()",
            (_hash(token),),
        ).fetchone()


def logout():
    token = current_token()
    if token:
        with db() as c:
            c.execute("DELETE FROM app_sessions WHERE token_hash=%s", (_hash(token),))
    cookies.remove(COOKIE_NAME)
    st.session_state.clear()
    time.sleep(0.6)  # let the browser clear the cookie before rerunning
    st.rerun()


if "auth_user" not in st.session_state:
    restored = restore_login_session()
    if restored:
        st.session_state.auth_user = {"email": restored[0], "name": restored[1]}

if st.secrets.get("DEBUG", False):
    st.sidebar.caption(
        f"DEBUG server cookies: {list(st.context.cookies.keys())} | "
        f"browser cookies: {list((cookies.getAll() or {}).keys())} | "
        f"{COOKIE_NAME} found: {bool(current_token())}"
    )


if "auth_user" not in st.session_state:
    st.title("Study Tracker")
    tab_in, tab_up, tab_ver = st.tabs(["Sign in", "Sign up", "Verify email"])

    with tab_in:
        with st.form("signin"):
            email = st.text_input("Email")
            pw = st.text_input("Password", type="password")
            if st.form_submit_button("Sign in", use_container_width=True):
                data, err = auth_call("sign-in/email", {"email": email, "password": pw})
                if err:
                    st.error(err)
                    if "verif" in err.lower():
                        st.info("Open the Verify email tab to get a code.")
                elif data and data.get("user"):
                    u = data["user"]
                    token = create_login_session(u["email"], u.get("name"))
                    cookies.set(COOKIE_NAME, token, max_age=SESSION_DAYS * 24 * 3600)
                    st.session_state.auth_user = u
                    time.sleep(0.6)  # give the browser time to store the cookie
                    st.rerun()
                else:
                    st.error("Sign-in failed. Check your email and password.")

    with tab_up:
        with st.form("signup"):
            name = st.text_input("Name")
            email = st.text_input("Email", key="su_email")
            pw = st.text_input("Password (8+ characters)", type="password", key="su_pw")
            if st.form_submit_button("Create account", use_container_width=True):
                if len(pw) < 8:
                    st.error("Password must be at least 8 characters.")
                else:
                    data, err = auth_call(
                        "sign-up/email", {"name": name, "email": email, "password": pw}
                    )
                    if err:
                        st.error(err)
                    else:
                        st.success(
                            "Account created. Open the Verify email tab to get your "
                            "code, then use the Sign in tab."
                        )
    with tab_ver:
        st.caption("Get a 6-digit code by email, then enter it below.")
        v_email = st.text_input("Email", key="v_email")
        if st.button("Send code", use_container_width=True):
            _, err = auth_call(
                "email-otp/send-verification-otp",
                {"email": v_email, "type": "email-verification"},
            )
            if err:
                st.error(err)
            else:
                st.success("If that account exists, a code was sent. Check spam too.")
        v_code = st.text_input("Verification code", key="v_code")
        if st.button("Verify", type="primary", use_container_width=True):
            _, err = auth_call(
                "email-otp/verify-email", {"email": v_email, "otp": v_code.strip()}
            )
            if err:
                st.error(err)
            else:
                st.success("Email verified. Go to the Sign in tab.")
    st.stop()

auth_user = st.session_state.auth_user
user_email = auth_user["email"]
user_name = auth_user.get("name") or user_email


# ---------- DB helpers ----------
def get_user():
    """Create the user on first login; return (id, timezone)."""
    with db() as c:
        return c.execute(
            """INSERT INTO users (email, name, timezone) VALUES (%s, %s, 'Asia/Dhaka')
               ON CONFLICT (email) DO UPDATE SET name = EXCLUDED.name
               RETURNING id, timezone""",
            (user_email, user_name),
        ).fetchone()


def get_subjects(uid):
    with db() as c:
        return c.execute(
            "SELECT id, name FROM subjects WHERE user_id=%s ORDER BY name", (uid,)
        ).fetchall()


def add_subject(uid, name):
    with db() as c:
        c.execute(
            "INSERT INTO subjects (user_id, name) VALUES (%s, %s) ON CONFLICT DO NOTHING",
            (uid, name.strip()),
        )


def get_active(uid):
    with db() as c:
        return c.execute(
            """SELECT s.start_at, sub.name FROM study_sessions s
               LEFT JOIN subjects sub ON sub.id = s.subject_id
               WHERE s.user_id=%s AND s.end_at IS NULL""",
            (uid,),
        ).fetchone()


def start_session(uid, subject_id):
    with db() as c:
        c.execute(
            "INSERT INTO study_sessions (user_id, subject_id, start_at) VALUES (%s, %s, now())",
            (uid, subject_id),
        )


def stop_session(uid):
    with db() as c:
        c.execute(
            "UPDATE study_sessions SET end_at = now() WHERE user_id=%s AND end_at IS NULL",
            (uid,),
        )


def report(uid, unit, tz):
    with db() as c:
        rows = c.execute(
            """SELECT date_trunc(%s, start_at AT TIME ZONE %s) AS period,
                      SUM(EXTRACT(EPOCH FROM (end_at - start_at))) / 3600.0 AS hours,
                      COUNT(*) AS sessions
               FROM study_sessions
               WHERE user_id=%s AND end_at IS NOT NULL
               GROUP BY 1 ORDER BY 1""",
            (unit, tz, uid),
        ).fetchall()
    df = pd.DataFrame(rows, columns=["period", "hours", "sessions"])
    df["hours"] = df["hours"].astype(float)
    return df


def subject_report(uid, since):
    with db() as c:
        rows = c.execute(
            """SELECT COALESCE(sub.name, 'No subject') AS subject,
                      SUM(EXTRACT(EPOCH FROM (s.end_at - s.start_at))) / 3600.0 AS hours,
                      COUNT(*) AS sessions
               FROM study_sessions s
               LEFT JOIN subjects sub ON sub.id = s.subject_id
               WHERE s.user_id=%s AND s.end_at IS NOT NULL AND s.start_at >= %s
               GROUP BY 1 ORDER BY hours DESC""",
            (uid, since),
        ).fetchall()
    df = pd.DataFrame(rows, columns=["subject", "hours", "sessions"])
    df["hours"] = df["hours"].astype(float)
    return df


def get_sessions(uid, limit=20):
    with db() as c:
        return c.execute(
            """SELECT s.id, s.start_at, s.end_at, sub.name
               FROM study_sessions s
               LEFT JOIN subjects sub ON sub.id = s.subject_id
               WHERE s.user_id=%s AND s.end_at IS NOT NULL
               ORDER BY s.start_at DESC LIMIT %s""",
            (uid, limit),
        ).fetchall()


def add_session(uid, subject_id, start, end):
    with db() as c:
        c.execute(
            """INSERT INTO study_sessions (user_id, subject_id, start_at, end_at)
               VALUES (%s, %s, %s, %s)""",
            (uid, subject_id, start, end),
        )


def save_session(uid, sid, subject_id, start, end):
    with db() as c:
        c.execute(
            """UPDATE study_sessions SET subject_id=%s, start_at=%s, end_at=%s
               WHERE id=%s AND user_id=%s""",
            (subject_id, start, end, sid, uid),
        )


def delete_session(uid, sid):
    with db() as c:
        c.execute("DELETE FROM study_sessions WHERE id=%s AND user_id=%s", (sid, uid))


def set_active_end(uid, end):
    with db() as c:
        c.execute(
            "UPDATE study_sessions SET end_at=%s WHERE user_id=%s AND end_at IS NULL",
            (end, uid),
        )


def discard_active(uid):
    with db() as c:
        c.execute(
            "DELETE FROM study_sessions WHERE user_id=%s AND end_at IS NULL", (uid,)
        )


def to_dt(d, t, tz):
    """Combine a date and time entered in the user's timezone."""
    return datetime.combine(d, t).replace(tzinfo=ZoneInfo(tz))


# ---------- Setup ----------
if "user" not in st.session_state:
    st.session_state.user = get_user()
uid, tz = st.session_state.user

with st.sidebar:
    st.write(f"Signed in as **{user_name}**")
    if st.button("Log out"):
        logout()
    st.caption("Dark mode: ⋮ menu (top right) → Settings → Theme")
    zones = sorted(available_timezones())
    new_tz = st.selectbox("Timezone", zones, index=zones.index(tz) if tz in zones else 0)
    if new_tz != tz:
        with db() as c:
            c.execute("UPDATE users SET timezone=%s WHERE id=%s", (new_tz, uid))
        st.session_state.user = (uid, new_tz)
        st.rerun()

st.title("Study Tracker")
tab_timer, tab_reports, tab_history = st.tabs(
    [":material/timer: Timer", ":material/bar_chart: Reports", ":material/history: History"]
)


# ---------- Live timer ----------
@st.fragment(run_every=1)
def clock(start_at, subject):
    secs = int((datetime.now(timezone.utc) - start_at).total_seconds())
    h, r = divmod(max(secs, 0), 3600)
    m, s = divmod(r, 60)
    st.markdown(
        f'<div class="timer-card"><div class="timer-label">Studying: {html.escape(subject)}</div>'
        f'<div class="timer">{h:02d}:{m:02d}:{s:02d}</div></div>',
        unsafe_allow_html=True,
    )


with tab_timer:
    active = get_active(uid)
    if active:
        start_at, subject_name = active
        clock(start_at, subject_name or "No subject")
        if st.button("Stop", type="primary", use_container_width=True):
            stop_session(uid)
            st.rerun()
        with st.expander("Forgot to stop?"):
            now_local = datetime.now(ZoneInfo(tz))
            d = st.date_input("End date", now_local.date(), key="fix_d")
            t = st.time_input(
                "End time", now_local.time().replace(second=0, microsecond=0), key="fix_t", format="12h"
            )
            if st.button("Save end time", use_container_width=True):
                end = to_dt(d, t, tz)
                if end <= start_at:
                    st.error("End time must be after the start time.")
                else:
                    set_active_end(uid, end)
                    st.rerun()
        with st.popover("Discard this session", use_container_width=True):
            st.write("Delete this running session?")
            if st.button("Yes, discard", key="discard"):
                discard_active(uid)
                st.rerun()
    else:
        st.markdown(
            '<div class="timer-card"><div class="timer-label">Ready when you are</div>'
            '<div class="timer">00:00:00</div></div>',
            unsafe_allow_html=True,
        )
        subjects = get_subjects(uid)
        options = {name: sid for sid, name in subjects}
        choice = st.selectbox("Subject", ["(none)"] + list(options))
        if st.button("Start", type="primary", use_container_width=True):
            start_session(uid, options.get(choice))
            st.rerun()
        with st.expander("Add a subject"):
            with st.form("new_subject", clear_on_submit=True):
                name = st.text_input("Subject name")
                if st.form_submit_button("Add") and name.strip():
                    add_subject(uid, name)
                    st.rerun()


# ---------- Reports ----------
def week_label(d):
    last = d + timedelta(days=6)  # weeks run Monday to Sunday
    if d.month == last.month:
        return f"{d:%d}-{last:%d %b}"
    return f"{d:%d %b}-{last:%d %b}"


def range_start(choice, tz):
    today = datetime.now(ZoneInfo(tz)).replace(hour=0, minute=0, second=0, microsecond=0)
    if choice == "This week":
        return today - timedelta(days=today.weekday())
    if choice == "This month":
        return today.replace(day=1)
    if choice == "This quarter":
        return today.replace(month=3 * ((today.month - 1) // 3) + 1, day=1)
    if choice == "This year":
        return today.replace(month=1, day=1)
    return datetime(1970, 1, 1, tzinfo=timezone.utc)  # All time


with tab_reports:
    view = st.segmented_control(
        "Show", ["Over time", "By subject"], default="Over time", label_visibility="collapsed"
    ) or "Over time"

    if view == "Over time":
        period = st.radio(
            "View by", ["Day", "Week", "Month", "Quarter", "Year"], index=1, horizontal=True
        )
        unit = period.lower()
        df = report(uid, unit, tz)

        if df.empty:
            st.info("No completed sessions yet. Finish a session to see charts.")
        else:
            # include empty periods so gaps show as zero
            freq = {"day": "D", "week": "7D", "month": "MS", "quarter": "QS", "year": "YS"}[unit]
            full = pd.date_range(df["period"].min(), df["period"].max(), freq=freq)
            df = (
                df.set_index("period")
                .reindex(full, fill_value=0)
                .rename_axis("period")
                .reset_index()
            )
            fmt = {
                "day": lambda d: d.strftime("%d %b"),
                "week": week_label,
                "month": lambda d: d.strftime("%b %Y"),
                "quarter": lambda d: f"{d.year} Q{(d.month - 1) // 3 + 1}",
                "year": lambda d: str(d.year),
            }[unit]
            df["label"] = df["period"].apply(fmt)
            df = df.tail(14 if unit == "day" else 12)

            latest = df.iloc[-1]
            with st.container(border=True):
                c1, c2 = st.columns(2)
                c1.metric(f"Hours ({latest['label']})", f"{latest['hours']:.1f} h")
                c2.metric("Sessions", int(latest["sessions"]))

            st.bar_chart(df, x="label", y="hours", sort=False, x_label="", y_label="Hours")
            with st.expander("Table"):
                st.dataframe(
                    df[["label", "hours", "sessions"]].round(2).iloc[::-1],
                    hide_index=True,
                    use_container_width=True,
                )
    else:
        choice = st.radio(
            "Range",
            ["This week", "This month", "This quarter", "This year", "All time"],
            index=1,
            horizontal=True,
        )
        sdf = subject_report(uid, range_start(choice, tz))

        if sdf.empty:
            st.info("No completed sessions in this range.")
        else:
            total = sdf["hours"].sum()
            sdf["share_%"] = (sdf["hours"] / total * 100).round(0).astype(int)
            with st.container(border=True):
                c1, c2 = st.columns(2)
                c1.metric("Total", f"{total:.1f} h")
                c2.metric("Top subject", sdf.iloc[0]["subject"])

            st.bar_chart(sdf, x="subject", y="hours", sort=False, horizontal=True)
            with st.expander("Table"):
                st.dataframe(
                    sdf[["subject", "hours", "sessions", "share_%"]].round(2),
                    hide_index=True,
                    use_container_width=True,
                )


# ---------- History: add, edit, delete ----------
with tab_history:
    subjects = get_subjects(uid)
    names = ["(none)"] + [n for _, n in subjects]
    ids = {n: i for i, n in subjects}
    zone = ZoneInfo(tz)
    now_local = datetime.now(zone)

    with st.expander("Add a past session"):
        with st.form("manual", clear_on_submit=True):
            subj = st.selectbox("Subject", names)
            c1, c2 = st.columns(2)
            sd = c1.date_input("Start date", now_local.date())
            stt = c1.time_input(
                "Start time",
                now_local.time().replace(second=0, microsecond=0),
                format="12h",
            )
            ed = c2.date_input("End date", now_local.date())
            ett = c2.time_input(
                "End time",
                now_local.time().replace(second=0, microsecond=0),
                format="12h",
            )
            if st.form_submit_button("Add", use_container_width=True):
                start, end = to_dt(sd, stt, tz), to_dt(ed, ett, tz)
                if end <= start:
                    st.error("End time must be after the start time.")
                else:
                    add_session(uid, ids.get(subj), start, end)
                    st.rerun()

    if "hist_limit" not in st.session_state:
        st.session_state.hist_limit = 20
    limit = st.session_state.hist_limit
    rows = get_sessions(uid, limit + 1)  # one extra row tells us if more exist
    has_more = len(rows) > limit
    st.caption(f"Showing your {min(len(rows), limit)} most recent sessions")
    for sid, s_at, e_at, subj_name in rows[:limit]:
        s_loc, e_loc = s_at.astimezone(zone), e_at.astimezone(zone)
        mins = int((e_at - s_at).total_seconds() // 60)
        label = (
            f"{s_loc:%d %b, %I:%M %p} to {e_loc:%I:%M %p} | "
            f"{mins // 60}h {mins % 60:02d}m | {subj_name or 'No subject'}"
        )
        with st.expander(label):
            with st.form(f"edit_{sid}"):
                subj = st.selectbox(
                    "Subject",
                    names,
                    index=names.index(subj_name) if subj_name in names else 0,
                    key=f"subj_{sid}",
                )
                c1, c2 = st.columns(2)
                sd = c1.date_input("Start date", s_loc.date(), key=f"sd_{sid}")
                stt = c1.time_input(
                    "Start time", s_loc.time().replace(second=0, microsecond=0), key=f"st_{sid}", format="12h"
                )
                ed = c2.date_input("End date", e_loc.date(), key=f"ed_{sid}")
                ett = c2.time_input(
                    "End time", e_loc.time().replace(second=0, microsecond=0), key=f"et_{sid}", format="12h"
                )
                if st.form_submit_button("Save changes", use_container_width=True):
                    start, end = to_dt(sd, stt, tz), to_dt(ed, ett, tz)
                    if end <= start:
                        st.error("End time must be after the start time.")
                    else:
                        save_session(uid, sid, ids.get(subj), start, end)
                        st.rerun()
            with st.popover("Delete", use_container_width=True):
                st.write("Delete this session permanently?")
                if st.button("Yes, delete", key=f"del_{sid}"):
                    delete_session(uid, sid)
                    st.rerun()

    if has_more:
        if st.button("Load more", use_container_width=True):
            st.session_state.hist_limit += 20
            st.rerun()