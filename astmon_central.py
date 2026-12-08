#!/usr/bin/env python3
"""
astmon_central - single pane of glass for many astmon agents.

Each client site runs astmon.py and (in its Settings page) is pointed at this server.
This server receives their status, keeps a short history in a local SQLite file and
shows every site on one colour-coded wall, problems first.

Needs only Python 3.6+ (standard library).

    ASTMON_CENTRAL_KEY='shared-secret' ASTMON_PASSWORD='team-password' \\
        python3 astmon_central.py --bind 0.0.0.0 --port 8780
"""
import argparse
import base64
import csv
import hmac
import io
import json
import os
import re
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import urlparse, parse_qs
from xml.sax.saxutils import escape

VERSION = '1.0'
CFG = argparse.Namespace()
DB = None
LAST_SAMPLE = {}
RANK = {'offline': 0, 'crit': 1, 'warn': 2, 'ok': 3, 'maint': 4}
SEVRANK = {'crit': 0, 'warn': 1}


# --------------------------------------------------------------------------
# Database
# --------------------------------------------------------------------------

class Database:
    def __init__(self, path):
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        self.lock = threading.RLock()
        self.c = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.c.row_factory = sqlite3.Row
        self.c.execute('PRAGMA journal_mode=WAL')
        self.c.execute('PRAGMA synchronous=NORMAL')
        for stmt in (
            'CREATE TABLE IF NOT EXISTS sites(id TEXT PRIMARY KEY, client TEXT, site TEXT, host TEXT, '
            'first_seen INTEGER, last_seen INTEGER, remote_ip TEXT, interval INTEGER, '
            'maintenance INTEGER DEFAULT 0, payload TEXT)',
            'CREATE TABLE IF NOT EXISTS issues(site_id TEXT, key TEXT, sev TEXT, text TEXT, since INTEGER, '
            'PRIMARY KEY(site_id, key))',
            'CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, site_id TEXT, '
            'sev TEXT, kind TEXT, text TEXT)',
            'CREATE TABLE IF NOT EXISTS samples(site_id TEXT, ts INTEGER, cpu REAL, mem REAL, disk REAL, '
            'calls INTEGER, trunks_down INTEGER, ext_online INTEGER, ext_total INTEGER, errors INTEGER, sev INTEGER)',
            'CREATE INDEX IF NOT EXISTS ix_samples ON samples(site_id, ts)',
            'CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts)',
            'CREATE INDEX IF NOT EXISTS ix_events_site ON events(site_id, ts)',
        ):
            self.c.execute(stmt)

    def q(self, sql, args=()):
        with self.lock:
            return self.c.execute(sql, args).fetchall()

    def x(self, sql, args=()):
        with self.lock:
            self.c.execute(sql, args)


def slug(text):
    return re.sub(r'[^a-z0-9]+', '-', text.lower()).strip('-')[:120] or 'site'


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def dur(sec):
    sec = max(0, int(sec))
    if sec < 90:
        return '%ds' % sec
    if sec < 5400:
        return '%d min' % (sec // 60)
    if sec < 172800:
        return '%dh %02dm' % (sec // 3600, sec % 3600 // 60)
    return '%d days' % (sec // 86400)


# --------------------------------------------------------------------------
# Deciding what counts as a problem
# --------------------------------------------------------------------------

def evaluate(p, prev):
    """Return {key: (severity, text)} for one status report.

    prev is the set of problem keys that were already open; they stay open until the
    value has dropped 5 points below the limit, so a reading hovering around a limit
    does not flood the outage log.
    """
    out = {}
    s = p.get('system') or {}
    a = p.get('asterisk') or {}

    def level(key, v, warn, crit, text):
        v = num(v)
        if v is None:
            return
        sev = 'crit' if v >= crit else ('warn' if v >= warn else None)
        if sev is None and key in prev and v >= warn - 5:
            sev = 'warn'
        if sev:
            out[key] = (sev, text % v)

    level('cpu', s.get('cpu_pct'), 75, 90, 'CPU at %.0f%%')
    level('mem', s.get('mem_pct'), 75, 90, 'Memory at %.0f%%')
    for d in s.get('disks') or []:
        m = str(d.get('mount', '?'))
        level('disk:' + m, d.get('pct'), 80, 90, 'Disk ' + m.replace('%', '%%') + ' at %.0f%% full')

    if a.get('reachable') is False:
        err = str(a.get('error') or '')[:80]
        out['ast_cli'] = ('crit', 'Asterisk is not reachable' + ((': ' + err) if err else ''))
    elif (s.get('asterisk_proc') or {}).get('running') is False:
        out['ast_proc'] = ('crit', 'Asterisk process is not running')
    for t in a.get('trunks') or []:
        name = str(t.get('name', '?'))
        if t.get('state') == 'down':
            out['trunk:' + name] = ('crit', 'Trunk %s is down' % name)
        elif t.get('state') == 'warn':
            out['trunk:' + name] = ('warn', 'Trunk %s is degraded' % name)
    for r in p.get('software') or []:
        if r.get('status') == 'stopped':
            out['svc:' + str(r.get('name'))] = ('crit', '%s is not running' % r.get('name'))
    n = num((p.get('logs') or {}).get('errors_1h'))
    if n:
        out['logs'] = ('crit' if n >= 100 else 'warn', '%d log errors in the last hour' % n)
    f = num((p.get('health') or {}).get('FAIL'))
    if f:
        out['health'] = ('warn', 'Health check: %d failed' % f)
    return out


# --------------------------------------------------------------------------
# Receiving reports
# --------------------------------------------------------------------------

def add_event(ts, sid, sev, kind, text):
    DB.c.execute('INSERT INTO events(ts, site_id, sev, kind, text) VALUES(?,?,?,?,?)', (ts, sid, sev, kind, text[:300]))


def ingest(p, remote_ip):
    if not isinstance(p, dict):
        raise ValueError('the report is not valid')
    client = str(p.get('client') or 'Unassigned').strip()[:80] or 'Unassigned'
    site = str(p.get('site') or p.get('host') or '').strip()[:80]
    if not site:
        raise ValueError('the report has no site name')
    sid = slug(client + ' ' + site)
    t = int(time.time())
    try:
        interval = max(5, min(300, int(p.get('interval') or 15)))
    except (TypeError, ValueError):
        interval = 15
    raw = json.dumps(p, separators=(',', ':'))
    with DB.lock:
        DB.c.execute('BEGIN')
        try:
            row = DB.c.execute('SELECT first_seen FROM sites WHERE id=?', (sid,)).fetchone()
            if row is None:
                DB.c.execute('INSERT INTO sites(id, client, site, host, first_seen, last_seen, remote_ip, interval, payload) '
                             'VALUES(?,?,?,?,?,?,?,?,?)',
                             (sid, client, site, str(p.get('host', ''))[:120], t, t, remote_ip, interval, raw))
                add_event(t, sid, 'info', 'site', 'Site added to the monitor')
            else:
                DB.c.execute('UPDATE sites SET client=?, site=?, host=?, last_seen=?, remote_ip=?, interval=?, payload=? '
                             'WHERE id=?', (client, site, str(p.get('host', ''))[:120], t, remote_ip, interval, raw, sid))
            off = DB.c.execute("SELECT since FROM issues WHERE site_id=? AND key='offline'", (sid,)).fetchone()
            if off:
                DB.c.execute("DELETE FROM issues WHERE site_id=? AND key='offline'", (sid,))
                add_event(t, sid, 'ok', 'online', 'Back online after %s without data' % dur(t - off['since']))
            prev = dict((r['key'], r) for r in DB.c.execute(
                'SELECT key, sev, text, since FROM issues WHERE site_id=?', (sid,)).fetchall())
            cur = evaluate(p, set(prev))
            for key, (sev, text) in cur.items():
                if key not in prev:
                    DB.c.execute('INSERT INTO issues(site_id, key, sev, text, since) VALUES(?,?,?,?,?)', (sid, key, sev, text, t))
                    add_event(t, sid, sev, 'problem', text)
                else:
                    if prev[key]['sev'] != sev:
                        add_event(t, sid, sev, 'problem', text)
                    DB.c.execute('UPDATE issues SET sev=?, text=? WHERE site_id=? AND key=?', (sev, text, sid, key))
            for key, r in prev.items():
                if key not in cur:
                    DB.c.execute('DELETE FROM issues WHERE site_id=? AND key=?', (sid, key))
                    add_event(t, sid, 'ok', 'resolved', 'Resolved: ' + r['text'])
            if t - LAST_SAMPLE.get(sid, 0) >= 55:
                LAST_SAMPLE[sid] = t
                s = p.get('system') or {}
                a = p.get('asterisk') or {}
                es = a.get('ext_summary') or {}
                disks = [num(d.get('pct')) or 0 for d in (s.get('disks') or [])]
                sevn = 2 if any(v[0] == 'crit' for v in cur.values()) else (1 if cur else 0)
                DB.c.execute('INSERT INTO samples VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                             (sid, t, num(s.get('cpu_pct')), num(s.get('mem_pct')), max(disks) if disks else None,
                              int((a.get('calls') or {}).get('active') or 0),
                              sum(1 for x in (a.get('trunks') or []) if x.get('state') == 'down'),
                              int((es.get('ok') or 0) + (es.get('busy') or 0)), int(es.get('total') or 0),
                              int(num((p.get('logs') or {}).get('errors_1h')) or 0), sevn))
            DB.c.execute('COMMIT')
        except Exception:
            DB.c.execute('ROLLBACK')
            raise
    return sid


def watchdog():
    """Marks a site offline when its reports stop arriving."""
    while True:
        time.sleep(10)
        try:
            t = int(time.time())
            with DB.lock:
                for r in DB.c.execute('SELECT id, last_seen, interval FROM sites').fetchall():
                    limit = max(CFG.stale, 4 * (r['interval'] or 15))
                    if t - r['last_seen'] > limit:
                        has = DB.c.execute("SELECT 1 FROM issues WHERE site_id=? AND key='offline'", (r['id'],)).fetchone()
                        if not has:
                            DB.c.execute("INSERT INTO issues(site_id, key, sev, text, since) VALUES(?,?,?,?,?)",
                                         (r['id'], 'offline', 'crit', 'No data received', r['last_seen']))
                            add_event(t, r['id'], 'crit', 'offline', 'No data received from the site')
        except Exception as e:
            sys.stderr.write('watchdog: %s\n' % e)


def purge_loop():
    while True:
        try:
            cutoff = int(time.time()) - CFG.retention_days * 86400
            DB.x('DELETE FROM samples WHERE ts < ?', (cutoff,))
            DB.x('DELETE FROM events WHERE ts < ?', (cutoff,))
        except Exception as e:
            sys.stderr.write('purge: %s\n' % e)
        time.sleep(3600)


# --------------------------------------------------------------------------
# Views
# --------------------------------------------------------------------------

def load_sites():
    t = int(time.time())
    by_site = {}
    for i in DB.q('SELECT site_id, key, sev, text, since FROM issues'):
        by_site.setdefault(i['site_id'], []).append(dict(key=i['key'], sev=i['sev'], text=i['text'], since=i['since']))
    sites = []
    for r in DB.q('SELECT * FROM sites'):
        try:
            p = json.loads(r['payload'] or '{}')
        except ValueError:
            p = {}
        issues = by_site.get(r['id'], [])
        offline = any(i['key'] == 'offline' for i in issues)
        for i in issues:
            if i['key'] == 'offline':
                i['text'] = 'No data for %s' % dur(t - r['last_seen'])
        issues.sort(key=lambda i: (0 if i['key'] == 'offline' else 1 + SEVRANK.get(i['sev'], 2), i['since']))
        if r['maintenance']:
            state = 'maint'
        elif offline:
            state = 'offline'
        elif any(i['sev'] == 'crit' for i in issues):
            state = 'crit'
        elif issues:
            state = 'warn'
        else:
            state = 'ok'
        a, s = p.get('asterisk') or {}, p.get('system') or {}
        trunks = a.get('trunks') or []
        es = a.get('ext_summary') or {}
        disks = [num(d.get('pct')) or 0 for d in (s.get('disks') or [])]
        sites.append({
            'id': r['id'], 'client': r['client'], 'site': r['site'], 'host': r['host'], 'ip': r['remote_ip'],
            'state': state, 'maintenance': bool(r['maintenance']), 'last_seen': r['last_seen'], 'age': t - r['last_seen'],
            'issues': issues, 'cpu': num(s.get('cpu_pct')), 'mem': num(s.get('mem_pct')),
            'disk': max(disks) if disks else None,
            'calls': int((a.get('calls') or {}).get('active') or 0),
            'trunks_total': len(trunks), 'trunks_up': sum(1 for x in trunks if x.get('state') == 'ok'),
            'ext_total': int(es.get('total') or 0), 'ext_online': int((es.get('ok') or 0) + (es.get('busy') or 0)),
            'version': str(a.get('version') or '')[:60], 'agent': p.get('agent', ''),
        })
    sites.sort(key=lambda x: (RANK[x['state']], x['client'].lower(), x['site'].lower()))
    counts = dict((k, 0) for k in RANK)
    problems = []
    for s_ in sites:
        counts[s_['state']] += 1
        if s_['state'] != 'maint':
            for i in s_['issues']:
                problems.append({'id': s_['id'], 'client': s_['client'], 'site': s_['site'], 'sev': 'crit' if i['key'] == 'offline' else i['sev'],
                                 'text': i['text'], 'since': i['since'], 'offline': i['key'] == 'offline'})
    problems.sort(key=lambda x: (0 if x['offline'] else 1 + SEVRANK.get(x['sev'], 2), x['since']))
    return {'now': t, 'sites': sites, 'counts': counts, 'problems': problems[:60]}


def site_detail(sid, hours):
    rows = DB.q('SELECT * FROM sites WHERE id=?', (sid,))
    if not rows:
        return None
    r = rows[0]
    try:
        p = json.loads(r['payload'] or '{}')
    except ValueError:
        p = {}
    card = [s for s in load_sites()['sites'] if s['id'] == sid][0]
    t = int(time.time())
    hours = max(1, min(CFG.retention_days * 24, hours))
    pts = DB.q('SELECT ts, cpu, mem, disk, calls, trunks_down, ext_online, errors, sev FROM samples '
               'WHERE site_id=? AND ts>=? ORDER BY ts', (sid, t - hours * 3600))
    step = max(1, len(pts) // 240)
    hist = [dict(x) for x in pts[::step]]
    ev = [dict(x) for x in DB.q('SELECT ts, sev, kind, text FROM events WHERE site_id=? ORDER BY ts DESC LIMIT 100', (sid,))]
    return {'site': card, 'payload': p, 'history': hist, 'events': ev, 'hours': hours, 'now': t}


def events_query(days, limit, sid=None):
    cutoff = int(time.time()) - max(1, min(CFG.retention_days, days)) * 86400
    sql = ('SELECT e.ts, e.site_id, e.sev, e.kind, e.text, s.client, s.site FROM events e '
           'LEFT JOIN sites s ON s.id = e.site_id WHERE e.ts >= ?')
    args = [cutoff]
    if sid:
        sql += ' AND e.site_id = ?'
        args.append(sid)
    sql += ' ORDER BY e.ts DESC LIMIT ?'
    args.append(limit)
    return [dict(r) for r in DB.q(sql, tuple(args))]


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------

LOGO_B64 = (
"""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""").replace("\n", "")
LOGO_MIME = {'.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif',
             '.svg': 'image/svg+xml', '.webp': 'image/webp'}


def load_logo(path):
    if path.lower() == 'none':
        return ''
    if not path:
        return '<img class="logo" alt="Logicalis" src="data:image/png;base64,%s">' % LOGO_B64
    ext = os.path.splitext(path)[1].lower()
    if ext not in LOGO_MIME:
        sys.exit('--logo must be a .png, .jpg, .gif, .svg or .webp file')
    with open(path, 'rb') as f:
        data = f.read()
    if len(data) > 1024 * 1024:
        sys.exit('--logo file is larger than 1 MB')
    return '<img class="logo" alt="" src="data:%s;base64,%s">' % (LOGO_MIME[ext], base64.b64encode(data).decode())


def render_page():
    return PAGE.replace('__TITLE__', escape(CFG.title)).replace('__LOGO__', CFG.logo_html)


class Handler(BaseHTTPRequestHandler):
    server_version = 'astmon-central/' + VERSION

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype='application/json', extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
        if isinstance(body, str):
            body = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _basic_ok(self):
        if not CFG.password:
            return True
        h = self.headers.get('Authorization', '')
        if h.startswith('Basic '):
            try:
                u, _, p = base64.b64decode(h[6:]).decode('utf-8').partition(':')
                if hmac.compare_digest(u.encode(), CFG.user.encode()) and \
                        hmac.compare_digest(p.encode(), CFG.password.encode()):
                    return True
            except Exception:
                pass
        self.send_response(401)
        self.send_header('WWW-Authenticate', 'Basic realm="astmon central"')
        self.send_header('Content-Length', '0')
        self.end_headers()
        return False

    def _key_ok(self):
        if not CFG.key:
            return True
        return hmac.compare_digest(self.headers.get('X-Astmon-Key', '').encode(), CFG.key.encode())

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        try:
            if u.path == '/api/ping':
                if not self._key_ok():
                    return self._send(403, {'ok': False, 'error': 'bad key'})
                return self._send(200, {'ok': True, 'server': 'astmon-central', 'version': VERSION})
            if not self._basic_ok():
                return
            if u.path == '/':
                self._send(200, render_page(), 'text/html; charset=utf-8')
            elif u.path == '/api/sites':
                self._send(200, load_sites())
            elif u.path == '/api/site':
                hours = int(q.get('hours', ['24'])[0])
                d = site_detail(q.get('id', [''])[0], hours)
                self._send(200 if d else 404, d or {'error': 'unknown site'})
            elif u.path == '/api/events':
                days = int(q.get('days', ['7'])[0])
                limit = max(10, min(2000, int(q.get('limit', ['500'])[0])))
                self._send(200, {'events': events_query(days, limit, q.get('id', [None])[0])})
            elif u.path == '/api/events.csv':
                days = int(q.get('days', ['30'])[0])
                buf = io.StringIO()
                w = csv.writer(buf)
                w.writerow(['Time', 'Client', 'Site', 'Severity', 'Type', 'Details'])
                for e in events_query(days, 20000):
                    w.writerow([time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(e['ts'])), e['client'] or '', e['site'] or '',
                                e['sev'], e['kind'], e['text']])
                self._send(200, '\ufeff' + buf.getvalue(), 'text/csv; charset=utf-8',
                           {'Content-Disposition': 'attachment; filename="outage-log-%s.csv"' % time.strftime('%Y%m%d')})
            else:
                self._send(404, {'error': 'not found'})
        except Exception as e:
            self._send(500, {'error': str(e)})

    def do_POST(self):
        u = urlparse(self.path)
        try:
            n = int(self.headers.get('Content-Length') or 0)
            if n > 524288:
                return self._send(413, {'ok': False, 'error': 'report too large'})
            if u.path == '/api/ingest':
                if not self._key_ok():
                    return self._send(403, {'ok': False, 'error': 'bad key'})
                body = json.loads(self.rfile.read(n).decode('utf-8'))
                sid = ingest(body, self.client_address[0])
                return self._send(200, {'ok': True, 'id': sid})
            if not self._basic_ok():
                return
            if self.headers.get('X-Requested-With') != 'astmon':
                return self._send(403, {'ok': False, 'error': 'forbidden'})
            body = json.loads(self.rfile.read(n).decode('utf-8') or '{}')
            sid = str(body.get('id', ''))
            if u.path == '/api/site/maintenance':
                DB.x('UPDATE sites SET maintenance=? WHERE id=?', (1 if body.get('on') else 0, sid))
                with DB.lock:
                    add_event(int(time.time()), sid, 'info', 'maintenance',
                              'Maintenance mode turned %s' % ('on' if body.get('on') else 'off'))
                self._send(200, {'ok': True})
            elif u.path == '/api/site/delete':
                with DB.lock:
                    for tbl in ('issues', 'samples', 'events'):
                        DB.c.execute('DELETE FROM %s WHERE site_id=?' % tbl, (sid,))
                    DB.c.execute('DELETE FROM sites WHERE id=?', (sid,))
                self._send(200, {'ok': True})
            else:
                self._send(404, {'ok': False, 'error': 'not found'})
        except ValueError as e:
            self._send(400, {'ok': False, 'error': str(e)})
        except Exception as e:
            self._send(500, {'ok': False, 'error': str(e)})


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    global DB
    env = os.environ.get
    ap = argparse.ArgumentParser(description='astmon central: single pane of glass for many astmon agents')
    ap.add_argument('--bind', default=env('ASTMON_BIND', '127.0.0.1'))
    ap.add_argument('--port', type=int, default=int(env('ASTMON_PORT', '8780')))
    ap.add_argument('--db', default=env('ASTMON_DB', '/var/lib/astmon-central/central.db'))
    ap.add_argument('--key', default=env('ASTMON_CENTRAL_KEY', ''),
                    help='shared key the sites must send (env ASTMON_CENTRAL_KEY)')
    ap.add_argument('--user', default=env('ASTMON_USER', 'admin'))
    ap.add_argument('--password', default=env('ASTMON_PASSWORD', ''), help='team login password (env ASTMON_PASSWORD)')
    ap.add_argument('--retention-days', type=int, default=int(env('ASTMON_RETENTION_DAYS', '30')),
                    help='how long to keep history, 1 to 365 days (default 30)')
    ap.add_argument('--stale', type=int, default=int(env('ASTMON_STALE', '75')),
                    help='seconds without a report before a site is shown as offline')
    ap.add_argument('--title', default=env('ASTMON_TITLE', 'AstMon: all sites'))
    ap.add_argument('--logo', default=env('ASTMON_LOGO', ''), help='your own logo image, or "none"')
    a = ap.parse_args()
    CFG.__dict__.update(vars(a))
    CFG.retention_days = max(1, min(365, a.retention_days))
    CFG.logo_html = load_logo(a.logo)
    if a.bind not in ('127.0.0.1', 'localhost', '::1') and not (a.password and a.key):
        sys.exit('Refusing to listen on %s without both a team password and a shared key. '
                 'Set ASTMON_PASSWORD and ASTMON_CENTRAL_KEY.' % a.bind)
    DB = Database(a.db)
    threading.Thread(target=watchdog, daemon=True).start()
    threading.Thread(target=purge_loop, daemon=True).start()
    srv = Server((a.bind, a.port), Handler)
    print('astmon central listening on http://%s:%d  (database: %s, history: %d days)'
          % (a.bind, a.port, a.db, CFG.retention_days))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


# --------------------------------------------------------------------------
# GUI
# --------------------------------------------------------------------------

PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
/* ===== LOGICALIS BRAND COLOURS - edit here to re-theme ===== */
:root{
  --brand-blue:#143CCD; --brand-blue-bright:#194BFF; --brand-red:#FF1414; --brand-navy:#02124C; --brand-on-blue:#ffffff;
  --serif:"Roboto Slab",Rockwell,Georgia,"Times New Roman",serif;
  --sans:Montserrat,"Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  color-scheme:light;
}
:root{
  --bg:#ffffff; --tint:#f3f5fb; --panel:#ffffff; --ink:#0e0e10; --muted:#586078; --line:#d9deef;
  --accent:#194BFF; --accent-hover:#143CCD; --on-accent:#ffffff;
  --ok:#23805a; --warn:#b86e0a; --down:#c23b3b; --unk:#7b8791;
  --okbg:#dcefe6; --warnbg:#f6e6cc; --downbg:#f6dcdc; --unkbg:#e6e9f2;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 var(--sans)}
header{display:flex;flex-wrap:wrap;gap:10px 22px;align-items:center;padding:12px 22px;background:var(--brand-blue);color:var(--brand-on-blue)}
header .brand{display:flex;align-items:center;gap:12px;padding-right:22px;border-right:1px solid rgba(255,255,255,.25)}
header .logo{height:40px;width:auto;display:block}
header .apptitle{font-family:var(--serif);font-size:16px;font-weight:600}
header .live{margin-left:auto;display:flex;align-items:center;gap:8px;color:rgba(255,255,255,.85)}
.dot{width:9px;height:9px;border-radius:50%;background:var(--unk)} .dot.on{background:#5fe0a5} .dot.off{background:#ff8a8a}
.hbtn{font:inherit;font-weight:600;cursor:pointer;background:transparent;border:1.5px solid rgba(255,255,255,.85);color:#fff;border-radius:999px;padding:5px 16px}
.hbtn:hover{background:#fff;color:var(--brand-blue)}
.counts{display:flex;flex-wrap:wrap;gap:8px}
.cnt{padding:3px 12px;border-radius:999px;background:rgba(255,255,255,.16);font-size:13px}
.cnt b{font-size:15px}
.cnt.offline{background:var(--brand-navy)} .cnt.crit{background:#c23b3b} .cnt.warn{background:#d98a14} .cnt.ok{background:#23805a} .cnt.maint{background:#6b7a99}
main{max-width:1700px;margin:0 auto;padding:18px 22px 40px;display:grid;gap:16px}
.tabs{display:flex;gap:6px;border-bottom:2px solid var(--line)}
.tab{font:inherit;font-weight:600;cursor:pointer;background:none;border:0;border-bottom:3px solid transparent;margin-bottom:-2px;padding:8px 16px;color:var(--muted)}
.tab.on{color:var(--accent);border-bottom-color:var(--brand-red)}
.ctrl{display:flex;flex-wrap:wrap;gap:10px;align-items:center}
input,select,button.b{font:inherit;color:var(--ink);background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:6px 10px}
button.b{cursor:pointer;background:var(--accent);border:1.5px solid var(--accent);color:var(--on-accent);font-weight:600;border-radius:999px;padding:5px 16px}
button.b:hover{background:var(--accent-hover);border-color:var(--accent-hover)}
button.b.ghost{background:transparent;color:var(--accent)} button.b.ghost:hover{background:var(--accent);color:var(--on-accent)}
button.b.danger{background:transparent;color:var(--down);border-color:var(--down)} button.b.danger:hover{background:var(--down);color:#fff}
label.chk{display:flex;gap:6px;align-items:center;color:var(--muted)}
section,.panel{background:var(--panel);border:1px solid var(--line);border-radius:6px;box-shadow:0 1px 4px rgba(20,60,205,.07)}
.panel>h2{margin:0;padding:10px 16px;font-family:var(--serif);font-size:16px;font-weight:600;border-bottom:1px solid var(--line);display:flex;gap:10px;align-items:center}
.panel>h2::before{content:"";width:5px;height:18px;border-radius:2px;background:var(--brand-red)}
.panel>h2 small{font-family:var(--sans);font-size:12.5px;font-weight:400;color:var(--muted)}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:7px 16px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-weight:600;color:var(--muted);font-size:12.5px;white-space:nowrap;background:var(--tint)}
tr:last-child td{border-bottom:0}
.scroll{overflow-x:auto}
.fine{color:var(--muted);font-size:12.5px}
.empty{color:var(--muted);padding:12px 16px}
.pill{display:inline-block;padding:1px 10px;border-radius:10px;font-size:12.5px;font-weight:600;white-space:nowrap}
.pill.ok{background:var(--okbg);color:var(--ok)} .pill.warn{background:var(--warnbg);color:var(--warn)}
.pill.down{background:var(--downbg);color:var(--down)} .pill.unknown{background:var(--unkbg);color:var(--unk)}
.pill.navy{background:var(--brand-navy);color:#fff}
.allgood{padding:10px 16px;border-radius:6px;background:var(--okbg);color:var(--ok);font-weight:600}
.grp{margin:14px 0 8px;font-family:var(--serif);font-size:16px;font-weight:600}
.grp small{font-family:var(--sans);font-weight:400;color:var(--muted);margin-left:8px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(310px,1fr));gap:14px}
.card{background:var(--panel);border:1px solid var(--line);border-top:6px solid var(--unk);border-radius:8px;padding:12px 14px;cursor:pointer;box-shadow:0 1px 4px rgba(20,60,205,.07);display:flex;flex-direction:column;gap:8px}
.card:hover{box-shadow:0 3px 12px rgba(20,60,205,.18)}
.card.ok{border-top-color:var(--ok)} .card.warn{border-top-color:#e39a1b} .card.crit{border-top-color:var(--down)}
.card.offline{border-top-color:var(--brand-navy);background:repeating-linear-gradient(135deg,#fff,#fff 9px,#eef1fa 9px,#eef1fa 18px)}
.card.maint{border-top-color:var(--unk);opacity:.75}
.ch{display:flex;justify-content:space-between;gap:8px;align-items:flex-start}
.nm{font-weight:700;font-size:15px;line-height:1.25}
.cl{color:var(--muted);font-size:12.5px}
.mm{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}
.mm div{font-size:12px;color:var(--muted)} .mm b{display:block;font-size:16px;color:var(--ink)}
.bar{height:5px;border-radius:3px;background:var(--unkbg);margin-top:3px;overflow:hidden}
.bar i{display:block;height:100%;background:var(--ok)} .bar i.w{background:#e39a1b} .bar i.c{background:var(--down)}
.st{font-size:13px;color:var(--ink)} .st span{color:var(--muted)}
.is{font-size:12.5px;padding:2px 8px;border-radius:4px;background:var(--warnbg);color:var(--warn)}
.is.crit{background:var(--downbg);color:var(--down)}
.off{font-weight:600;color:var(--brand-navy)}
.cf{margin-top:auto;font-size:12px;color:var(--muted);display:flex;justify-content:space-between;gap:8px}
.overlay{position:fixed;inset:0;background:rgba(2,18,76,.55);display:flex;align-items:flex-start;justify-content:center;padding:30px 16px;overflow:auto;z-index:10}
.overlay[hidden]{display:none}
.dlg{background:var(--panel);border-radius:10px;width:min(1050px,100%);padding:0 0 18px;box-shadow:0 10px 40px rgba(0,0,0,.35)}
.dh{display:flex;gap:12px;align-items:center;padding:14px 20px;background:var(--brand-blue);color:#fff;border-radius:10px 10px 0 0;flex-wrap:wrap}
.dh h2{margin:0;font-family:var(--serif);font-size:19px}
.dh .x{margin-left:auto;background:none;border:0;color:#fff;font-size:26px;line-height:1;cursor:pointer}
.dsec{padding:14px 20px 0}
.dsec h3{margin:0 0 8px;font-family:var(--serif);font-size:15px;font-weight:600;display:flex;gap:8px;align-items:center}
.dsec h3 .fine,.dsec h3 .pill{font-family:var(--sans);font-weight:400}
.dsec h3::before{content:"";width:4px;height:15px;border-radius:2px;background:var(--brand-red)}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:0 24px}
.kv{display:grid;grid-template-columns:150px 1fr;gap:3px 12px;font-size:13px} .kv span{color:var(--muted)}
.ch2{margin-bottom:10px} .ch2 svg{width:100%;height:70px;background:var(--tint);border-radius:4px;display:block;margin-top:3px}
.acts{display:flex;gap:10px;flex-wrap:wrap;padding:14px 20px 0}
.chips{display:flex;flex-wrap:wrap;gap:5px} .chip{padding:2px 8px;border-radius:4px;background:var(--downbg);color:var(--down);font-size:12px}
.rng button{margin-right:6px}
body.wall .ctrl, body.wall .tabs, body.wall #tab-log, body.wall #probpanel{display:none}
body.wall main{padding-top:12px}
body.wall .grid{grid-template-columns:repeat(auto-fill,minmax(360px,1fr))}
body.wall .nm{font-size:18px} body.wall .mm b{font-size:19px} body.wall .is{font-size:14px}
#exitwall{display:none}
body.wall #exitwall{display:inline-block}
body.wall #wallbtn{display:none}
</style>
</head>
<body>
<header>
  <div class="brand">__LOGO__<span class="apptitle">__TITLE__</span></div>
  <div class="counts" id="counts"></div>
  <span class="live"><span class="dot" id="dot"></span><span id="clock"></span></span>
  <button class="hbtn" id="wallbtn">Wall mode</button>
  <button class="hbtn" id="exitwall">Exit wall mode</button>
</header>
<main>
  <div class="tabs">
    <button class="tab on" data-tab="sites">Sites</button>
    <button class="tab" data-tab="log">Outage log</button>
  </div>

  <div id="tab-sites">
    <div class="panel" id="probpanel" style="margin-bottom:16px">
      <h2>Active problems <small id="probcount"></small></h2>
      <div id="problems"></div>
    </div>
    <div class="ctrl" style="margin-bottom:14px">
      <input id="q" placeholder="Search clients or sites" aria-label="Search clients or sites" style="min-width:260px">
      <label class="chk"><input type="checkbox" id="onlyprob"> Problems only</label>
      <label class="chk"><input type="checkbox" id="group"> Group by client</label>
      <span class="fine" id="shown"></span>
    </div>
    <div id="sites"></div>
  </div>

  <div id="tab-log" hidden>
    <div class="ctrl" style="margin-bottom:14px">
      <select id="logdays" aria-label="Period"><option value="1">Last 24 hours</option><option value="7" selected>Last 7 days</option><option value="30">Last 30 days</option></select>
      <input id="logq" placeholder="Search the log" aria-label="Search the log" style="min-width:260px">
      <a class="b" id="csv" href="/api/events.csv?days=30"><button class="b ghost" type="button">Download CSV (opens in Excel)</button></a>
    </div>
    <div class="panel"><div class="scroll"><table><thead><tr><th>Time</th><th>Client</th><th>Site</th><th>Type</th><th>Details</th></tr></thead><tbody id="logrows"></tbody></table></div></div>
  </div>
</main>
<div class="overlay" id="modal" hidden><div class="dlg" id="dlg"></div></div>

<script>
const $ = s => document.querySelector(s);
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const LBL = {offline:'Offline', crit:'Critical', warn:'Warning', ok:'Healthy', maint:'Maintenance'};
const PILL = {offline:'navy', crit:'down', warn:'warn', ok:'ok', maint:'unknown'};
let data = null, openId = null, hist = 24, tab = 'sites';

function ago(s){ s = Math.max(0, s|0); if(s<90) return s+'s ago'; if(s<5400) return Math.round(s/60)+' min ago';
  if(s<172800) return Math.round(s/3600)+' h ago'; return Math.round(s/86400)+' days ago'; }
function dur(s){ s = Math.max(0, s|0); if(s<90) return s+'s'; if(s<5400) return Math.round(s/60)+' min';
  if(s<172800) return (s/3600).toFixed(1)+' h'; return Math.round(s/86400)+' days'; }
function fmtT(ts){ return new Date(ts*1000).toLocaleString([], {month:'short', day:'numeric', hour:'2-digit', minute:'2-digit', second:'2-digit'}); }
function cls(v, w, c){ return v>=c?'c':v>=w?'w':''; }
function bar(v, w, c){ return v==null? '' : `<div class="bar"><i class="${cls(v,w,c)}" style="width:${Math.min(100,v)}%"></i></div>`; }
function pct(v){ return v==null? '—' : Math.round(v)+'%'; }
async function getJSON(u){ const r = await fetch(u, {cache:'no-store'}); if(!r.ok) throw new Error('HTTP '+r.status); return r.json(); }
async function postJSON(u, b){ const r = await fetch(u, {method:'POST', headers:{'Content-Type':'application/json','X-Requested-With':'astmon'}, body:JSON.stringify(b)}); return r.json(); }

function card(s){
  const body = s.state==='offline'
    ? `<div class="off">No data for ${dur(s.age)}</div><div class="fine">Last seen ${fmtT(s.last_seen)}</div>`
    : `<div class="mm">
         <div>CPU<b>${pct(s.cpu)}</b>${bar(s.cpu,75,90)}</div>
         <div>Memory<b>${pct(s.mem)}</b>${bar(s.mem,75,90)}</div>
         <div>Disk<b>${pct(s.disk)}</b>${bar(s.disk,80,90)}</div>
       </div>
       <div class="st"><span>Calls</span> ${s.calls} &nbsp;·&nbsp; <span>Trunks</span> ${s.trunks_up}/${s.trunks_total} &nbsp;·&nbsp; <span>Extensions</span> ${s.ext_online}/${s.ext_total}</div>`;
  const iss = s.issues.filter(i => i.key !== 'offline');
  const shown = iss.slice(0, 3).map(i => `<div class="is ${i.sev}">${esc(i.text)}</div>`).join('') + (iss.length>3? `<div class="fine">+${iss.length-3} more</div>`:'');
  return `<div class="card ${s.state}" data-id="${esc(s.id)}" tabindex="0">
    <div class="ch"><div><div class="nm">${esc(s.site)}</div><div class="cl">${esc(s.client)}</div></div><span class="pill ${PILL[s.state]}">${LBL[s.state]}</span></div>
    ${body}${shown}
    <div class="cf"><span>${s.state==='offline'? '' : 'Updated '+ago(s.age)}</span><span>${esc(s.version.replace(/^Asterisk\s+/,'Asterisk ').split(' built')[0])}</span></div></div>`;
}

function render(){
  if(!data) return;
  const c = data.counts;
  $('#counts').innerHTML = `<span class="cnt"><b>${data.sites.length}</b> sites</span>` +
    ['offline','crit','warn','ok','maint'].filter(k => c[k]).map(k => `<span class="cnt ${k}"><b>${c[k]}</b> ${LBL[k]}</span>`).join('');
  // problems
  const pr = data.problems;
  $('#probcount').textContent = pr.length ? pr.length+' open' : '';
  $('#problems').innerHTML = pr.length
    ? `<div class="scroll"><table><thead><tr><th>Severity</th><th>Client</th><th>Site</th><th>Problem</th><th>Open for</th></tr></thead><tbody>` +
      pr.slice(0, 12).map(p => `<tr data-id="${esc(p.id)}" style="cursor:pointer"><td><span class="pill ${p.offline?'navy':(p.sev==='crit'?'down':'warn')}">${p.offline?'Offline':(p.sev==='crit'?'Critical':'Warning')}</span></td>
        <td>${esc(p.client)}</td><td>${esc(p.site)}</td><td>${esc(p.text)}</td><td>${dur(data.now-p.since)}</td></tr>`).join('') +
      `</tbody></table></div>` + (pr.length>12? `<div class="empty">+${pr.length-12} more. Use the site cards below.</div>`:'')
    : '<div class="allgood">All sites are healthy. No active problems.</div>';
  // cards
  const q = $('#q').value.trim().toLowerCase(), only = $('#onlyprob').checked, grp = $('#group').checked;
  let list = data.sites.filter(s => (!only || ['offline','crit','warn'].includes(s.state)) &&
    (!q || (s.client+' '+s.site+' '+s.host+' '+s.issues.map(i=>i.text).join(' ')).toLowerCase().includes(q)));
  $('#shown').textContent = list.length===data.sites.length ? '' : 'Showing '+list.length+' of '+data.sites.length;
  if(!data.sites.length){
    $('#sites').innerHTML = '<div class="panel"><div class="empty">No sites yet. On each PBX open the astmon dashboard, choose Settings, enter this server\'s address and the shared key, and turn reporting on.</div></div>';
  } else if(grp){
    const g = {}; list.forEach(s => (g[s.client] = g[s.client] || []).push(s));
    const names = Object.keys(g).sort((a,b) => Math.min(...g[a].map(x=>rank(x.state))) - Math.min(...g[b].map(x=>rank(x.state))) || a.localeCompare(b));
    $('#sites').innerHTML = names.map(n => {
      const bad = g[n].filter(x => ['offline','crit','warn'].includes(x.state)).length;
      return `<div class="grp">${esc(n)}<small>${g[n].length} site${g[n].length>1?'s':''}${bad? ' · '+bad+' with problems':''}</small></div><div class="grid">${g[n].map(card).join('')}</div>`;
    }).join('');
  } else {
    $('#sites').innerHTML = `<div class="grid">${list.map(card).join('')}</div>`;
  }
}
function rank(s){ return {offline:0, crit:1, warn:2, ok:3, maint:4}[s]; }

async function poll(){
  try{ data = await getJSON('/api/sites'); $('#dot').className = 'dot on'; render(); }
  catch(e){ $('#dot').className = 'dot off'; }
  if(openId) refreshModal();
}

// ---- site detail ----
function chart(title, pts, key, max, unit, color){
  if(pts.length < 2) return `<div class="ch2"><b>${title}</b> <span class="fine">not enough data yet</span></div>`;
  const w = 600, h = 70, t0 = pts[0].ts, t1 = pts[pts.length-1].ts;
  const vals = pts.map(p => p[key] || 0), m = max || Math.max(1, ...vals);
  const path = pts.map(p => ((p.ts-t0)/((t1-t0)||1)*w).toFixed(1)+','+(h-3-((p[key]||0)/m)*(h-6)).toFixed(1)).join(' ');
  return `<div class="ch2"><b>${title}</b> <span class="fine">peak ${Math.round(Math.max(...vals))}${unit}</span>
    <svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true"><polyline points="${path}" fill="none" stroke="${color}" stroke-width="1.6"/></svg></div>`;
}
function openSite(id){ openId = id; $('#modal').hidden = false; $('#dlg').innerHTML = '<div class="dsec fine" style="padding-top:20px">Loading…</div>'; refreshModal(); }
function closeModal(){ openId = null; $('#modal').hidden = true; }
async function refreshModal(){
  if(!openId) return;
  try{ render2(await getJSON('/api/site?id='+encodeURIComponent(openId)+'&hours='+hist)); }
  catch(e){ $('#dlg').innerHTML = '<div class="dsec" style="padding-top:20px">Could not load this site: '+esc(e.message)+'</div>'; }
}
function render2(d){
  const s = d.site, p = d.payload, a = p.asterisk || {}, sy = p.system || {}, lg = p.logs || {}, h = p.health;
  const trunks = a.trunks || [];
  const T = {ok:['ok','Online'], down:['down','Down'], warn:['warn','Degraded'], unknown:['unknown','Unmonitored']};
  let html = `<div class="dh"><h2>${esc(s.site)}</h2><span>${esc(s.client)}</span><span class="pill ${PILL[s.state]}">${LBL[s.state]}</span>
    <span class="fine" style="color:#dfe6ff">${esc(s.host)} · ${esc(s.ip)} · agent ${esc(s.agent)}</span><button class="x" id="mclose" aria-label="Close">×</button></div>`;
  html += `<div class="dsec"><h3>Problems</h3>` + (s.issues.length
    ? s.issues.map(i => `<div class="is ${i.sev}" style="margin-bottom:4px">${esc(i.text)} <span class="fine">· open for ${dur(d.now-i.since)}</span></div>`).join('')
    : '<div class="allgood">No active problems.</div>') + `</div>`;
  html += `<div class="dsec"><h3>History</h3><div class="rng" style="margin-bottom:8px">` +
    [[6,'6 h'],[24,'24 h'],[168,'7 days'],[720,'30 days']].map(x => `<button class="b ${hist===x[0]?'':'ghost'}" data-h="${x[0]}">${x[1]}</button>`).join('') + `</div>
    <div class="two"><div>${chart('CPU', d.history, 'cpu', 100, '%', '#194BFF')}${chart('Memory', d.history, 'mem', 100, '%', '#143CCD')}</div>
    <div>${chart('Active calls', d.history, 'calls', 0, '', '#23805a')}${chart('Log errors per hour', d.history, 'errors', 0, '', '#c23b3b')}</div></div></div>`;
  html += `<div class="dsec two"><div><h3>Trunks</h3>` + (trunks.length
    ? `<div class="scroll"><table><thead><tr><th>Name</th><th>Status</th><th>Latency</th></tr></thead><tbody>` + trunks.map(t => {
        const st = T[t.state] || T.unknown; return `<tr><td>${esc(t.name)}<div class="fine">${esc(t.host||'')}</div></td><td><span class="pill ${st[0]}">${esc(t.kind==='registration'? t.raw : st[1])}</span></td><td>${t.rtt!=null? t.rtt+' ms':'—'}</td></tr>`; }).join('') + `</tbody></table></div>`
    : '<div class="fine">No trunks reported.</div>') +
    `</div><div><h3>Extensions and calls</h3><div class="kv"><span>Extensions online</span><div>${s.ext_online} of ${s.ext_total}</div>
       <span>Active calls</span><div>${s.calls}</div><span>Channels</span><div>${a.channels==null?'—':a.channels}</div>
       <span>Asterisk</span><div>${esc(a.version||'not reachable')}</div><span>Asterisk uptime</span><div>${esc(a.uptime||'—')}</div></div>` +
    ((a.offline_exts||[]).length ? `<div class="fine" style="margin:8px 0 4px">Offline extensions</div><div class="chips">${a.offline_exts.map(e=>`<span class="chip">${esc(e)}</span>`).join('')}</div>` : '') + `</div></div>`;
  html += `<div class="dsec two"><div><h3>Server</h3><div class="kv">
      <span>CPU</span><div>${pct(sy.cpu_pct)} (${sy.cores||'?'} cores, load ${(sy.load||[]).join(' / ')})</div>
      <span>Memory</span><div>${pct(sy.mem_pct)} (${sy.mem_used_mb||'?'} of ${sy.mem_total_mb||'?'} MB)</div>
      <span>Swap</span><div>${sy.swap_total_mb? pct(sy.swap_pct):'none'}</div>
      <span>Server uptime</span><div>${sy.uptime_s? dur(sy.uptime_s):'—'}</div>` +
    (sy.disks||[]).map(k => `<span>Disk ${esc(k.mount)}</span><div>${k.pct}% (${k.used_gb} of ${k.total_gb} GB)</div>`).join('') + `</div></div>
    <div><h3>Software</h3><div class="kv">` + (p.software||[]).map(r => `<span>${esc(r.name)}</span><div>${esc(r.version||'—')} ${r.status==='stopped'?'<span class="pill down">not running</span>':''}</div>`).join('') + `</div></div></div>`;
  html += `<div class="dsec"><h3>Log errors <span class="fine">${lg.errors_1h||0} errors and ${lg.warnings_1h||0} warnings in the last hour</span></h3>` +
    ((lg.recent||[]).length ? lg.recent.map(l => `<div class="is crit" style="margin-bottom:3px;font-family:var(--mono)">${esc(l.text)}</div>`).join('') : '<div class="fine">No errors in the last hour.</div>') + `</div>`;
  if(h) html += `<div class="dsec"><h3>Health check <span class="pill ${h.overall==='PASS'?'ok':(h.overall==='WARN'?'warn':'down')}">${esc(h.overall)}</span> <span class="fine">${esc(h.generated)} · ${h.FAIL} failed, ${h.WARN} warnings, ${h.PASS} passed</span></h3>` +
    ((h.issues||[]).length ? `<div class="scroll"><table><tbody>` + h.issues.map(i => `<tr><td><span class="pill ${i.status==='FAIL'?'down':'warn'}">${esc(i.status)}</span></td><td>${esc(i.category)}</td><td>${esc(i.check)}</td><td>${esc(i.value)}</td></tr>`).join('') + `</tbody></table></div>` : '<div class="fine">All checks passed.</div>') + `</div>`;
  html += `<div class="dsec"><h3>Recent events</h3>` + (d.events.length
    ? `<div class="scroll"><table><tbody>` + d.events.slice(0,15).map(e => `<tr><td style="white-space:nowrap">${fmtT(e.ts)}</td><td><span class="pill ${e.sev==='crit'?'down':e.sev==='warn'?'warn':e.sev==='ok'?'ok':'unknown'}">${esc(e.kind)}</span></td><td>${esc(e.text)}</td></tr>`).join('') + `</tbody></table></div>`
    : '<div class="fine">No events yet.</div>') + `</div>`;
  html += `<div class="acts"><button class="b ghost" id="mmaint">${s.maintenance?'Turn maintenance mode off':'Put into maintenance mode'}</button><button class="b danger" id="mdel">Remove this site</button>
    <span class="fine" style="align-self:center">Maintenance mode greys the site out and keeps it out of the problem counts, for planned work.</span></div>`;
  $('#dlg').innerHTML = html;
  $('#mclose').onclick = closeModal;
  document.querySelectorAll('.rng button').forEach(b => b.onclick = () => { hist = +b.dataset.h; refreshModal(); });
  $('#mmaint').onclick = async () => { await postJSON('/api/site/maintenance', {id:s.id, on:!s.maintenance}); poll(); };
  $('#mdel').onclick = async () => { if(confirm('Remove '+s.site+' ('+s.client+') and all its history? It will reappear if its agent is still sending data.')){ await postJSON('/api/site/delete', {id:s.id}); closeModal(); poll(); } };
}

// ---- outage log ----
async function loadLog(){
  const days = $('#logdays').value; $('#csv').href = '/api/events.csv?days='+days;
  try{
    const d = await getJSON('/api/events?days='+days+'&limit=1000'), q = $('#logq').value.trim().toLowerCase();
    const rows = d.events.filter(e => !q || ((e.client||'')+' '+(e.site||'')+' '+e.text+' '+e.kind).toLowerCase().includes(q));
    const SC = {crit:'down', warn:'warn', ok:'ok', info:'unknown'};
    $('#logrows').innerHTML = rows.length ? rows.map(e => `<tr><td style="white-space:nowrap">${fmtT(e.ts)}</td><td>${esc(e.client||'(removed)')}</td><td>${esc(e.site||'')}</td>
      <td><span class="pill ${SC[e.sev]||'unknown'}">${esc(e.kind)}</span></td><td>${esc(e.text)}</td></tr>`).join('') : '<tr><td colspan="5" class="empty">Nothing logged in this period.</td></tr>';
  }catch(e){ $('#logrows').innerHTML = '<tr><td colspan="5" class="empty">Could not load the log: '+esc(e.message)+'</td></tr>'; }
}

// ---- wiring ----
document.querySelectorAll('.tab').forEach(b => b.onclick = () => {
  tab = b.dataset.tab; document.querySelectorAll('.tab').forEach(x => x.classList.toggle('on', x===b));
  $('#tab-sites').hidden = tab!=='sites'; $('#tab-log').hidden = tab!=='log'; if(tab==='log') loadLog();
});
['q','onlyprob','group'].forEach(id => $('#'+id).addEventListener('input', render));
$('#logdays').addEventListener('change', loadLog); $('#logq').addEventListener('input', loadLog);
$('#sites').addEventListener('click', e => { const c = e.target.closest('.card'); if(c) openSite(c.dataset.id); });
$('#sites').addEventListener('keydown', e => { if(e.key==='Enter'){ const c = e.target.closest('.card'); if(c) openSite(c.dataset.id); } });
$('#problems').addEventListener('click', e => { const r = e.target.closest('tr[data-id]'); if(r) openSite(r.dataset.id); });
$('#modal').addEventListener('click', e => { if(e.target.id==='modal') closeModal(); });
document.addEventListener('keydown', e => { if(e.key==='Escape'){ if(openId) closeModal(); else document.body.classList.remove('wall'); } });
$('#wallbtn').onclick = () => document.body.classList.add('wall');
$('#exitwall').onclick = () => document.body.classList.remove('wall');
if(location.hash === '#wall') document.body.classList.add('wall');
setInterval(() => { $('#clock').textContent = new Date().toLocaleTimeString(); }, 1000);
poll(); setInterval(poll, 5000); setInterval(() => { if(tab==='log') loadLog(); }, 15000);
</script>
</body>
</html>
"""

if __name__ == '__main__':
    main()
