"""Build an offline HTML report from local lab events. No network requests."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import html
import json
import os
from pathlib import Path

MAX_LOG_BYTES = 5_000_000
MAX_ROWS = 20_000


def rotated_paths(path):
    """Rotated siblings of the log (events.jsonl.3, .2, .1), oldest first."""
    path = Path(path)
    backups = [candidate for candidate in path.parent.glob(path.name + '.*')
               if candidate.suffix[1:].isdigit()]
    return sorted(backups, key=lambda candidate: int(candidate.suffix[1:]), reverse=True)


def read_events(path):
    """Read the log and any rotated siblings, oldest file first. Combined limits apply.

    Rotated siblings still count when the current log is missing, which is what a
    manual rotation (mv events.jsonl events.jsonl.1) or a deleted live log leaves
    behind. At least one file has to be there."""
    path = Path(path)
    sources = [source for source in rotated_paths(path) + [path] if source.exists()]
    if not sources:
        raise ValueError(f'no log to read at {path} and no rotated siblings beside it')
    if sum(source.stat().st_size for source in sources) > MAX_LOG_BYTES:
        raise ValueError('logs exceed 5 MB in total; use --since/--until for a smaller window')
    records, skipped = [], 0
    for source in sources:
        with source.open(encoding='utf-8') as stream:
            for line in stream:
                if len(records) + skipped >= MAX_ROWS:
                    raise ValueError('logs exceed 20,000 lines in total; use --since/--until for a smaller window')
                try:
                    record = json.loads(line)
                    if not isinstance(record, dict) or not isinstance(record.get('event'), str):
                        raise ValueError('invalid event')
                    # Only allow known fields; never display password or command arguments.
                    fields = ('timestamp_utc', 'session_id', 'client_ip', 'event', 'username', 'command_name')
                    row = {key: str(record.get(key, ''))[:256] for key in fields}
                    # One canonical form keeps string ordering (first/last, duration) correct.
                    row['timestamp_utc'] = normalize_stamp(row['timestamp_utc'])
                    # Keep which file the event came from: after a rotation the report has to say
                    # how much history each file contributed, and a session that straddled a
                    # rotation otherwise looks like it came from nowhere.
                    row['source'] = source.name
                    records.append(row)
                except (ValueError, TypeError):
                    skipped += 1
    return records, skipped


def parse_stamp(text):
    """Parse a log timestamp or CLI value. A missing offset and the RFC 3339 "Z" both mean UTC.

    datetime.fromisoformat on Python 3.10 rejects "Z", which is the most common way an
    exported UTC timestamp is written, so it is translated before parsing."""
    value = datetime.fromisoformat(text.strip().replace('Z', '+00:00'))
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def normalize_stamp(text):
    """Canonical UTC ISO form, so rows written as "Z" and "+00:00" sort and filter alike.

    Text that cannot be parsed is returned unchanged; a time filter counts those rows."""
    try:
        return parse_stamp(text).astimezone(timezone.utc).isoformat()
    except (AttributeError, TypeError, ValueError):
        return text


def parse_since(text):
    """Parse an ISO date or datetime (UTC assumed when no offset is given)."""
    return parse_stamp(text)


def filter_records(records, since=None, session=None, until=None):
    """Keep events at or after `since`, at or before `until`, and/or whose session ID starts with `session`."""
    kept = []
    for row in records:
        if session and not row['session_id'].startswith(session):
            continue
        if since is not None or until is not None:
            try:
                stamp = parse_stamp(row['timestamp_utc'])
            except (AttributeError, TypeError, ValueError):
                continue  # an unreadable time cannot be shown to match a time filter
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            if since is not None and stamp < since:
                continue
            if until is not None and stamp > until:
                continue
        kept.append(row)
    return kept


def undated_events(records, since=None, until=None):
    """Count events a time filter has to leave out because their timestamp cannot be read.

    Without a time filter nothing is dropped, so nothing needs explaining."""
    if since is None and until is None:
        return 0
    count = 0
    for row in records:
        try:
            parse_stamp(row['timestamp_utc'])
        except (AttributeError, TypeError, ValueError):
            count += 1
    return count


TERMINAL_EVENTS = ('idle_timeout', 'input_limit', 'session_limit', 'session_error', 'disconnect')


def summarize_sessions(records, limit=50):
    """Collapse events into per-session rows, most recently active first.

    Returns (rows, total): rows is capped at `limit`, total counts all sessions."""
    sessions = {}
    for row in records:
        session = row['session_id']
        if not session:
            continue
        entry = sessions.get(session)
        if entry is None:
            entry = sessions[session] = {'session_id': session, 'client_ip': '',
                                         'first': row['timestamp_utc'], 'last': row['timestamp_utc'],
                                         'attempts': 0, 'commands': 0, 'usernames': [], 'ended_by': '',
                                         'files': []}
        if row.get('source') and row['source'] not in entry['files']:
            entry['files'].append(row['source'])
        if row['timestamp_utc']:
            entry['first'] = min(entry['first'] or row['timestamp_utc'], row['timestamp_utc'])
            entry['last'] = max(entry['last'] or row['timestamp_utc'], row['timestamp_utc'])
        # Take the source from whichever event carries it first. A refused session never logs a
        # connection event, and its row was showing an empty client IP even though the log has one.
        if not entry['client_ip'] and row['client_ip']:
            entry['client_ip'] = row['client_ip']
        if row['event'] == 'password_auth':
            entry['attempts'] += 1
            if row.get('username') and row['username'] not in entry['usernames']:
                entry['usernames'].append(row['username'])
        if row['event'] == 'command':
            entry['commands'] += 1
        reason = ''
        if row['event'] == 'session_refused':
            reason = 'refused (max sessions)'
        elif row['event'] in TERMINAL_EVENTS:
            reason = row['event']
        elif row['event'] == 'command' and row.get('command_name') in ('exit', 'logout'):
            reason = row['command_name']
        # A plain disconnect never hides the more specific reason that preceded it.
        if reason and (reason != 'disconnect' or not entry['ended_by']):
            entry['ended_by'] = reason
    rows = sorted(sessions.values(), key=lambda s: (s['last'], s['session_id']), reverse=True)
    return rows[:limit], len(rows)


def format_duration(first, last):
    try:
        return f'{int((datetime.fromisoformat(last) - datetime.fromisoformat(first)).total_seconds())}s'
    except ValueError:
        return ''

def render_report(records, skipped=0, since=None, until=None, session=None, undated=0, source=None):
    counts = Counter(row['event'] for row in records)
    ips = Counter(row['client_ip'] for row in records if row['event'] == 'connection')
    attempted = [row.get('username', '') for row in records if row['event'] == 'password_auth']
    usernames = Counter(name for name in attempted if name)
    commands = Counter(row['command_name'] for row in records if row['event'] == 'command')
    esc = lambda value: html.escape(str(value), quote=True)
    def table(counter, heading):
        rows = ''.join(f'<tr><td>{esc(name)}</td><td>{count}</td></tr>' for name, count in counter.most_common(20))
        # Name the cutoff so a long tail cannot vanish without a trace.
        caption = f'{heading} (top 20 of {len(counter)})' if len(counter) > 20 else heading
        return f'<section><h2>{caption}</h2><table><thead><tr><th>Name</th><th>Count</th></tr></thead><tbody>{rows or "<tr><td colspan=2>No events</td></tr>"}</tbody></table></section>'
    # Events per file, in the order the files were read (oldest first). One file has nothing to
    # compare, so the extra column and the per-file breakdown only appear once rotation is in play.
    files = Counter(row['source'] for row in records if row.get('source'))
    multi_file = len(files) > 1
    session_columns = 9 if multi_file else 8
    session_rows, session_total = summarize_sessions(records)
    sessions_html = ''.join(
        '<tr>' + ''.join(f'<td>{esc(value)}</td>' for value in (
            entry['session_id'], entry['client_ip'], entry['first'],
            format_duration(entry['first'], entry['last']), entry['attempts'], entry['commands'],
            ', '.join(entry['usernames'][:3]) + (f' +{len(entry["usernames"]) - 3} more' if len(entry['usernames']) > 3 else ''),
            entry['ended_by'] or '-') + ((', '.join(entry.get('files') or []) or '-',) if multi_file else ())) + '</tr>'
        for entry in session_rows)
    sessions_heading = (f'Sessions (showing {len(session_rows)} of {session_total})'
                        if session_total > len(session_rows) else 'Sessions')
    timeline = ''.join('<tr>' + ''.join(f'<td>{esc(row[key])}</td>' for key in
                        ('timestamp_utc', 'event', 'session_id', 'client_ip', 'username', 'command_name')) + '</tr>'
                       for row in records[-100:][::-1])
    filters = []
    if since is not None:
        filters.append(f'from {esc(since.isoformat())}')
    if until is not None:
        filters.append(f'until {esc(until.isoformat())}')
    if session:
        filters.append(f'session starts with &quot;{esc(session)}&quot;')
    filters_html = f'<p>Showing only events {"; ".join(filters)}.</p>' if filters else ''
    # A filtered report must not hide the rows it had to skip, or its counts read as complete.
    if undated:
        filters_html += f'<p>{undated} event(s) are not shown because their timestamp could not be read.</p>'
    # Name the files behind the numbers, and how much each contributed: the saved report outlives
    # the terminal message that said so, and after a rotation "how far back does this go" is a
    # question the reader has to be able to answer from the page itself.
    if source and multi_file:
        listed = ', '.join(f'{esc(name)} ({count} event' + ('' if count == 1 else 's') + ')'
                           for name, count in files.items())
        provenance = f'Built from {len(files)} log files, oldest first: {listed}. '
    elif source:
        shown = next(iter(files.values()), 0)
        provenance = f'Built from {esc(source)}' + (f' ({shown} event' + ('' if shown == 1 else 's') + ')' if shown else '') + '. '
    else:
        provenance = ''
    # Say how much history the capped timeline leaves out instead of implying 100 rows is everything.
    latest_heading = ('Latest events' if len(records) <= 100
                      else f'Latest events (showing 100 of {len(records)})')
    return '''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SSH Honeypot Lab | Local report</title><style>
body{margin:0;background:#101827;color:#e5edf7;font:16px system-ui,sans-serif}main{max-width:1100px;margin:auto;padding:32px 20px}h1{font-size:32px;margin-bottom:8px}p{color:#b7c5da;line-height:1.6}.cards,.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px}.card,section{background:#19263b;border:1px solid #304562;border-radius:12px;padding:20px}.card strong{display:block;font-size:28px;color:#7dd3fc}.card span{color:#c0cee0}h2{font-size:20px}table{border-collapse:collapse;width:100%;font-size:14px}td,th{text-align:left;padding:10px 6px;border-bottom:1px solid #304562;overflow-wrap:anywhere}th{color:#7dd3fc;white-space:nowrap}.grid{margin:20px 0}.scroll{overflow-x:auto}footer{color:#b7c5da;font-size:14px;margin-top:24px}.timeline{min-width:700px}</style>
<main><h1>SSH Honeypot Lab</h1><p>Local defensive telemetry. Simulated commands only. IP addresses do not prove malicious intent or attribution.</p>''' + filters_html + '''<div class="cards">''' + ''.join(
        f'<div class="card"><strong>{value}</strong><span>{label}</span></div>' for label, value in
        [('Connections', counts['connection']), ('Password attempts (redacted)', counts['password_auth']),
         ('Commands observed', counts['command']), ('Sessions refused (over cap)', counts['session_refused']),
         ('Skipped malformed lines', skipped)]) + '</div><div class="grid">' + table(ips, 'Connection sources') + table(usernames, 'Usernames tried') + table(commands, 'Command names') + '''</div><section><h2>''' + sessions_heading + '''</h2><div class="scroll"><table class="timeline"><thead><tr><th>Session</th><th>Client IP</th><th>First seen (UTC)</th><th>Duration</th><th>Attempts</th><th>Commands</th><th>Usernames tried</th><th>Ended by</th>''' + ('<th>Log files</th>' if multi_file else '') + '''</tr></thead><tbody>''' + (sessions_html or f'<tr><td colspan={session_columns}>No sessions yet.</td></tr>') + '''</tbody></table></div></section><section><h2>''' + latest_heading + '''</h2><div class="scroll"><table class="timeline"><thead><tr><th>UTC time</th><th>Event</th><th>Session</th><th>Client IP</th><th>Username</th><th>Command name</th></tr></thead><tbody>''' + (timeline or '<tr><td colspan=6>No events yet. Run a local test session first.</td></tr>') + '''</tbody></table></div></section><footer>''' + provenance + '''Private local report. Passwords and command arguments are excluded. No external scripts, fonts or tracking.</footer></main></html>'''


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--log', type=Path, default=Path('events.jsonl'))
    parser.add_argument('--output', type=Path, default=Path('report.html'))
    parser.add_argument('--since', help='only events at or after this ISO date/time, e.g. 2026-10-03 or 2026-10-03T14:30 (UTC)')
    parser.add_argument('--session', help='only events whose session ID starts with this text')
    parser.add_argument('--until', help='only events at or before this ISO date/time, e.g. 2026-10-09 or 2026-10-09T18:00 (UTC)')
    args = parser.parse_args(argv)
    try:
        since = parse_since(args.since) if args.since else None
        until = parse_since(args.until) if args.until else None
        if since is not None and until is not None and since > until:
            raise ValueError('--since must not be after --until')
        rotated = len(rotated_paths(args.log))
        records, skipped = read_events(args.log)
        undated = undated_events(records, since, until)
        records = filter_records(records, since, args.session, until)
        page = render_report(records, skipped, since, until, args.session, undated, str(args.log))
    except (OSError, ValueError) as exc:
        parser.exit(2, f'Cannot build report: {exc}\n')
    # Do not overwrite the input log with report HTML.
    if args.output.resolve() == args.log.resolve():
        parser.exit(2, 'Cannot write report: output must differ from the input log\n')
    try:
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as output:
            output.write(page)
    except OSError as exc:
        # The report itself was built, so name the file that could not be written; blaming the
        # logs sends the reader looking for a problem in the data that is not there.
        parser.exit(2, f'Cannot write report to {args.output}: {exc}\n')
    print(f'Report saved to {args.output}; {len(records)} events, {skipped} malformed lines skipped'
          + (f' ({undated} undated event(s) left out by the time filter)' if undated else '')
          + (f' (includes {rotated} rotated log file(s))' if rotated else '') + '. Keep it private.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
