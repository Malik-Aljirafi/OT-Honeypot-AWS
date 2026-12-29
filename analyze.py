"""Analyze Conpot honeypot logs: who visited, what they asked for, and what it means.

Usage:
    python3 analyze.py conpot-2026-12-27.log --start "2026-12-26 18:45"
"""
import argparse
import ipaddress
import re
from collections import Counter
from datetime import datetime
from pathlib import Path

# ---------- 1. Patterns that pull facts out of each log line ----------
TIME = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)")
SESSION = re.compile(r"New (http|modbus|s7comm) session from ([\d.]+) \(([\w-]+)\)")
HTTP = re.compile(r"HTTP/1\.\d[\s\x00]*([A-Z]+) request from \('([\d.]+)', \d+\): (.*)\. ([\w-]{36})$")
MODBUS = re.compile(r"Modbus traffic from [\d.]+: \{'request': b'([0-9a-f]+)'.*\(([\w-]+)\)$")
S7 = re.compile(r"Received S7 packet: .*pdu_type:(\d+).*session_id:([\w-]+)")
S7_BAD = re.compile(r"(?:unknown COTP|Exception caught)")
BAD_WEB = re.compile(r"Exception happened during processing of request from \('([\d.]+)'")

MODBUS_NAMES = {1: "Read coils", 2: "Read inputs", 3: "Read registers", 4: "Read input registers",
                5: "WRITE coil", 6: "WRITE register", 15: "WRITE coils", 16: "WRITE registers",
                17: "Report server ID", 22: "WRITE mask", 23: "READ/WRITE registers",
                43: "Read device identification"}
MODBUS_WRITES = {5, 6, 15, 16, 22, 23}

# ---------- 2. Rules for web requests. First match wins. ----------
ATTACKS = [
    ("Command injection", re.compile(r"cmd=rm|wget\+http|;echo |\$\(expr", re.I)),
    ("Androxgh0st malware", re.compile(r"androxgh0st", re.I)),
    ("Hunting for secrets (.env files)", re.compile(r"/\.env", re.I)),
    ("Default password attempt", re.compile(r"username=admin&psd=admin|Basic YWRtaW46YWRtaW4=")),
]
# Scanners that say who they are in their User-Agent
KNOWN_SCANNER = re.compile(r"\+https?://|Palo Alto Networks", re.I)


def load_excluded(path):
    if not Path(path).exists():
        return set()
    lines = (line.split("#")[0].strip() for line in Path(path).read_text().splitlines())
    return {line for line in lines if line}


def parse(log_path, excluded, start, end):
    """Return {session_id: visit}, the set of malformed-web IPs, and the last time seen."""
    visits, bad_web, now, last_s7 = {}, set(), None, None

    def skip(ip):
        return ip in excluded or ipaddress.ip_address(ip).is_private

    # errors="replace" keeps going when a scanner sends junk bytes
    for line in Path(log_path).read_text(errors="replace").split("\n"):
        stamp = TIME.match(line)
        if stamp:
            now = datetime.fromisoformat(stamp.group(1))
        if now is None or now < start or (end and now > end):
            continue

        if m := SESSION.search(line):
            protocol, ip, sid = m.groups()
            if not skip(ip):
                visits[sid] = {"time": now, "ip": ip, "protocol": protocol,
                               "requests": [], "codes": [], "s7": [], "malformed": False}
        elif (m := HTTP.search(line)) and m.group(4) in visits:
            visits[m.group(4)]["requests"].append(m.group(3))
        elif (m := MODBUS.search(line)) and m.group(2) in visits:
            # Conpot sometimes logs function_code None, so read it from the raw bytes:
            # 7 header bytes (14 hex characters), then 1 byte for the function code.
            visits[m.group(2)]["codes"].append(int(m.group(1)[14:16], 16))
        elif (m := S7.search(line)) and m.group(2) in visits:
            visits[m.group(2)]["s7"].append(int(m.group(1)))
        elif m := BAD_WEB.search(line):
            if not skip(m.group(1)):
                bad_web.add(m.group(1))

        if "New S7 connection" in line:
            last_s7 = line.rsplit("(", 1)[-1].rstrip(")")
        elif S7_BAD.search(line) and last_s7 in visits:
            visits[last_s7]["malformed"] = True
    return visits, bad_web, now


def classify(visit):
    """Give each visit one label."""
    if visit["protocol"] == "http":
        text = " ".join(visit["requests"])
        for name, rule in ATTACKS:
            if rule.search(text):
                return "attack", name
        if KNOWN_SCANNER.search(text):
            return "scanner", "Scanner that identified itself"
        return "probe", "Other web probe"
    if MODBUS_WRITES & set(visit["codes"]):
        return "attack", "Tried to change a value"
    if visit["codes"] or visit["s7"]:
        return "recon", "Sent real industrial messages"
    if visit["malformed"]:
        return "malformed", "Sent malformed data"
    return "knock", "Connected only"


def countries(ips):
    try:
        from geoip2fast import GeoIP2Fast
    except ImportError:
        print("(Install geoip2fast to see countries)")
        return Counter()
    geo = GeoIP2Fast()
    return Counter(geo.lookup(ip).country_name or "Unknown" for ip in ips)


def bar_chart(data, title, subtitle, filename):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    labels, values = [d[0] for d in data][::-1], [d[1] for d in data][::-1]
    fig, ax = plt.subplots(figsize=(9, 1.5 + 0.45 * len(data)), layout="constrained")
    bars = ax.barh(labels, values, color="#2a78d6", height=0.6)
    ax.bar_label(bars, padding=5, color="#0b0b0b", fontsize=11)
    ax.set_title(f"{title}\n", loc="left", fontsize=14, fontweight="bold", color="#0b0b0b")
    ax.text(0, 1.03, subtitle, transform=ax.transAxes, color="#52514e", fontsize=10)
    ax.spines[:].set_visible(False)
    ax.set_xticks([])
    ax.tick_params(axis="y", length=0, labelsize=11, labelcolor="#0b0b0b")
    ax.margins(x=0.08)
    fig.savefig(filename, dpi=160, facecolor="white")
    plt.close(fig)


def show(title, counter):
    print(f"\n{title}")
    for name, count in counter.most_common():
        print(f"  {count:>4}  {name}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("log")
    ap.add_argument("--start", required=True, help='When it went live, in UTC: "2026-12-26 18:45"')
    ap.add_argument("--end", help="Ignore everything after this time (UTC)")
    ap.add_argument("--exclude", default="exclude_ips.txt")
    args = ap.parse_args()

    start = datetime.fromisoformat(args.start)
    end = datetime.fromisoformat(args.end) if args.end else None
    visits, bad_web, last = parse(args.log, load_excluded(args.exclude), start, end)
    if not visits:
        raise SystemExit("No visits found. Check the file and the --start time.")

    all_visits = sorted(visits.values(), key=lambda v: v["time"])
    for v in all_visits:
        v["kind"], v["label"] = classify(v)
    web = [v for v in all_visits if v["protocol"] == "http"]
    ot = [v for v in all_visits if v["protocol"] != "http"]
    ips = {v["ip"] for v in all_visits}
    hours = (last - start).total_seconds() / 3600

    print(f"Recorded {hours:.1f} hours, {start} to {last} UTC")
    print(f"{len(all_visits)} visits from {len(ips)} addresses")
    print(f"First visitor after {(all_visits[0]['time'] - start).total_seconds() / 60:.0f} minutes")
    if ot:
        print(f"First factory-port visitor after {(ot[0]['time'] - start).total_seconds() / 3600:.1f} hours")
    print(f"{len(bad_web - ips)} more addresses sent web data Conpot could not read")

    show("VISITS BY PROTOCOL", Counter(v["protocol"] for v in all_visits))
    show("WEB VISITS", Counter(v["label"] for v in web))
    show("FACTORY-PORT VISITS (Modbus + S7)", Counter(v["label"] for v in ot))
    codes = Counter(c for v in ot for c in v["codes"])
    show("MODBUS COMMANDS", Counter({f"{c} {MODBUS_NAMES.get(c, '?')}": n for c, n in codes.items()}))
    print(f"  Write commands: {sum(n for c, n in codes.items() if c in MODBUS_WRITES)}")
    where = countries(ips)
    show("ADDRESSES BY COUNTRY", where)

    print("\nATTACK ATTEMPTS")
    for v in all_visits:
        if v["kind"] == "attack":
            print(f"  {v['time']}  {v['ip']:<16} {v['label']}")

    bar_chart(Counter(v["label"] for v in web).most_common(), "What web visitors did",
              f"{len(web)} visits to port 80 over {hours:.1f} hours", "web_visits.png")
    if ot:
        bar_chart(Counter(v["label"] for v in ot).most_common(), "What factory-port visitors did",
                  f"{len(ot)} visits to Modbus (502) and S7 (102) over {hours:.1f} hours", "ot_visits.png")
    if where:
        bar_chart(where.most_common(8), "Where the addresses are registered",
                  f"Top 8 countries, {len(ips)} addresses. Shows the machine, not the person.", "countries.png")
    print("\nCharts saved: web_visits.png, ot_visits.png, countries.png")


if __name__ == "__main__":
    main()
