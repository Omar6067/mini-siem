
import socket
import sys
from datetime import datetime
from pathlib import Path



HOST = "0.0.0.0"
PORT = 514
BUFFER_SIZE = 8192


PROJECT_ROOT = Path(__file__).resolve().parent.parent
LOG_DIR = PROJECT_ROOT / "logs"
LOG_FILE = LOG_DIR / "raw.log"

sys.path.insert(0, str(PROJECT_ROOT))

from parsers.ssh_parser import parse_ssh_line
from parsers.firewall_parser import parse_firewall_line
from parsers.repeat_parser import parse_repeat_line
from storage.database import DB_PATH, init_db, save_event, save_alert
from detection.engine import load_rules, check_event


def main():

    sys.stdout.reconfigure(errors="replace")


    sock =socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


    try:
        sock.bind((HOST, PORT))
    except OSError as exc:
        sock.close()
        if getattr(exc, "winerror", None) == 10048 or exc.errno in (48, 98):
            print(f"[!] UDP port {PORT} is already in use.")
            print("[!] Another collector is probably still running - "
                  "stop it with Ctrl+C in its window, then try again.")
        elif getattr(exc, "winerror", None) == 10013 or exc.errno == 13:
            print(f"[!] Permission denied binding UDP port {PORT}. "
                  "Try running as Administrator.")
        else:
            print(f"[!] Could not bind UDP {HOST}:{PORT}: {exc}")
        sys.exit(1)


    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    sock.settimeout(1.0)

    print(f"[*] Syslog collector listening on UDP {HOST}:{PORT}")
    print(f"[*] Writing logs to {LOG_FILE}")

    db = init_db()
    print(f"[*] Saving security events to {DB_PATH}")

    rules = load_rules()
    print(f"[*] Loaded {len(rules)} detection rule(s): "
          + ", ".join(r["id"] for r in rules))
    print("[*] Press Ctrl+C to stop.\n")

    last_event_by_host = {}


    with open(LOG_FILE, "a", encoding="utf-8") as log_file:
        try:
            while True:
                try:

                    data, (sender_ip, _sender_port) = sock.recvfrom(BUFFER_SIZE)
                except socket.timeout:

                    continue

                message = data.decode("utf-8", errors="replace").strip()


                received_at = datetime.now().isoformat(timespec="seconds")


                line = f"{received_at} | {sender_ip} | {message}"


                print(line)


                log_file.write(line + "\n")
                log_file.flush()

                repeat_times = parse_repeat_line(message)
                if repeat_times:
                    last_event = last_event_by_host.get(sender_ip)
                    events = [last_event] * repeat_times if last_event else []
                else:
                    event = parse_ssh_line(message) or parse_firewall_line(message)
                    last_event_by_host[sender_ip] = event
                    events = [event] if event else []

                for event in events:
                    save_event(db, event, received_at, sender_ip, message)
                    print(f"    [+] saved {event['event']} user={event.get('user') or '-'} "
                          f"from {event['src_ip']} port={event['port']}")

                    for alert in check_event(db, rules, event, received_at, sender_ip):
                        save_alert(db, alert)
                        print(f"\n    [ALERT] [{alert['severity']}] [{alert['mitre']}] "
                              f"{alert['message']}\n")

        except KeyboardInterrupt:

            print("\n[*] Stopping syslog collector.")
        finally:

            db.close()
            sock.close()


if __name__ == "__main__":
    main()
