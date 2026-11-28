"""Parse SSH login events out of raw syslog lines.

Example input (one line of logs/raw.log):
    2026-11-28T16:19:14 | 192.168.108.20 | <38>sshd[5301]: Failed password for root from 192.168.108.10 port 58108 ssh2

Example output:
    {"event": "ssh_failed", "user": "root", "src_ip": "192.168.108.10", "port": 58108}
"""

import re


SSH_PATTERN = re.compile(
    r"sshd\[\d+\]: "
    r"(?P<result>Failed|Accepted) password for "
    r"(?:invalid user )?"
    r"(?P<user>\S+) from "
    r"(?P<src_ip>\d+\.\d+\.\d+\.\d+) port "
    r"(?P<port>\d+)"
)


EVENT_NAMES = {
    "Failed": "ssh_failed",
    "Accepted": "ssh_accepted",
}


def parse_ssh_line(line):
    """Return a dict for SSH login events, or None for any other line."""
    match = SSH_PATTERN.search(line)
    if match is None:
        return None

    return {
        "event": EVENT_NAMES[match.group("result")],
        "user": match.group("user"),
        "src_ip": match.group("src_ip"),
        "port": int(match.group("port")),
    }


if __name__ == "__main__":
   
    tests = [
        "2026-11-28T16:19:14 | 192.168.108.20 | <38>sshd[5301]: Failed password for root from 192.168.108.10 port 58108 ssh2",
        "2026-11-28T16:20:01 | 192.168.108.20 | <38>sshd[5310]: Accepted password for msfadmin from 192.168.108.10 port 58120 ssh2",
        "2026-11-28T16:20:30 | 192.168.108.20 | <38>sshd[5320]: Failed password for invalid user bob from 192.168.108.10 port 58130 ssh2",
        "2026-11-28T16:17:56 | 192.168.108.20 | <13>msfadmin: hello SIEM test 2",
    ]
    for t in tests:
        print(parse_ssh_line(t))
