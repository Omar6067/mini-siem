import re

REPEAT_PATTERN = re.compile(r"last message repeated (?P<times>\d+) times?")


def parse_repeat_line(line):
    match = REPEAT_PATTERN.search(line)
    if match is None:
        return None
    return int(match.group("times"))


if __name__ == "__main__":
    tests = [
        "2026-11-29T17:53:07 | 192.168.108.20 | <38>last message repeated 2 times",
        "2026-11-29T17:53:07 | 192.168.108.20 | <38>last message repeated 1 time",
        "2026-11-29T17:53:01 | 192.168.108.20 | <38>sshd[5417]: Failed password for root from 192.168.108.10 port 33802 ssh2",
    ]
    for t in tests:
        print(parse_repeat_line(t))
