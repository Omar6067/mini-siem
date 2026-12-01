import re

FIREWALL_PATTERN = re.compile(
    r"kernel: .*SIEM_CONN .*"
    r"SRC=(?P<src_ip>\d+\.\d+\.\d+\.\d+) .*"
    r"PROTO=TCP .*"
    r"DPT=(?P<port>\d+)"
)


def parse_firewall_line(line):
    match = FIREWALL_PATTERN.search(line)
    if match is None:
        return None

    return {
        "event": "connection_attempt",
        "src_ip": match.group("src_ip"),
        "port": int(match.group("port")),
    }


if __name__ == "__main__":
    tests = [
        "<4>kernel: [ 1234.567890] SIEM_CONN IN=eth0 OUT= MAC=00:0c:29:37:d6:a1 SRC=192.168.108.10 DST=192.168.108.20 LEN=44 TOS=0x00 PREC=0x00 TTL=50 ID=4321 PROTO=TCP SPT=40000 DPT=80 WINDOW=1024 RES=0x00 SYN URGP=0",
        "<4>kernel: [ 1234.567890] eth0: link up",
    ]
    for t in tests:
        print(parse_firewall_line(t))
