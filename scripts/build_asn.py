#!/usr/bin/env python3
"""Build Japan-scoped IPv4 ASN records from the RIPE RISwhois dump."""
import bisect
import gzip
import ipaddress
import os
import re
from collections import defaultdict
from pathlib import Path

MIN_PEERS = int(os.getenv("MIN_RIS_PEERS", "2"))
if not 1 <= MIN_PEERS <= 1000:
    raise SystemExit("MIN_RIS_PEERS must be between 1 and 1000")

AS_SET_RE = re.compile(
    r"\{\s*(?:(?:AS)?[0-9]+)(?:[\s,]+(?:AS)?[0-9]+)*\s*\}",
    flags=re.IGNORECASE,
)

jp = []
for line in Path("work/jp_ipv4_consensus.txt").read_text().splitlines():
    value = line.strip()
    if value and not value.startswith("#"):
        network = ipaddress.ip_network(value, strict=True)
        if network.version != 4:
            raise SystemExit("IPv6 found in IPv4 Japan scope")
        jp.append(network)

if not 10000 <= len(jp) <= 20000:
    raise SystemExit(f"Unexpected Japan CIDR count: {len(jp)}")

jp = sorted(set(jp), key=lambda n: int(n.network_address))
for previous, current in zip(jp, jp[1:]):
    if previous.broadcast_address >= current.network_address:
        raise SystemExit(f"Overlapping Japan scope CIDRs: {previous} and {current}")
starts = [int(n.network_address) for n in jp]

# RISwhois rows: origin-AS<TAB>prefix<TAB>num-ris-peers.
# AS_SET origins (curly-brace notation) are excluded conservatively because
# they do not identify one unambiguous origin ASN.
routes = defaultdict(set)
rows = 0
as_set_rows = 0
with gzip.open("work/riswhoisdump.IPv4.gz", "rt", encoding="utf-8") as source:
    for line_number, line in enumerate(source, 1):
        value = line.strip()
        if not value or value.startswith(("%", "#")):
            continue
        columns = value.split("\t")
        if len(columns) < 3:
            raise SystemExit(f"Unknown RIS dump schema at line {line_number}: {value[:160]!r}")
        origin_text, prefix_text, peers_text = (column.strip() for column in columns[:3])
        try:
            route = ipaddress.ip_network(prefix_text, strict=True)
            peers = int(peers_text)
        except Exception as error:
            raise SystemExit(f"Invalid RIS row {line_number}: {error}") from error

        if route.version != 4 or peers < 0:
            raise SystemExit(f"Invalid RIS values at line {line_number}")

        if peers < MIN_PEERS:
            continue

        rows += 1
        if AS_SET_RE.fullmatch(origin_text):
            as_set_rows += 1
            continue

        origin_tokens = [token for token in re.split(r"[,\s]+", origin_text) if token]
        if not origin_tokens or any(
            re.fullmatch(r"(?:AS)?[0-9]+", token, flags=re.IGNORECASE) is None
            for token in origin_tokens
        ):
            raise SystemExit(f"Invalid origin field at RIS line {line_number}: {origin_text!r}")
        origins = [int(re.sub(r"(?i)^AS", "", token)) for token in origin_tokens]

        if any(not 1 <= asn <= 4294967295 for asn in origins):
            raise SystemExit(f"Invalid origin ASN at RIS line {line_number}")

        routes[route].update(origins)

if rows < 100000:
    raise SystemExit(f"RIS dump unexpectedly small: {rows} accepted rows")

ambiguous = {network for network, origins in routes.items() if len(origins) != 1}
clean = [(network, next(iter(origins))) for network, origins in routes.items() if len(origins) == 1]
if len(clean) < 50000:
    raise SystemExit(f"Too few unique-origin routes: {len(clean)}")

organizations = {}
for line in Path("work/asn.txt").read_text(errors="replace").splitlines():
    fields = line.split(None, 1)
    if len(fields) == 2 and fields[0].upper().startswith("AS"):
        try:
            organizations[int(fields[0][2:])] = fields[1].strip()
        except ValueError:
            continue

# Keep the most-specific originating BGP route when multiple source routes
# produce the same clipped CIDR at the Japan-scope boundary.
best = {}
for route, asn in clean:
    route_start = int(route.network_address)
    route_end = int(route.broadcast_address)
    index = max(0, bisect.bisect_right(starts, route_start) - 1)

    while index < len(jp):
        scope = jp[index]
        scope_start = int(scope.network_address)
        scope_end = int(scope.broadcast_address)
        if scope_start > route_end:
            break

        first = max(route_start, scope_start)
        last = min(route_end, scope_end)
        if first <= last:
            for part in ipaddress.summarize_address_range(
                ipaddress.IPv4Address(first), ipaddress.IPv4Address(last)
            ):
                candidate = (route.prefixlen, asn, organizations.get(asn, ""))
                previous = best.get(part)
                if previous is None or candidate[0] > previous[0]:
                    best[part] = candidate
                elif candidate[0] == previous[0] and candidate[1] != asn:
                    raise SystemExit(
                        f"Equal-specificity ASN conflict for {part}: "
                        f"AS{previous[1]} vs AS{asn}"
                    )
        index += 1

if len(best) < 10000:
    raise SystemExit(f"Too few Japan ASN records: {len(best)}")

records = sorted(best.items(), key=lambda item: (
    item[0].prefixlen, int(item[0].network_address)
))
with open("work/asn_records.tsv", "w", encoding="utf-8") as output:
    for network, (_, asn, organization) in records:
        safe_name = organization.replace("\t", " ").replace("\n", " ")
        output.write(f"{network}\t{asn}\t{safe_name}\n")

print(
    f"Japan CIDRs={len(jp)} RIS rows={rows} AS_SET rows excluded={as_set_rows} "
    f"multi-origin prefixes excluded={len(ambiguous)} "
    f"output records={len(records)}"
)
