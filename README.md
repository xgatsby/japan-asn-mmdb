# Japan ASN MMDB

Japan-only IPv4 ASN origin database for Android clients that consume a MaxMind DB (MMDB) ASN file.

## Definition

The geographic scope comes from [japan-geoip-consensus](https://github.com/xgatsby/japan-geoip-consensus), not from the ASN registration country. For every address inside that Japan IPv4 scope, the database records the origin ASN observed by RIPE RIS BGP. Therefore, a prefix inside the Japan IP scope remains mapped to its actual announcing ASN even when that ASN is registered outside Japan.

## Build

The GitHub Actions workflow is manual-only:

- `.github/workflows/build.yml`
- Source: RIPE RISwhois IPv4 dump and RIPE ASN names
- Scope: Japan IPv4 consensus CIDRs
- Output: `ASN.mmdb`, `ASN.mmdb.sha256`, and auditable `ASN.records.tsv`
- Output is published only after parsing, MMDB reader, sample lookup, and Japan-scope checks pass.

The workflow excludes prefixes when the source data exposes more than one origin ASN for the same prefix. When clipped Japan-scope records collide, the most-specific source BGP route takes precedence, matching longest-prefix routing behavior. It does not infer an ASN from registry country or from GeoIP data.

## Important limitations

- This is an IPv4-only database; IPv6 is intentionally not included because the current Japan consensus input is IPv4-only.
- RIPE RIS reflects routes observed by RIPE collectors, not every route visible everywhere on the Internet. The peer-count threshold is configurable in the manual workflow.
- The workflow has been committed but has not yet been executed. Do not treat an MMDB artifact as available until a successful Actions run is reviewed.
- The parser intentionally fails on an unrecognized dump layout instead of guessing.

## Repository structure

- `scripts/build_asn.py`: parse RIS routes and intersect them with Japan IPv4 scope.
- `scripts/write_mmdb.go`: create a MaxMind-compatible ASN MMDB.
- `.github/workflows/build.yml`: manual build, validation, and publish pipeline.
