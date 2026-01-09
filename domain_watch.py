#!/usr/bin/env python3
"""
domain_watch.py — Check domain availability at defined intervals.

Usage:
  python3 domain_watch.py -d example.com
  python3 domain_watch.py -d "example.com,test.org,foo.net" --json
  python3 domain_watch.py -d example.com -t 5 -o /path/to/log.txt

Options:
  -d, --domain DOMAINS  Domain(s) to watch, comma-separated (e.g., "a.com,b.org")
  -t, --interval MINS   Interval in minutes for continuous checking (e.g., 0.25 = 15 sec)
                        If not set, runs once and exits.
  -o, --output FILE     Path to log file (optional)
  -v, --verbose         Display full whois response details
  --use-cli             Use system `whois` command instead of python-whois lib
  --json                Output results as JSON (for piping)
  --timeout SEC         Network timeout for CLI whois (default 15)

Notes:
- By default, checks once and exits. Use -t/--interval to enable continuous monitoring.
- If you install python-whois: `pip install python-whois` (package name: python-whois).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Optional, Tuple, Any, List


DOMAIN_RE = re.compile(
    r"^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)

# --- Availability heuristics ---
NEGATIVE_PATTERNS = [
    r"\bno match for\b",
    r"\bnot found\b",
    r"\bno entries found\b",
    r"\bdomain you requested is not known\b",
    r"\bstatus:\s*available\b",
    r"\bstatus:\s*free\b",
    r"\bis free\b",
    r"\bno data found\b",
    r"\bno object found\b",
    r"\bnothing found\b",
]
NEGATIVE_RE = re.compile("|".join(NEGATIVE_PATTERNS), re.IGNORECASE)

ERROR_PREFIXES = ("__ERROR__:", "__LIB_ERROR__:", "__NO_WHOIS__:")


@dataclass(frozen=True)
class DomainCheck:
    """
    Immutable container for a single domain availability check result.

    We use a frozen dataclass here so results can be safely passed around
    without worrying about accidental mutations. The 'raw' field is only
    populated when verbose mode is on — no point wasting memory otherwise.
    """
    domain: str
    status: str  # "available" | "taken" | "unknown"
    available: Optional[bool]  # True | False | None when unknown
    method: str  # "lib" | "cli"
    timestamp: str
    raw: Optional[str] = None  # only when verbose


def parse_args() -> argparse.Namespace:
    """
    Set up and parse command-line arguments.

    Nothing fancy here — just the standard argparse dance. We return the
    namespace directly since there's no complex validation needed at this stage.
    Domain validation happens later in parse_domains().
    """
    ap = argparse.ArgumentParser(description="Check domain(s) availability and optionally monitor.")
    ap.add_argument(
        "-d", "--domain",
        required=True,
        help="Domain(s) to check, comma-separated (e.g., 'a.com,b.org')"
    )
    ap.add_argument(
        "-t", "--interval",
        type=float,
        default=None,
        help="Interval in minutes for continuous monitoring (e.g., 0.25 = 15 sec)"
    )
    ap.add_argument("-o", "--output", default="", help="Path to log file (optional)")
    ap.add_argument("-v", "--verbose", action="store_true", help="Display full whois response details")
    ap.add_argument("--use-cli", action="store_true", help="Use system whois instead of python-whois library")
    ap.add_argument("--json", action="store_true", help="Output results as JSON")
    ap.add_argument("--timeout", type=int, default=15, help="Timeout seconds for CLI whois (default 15)")
    return ap.parse_args()


def normalize_domain(domain: str) -> str:
    """
    Clean up a domain string for consistent processing.

    Strips whitespace, lowercases everything, and removes trailing dots
    (which are technically valid in DNS but will confuse most whois servers).
    """
    d = domain.strip().lower()
    if d.endswith("."):
        d = d[:-1]
    return d


def validate_domain(domain: str) -> bool:
    """
    Quick sanity check for domain format.

    This isn't meant to be exhaustive — just catches obvious garbage like
    empty strings or stuff with invalid characters. The regex allows standard
    domain patterns; it won't catch every edge case but works for 99% of inputs.
    """
    return bool(DOMAIN_RE.match(domain))


def parse_domains(domain_str: str) -> List[str]:
    """
    Parse a comma-separated list of domains into a clean, validated list.

    Does the full pipeline: split by comma, normalize each one, validate format,
    remove duplicates while keeping the original order. Exits with an error if
    anything looks wrong — better to fail fast than check garbage domains.
    """
    domains = [normalize_domain(d) for d in domain_str.split(",") if d.strip()]
    invalid = [d for d in domains if not validate_domain(d)]
    if invalid:
        sys.stderr.write(f"Invalid domain format: {', '.join(invalid)}\n")
        sys.exit(1)
    if not domains:
        sys.stderr.write("No valid domains provided\n")
        sys.exit(1)
    # de-dup but preserve order
    seen = set()
    out = []
    for d in domains:
        if d not in seen:
            out.append(d)
            seen.add(d)
    return out


def whois_cli_raw(domain: str, timeout: int = 15) -> Tuple[Optional[str], Optional[str]]:
    """
    Run the system's whois command and capture its output.

    Returns a tuple of (raw_output, error). If everything went fine, error is None.
    We combine stdout and stderr because some whois servers are weird and write
    useful info to stderr even on success. The timeout prevents hanging forever
    on unresponsive servers — 15 seconds is usually plenty.
    """
    try:
        proc = subprocess.run(
            ["whois", domain],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        text = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        if proc.returncode != 0 and not text:
            return None, f"__NO_WHOIS__: whois exited with code {proc.returncode}"
        # Some whois servers write to stderr with returncode 0; keep text either way.
        return text, None
    except subprocess.TimeoutExpired:
        return None, "__ERROR__: CLI whois timed out"
    except FileNotFoundError:
        return None, "__NO_WHOIS__: `whois` command not found"
    except Exception as e:
        return None, f"__ERROR__: {e}"


def _safe_get(mapping_or_obj: Any, key: str) -> Any:
    """
    Safely extract a value from either a dict or an object.

    The python-whois library is inconsistent across versions — sometimes it
    returns a dict, sometimes a custom object with attributes. This helper
    handles both cases without blowing up. Returns None if the key doesn't exist.
    """
    if mapping_or_obj is None:
        return None
    if isinstance(mapping_or_obj, dict):
        return mapping_or_obj.get(key)
    # python-whois returns a custom object with attributes in some versions
    return getattr(mapping_or_obj, key, None)


def whois_lib_raw(domain: str) -> Tuple[Optional[str], Optional[str], Optional[Any]]:
    """
    Query whois using the python-whois library (if installed).

    Returns (raw_text, error, parsed_object). The parsed object is useful because
    the library does some work to extract structured fields like registrar,
    creation_date, etc. We try to get the raw text from the .text attribute first,
    but fall back to stringifying the whole thing if that's not available.

    If the library isn't installed, we return an error and let the caller fall
    back to the CLI approach.
    """
    try:
        import whois  # python-whois
    except Exception:
        return None, "__NO_LIB__: python-whois not installed", None

    try:
        data = whois.whois(domain)
        raw = getattr(data, "text", None)
        if raw is None:
            raw = str(data)
        return str(raw), None, data
    except Exception as e:
        return None, f"__LIB_ERROR__: {e}", None


def available_from_raw(raw_text: str) -> bool:
    """
    Check if raw whois output indicates the domain is available.

    We look for common "not found" patterns that registries use. This is
    inherently heuristic — different TLDs phrase it differently, but these
    patterns cover the vast majority of cases. Returns True if it looks
    available, False otherwise.
    """
    return bool(raw_text and NEGATIVE_RE.search(raw_text))


def infer_from_lib(parsed: Any, raw: str) -> Optional[bool]:
    """
    Try to determine availability from python-whois parsed data.

    This is deliberately conservative — we only return True (available) if we
    see explicit "not found" patterns, and only return False (taken) if there's
    strong evidence like a registrar name or creation date. If it's ambiguous,
    we return None to signal "I don't know, try something else."

    Why so careful? False positives on "available" could lead someone to think
    they can register a domain that's actually taken. Better to be uncertain
    than wrong.
    """
    if raw and NEGATIVE_RE.search(raw):
        return True

    domain_name = _safe_get(parsed, "domain_name")
    creation_date = _safe_get(parsed, "creation_date")
    status = _safe_get(parsed, "status")
    registrar = _safe_get(parsed, "registrar")

    # Normalize list-ish values
    def has_value(v: Any) -> bool:
        if v is None:
            return False
        if isinstance(v, (list, tuple, set)):
            return any(x for x in v)
        return bool(v)

    # Strong signals of "taken"
    if has_value(domain_name) or has_value(creation_date) or has_value(status) or has_value(registrar):
        return False

    # Not enough evidence either way (avoid false "available")
    return None


def check_once(domain: str, use_cli: bool, timeout: int) -> Tuple[Optional[bool], str, str]:
    """
    Perform a single availability check for a domain.

    This is the main workhorse. By default, it tries python-whois first (faster,
    parsed data), and falls back to CLI whois if the library isn't available or
    gives ambiguous results. If use_cli is True, it skips straight to CLI.

    Returns (is_available, method_used, raw_output). The is_available can be
    None if we genuinely can't tell — happens sometimes with weird TLDs or
    network errors.
    """
    if not use_cli:
        raw, err, parsed = whois_lib_raw(domain)
        if err is None and raw is not None:
            inferred = infer_from_lib(parsed, raw)
            if inferred is not None:
                return inferred, "lib", raw
            # fall through to CLI for confirmation when lib is ambiguous
        elif err is not None:
            # fall through to CLI if lib failed
            pass

    raw_cli, err_cli = whois_cli_raw(domain, timeout=timeout)
    if err_cli is not None:
        return None, "cli", err_cli
    assert raw_cli is not None
    return available_from_raw(raw_cli), "cli", raw_cli


def log_line(path: str, text: str) -> str:
    """
    Append a timestamped line to the log file.

    Creates parent directories if needed (handy when someone specifies a path
    like ~/logs/domains/check.log that doesn't exist yet). Returns the formatted
    line so the caller can use it if needed. If path is empty, just formats and
    returns without writing anywhere.
    """
    ts = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {text}\n"
    if path:
        dirname = os.path.dirname(path)
        if dirname:
            os.makedirs(dirname, exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(line)
    return line


def to_check(domain: str, available: Optional[bool], method: str, raw: str, include_raw: bool) -> DomainCheck:
    """
    Build a DomainCheck result object from raw check data.

    Translates the boolean available (True/False/None) into a human-readable
    status string. The include_raw flag controls whether we stuff the full
    whois response into the result — only needed for verbose/debug output.
    """
    ts_iso = dt.datetime.now().isoformat()
    if available is True:
        status = "available"
    elif available is False:
        status = "taken"
    else:
        status = "unknown"
    return DomainCheck(
        domain=domain,
        status=status,
        available=available,
        method=method,
        timestamp=ts_iso,
        raw=raw if include_raw else None,
    )


def output_results(checks: List[DomainCheck], as_json: bool) -> None:
    """
    Print results to stdout in the requested format.

    JSON mode outputs a single object for one domain, or an array for multiple.
    Plain mode outputs tab-separated lines (easy to pipe to cut, awk, etc.).
    We flush explicitly to make sure output appears immediately, which matters
    when piping to other commands or running in continuous mode.
    """
    if as_json:
        payload: Any
        if len(checks) == 1:
            payload = checks[0].__dict__
        else:
            payload = [c.__dict__ for c in checks]
        print(json.dumps(payload))
    else:
        for c in checks:
            print(f"{c.domain}\t{c.status}")
    sys.stdout.flush()


def main() -> None:
    """
    Entry point — parse args and run the check loop.

    Two modes of operation: one-shot (default) runs once and exits, loop mode
    (when -t is specified) runs continuously at the given interval. The loop
    uses monotonic time to avoid drift — if a check takes longer than expected,
    we don't pile up delays.

    In loop mode, we print a header so users know what's happening. In one-shot
    or JSON mode, we keep output minimal for easy scripting.
    """
    args = parse_args()
    domains = parse_domains(args.domain)

    loop_mode = args.interval is not None
    if loop_mode:
        interval_minutes = max(0.01, float(args.interval))
        interval_sec = interval_minutes * 60.0
    else:
        interval_sec = 0.0

    if not args.json and loop_mode:
        print(f"Watching domain(s): {', '.join(domains)}")
        print(f"Interval: {args.interval} minute(s)")
        if args.output:
            print(f"Logging to: {args.output}")
        print(f"Method: {'CLI' if args.use_cli else 'python-whois first, then CLI fallback'}")
        print("Press Ctrl+C to stop.\n")

    next_run = time.monotonic()

    while True:
        checks: List[DomainCheck] = []

        for domain in domains:
            avail, method, raw = check_once(domain, use_cli=args.use_cli, timeout=args.timeout)

            if args.verbose and not args.json:
                print(f"--- {domain} ---")
                print(raw)
                print()

            check = to_check(domain, avail, method, raw, include_raw=args.verbose)
            checks.append(check)

            if args.output:
                log_line(args.output, f"{domain} -> {check.status.upper()} (via {method})")

        output_results(checks, as_json=args.json)

        if not loop_mode:
            break

        next_run += interval_sec
        sleep_for = next_run - time.monotonic()
        if sleep_for > 0:
            time.sleep(sleep_for)
        else:
            # If we fell behind, reschedule from now to avoid runaway drift
            next_run = time.monotonic()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        if "--json" not in sys.argv:
            print("\nStopped by user.")
