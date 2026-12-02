"""Explicit execution only; default command performs offline validation."""

import argparse
from datetime import datetime, timezone
from pathlib import Path
import time
from urllib.parse import urlsplit
from elasticsearch import Elasticsearch
from cloud_soc.aws.__main__ import endpoint, protected_key
from cloud_soc.portal.agent_status import parse_time
from cloud_soc.processing.worker import run_once


def page_limit(value):
    try:
        limit = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("Page limit must be an integer") from None
    if not 1 <= limit <= 10000:
        raise argparse.ArgumentTypeError("Page limit must be between 1 and 10000")
    return limit


def main(argv=None):
    parser = argparse.ArgumentParser(description="Metadata normalizer; detection runs in a separate worker")
    parser.add_argument("--start", required=True, help="Initial receipt-time floor, ISO8601 with zone")
    parser.add_argument("--state", default="state/processing/checkpoint.sqlite")
    parser.add_argument("--priority", action="store_true",
                        help="Separate explicit state/receipt floor/status for recent intake; original backlog remains visible")
    parser.add_argument("--fast-receipts", action="store_true",
                        help="Local experiment: 2s receipt grace, 15-minute overlap; use separate explicit state")
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--es-url")
    parser.add_argument("--ca-file")
    parser.add_argument("--api-key-file")
    parser.add_argument("--interval", type=int, default=60, help="Seconds between cycles; 10..3600, default 60")
    parser.add_argument("--window-minutes", type=int, default=5,
                        help="Receipt window advance; 1..60, default 5. Existing partial windows finish first; "
                             "the 15-minute overlap and page budget are preserved.")
    parser.add_argument("--linux-ssh-v2-start", help="Pinned receipt-time floor for new SSH formats; preserve earlier processing records")
    parser.add_argument('--web-site-v2-start', help='Opt-in site-preserving web normalization receipt floor; requires new explicit state')
    parser.add_argument("--max-pages", type=page_limit, default=1000,
                        help="Input page budget per cycle (200 documents/page); default 1000. "
                             "Larger receipt windows resume on the next cycle without skipping documents.")
    args = parser.parse_args(argv)
    try:
        start = parse_time(args.start)
        if (start is None or start >= datetime.now(timezone.utc) or (args.once and not args.run)
                or not 10 <= args.interval <= 3600 or not 1 <= args.window_minutes <= 60):
            raise ValueError()
        if args.priority and Path(args.state).resolve() == Path('state/processing/checkpoint.sqlite').resolve():
            raise ValueError('Priority processing requires separate explicit state')
        if args.linux_ssh_v2_start is not None:
            ssh_start = parse_time(args.linux_ssh_v2_start)
            if ssh_start is None or not start <= ssh_start <= datetime.now(timezone.utc):
                raise ValueError()
        if args.web_site_v2_start is not None:
            web_start = parse_time(args.web_site_v2_start)
            if web_start is None or not start <= web_start <= datetime.now(timezone.utc):
                raise ValueError()
            if Path(args.state).resolve() == Path('state/processing/checkpoint.sqlite').resolve():
                raise ValueError('Site normalization requires separate explicit state')
        if args.fast_receipts and (args.priority
                or Path(args.state).resolve() == Path('state/processing/checkpoint.sqlite').resolve()):
            raise ValueError('Fast receipts require a separate explicit state')
        if not args.run:
            print("Configuration valid. No network access. Detection requires a separate worker.")
            return 0
        url = endpoint(args.es_url)
        if args.fast_receipts and urlsplit(url).hostname not in ('127.0.0.1', '::1', 'localhost'):
            raise ValueError('Fast receipts require loopback HTTPS')
        key = protected_key(args.api_key_file)
        ca = Path(args.ca_file)
        if not ca.is_file():
            raise ValueError()
        state = Path(args.state)
        state.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with Elasticsearch(url, api_key=key, ca_certs=str(ca), request_timeout=15, max_retries=0) as client:
            while True:
                try:
                    result = run_once(client, state, args.start, max_pages=args.max_pages,
                                      ssh_v2_start=args.linux_ssh_v2_start, web_site_v2_start=args.web_site_v2_start, window_minutes=args.window_minutes,
                                      status_id='normalizer-priority' if args.priority else 'normalizer',
                                      **({'receipt_lag_seconds': 2} if args.fast_receipts else {}))
                    print("normalization_" + result["state"] + " checkpoint=" + result["checkpoint"], flush=True)
                except Exception:
                    print("normalization_failed; checkpoint retained; inspect permissions and service status", flush=True)
                    if args.once:
                        return 1
                if args.once:
                    return 0
                time.sleep(args.interval)
    except Exception:
        print("normalizer_configuration_or_connection_failed; no credentials or payloads printed")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
