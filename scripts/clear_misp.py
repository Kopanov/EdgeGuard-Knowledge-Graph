#!/usr/bin/env python3
"""
EdgeGuard - Clear MISP Events Script

Clears all EdgeGuard-created events from MISP while preserving:
- Taxonomies
- Organizations
- Non-EdgeGuard events
- Users and roles

A full clear pages the MISP index until it lists no EdgeGuard event (the clear of ``edgeguard clear misp``) and
exits 1 when it cannot show that. Only such a verified full clear also clears the collector checkpoints;
``--old``, ``--dry-run`` and a failed or partial clear keep them.

Usage:
    python3 clear_misp.py [--dry-run] [--force]
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import argparse
import logging
from datetime import datetime
from typing import Dict, List, Optional

import requests
import urllib3

import baseline_clean
from baseline_clean import misp_delete_read_timeout_sec
from config import MISP_API_KEY, MISP_URL, SSL_VERIFY, apply_misp_http_host_header

if not SSL_VERIFY:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)


class MISPClearer:
    """
    Clears EdgeGuard events from MISP.

    Safe deletion:
    - Only deletes events with 'EdgeGuard' in the name
    - Preserves taxonomies, orgs, and other system data
    """

    def __init__(self, url: str = None, api_key: str = None, verify_ssl: Optional[bool] = None):
        self.url = url or MISP_URL
        self.api_key = api_key or MISP_API_KEY
        # EDGEGUARD_SSL_VERIFY / SSL_VERIFY, as every other MISP client reads it (config.SSL_VERIFY).
        self.verify_ssl = SSL_VERIFY if verify_ssl is None else verify_ssl
        self.session = requests.Session()
        self.session.headers.update(
            {"Authorization": self.api_key, "Accept": "application/json", "Content-Type": "application/json"}
        )
        apply_misp_http_host_header(self.session)
        self.deleted_count = 0
        self.error_count = 0

    def list_edgeguard_events(self) -> Optional[List[Dict]]:
        """
        List every EdgeGuard-created event: pages ``/events/index?searchall=EdgeGuard`` and keeps the events whose
        info names EdgeGuard.

        Returns:
            List of event dicts with id, info, date; ``None`` when the listing failed (a status other than 200, a
            redirect included, an exception, or no end of the index within the safety cap). It read one page of
            1,000 events and answered an empty list on a failure, which the callers took for "nothing to delete".
        """
        events: List[Dict] = []
        seen: set = set()
        page_size = baseline_clean.MISP_CLEAR_PAGE_SIZE
        try:
            for page in range(1, baseline_clean.MISP_CLEAR_MAX_ROUNDS + 1):
                response = baseline_clean.fetch_misp_edgeguard_index(
                    self.session, self.url, self.verify_ssl, page, page_size
                )
                if response.status_code != 200:
                    logger.error(f"Failed to list events: HTTP {response.status_code}")
                    return None
                rows = baseline_clean.misp_index_rows(response.json())
                new_rows = [r for r in rows if baseline_clean.misp_index_row_id(r) not in seen]
                for event in new_rows:
                    eid = baseline_clean.misp_index_row_id(event)
                    seen.add(eid)
                    body = event.get("Event", event) if isinstance(event, dict) else {}
                    info = str(body.get("info") or "")
                    if eid and "EdgeGuard" in info:
                        events.append(
                            {
                                "id": eid,
                                "info": info,
                                "date": body.get("date"),
                                "attribute_count": body.get("attribute_count", 0),
                            }
                        )
                # The end: a page that is not full, or one that brings nothing new (a MISP that ignores the paging
                # answers the whole listing on every page).
                if len(rows) < page_size or not new_rows:
                    logger.info(f"Found {len(events)} EdgeGuard events")
                    return events
        except Exception as e:
            logger.error(f"Error listing events: {type(e).__name__}: {e}")
            return None
        logger.error(f"Failed to list events: no end of the index within {baseline_clean.MISP_CLEAR_MAX_ROUNDS} pages")
        return None

    def delete_event(self, event_id: str) -> bool:
        """
        Delete a single event by ID.

        Args:
            event_id: MISP event ID

        Returns:
            True only on HTTP 200. A redirect is not followed and is a failure: followed, it answered 200 from the
            login page (an API key without delete rights) and the event, still in MISP, counted as deleted.
        """
        try:
            # MISP deletes an event's attributes inside the request; a 150,000-attribute event
            # outlasts 30 s (2026-10, see baseline_clean.misp_delete_read_timeout_sec).
            response = self.session.delete(
                f"{self.url}/events/{event_id}",
                verify=self.verify_ssl,
                timeout=(15, misp_delete_read_timeout_sec()),
                allow_redirects=False,
            )

            if response.status_code == 200:
                logger.info(f"✅ Deleted event {event_id}")
                return True
            logger.error(f"❌ Failed to delete event {event_id}: HTTP {response.status_code}")
            return False

        except Exception as e:
            logger.error(f"❌ Error deleting event {event_id}: {e}")
            return False

    def clear_all(self, dry_run: bool = False) -> Dict:
        """
        Clear all EdgeGuard events from MISP: pages the index until it lists no EdgeGuard event
        (``baseline_clean.clear_misp_edgeguard_events``, the clear of ``edgeguard clear misp``).

        Args:
            dry_run: If True, only show what would be deleted

        Returns:
            Dict with deletion summary; ``success`` (and ``verified``) only when the clear showed that no
            EdgeGuard event is left.
        """
        logger.info("=" * 60)
        logger.info("🧹 MISP Clear Operation")
        logger.info("=" * 60)

        if dry_run:
            events = self.list_edgeguard_events()
            if events is None:
                return {"success": False, "deleted": 0, "errors": 1, "message": "Could not list the events"}
            logger.info("\nEvents to (DRY RUN):")
            for event in events:
                logger.info(f"  - [{event['id']}] {event['info']} ({event['attribute_count']} attributes)")
            logger.info(f"\n🔍 Dry run complete. Would delete {len(events)} events.")
            return {"success": True, "deleted": 0, "errors": 0, "would_delete": len(events), "dry_run": True}

        logger.info("This will NOT affect taxonomies, organizations, or other system data.")
        try:
            result = baseline_clean.clear_misp_edgeguard_events(
                self.session, self.url, self.verify_ssl, delete_event=self.delete_event
            )
        except Exception as e:
            logger.error(f"MISP clear failed: {type(e).__name__}: {e}")
            return {"success": False, "verified": False, "deleted": 0, "errors": 1}

        self.deleted_count = result.deleted
        self.error_count = result.failed
        failure = result.failure()
        if failure:
            logger.error(failure)
        else:
            logger.info("✅ " + result.summary())
        return {
            "success": failure is None,
            "verified": failure is None,
            "deleted": result.deleted,
            "errors": result.failed,
            "total": result.expected,
        }

    def clear_old_events(self, days: int = 30, dry_run: bool = False) -> Dict:
        """
        Clear EdgeGuard events older than specified days.

        Args:
            days: Delete events older than this many days
            dry_run: If True, only show what would be deleted

        Returns:
            Dict with deletion summary
        """
        from datetime import timedelta, timezone

        cutoff_date = datetime.now(timezone.utc) - timedelta(days=days)

        logger.info("=" * 60)
        logger.info(f"🧹 MISP Clear Old Events (>{days} days)")
        logger.info("=" * 60)

        # List EdgeGuard events
        events = self.list_edgeguard_events()
        if events is None:
            return {"success": False, "deleted": 0, "errors": 1, "message": "Could not list the events"}

        # Filter by age
        old_events = []
        undated = 0
        for event in events:
            try:
                event_date = datetime.strptime(event["date"], "%Y-%m-%d").replace(tzinfo=timezone.utc)
                if event_date < cutoff_date:
                    old_events.append(event)
            except (ValueError, KeyError, TypeError):
                # 2026-12-25: kept. Its age is unknown, and a deletion cannot be undone.
                undated += 1
        if undated:
            logger.warning(f"{undated} EdgeGuard event(s) without a readable date are kept")

        if not old_events:
            logger.info(f"No EdgeGuard events older than {days} days found")
            return {"success": True, "deleted": 0, "errors": 0, "message": f"No events older than {days} days"}

        # Show events to be deleted
        logger.info(f"\nEvents to {'DELETE' if not dry_run else '(DRY RUN)'}:")
        for event in old_events:
            logger.info(f"  - [{event['id']}] {event['info']} ({event['date']})")

        if dry_run:
            logger.info(f"\n🔍 Dry run complete. Would delete {len(old_events)} old events.")
            return {"success": True, "deleted": 0, "errors": 0, "would_delete": len(old_events), "dry_run": True}

        # Delete old events
        deleted = 0
        errors = 0

        for event in old_events:
            if self.delete_event(event["id"]):
                deleted += 1
            else:
                errors += 1

        logger.info("\n" + "=" * 60)
        logger.info("✅ MISP Clear Old Events Complete")
        logger.info("=" * 60)
        logger.info(f"Deleted: {deleted} events")
        logger.info(f"Errors: {errors}")

        return {"success": errors == 0, "deleted": deleted, "errors": errors, "total": len(old_events)}


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Clear EdgeGuard events from MISP",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 clear_misp.py --dry-run          # Preview what would be deleted
  python3 clear_misp.py --force            # Delete all EdgeGuard events
  python3 clear_misp.py --old 7            # Delete events older than 7 days
        """,
    )
    parser.add_argument("--dry-run", "-n", action="store_true", help="Show what would be deleted without deleting")
    parser.add_argument("--force", "-f", action="store_true", help="Skip confirmation and delete immediately")
    parser.add_argument("--old", "-o", type=int, metavar="DAYS", help="Delete events older than DAYS days")

    args = parser.parse_args()

    # Require explicit action
    if not args.dry_run and not args.force and args.old is None:
        parser.print_help()
        print("\n⚠️  No action specified. Use --dry-run to preview, --force to delete, or --old DAYS for old events.")
        sys.exit(1)

    clearer = MISPClearer()

    if args.old is not None:
        result = clearer.clear_old_events(days=args.old, dry_run=args.dry_run)
    else:
        result = clearer.clear_all(dry_run=args.dry_run)

    # The checkpoints (MITRE ETag, cursors, the OTX retry list, report_pending) are cleared only after a full clear
    # that showed no EdgeGuard event is left: after a failed listing, a partial clear or an --old run MISP still
    # holds events, and report_pending lists records whose push is still to be retried.
    if result.get("verified") and args.old is None and not args.dry_run:
        try:
            from baseline_checkpoint import clear_checkpoint

            clear_checkpoint(include_incremental=True)
            logger.info("Cleared baseline checkpoint + incremental cursors (full reset)")
        except Exception as e:
            logger.error(
                "Could not clear the checkpoints (%s: %s); run `edgeguard checkpoint clear --include-incremental`",
                type(e).__name__,
                e,
            )
            sys.exit(1)
    elif not args.dry_run and args.old is None:
        logger.error("MISP clear not verified: the checkpoints are kept. Run the clear again")

    # Exit with appropriate code
    if result.get("success"):
        sys.exit(0)
    else:
        sys.exit(1)


if __name__ == "__main__":
    main()
