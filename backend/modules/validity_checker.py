"""
validity_checker.py - Module 2: certificate validity checker.

Compares the certificate's notBefore / notAfter dates with the current time.
This checks DATES ONLY. It says nothing about trust, hostname or strength.
"""
from datetime import datetime, timedelta, timezone

from config import EXPIRY_WARNING_DAYS
from modules.statuses import ERROR, FAILED, PASSED, WARNING


def _error(message: str) -> dict:
    """A check that could not run is ERROR, never PASSED."""
    return {
        "check": "validity",
        "status": ERROR,
        "state": "UNKNOWN",
        "message": message,
        "explanation": "The validity period could not be evaluated, so this "
                       "check gives no assurance either way.",
        "not_before": None,
        "not_after": None,
        "days_remaining": None,
        "days_since_expiry": None,
        "days_until_valid": None,
    }


def check_validity(parsed: dict, now: datetime = None,
                   warning_days: int = EXPIRY_WARNING_DAYS) -> dict:
    """
    parsed : dictionary from parse_certificate() (ISO date strings)
    now    : current time (timezone-aware). Defaults to the real UTC time.
             Tests pass a fixed value so results are repeatable.
    """
    # 1. Read the two dates. Any problem here is an ERROR, not a pass.
    try:
        not_before = datetime.fromisoformat(parsed["not_before"])
        not_after = datetime.fromisoformat(parsed["not_after"])
    except (KeyError, TypeError, ValueError):
        return _error("Validity dates are missing or unreadable.")

    if now is None:
        now = datetime.now(timezone.utc)

    # 2. Refuse naive datetimes: comparing naive and aware raises errors
    #    and hides time zone bugs.
    if not_before.tzinfo is None or not_after.tzinfo is None or now.tzinfo is None:
        return _error("Dates must include a time zone (UTC).")

    # 3. A certificate that ends before it begins is nonsense.
    if not_after < not_before:
        return _error("The certificate's end date is before its start date.")

    result = {
        "check": "validity",
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": None,
        "days_since_expiry": None,
        "days_until_valid": None,
    }

    # 4. Not yet valid (strictly before the start moment).
    if now < not_before:
        result.update(
            status=FAILED, state="NOT_YET_VALID",
            days_until_valid=(not_before - now).days,
            message="Certificate is not valid yet.",
            explanation="The current time is before the start of the validity "
                        "period. Either the certificate was deployed too early "
                        "or this computer's clock is wrong.",
        )
        return result

    # 5. Expired (strictly after the end moment; the end moment itself is valid).
    if now > not_after:
        result.update(
            status=FAILED, state="EXPIRED",
            days_since_expiry=(now - not_after).days,
            message="Certificate has expired.",
            explanation="The validity period has ended. The issuer no longer "
                        "vouches for this certificate, and browsers will reject it.",
        )
        return result

    # 6. Currently valid. Is the end close?
    remaining = not_after - now
    result["days_remaining"] = remaining.days
    if remaining <= timedelta(days=warning_days):
        result.update(
            status=WARNING, state="EXPIRING_SOON",
            message=f"Certificate expires within {warning_days} days.",
            explanation="The certificate is valid today but will expire soon. "
                        "Renew it before the end date to avoid an outage.",
        )
        return result

    result.update(
        status=PASSED, state="VALID",
        message="Certificate is within its validity period.",
        explanation="Today's date is between the start and end dates, with "
                    f"more than {warning_days} days remaining. This checks "
                    "dates only, not trust or security strength.",
    )
    return result