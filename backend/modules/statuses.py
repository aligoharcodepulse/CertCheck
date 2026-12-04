"""
statuses.py - the five result statuses used by every CertCheck module.

Rule: a check that was not performed is NEVER reported as PASSED.
"""
PASSED = "PASSED"            # check ran and the certificate met the rule
FAILED = "FAILED"            # check ran and the certificate broke the rule
WARNING = "WARNING"          # check ran; not a failure, but needs attention
NOT_CHECKED = "NOT_CHECKED"  # check was not performed (e.g. revocation)
ERROR = "ERROR"              # check tried to run but could not finish

ALL_STATUSES = (PASSED, FAILED, WARNING, NOT_CHECKED, ERROR)