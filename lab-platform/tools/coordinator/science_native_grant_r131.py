"""Compatibility names for the original science grant contract.

The actual read-only grant validation belongs to the direct source-domain owner.
The retained function signatures, reason strings and witness fields are retained.
"""
from native_grant_evidence import (
    _SCIENCE_GRANT_SCHEMA as SCHEMA,
    _science_need as need,
    _science_registration_api as registration_api,
    _science_applies as applies,
    _science_event_ref as event_ref,
    _science_registration_event as _registration_event,
    _science_request as _request,
    _science_interval as _interval,
    _science_grant_owner as grant_owner,
)
