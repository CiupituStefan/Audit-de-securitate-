"""Words of Sprint 21: what became of a change of address and of a platform administrator's
right."""

from __future__ import annotations

from enum import StrEnum

# Wrong passwords and codes in a row that end the session they were given in (R133).
WRONG_ANSWERS = 5
# After a sign-in with a recovery code, how long it counts as the second proof for what a
# person does who lost the device.
RECOVERY_MINUTES = 15

# From how many recovery codes left on the person is warned.
FEW_CODES = 2
REASON_MIN = 10
REASON_MAX = 1000


class MfaMethod(StrEnum):
    """What proved the person besides the password when the session was opened."""

    TOTP = "totp"
    RECOVERY_CODE = "recovery_code"
    KEY = "key"
    PASSKEY = "passkey"  # a key that checked the person: no password was asked for


class EmailChangeOutcome(StrEnum):
    DONE = "done"
    STOPPED = "stopped"  # from the old address
    WITHDRAWN = "withdrawn"  # by the person, signed in
    REPLACED = "replaced"  # by a newer request
    TAKEN = "taken"  # another account has the address
    EXPIRED = "expired"


class GrantVia(StrEnum):
    APPLICATION = "application"
    COMMAND_LINE = "command_line"
    EARLIER = "earlier"  # before Sprint 21


class GrantOutcome(StrEnum):
    REFUSED = "refused"
    WITHDRAWN = "withdrawn"
    DECLINED = "declined"  # by the person
    EXPIRED = "expired"
    ENDED = "ended"  # the right was taken back or given up


class GrantState(StrEnum):
    PROPOSED = "proposed"  # another administrator decides
    APPROVED = "approved"  # the person accepts
