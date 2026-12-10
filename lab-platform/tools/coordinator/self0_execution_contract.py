"""Exact existing SELF0 command and immutable historical provider identity.

This pure contract grants no scheduling or proof authority. Actual current
provider verification belongs to the provider's execution-facing API.
"""
from __future__ import annotations



_SELF0_TARGET = "FinitePGroups/FrontierR4/SelfZeroSquareZeroActualFactorClass.lean"

_SELF0_TAG = "P02_SELF0_NATIVE_FOUR_PARENT_V4"

_SELF0_R12121_RUNNER_SHA256 = "026f017955806db7a9f462deb54e4332222297d4c663ab619dc9bac290eeb96d"

def _self0_command(argv):
    return list(argv) == [_SELF0_TAG, _SELF0_TARGET] if isinstance(argv, (list, tuple)) else False
