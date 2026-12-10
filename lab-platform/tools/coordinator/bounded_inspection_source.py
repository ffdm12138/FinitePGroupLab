"""Fixed bounded-inspection source rendering, independent of output parsing.

The historical renderer and its error class are unchanged. No native evidence,
ledger, parsed declaration, acceptance flag, or mathematics is issued here.
"""
from __future__ import annotations

import json
import re
from typing import Mapping

from bounded_inspection_contract import InspectionError, limits_checked, need


_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\Z")


_DECLARATION = re.compile(r"[A-Za-z_π][A-Za-z0-9_π]*(?:\.[A-Za-z_π][A-Za-z0-9_π]*)*\Z")


def _render_source(template: str, *, exports: list[str], scope: list[str],
                     limits: Mapping[str, int]) -> str:
    def names(xs):
        return "#[" + ", ".join(json.dumps(x, ensure_ascii=False) + ".toName" for x in xs) + "]"
    policy = "Json.mkObj [" + ", ".join(
        "(" + json.dumps(k) + ", toJson (" + str(v) + " : Nat))" for k, v in limits.items()) + "]"
    result = template.replace("__IMPORTS__", "\n".join("import " + n for n in scope))
    for key, value in {"EXPORTS": names(exports), "SCOPE": names(scope), "POLICY_JSON": policy,
                       **{k.upper(): str(v) for k, v in limits.items()}}.items():
        result = result.replace("__" + key + "__", value)
    need(not re.search(r"__[A-Z_]+__", result), "TEMPLATE_PLACEHOLDER")
    return result


def render_inspector(template: str, *, exports: list[str], scope: list[str],
                     limits: Mapping[str, int]) -> str:
    limits = limits_checked(dict(limits))
    need(exports and scope and len(exports) <= limits["max_declarations"]
         and len(scope) <= limits["max_declarations"], "QUERY_BUDGET")
    need(all(type(n) is str and bool(_DECLARATION.fullmatch(n)) for n in exports)
         and all(type(n) is str and bool(_MODULE.fullmatch(n)) for n in scope),
         "SOURCE_NAME_NOT_PLAIN_FQN")
    return _render_source(template, exports=exports, scope=scope, limits=limits)


def render_signed_inspector_41fc(template: str, *, exports: list[str], scope: list[str],
                     limits: Mapping[str, int]) -> str:
    """Exact ASCII input and output contract of the signed 41fc renderer."""
    limits = limits_checked(dict(limits))
    need(exports and scope and len(exports) <= limits["max_declarations"]
         and len(scope) <= limits["max_declarations"], "QUERY_BUDGET")
    need(all(type(n) is str and bool(_MODULE.fullmatch(n)) for n in [*exports, *scope]),
         "SOURCE_NAME_NOT_PLAIN_FQN")
    # Both accepted name vectors are ASCII; ensure_ascii=False produces the
    # identical JSON spelling here while the current renderer also supports pi.
    return _render_source(template, exports=exports, scope=scope, limits=limits)
