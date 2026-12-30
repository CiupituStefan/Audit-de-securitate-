"""Sprint 20: every kind of event the code records is classified and has a name.

The actions are read from the code itself: every call that ends in ``record_event``, with
the helpers in between, so a new action that nobody classified fails here."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import get_args

from app.core.client_fixes import FixUpdateKind
from app.core.client_risks import FollowUpdateKind
from app.core.i18n import SUPPORTED_LOCALES, catalog
from app.core.security_log import (
    ABOUT_ORGANIZATION,
    DOWNLOADS,
    KINDS,
    OWN_CLIENT,
    OWN_FIRM,
    About,
    ClientView,
    LogCategory,
    shown_details,
)
from app.schemas.audits import LogActorKind
from app.schemas.reports import TransitionIn
from app.services.security_log.files import COLUMNS

APP = Path(__file__).resolve().parent.parent / "app"

# Where the action comes from a value of the request: the values it can take.
FROM_REQUEST = {
    ("api/routes/client_risks.py", "client_risk.{}"): {k.value for k in FollowUpdateKind},
    ("api/routes/client_fixes.py", "client_fix.{}"): {k.value for k in FixUpdateKind},
    ("api/routes/reports.py", "report.{}"): {
        *get_args(TransitionIn.model_fields["action"].annotation)
    },
}


def _functions(tree: ast.Module) -> list[ast.FunctionDef]:
    return [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)]


def _name(call: ast.Call) -> str:
    return getattr(call.func, "id", getattr(call.func, "attr", ""))


def _patterns(node: ast.expr, params: set[str]) -> tuple[set[str], str | None]:
    """The actions an expression gives, or the pattern it makes of a parameter."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {node.value}, None
    if isinstance(node, ast.IfExp):
        a, pa = _patterns(node.body, params)
        b, pb = _patterns(node.orelse, params)
        return a | b, pa or pb
    if isinstance(node, ast.Name | ast.Attribute):
        return set(), "{}"
    if isinstance(node, ast.JoinedStr):
        text = "".join(
            str(p.value) if isinstance(p, ast.Constant) else "{}"
            for p in node.values
        )  # fmt: skip
        return set(), text
    raise AssertionError(f"line {node.lineno}: an action this test cannot read")


def _argument(call: ast.Call, function: ast.FunctionDef, name: str) -> ast.expr | None:
    for k in call.keywords:
        if k.arg == name:
            return k.value
    names = [a.arg for a in [*function.args.posonlyargs, *function.args.args]]
    if name in names and names.index(name) < len(call.args):
        return call.args[names.index(name)]
    return None


def _parameters(function: ast.FunctionDef | None) -> set[str]:
    if function is None:
        return set()
    return {a.arg for a in [*function.args.args, *function.args.kwonlyargs]}


def recorded_actions() -> set[str]:
    trees = {
        str(p.relative_to(APP)): ast.parse(p.read_text(encoding="utf-8")) for p in APP.rglob("*.py")
    }
    found: set[str] = set()
    # (file or None for every file, function name, parameter, pattern)
    helpers: list[tuple[str, ast.FunctionDef, str, str]] = []

    def add(file: str, function: ast.FunctionDef | None, node: ast.expr, outer: str) -> None:
        params = (
            {a.arg for a in [*function.args.args, *function.args.kwonlyargs]} if function else set()
        )
        actions, pattern = _patterns(node, params)
        found.update(outer.format(a) for a in actions)
        if pattern is None:
            return
        whole = outer.format(pattern)
        if any(isinstance(n, ast.Attribute) for n in ast.walk(node)):
            found.update(whole.format(v) for v in FROM_REQUEST[file, whole])
            return
        assert function is not None, (file, node.lineno)
        names = [n.id for n in ast.walk(node) if isinstance(n, ast.Name)]
        for name in names:
            if name in params:
                helpers.append((file, function, name, whole))
                return
        for name in names:  # a local variable: what it is given in this function
            given = [
                a.value
                for a in ast.walk(function)
                if isinstance(a, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == name for t in a.targets)
            ]
            assert given, (file, node.lineno, name)
            for value in given:
                add(file, function, value, whole)
            return
        raise AssertionError((file, node.lineno))

    def calls(
        file: str, name: str, function: ast.FunctionDef | None, param: str, outer: str
    ) -> None:
        for f in _functions(trees[file]):
            for c in ast.walk(f):
                if isinstance(c, ast.Call) and _name(c) == name:
                    if function is None:
                        value = next(k.value for k in c.keywords if k.arg == "action")
                    else:
                        value = _argument(c, function, param)
                        if value is None:
                            continue
                    add(file, f, value, outer)

    for file in trees:
        if file != "services/audit.py":
            calls(file, "record_event", None, "action", "{}")
    done: set[tuple[str, str, str, str]] = set()
    while helpers:
        file, function, param, outer = helpers.pop()
        key = (file, function.name, param, outer)
        if key in done:
            continue
        done.add(key)
        private = function.name.startswith("_")
        module = Path(file).stem
        calls(file, function.name, function, param, outer)
        for other, tree in trees.items():
            if other == file:
                continue
            for n in ast.walk(tree):
                if not isinstance(n, ast.ImportFrom):
                    continue
                for a in n.names:
                    if (n.module or "").endswith("." + module) and a.name == function.name:
                        calls(other, a.asname or a.name, function, param, outer)
                    elif a.name == module and not private:
                        calls(other, function.name, function, param, outer)
    return found


def test_every_recorded_action_is_classified_and_nothing_else_is() -> None:
    recorded = recorded_actions()
    assert len(recorded) > 250
    assert recorded - set(KINDS) == set(), "say in app/core/security_log.py who may see it"
    assert set(KINDS) - recorded == set(), "no longer recorded by the code"


def test_every_kind_has_a_name_in_both_languages() -> None:
    for lang in SUPPORTED_LOCALES:
        words = catalog(lang)
        names = {a: words.get(f"log.{a}", "") for a in KINDS}
        assert [a for a, n in names.items() if not n] == []
        # Two kinds with one name could not be told apart on the page.
        assert len(set(names.values())) == len(names)
        assert {k.removeprefix("log.") for k in words if k.startswith("log.")} == set(KINDS)
        for group, values in (
            ("category", LogCategory),
            ("actor", LogActorKind),
            ("outcome", ("success", "failure", "denied")),
            ("column", COLUMNS),
        ):
            assert all(words.get(f"security_log.{group}.{v}") for v in values)


def test_the_rules_do_not_contradict_each_other() -> None:
    for action, k in KINDS.items():
        if k.private:  # nobody but the platform, so nothing says who else might
            assert (k.about, k.client, k.firm_only) == (About.NOBODY, ClientView.NOTHING, False), (
                action
            )
        if k.firm_only:
            assert k.about != About.CLIENT and k.client == ClientView.NOTHING, action
        if k.client == ClientView.LOG:
            assert k.about in (About.CLIENT, About.ORGANIZATION), action
    assert not OWN_CLIENT - OWN_FIRM
    assert not (OWN_FIRM | ABOUT_ORGANIZATION) & {a for a, k in KINDS.items() if k.private}
    # What the person did with their own account, and the platform's own events.
    assert {"person.copy", "person.removed", "person.removal_approve"} & OWN_FIRM == set()
    # Every way to take a file of the client's along is told to it.
    taken = {a for a in KINDS if a.endswith("download")}
    assert taken - DOWNLOADS == set()
    # The data of a report that is being written is the audit team's own.
    assert {"report.snapshot_download"} == DOWNLOADS - ABOUT_ORGANIZATION


def test_free_text_is_never_shown_to_the_other_side() -> None:
    for action in KINDS:
        assert not {"reason", "note", "error", "changes"} & shown_details(action, of_others=True)
