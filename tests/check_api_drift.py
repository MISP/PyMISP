#!/usr/bin/env python3
"""Check PyMISP API calls against MISP core controllers and optional OpenAPI spec.

Extracts literal/templated ``self._prepare_request(method, url, ...)`` calls from
``pymisp/api.py`` using Python's ``ast`` module and compares them against:

1. ``app/Controller/*Controller.php`` in a ``MISP/MISP`` checkout:
   - Missing controller actions (including inherited ``AppController`` methods
     and ``admin/`` prefixed ``admin_<action>`` methods).
   - HTTP verb mismatches against ``$this->request->allowMethod([...])`` and
     ``if (!$this->request->is(...)) { throw new MethodNotAllowedException... }``.
2. Optionally, an OpenAPI ``paths:`` YAML file (informational by default, since
   MISP's OpenAPI spec lists canonical REST verbs like ``PUT``/``DELETE`` on
   endpoints where MISP controllers also accept ``POST``).

Uses only the Python standard library so it can run with zero extra dependencies.
"""

from __future__ import annotations

import argparse
import ast
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import sys
from typing import Literal

HTTP_METHODS = frozenset({'GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'})
OPENAPI_HTTP_KEYS = frozenset(m.lower() for m in HTTP_METHODS)
SEVERITY_FAILING = frozenset({'METHOD_MISMATCH', 'MISSING_ACTION'})

FindingCode = Literal['METHOD_MISMATCH', 'MISSING_ACTION', 'OPENAPI_METHOD_DIFF']
OutputFormat = Literal['text', 'json', 'markdown']


@dataclass(frozen=True)
class PyMISPCall:
    func: str
    line: int
    method: str
    url: str
    controller: str | None
    action: str | None
    is_admin: bool


@dataclass(frozen=True)
class ControllerAction:
    controller_file: str
    action: str
    allowed_methods: frozenset[str]


@dataclass(frozen=True)
class Finding:
    code: FindingCode
    func: str
    line: int
    method: str
    url: str
    message: str
    allowlisted_reason: str | None = None


@dataclass(frozen=True)
class AllowlistEntry:
    code: str
    method: str
    url: str
    reason: str
    refs: frozenset[str]


@dataclass(frozen=True)
class DriftReport:
    misp_ref: str | None
    total_calls: int
    checked_calls: int
    dynamic_calls: list[dict[str, str | int]]
    findings: list[Finding]
    allowlisted: list[Finding]
    openapi_diffs: list[Finding]


def _extract_joined_str(node: ast.JoinedStr) -> str:
    parts: list[str] = []
    for value in node.values:
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            parts.append(value.value)
        else:
            parts.append('{}')
    return ''.join(parts)


def _extract_call_url_pattern(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Attribute) and node.func.attr == 'format':
        base = _extract_url_pattern(node.func.value)
        if base is not None:
            return re.sub(r'\{[^}]*\}', '{}', base)
    if (
        isinstance(node.func, ast.Name)
        and node.func.id == 'urljoin'
        and len(node.args) == 2
    ):
        return _extract_url_pattern(node.args[1])
    return None


def _extract_binop_url_pattern(node: ast.BinOp) -> str | None:
    if not isinstance(node.op, ast.Add):
        return None
    left = _extract_url_pattern(node.left)
    right = _extract_url_pattern(node.right)
    if left is None:
        return None
    return left + right if right is not None else left


def _extract_ifexp_url_pattern(node: ast.IfExp) -> str | None:
    body = _extract_url_pattern(node.body)
    orelse = _extract_url_pattern(node.orelse)
    # Prefer the shorter/base path when one branch is an optional suffix.
    if orelse == '' and body is not None:
        return ''
    if body == '' and orelse is not None:
        return ''
    return body if body is not None else orelse


def _extract_url_pattern(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return _extract_joined_str(node)
    if isinstance(node, ast.Call):
        return _extract_call_url_pattern(node)
    if isinstance(node, ast.BinOp):
        return _extract_binop_url_pattern(node)
    if isinstance(node, ast.IfExp):
        return _extract_ifexp_url_pattern(node)
    return None


def _split_route(url: str) -> tuple[str | None, str | None, bool]:
    cleaned = re.sub(r'\?.*$', '', url).strip('/')
    cleaned = re.sub(r'\.json$', '', cleaned)
    is_admin = False
    if cleaned.startswith('admin/'):
        is_admin = True
        cleaned = cleaned[len('admin/'):]
    parts = [part for part in cleaned.split('/') if part]
    if not parts or '{' in parts[0]:
        return None, None, is_admin
    controller = parts[0].replace('_', '').lower()
    if len(parts) < 2 or '{' in parts[1]:
        action = 'index'
    else:
        action = parts[1].lower()
    return controller, action, is_admin


def _normalize_for_openapi(url: str) -> str:
    cleaned = re.sub(r'\?.*$', '', url).strip('/')
    cleaned = re.sub(r'\.json$', '', cleaned)
    return re.sub(r'\{[^}]+\}', '{}', cleaned)


def _collect_local_vars(func_node: ast.FunctionDef) -> dict[str, ast.AST]:
    local_vars: dict[str, ast.AST] = {}
    for sub in ast.walk(func_node):
        if (
            isinstance(sub, ast.Assign)
            and len(sub.targets) == 1
            and isinstance(sub.targets[0], ast.Name)
        ):
            local_vars[sub.targets[0].id] = sub.value
    return local_vars


def _is_prepare_request_call(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == '_prepare_request'
        and len(node.args) >= 2
    )


def _resolve_method(method_node: ast.AST, local_vars: dict[str, ast.AST]) -> str:
    if isinstance(method_node, ast.Name) and method_node.id in local_vars:
        method_node = local_vars[method_node.id]
    if isinstance(method_node, ast.Constant) and isinstance(method_node.value, str):
        return method_node.value.upper()
    return ast.unparse(method_node)


def _resolve_url(url_node: ast.AST, local_vars: dict[str, ast.AST]) -> str | None:
    resolved = _extract_url_pattern(url_node)
    if resolved is None and isinstance(url_node, ast.Name) and url_node.id in local_vars:
        return _extract_url_pattern(local_vars[url_node.id])
    return resolved


def _extract_method_calls(
    func_node: ast.FunctionDef,
) -> tuple[list[PyMISPCall], list[dict[str, str | int]]]:
    calls: list[PyMISPCall] = []
    dynamic: list[dict[str, str | int]] = []
    local_vars = _collect_local_vars(func_node)

    for sub in ast.walk(func_node):
        if not isinstance(sub, ast.Call) or not _is_prepare_request_call(sub):
            continue
        method = _resolve_method(sub.args[0], local_vars)
        url_node = sub.args[1]
        resolved_url = _resolve_url(url_node, local_vars)

        if method not in HTTP_METHODS or resolved_url is None:
            dynamic.append({
                'func': func_node.name,
                'line': sub.lineno,
                'method': method,
                'url_expr': ast.unparse(url_node),
            })
            continue

        clean_url = re.sub(r'\?.*$', '', resolved_url).strip('/')
        clean_url = re.sub(r'\.json$', '', clean_url)
        controller, action, is_admin = _split_route(clean_url)
        if controller is None or action is None:
            dynamic.append({
                'func': func_node.name,
                'line': sub.lineno,
                'method': method,
                'url_expr': ast.unparse(url_node),
            })
            continue

        calls.append(PyMISPCall(
            func=func_node.name,
            line=sub.lineno,
            method=method,
            url=clean_url,
            controller=controller,
            action=action,
            is_admin=is_admin,
        ))
    return calls, dynamic


def extract_pymisp_calls(api_py: Path) -> tuple[list[PyMISPCall], list[dict[str, str | int]]]:
    tree = ast.parse(api_py.read_text(encoding='utf-8'), filename=str(api_py))
    calls: list[PyMISPCall] = []
    dynamic: list[dict[str, str | int]] = []

    for node in ast.walk(tree):
        if not (isinstance(node, ast.ClassDef) and node.name == 'PyMISP'):
            continue
        for item in node.body:
            if not isinstance(item, ast.FunctionDef):
                continue
            func_calls, func_dynamic = _extract_method_calls(item)
            calls.extend(func_calls)
            dynamic.extend(func_dynamic)

    calls.sort(key=lambda c: c.line)
    dynamic.sort(key=lambda d: int(d['line']))
    return calls, dynamic


def _extract_http_verbs(expr: str) -> set[str]:
    return {
        verb.upper()
        for verb in re.findall(r"['\"]([a-zA-Z]+)['\"]", expr)
        if verb.upper() in HTTP_METHODS
    }


def _parse_controller_actions(php_file: Path) -> dict[str, ControllerAction]:
    text = php_file.read_text(encoding='utf-8', errors='ignore')
    func_matches = list(
        re.finditer(r'(?:public\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)', text)
    )
    actions: dict[str, ControllerAction] = {}
    for index, match in enumerate(func_matches):
        action_name = match.group(1)
        if action_name.startswith('_') or action_name == 'beforeFilter':
            continue
        start = match.end()
        end = func_matches[index + 1].start() if index + 1 < len(func_matches) else len(text)
        body = text[start:end]

        allowed: set[str] = set()
        for allow_arg in re.findall(r'allowMethod\s*\(([^)]+)\)', body):
            allowed.update(_extract_http_verbs(allow_arg))

        # Handle explicit guards such as:
        # if (!$this->request->is('post')) { throw new MethodNotAllowedException(); }
        # Skip compound checks that exempt REST API calls via _isRest().
        for guard in re.finditer(
            r"if\s*\(([^)]*\$this->request->is\(\s*(\[[^\]]+\]|['\"][a-zA-Z]+['\"])\s*\)[^)]*)\)"
            r"\s*\{[^}]{0,300}MethodNotAllowedException",
            body,
            re.DOTALL,
        ):
            cond, verb_expr = guard.group(1), guard.group(2)
            if '_isRest' in cond:
                continue
            if re.search(r'!\s*\$this->request->is\(', cond):
                allowed.update(_extract_http_verbs(verb_expr))

        key = action_name.lower()
        existing = actions.get(key)
        merged_allowed = frozenset(allowed) | (existing.allowed_methods if existing else frozenset())
        actions[key] = ControllerAction(
            controller_file=php_file.name,
            action=action_name,
            allowed_methods=merged_allowed,
        )
    return actions


def extract_misp_controllers(
    controller_dir: Path,
) -> tuple[dict[tuple[str, str], ControllerAction], dict[str, ControllerAction]]:
    controller_actions: dict[tuple[str, str], ControllerAction] = {}
    app_actions: dict[str, ControllerAction] = {}

    for php_file in sorted(controller_dir.glob('*Controller.php')):
        base = php_file.name[:-len('Controller.php')]
        parsed = _parse_controller_actions(php_file)
        if base == 'App':
            app_actions = parsed
            continue
        ctrl_key = base.lower()
        for act_key, action in parsed.items():
            controller_actions[(ctrl_key, act_key)] = action

    return controller_actions, app_actions


def parse_openapi_methods(openapi_path: Path) -> dict[str, frozenset[str]]:
    """Parse ``paths:`` HTTP methods from an OpenAPI YAML file without PyYAML."""
    routes: dict[str, set[str]] = {}
    in_paths = False
    current_path: str | None = None

    for raw_line in openapi_path.read_text(encoding='utf-8').splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith('#'):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(' '))
        stripped = raw_line.strip()

        if indent == 0:
            in_paths = stripped == 'paths:'
            current_path = None
            continue
        if not in_paths:
            continue
        if indent == 2 and stripped.endswith(':'):
            path_key = stripped[:-1].strip().strip('\'"')
            if path_key.startswith('/'):
                current_path = _normalize_for_openapi(path_key)
                routes.setdefault(current_path, set())
            else:
                current_path = None
        elif indent == 4 and current_path is not None and stripped.endswith(':'):
            verb = stripped[:-1].strip().lower()
            if verb in OPENAPI_HTTP_KEYS:
                routes[current_path].add(verb.upper())

    return {path: frozenset(methods) for path, methods in routes.items() if methods}


def load_allowlist(path: Path | None) -> list[AllowlistEntry]:
    if path is None:
        return []
    raw = json.loads(path.read_text(encoding='utf-8'))
    entries: list[AllowlistEntry] = []
    for item in raw:
        entries.append(AllowlistEntry(
            code=item['code'],
            method=item['method'].upper(),
            url=item['url'].strip('/'),
            reason=item['reason'],
            refs=frozenset(item.get('refs', [])),
        ))
    return entries


def _match_allowlist(
    entry_list: list[AllowlistEntry],
    code: FindingCode,
    method: str,
    url: str,
    misp_ref: str | None,
) -> AllowlistEntry | None:
    for entry in entry_list:
        if entry.code != code or entry.method != method or entry.url != url:
            continue
        if entry.refs and (misp_ref is None or misp_ref not in entry.refs):
            continue
        return entry
    return None


def check_drift(
    api_py: Path,
    misp_path: Path,
    *,
    openapi_path: Path | None = None,
    allowlist_path: Path | None = None,
    misp_ref: str | None = None,
) -> DriftReport:
    controller_dir = misp_path / 'app' / 'Controller'
    if not controller_dir.is_dir():
        raise FileNotFoundError(f'MISP controller directory not found: {controller_dir}')

    calls, dynamic = extract_pymisp_calls(api_py)
    controllers, app_actions = extract_misp_controllers(controller_dir)
    allowlist_entries = load_allowlist(allowlist_path)
    openapi_routes = parse_openapi_methods(openapi_path) if openapi_path else {}

    findings: list[Finding] = []
    allowlisted: list[Finding] = []
    openapi_diffs: list[Finding] = []

    for call in calls:
        assert call.controller is not None and call.action is not None
        action: ControllerAction | None = None
        if call.is_admin:
            action = controllers.get((call.controller, f'admin_{call.action}'))
        if action is None:
            action = controllers.get((call.controller, call.action))
        if action is None:
            action = app_actions.get(call.action)

        if action is None:
            entry = _match_allowlist(allowlist_entries, 'MISSING_ACTION', call.method, call.url, misp_ref)
            finding = Finding(
                code='MISSING_ACTION',
                func=call.func,
                line=call.line,
                method=call.method,
                url=call.url,
                message=f"No matching action for '{call.url}' in MISP controllers",
                allowlisted_reason=entry.reason if entry else None,
            )
            if entry is not None:
                allowlisted.append(finding)
            else:
                findings.append(finding)
        elif action.allowed_methods and call.method not in action.allowed_methods:
            allowed_str = ', '.join(sorted(action.allowed_methods))
            entry = _match_allowlist(allowlist_entries, 'METHOD_MISMATCH', call.method, call.url, misp_ref)
            finding = Finding(
                code='METHOD_MISMATCH',
                func=call.func,
                line=call.line,
                method=call.method,
                url=call.url,
                message=(
                    f"{call.func}() sends {call.method} '{call.url}', "
                    f"but {action.controller_file}::{action.action} only allows [{allowed_str}]"
                ),
                allowlisted_reason=entry.reason if entry else None,
            )
            if entry is not None:
                allowlisted.append(finding)
            else:
                findings.append(finding)

        if openapi_routes:
            oa_key = _normalize_for_openapi(call.url)
            oa_methods = openapi_routes.get(oa_key)
            if oa_methods is not None and call.method not in oa_methods:
                oa_str = ', '.join(sorted(oa_methods))
                openapi_diffs.append(Finding(
                    code='OPENAPI_METHOD_DIFF',
                    func=call.func,
                    line=call.line,
                    method=call.method,
                    url=call.url,
                    message=(
                        f"{call.func}() sends {call.method} '{call.url}', "
                        f"while OpenAPI documents [{oa_str}]"
                    ),
                ))

    return DriftReport(
        misp_ref=misp_ref,
        total_calls=len(calls) + len(dynamic),
        checked_calls=len(calls),
        dynamic_calls=dynamic,
        findings=findings,
        allowlisted=allowlisted,
        openapi_diffs=openapi_diffs,
    )


def format_report(report: DriftReport, fmt: OutputFormat) -> str:
    if fmt == 'json':
        return json.dumps(asdict(report), indent=2)

    if fmt == 'markdown':
        title = f'## PyMISP API Drift Report ({report.misp_ref or "local"})'
        lines = [
            title,
            '',
            f'- Checked calls: **{report.checked_calls}** / {report.total_calls} '
            f'({len(report.dynamic_calls)} dynamic URL calls skipped)',
            f'- New findings: **{len(report.findings)}**',
            f'- Allowlisted findings: **{len(report.allowlisted)}**',
            f'- OpenAPI verb differences (informational): **{len(report.openapi_diffs)}**',
        ]
        if report.findings:
            lines.extend(['', '### New Findings', ''])
            for item in report.findings:
                lines.append(f'- `{item.code}` `pymisp/api.py:{item.line}`: {item.message}')
        if report.allowlisted:
            lines.extend(['', '### Allowlisted Known Differences', ''])
            for item in report.allowlisted:
                lines.append(
                    f'- `{item.code}` `pymisp/api.py:{item.line}` `{item.method} {item.url}` — '
                    f'{item.allowlisted_reason}'
                )
        if report.openapi_diffs:
            lines.extend(['', '### OpenAPI Verb Differences (Informational)', ''])
            for item in report.openapi_diffs:
                lines.append(f'- `pymisp/api.py:{item.line}`: {item.message}')
        return '\n'.join(lines)

    lines = [
        f'PyMISP API drift check ({report.misp_ref or "local"}): '
        f'{report.checked_calls}/{report.total_calls} calls checked '
        f'({len(report.dynamic_calls)} dynamic skipped)',
        f'New findings: {len(report.findings)} | '
        f'Allowlisted: {len(report.allowlisted)} | '
        f'OpenAPI verb diffs: {len(report.openapi_diffs)}',
    ]
    for item in report.findings:
        lines.append(f'  [FAIL] {item.code} api.py:{item.line} {item.message}')
    for item in report.allowlisted:
        lines.append(
            f'  [ALLOWLISTED] {item.code} api.py:{item.line} '
            f'{item.method} {item.url} ({item.allowlisted_reason})'
        )
    for item in report.openapi_diffs:
        lines.append(f'  [INFO] {item.code} api.py:{item.line} {item.message}')
    return '\n'.join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Check PyMISP API calls against MISP core controllers.')
    parser.add_argument(
        '--api-py',
        type=Path,
        default=Path(__file__).resolve().parent.parent / 'pymisp' / 'api.py',
        help='Path to pymisp/api.py',
    )
    parser.add_argument(
        '--misp-path',
        type=Path,
        required=True,
        help='Path to a MISP/MISP checkout containing app/Controller/',
    )
    parser.add_argument(
        '--openapi',
        type=Path,
        default=None,
        help='Optional path to MISP app/webroot/doc/openapi.yaml for informational verb comparison',
    )
    parser.add_argument(
        '--allowlist',
        type=Path,
        default=Path(__file__).resolve().parent / 'api_drift_allowlist.json',
        help='Optional JSON allowlist of known version-specific exceptions',
    )
    parser.add_argument(
        '--misp-ref',
        default=None,
        help='MISP branch/tag name being checked (used for ref-scoped allowlist entries and output)',
    )
    parser.add_argument(
        '--format',
        choices=('text', 'json', 'markdown'),
        default='text',
        help='Output format',
    )
    parser.add_argument(
        '--strict-openapi',
        action='store_true',
        help='Fail (exit 1) on OpenAPI HTTP verb differences as well as controller findings',
    )
    args = parser.parse_args(argv)

    allowlist = args.allowlist if args.allowlist and args.allowlist.is_file() else None
    report = check_drift(
        args.api_py,
        args.misp_path,
        openapi_path=args.openapi,
        allowlist_path=allowlist,
        misp_ref=args.misp_ref,
    )
    print(format_report(report, args.format))
    if any(f.code in SEVERITY_FAILING for f in report.findings):
        return 1
    if args.strict_openapi and report.openapi_diffs:
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
