from __future__ import annotations

import json
from pathlib import Path
import textwrap

import pytest

from tests.check_api_drift import check_drift, format_report, main, parse_openapi_methods


def _write_misp_fixture(root: Path, controllers: dict[str, str], openapi: str | None = None) -> Path:
    ctrl_dir = root / 'app' / 'Controller'
    ctrl_dir.mkdir(parents=True)
    for name, body in controllers.items():
        (ctrl_dir / name).write_text(textwrap.dedent(body), encoding='utf-8')
    if openapi is not None:
        oa_path = root / 'app' / 'webroot' / 'doc' / 'openapi.yaml'
        oa_path.parent.mkdir(parents=True)
        oa_path.write_text(textwrap.dedent(openapi), encoding='utf-8')
    return root


def _write_api_py(path: Path, body: str) -> Path:
    path.write_text(textwrap.dedent(body), encoding='utf-8')
    return path


def test_detects_allow_method_mismatch(tmp_path: Path) -> None:
    api_py = _write_api_py(
        tmp_path / 'api.py',
        """
        class PyMISP:
            def fetch_all_feeds(self):
                return self._prepare_request('GET', 'feeds/fetchFromAllFeeds')
        """,
    )
    misp = _write_misp_fixture(
        tmp_path / 'misp',
        {
            'FeedsController.php': """
                <?php
                class FeedsController extends AppController {
                    public function fetchFromAllFeeds() {
                        $this->request->allowMethod(['post']);
                    }
                }
            """,
        },
    )

    report = check_drift(api_py, misp)

    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.code == 'METHOD_MISMATCH'
    assert finding.func == 'fetch_all_feeds'
    assert finding.method == 'GET'
    assert finding.url == 'feeds/fetchFromAllFeeds'
    assert 'POST' in finding.message


def test_detects_method_not_allowed_exception_guard(tmp_path: Path) -> None:
    api_py = _write_api_py(
        tmp_path / 'api.py',
        """
        class PyMISP:
            def kill_all_workers(self):
                return self._prepare_request('GET', 'servers/killAllWorkers')
        """,
    )
    misp = _write_misp_fixture(
        tmp_path / 'misp',
        {
            'ServersController.php': """
                <?php
                class ServersController extends AppController {
                    public function killAllWorkers($force = false) {
                        if (!$this->request->is('post')) {
                            throw new MethodNotAllowedException();
                        }
                    }
                }
            """,
        },
    )

    report = check_drift(api_py, misp)

    assert [f.code for f in report.findings] == ['METHOD_MISMATCH']


def test_ignores_is_rest_ajax_guard_and_accepts_multi_verb_allow_method(tmp_path: Path) -> None:
    api_py = _write_api_py(
        tmp_path / 'api.py',
        """
        class PyMISP:
            def delete_sharing_group(self, sg_id):
                return self._prepare_request('POST', f'sharing_groups/delete/{sg_id}')

            def purge_unused_pictures(self):
                return self._prepare_request('POST', 'eventReports/purgeUnusedPictures')

            def delete_event_report(self, report_id):
                return self._prepare_request('POST', f'eventReports/delete/{report_id}')
        """,
    )
    misp = _write_misp_fixture(
        tmp_path / 'misp',
        {
            'SharingGroupsController.php': """
                <?php
                class SharingGroupsController extends AppController {
                    public function delete($id) {
                        $this->request->allowMethod(['delete', 'post']);
                    }
                }
            """,
            'EventReportsController.php': """
                <?php
                class EventReportsController extends AppController {
                    public function purgeUnusedPictures() {
                        $this->request->allowMethod(['post']);
                        if (!$this->_isRest() && !$this->request->is('ajax')) {
                            throw new MethodNotAllowedException('Only AJAX or API.');
                        }
                    }
                    public function delete($id) {
                        if (!$this->_isRest() && !$this->request->is('ajax')) {
                            throw new MethodNotAllowedException('Only AJAX or API.');
                        }
                    }
                }
            """,
        },
    )

    report = check_drift(api_py, misp)

    assert report.checked_calls == 3
    assert report.findings == []


def test_resolves_admin_prefix_inherited_app_actions_urljoin_and_ternary(tmp_path: Path) -> None:
    api_py = _write_api_py(
        tmp_path / 'api.py',
        """
        class PyMISP:
            def set_default_role(self, role_id):
                url = urljoin(self.root_url, f'admin/roles/set_default/{role_id}')
                return self._prepare_request('POST', url)

            def remote_acl(self, debug_type):
                return self._prepare_request('GET', f'events/queryACL/{debug_type}')

            def add_event(self, metadata):
                return self._prepare_request('POST', 'events/add' + ('/metadata:1' if metadata else ''))

            def list_items(self):
                return self._prepare_request('GET', 'events.json')

            def direct_call(self, url):
                return self._prepare_request('GET', url)
        """,
    )
    misp = _write_misp_fixture(
        tmp_path / 'misp',
        {
            'AppController.php': """
                <?php
                class AppController {
                    public function queryACL($debugType = 'findMissingFunctionNames') {}
                }
            """,
            'RolesController.php': """
                <?php
                class RolesController extends AppController {
                    public function admin_set_default($role_id = false) {}
                }
            """,
            'EventsController.php': """
                <?php
                class EventsController extends AppController {
                    public function index() {}
                    public function add() {}
                }
            """,
        },
    )

    report = check_drift(api_py, misp)

    assert report.findings == []
    assert report.checked_calls == 4
    assert len(report.dynamic_calls) == 1
    assert report.dynamic_calls[0]['func'] == 'direct_call'


def test_missing_action_and_ref_scoped_allowlist(tmp_path: Path) -> None:
    api_py = _write_api_py(
        tmp_path / 'api.py',
        """
        class PyMISP:
            def old_endpoint(self):
                return self._prepare_request('POST', 'servers/oldAction')

            def brand_new_drift(self):
                return self._prepare_request('POST', 'servers/missingAction')
        """,
    )
    misp = _write_misp_fixture(
        tmp_path / 'misp',
        {
            'ServersController.php': """
                <?php
                class ServersController extends AppController {
                    public function index() {}
                }
            """,
        },
    )
    allowlist = tmp_path / 'allowlist.json'
    allowlist.write_text(
        json.dumps([
            {
                'code': 'MISSING_ACTION',
                'method': 'POST',
                'url': 'servers/oldAction',
                'refs': ['3.0'],
                'reason': 'Removed in MISP 3.0.',
            }
        ]),
        encoding='utf-8',
    )

    report_30 = check_drift(api_py, misp, allowlist_path=allowlist, misp_ref='3.0')
    assert [a.url for a in report_30.allowlisted] == ['servers/oldAction']
    assert [f.url for f in report_30.findings] == ['servers/missingAction']

    report_25 = check_drift(api_py, misp, allowlist_path=allowlist, misp_ref='2.5')
    assert report_25.allowlisted == []
    assert {f.url for f in report_25.findings} == {'servers/oldAction', 'servers/missingAction'}


def test_openapi_comparison_and_cli_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api_py = _write_api_py(
        tmp_path / 'api.py',
        """
        class PyMISP:
            def delete_event(self, event_id):
                return self._prepare_request('POST', f'events/delete/{event_id}')
        """,
    )
    misp = _write_misp_fixture(
        tmp_path / 'misp',
        {
            'EventsController.php': """
                <?php
                class EventsController extends AppController {
                    public function delete($id = null) {
                        $this->request->allowMethod(['post', 'put', 'delete']);
                    }
                }
            """,
        },
        openapi="""
            openapi: 3.0.3
            paths:
              /events/delete/{eventId}:
                delete:
                  summary: Delete event
        """,
    )
    oa_path = misp / 'app' / 'webroot' / 'doc' / 'openapi.yaml'

    assert parse_openapi_methods(oa_path) == {'events/delete/{}': frozenset({'DELETE'})}

    empty_allowlist = tmp_path / 'empty.json'
    empty_allowlist.write_text('[]', encoding='utf-8')

    rc_default = main([
        '--api-py', str(api_py),
        '--misp-path', str(misp),
        '--openapi', str(oa_path),
        '--allowlist', str(empty_allowlist),
        '--format', 'markdown',
    ])
    out = capsys.readouterr().out
    assert rc_default == 0
    assert 'OpenAPI verb differences (informational): **1**' in out

    rc_strict = main([
        '--api-py', str(api_py),
        '--misp-path', str(misp),
        '--openapi', str(oa_path),
        '--allowlist', str(empty_allowlist),
        '--strict-openapi',
        '--format', 'json',
    ])
    data = json.loads(capsys.readouterr().out)
    assert rc_strict == 1
    assert len(data['openapi_diffs']) == 1

    report = check_drift(api_py, misp, openapi_path=oa_path)
    assert '[INFO] OPENAPI_METHOD_DIFF' in format_report(report, 'text')
