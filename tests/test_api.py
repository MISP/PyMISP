from __future__ import annotations

import re
from collections.abc import Iterator
from io import BytesIO, StringIO
from typing import Any
from unittest.mock import patch

import pytest
import requests_mock

from pymisp import Distribution, MISPSharingGroup, PyMISP, __version__

URL = 'https://misp.test/'
BUNDLE = '{"type": "bundle", "id": "bundle--0c6dcb4a-1b04-4c3d-9e2b-9d8f4a7a7f10", "name": "Été"}'


@pytest.fixture
def http_mock() -> Iterator[requests_mock.Mocker]:
    """HTTP mock answering the calls of the PyMISP constructor and the STIX uploads"""
    with requests_mock.Mocker() as mock:
        mock.get(f'{URL}servers/getVersion',
                 json={'version': '3.0.0', 'pymisp_recommended_version': __version__})
        mock.get(f'{URL}users/view/me',
                 json={'User': {'id': '1'}, 'Role': {'id': '1'}, 'UserSetting': {}})
        mock.post(re.compile(r'/events/upload_stix'), json={'Event': {'id': '1'}})
        yield mock


@pytest.fixture
def misp(http_mock: requests_mock.Mocker) -> PyMISP:
    return PyMISP(URL, 'key')


def sent_path_and_named_params(http_mock: requests_mock.Mocker) -> tuple[str, dict[str, str]]:
    """Path of the last request without its named params, and the named params"""
    segments = http_mock.last_request.path.split('/')
    named = dict(segment.split(':', 1) for segment in segments if ':' in segment)
    return '/'.join(segment for segment in segments if ':' not in segment), named


@pytest.mark.parametrize('pseudofile', [StringIO(BUNDLE), BytesIO(BUNDLE.encode())])
def test_upload_stix_reads_full_pseudofile(misp: PyMISP, http_mock: requests_mock.Mocker,
                                           pseudofile: StringIO | BytesIO) -> None:
    pseudofile.seek(0, 2)

    misp.upload_stix(pseudofile)

    assert http_mock.last_request.body == BUNDLE.encode()


def test_upload_stix_sends_str_data_as_utf8(misp: PyMISP, http_mock: requests_mock.Mocker) -> None:
    misp.upload_stix(data=BUNDLE)

    assert http_mock.last_request.body == BUNDLE.encode()


def test_upload_stix_sends_misp_default_import_options(misp: PyMISP, http_mock: requests_mock.Mocker) -> None:
    misp.upload_stix(data=BUNDLE)

    assert sent_path_and_named_params(http_mock) == ('/events/upload_stix/2', {
        'publish': '0', 'original_file': '1', 'force_contextual_data': '1',
        'galaxies_as_tags': '0', 'debugging': '0'
    })
    assert http_mock.last_request.headers['Content-Type'] == 'application/json'


def test_upload_stix_sends_chosen_boolean_import_options(misp: PyMISP, http_mock: requests_mock.Mocker) -> None:
    misp.upload_stix(data=BUNDLE, publish=True, original_file=False, force_contextual_data=False,
                     galaxies_as_tags=True, debug=True)

    assert sent_path_and_named_params(http_mock)[1] == {
        'publish': '1', 'original_file': '0', 'force_contextual_data': '0',
        'galaxies_as_tags': '1', 'debugging': '1'
    }


def test_upload_stix_sends_distributions_and_sharing_group_ids(misp: PyMISP, http_mock: requests_mock.Mocker) -> None:
    sharing_group = MISPSharingGroup()
    sharing_group.from_dict(SharingGroup={'id': '7', 'name': 'Partners'})

    misp.upload_stix(data=BUNDLE, distribution=Distribution.sharing_group, sharing_group_id=sharing_group,
                     cluster_distribution=4, cluster_sharing_group_id=9)

    named = sent_path_and_named_params(http_mock)[1]
    assert {key: named.get(key) for key in ('distribution', 'sharing_group_id', 'cluster_distribution',
                                            'cluster_sharing_group_id')} == {
        'distribution': '4', 'sharing_group_id': '7', 'cluster_distribution': '4', 'cluster_sharing_group_id': '9'
    }


def test_upload_stix_1_keeps_raw_xml_body_with_import_options(misp: PyMISP, http_mock: requests_mock.Mocker) -> None:
    package = b'<stix:STIX_Package id="example:Package-1"/>'

    misp.upload_stix(data=package, version='1', distribution=1)

    path, named = sent_path_and_named_params(http_mock)
    assert (path, named['distribution']) == ('/events/upload_stix', '1')
    assert http_mock.last_request.headers['Content-Type'] == 'application/xml'
    assert http_mock.last_request.body == package


@pytest.mark.parametrize(
    ('method_name', 'args', 'expected_url'),
    [
        ('fetch_all_feeds', (), 'feeds/fetchFromAllFeeds'),
        ('fetch_feed', (1,), 'feeds/fetchFromFeed/1'),
        ('cache_all_feeds', (), 'feeds/cacheFeeds/all'),
        ('cache_feed', (1,), 'feeds/cacheFeeds/1'),
        ('cache_freetext_feeds', (), 'feeds/cacheFeeds/freetext'),
        ('cache_misp_feeds', (), 'feeds/cacheFeeds/misp'),
        ('load_default_feeds', (), 'feeds/loadDefaultFeeds'),
    ],
)
def test_feed_trigger_endpoints_use_post(method_name: str, args: tuple[Any, ...], expected_url: str) -> None:
    misp = PyMISP.__new__(PyMISP)
    misp.root_url = 'https://example.test/'

    with (
        patch.object(misp, '_prepare_request') as prepare_request,
        patch.object(misp, '_check_json_response', return_value={'result': 'ok'}) as check_json_response,
    ):
        result = getattr(misp, method_name)(*args)

    prepare_request.assert_called_once_with('POST', expected_url)
    check_json_response.assert_called_once_with(prepare_request.return_value)
    assert result == {'result': 'ok'}


@pytest.mark.parametrize(
    ('method_name', 'args', 'expected_http_method', 'expected_url'),
    [
        # Server & worker administration
        ('server_settings', (), 'GET', 'servers/serverSettings'),
        ('restart_workers', (), 'POST', 'servers/restartWorkers'),
        ('restart_dead_workers', (), 'POST', 'servers/restartDeadWorkers'),
        ('start_worker', ('default',), 'POST', 'servers/startWorker/default'),
        ('stop_worker_by_pid', (1234,), 'POST', 'servers/stopWorker/1234'),
        ('kill_all_workers', (), 'POST', 'servers/killAllWorkers'),
        ('delete_server', (1,), 'POST', 'servers/delete/1'),
        ('server_pull', (1,), 'POST', 'servers/pull/1'),
        ('server_pull', (1, 42), 'POST', 'servers/pull/1/42'),
        ('server_push', (1,), 'POST', 'servers/push/1'),
        ('server_push', (1, 42), 'POST', 'servers/push/1/42'),
        # Catalog updates and toggles
        ('update_object_templates', (), 'POST', 'objectTemplates/update'),
        ('update_taxonomies', (), 'POST', 'taxonomies/update'),
        ('enable_taxonomy', (3,), 'POST', 'taxonomies/enable/3'),
        ('update_warninglists', (), 'POST', 'warninglists/update'),
        ('update_noticelists', (), 'POST', 'noticelists/update'),
        ('enable_noticelist', (5,), 'POST', 'noticelists/enableNoticelist/5/true'),
        ('disable_noticelist', (5,), 'POST', 'noticelists/enableNoticelist/5'),
        ('update_galaxies', (), 'POST', 'galaxies/update'),
        # Destructive and state-changing actions
        ('accept_attribute_proposal', (9,), 'POST', 'shadowAttributes/accept/9'),
        ('delete_sighting', (11,), 'POST', 'sightings/delete/11'),
        ('delete_sharing_group', (7,), 'POST', 'sharingGroups/delete/7'),
        ('delete_feed', (2,), 'POST', 'feeds/delete/2'),
        ('delete_event', (10,), 'POST', 'events/delete/10'),
        ('delete_organisation', (4,), 'POST', 'admin/organisations/delete/4'),
        ('delete_user', (8,), 'POST', 'admin/users/delete/8'),
    ],
)
def test_guarded_and_admin_endpoints_use_expected_method_and_path(
    method_name: str,
    args: tuple[Any, ...],
    expected_http_method: str,
    expected_url: str,
) -> None:
    misp = PyMISP.__new__(PyMISP)
    misp.root_url = 'https://example.test/'
    misp.global_pythonify = False

    with (
        patch.object(misp, '_prepare_request') as prepare_request,
        patch.object(misp, '_check_json_response', return_value={'result': 'ok'}) as check_json_response,
    ):
        result = getattr(misp, method_name)(*args)

    prepare_request.assert_called_once_with(expected_http_method, expected_url)
    check_json_response.assert_called_once_with(prepare_request.return_value)
    assert result == {'result': 'ok'}


def test_disable_taxonomy_posts_after_disabling_tags() -> None:
    misp = PyMISP.__new__(PyMISP)
    misp.root_url = 'https://example.test/'

    with (
        patch.object(misp, 'disable_taxonomy_tags') as disable_tags,
        patch.object(misp, '_prepare_request') as prepare_request,
        patch.object(misp, '_check_json_response', return_value={'result': 'ok'}) as check_json_response,
    ):
        result = misp.disable_taxonomy(3)

    disable_tags.assert_called_once_with(3)
    prepare_request.assert_called_once_with('POST', 'taxonomies/disable/3')
    check_json_response.assert_called_once_with(prepare_request.return_value)
    assert result == {'result': 'ok'}


@pytest.mark.parametrize(
    ('method_name', 'args', 'kwargs', 'expected_url', 'expected_data'),
    [
        ('delete_object', (12,), {}, 'objects/delete/12', {}),
        ('delete_object', (12,), {'hard': True}, 'objects/delete/12', {'hard': 1}),
        ('delete_attribute', (15,), {}, 'attributes/delete/15', {}),
        ('delete_attribute', (15,), {'hard': True}, 'attributes/delete/15', {'hard': 1}),
        ('delete_user_setting', ('publish_alert_filter',), {}, 'userSettings/delete', {'setting': 'publish_alert_filter'}),
        ('delete_user_setting', ('publish_alert_filter', 8), {}, 'userSettings/delete', {'setting': 'publish_alert_filter', 'user_id': 8}),
        (
            'freetext',
            (10, '192.0.2.1'),
            {'adhereToWarninglists': 'soft', 'distribution': 0, 'returnMetaAttributes': True},
            'events/freeTextImport/10',
            {'value': '192.0.2.1', 'adhereToWarninglists': 'soft', 'distribution': 0, 'returnMetaAttributes': True},
        ),
        (
            'tag',
            ('57c4445b-c548-4654-af0b-4be3950d210f', 'tlp:amber'),
            {'local': True, 'relationship_type': 'assessed'},
            'tags/attachTagToObject',
            {'uuid': '57c4445b-c548-4654-af0b-4be3950d210f', 'tag': 'tlp:amber', 'local': True, 'relationship_type': 'assessed'},
        ),
        (
            'untag',
            ('57c4445b-c548-4654-af0b-4be3950d210f', 'tlp:amber'),
            {},
            'tags/removeTagFromObject',
            {'uuid': '57c4445b-c548-4654-af0b-4be3950d210f', 'tag': 'tlp:amber'},
        ),
    ],
)
def test_mutating_endpoints_send_expected_post_payloads(
    method_name: str,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    expected_url: str,
    expected_data: dict[str, Any],
) -> None:
    misp = PyMISP.__new__(PyMISP)
    misp.root_url = 'https://example.test/'
    misp.global_pythonify = False

    with (
        patch.object(misp, '_prepare_request') as prepare_request,
        patch.object(misp, '_check_json_response', return_value={'result': 'ok'}) as check_json_response,
    ):
        result = getattr(misp, method_name)(*args, **kwargs)

    prepare_request.assert_called_once_with('POST', expected_url, data=expected_data)
    check_json_response.assert_called_once_with(prepare_request.return_value)
    assert result == {'result': 'ok'}
