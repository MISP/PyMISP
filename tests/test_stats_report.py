from __future__ import annotations

import importlib.util
import sys
from email import message_from_string
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

import pytest


@pytest.fixture
def stats_report(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    keys = ModuleType('keys')
    keys.misp_url = 'https://misp.example.invalid'  # type: ignore[attr-defined]
    keys.misp_key = 'unused'  # type: ignore[attr-defined]
    keys.misp_verifycert = True  # type: ignore[attr-defined]
    path = Path(__file__).resolve().parents[1] / 'examples' / 'stats_report.py'
    spec = importlib.util.spec_from_file_location('stats_report', path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, 'keys', keys)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize('content', [
    '',
    'Name;Count\nExample;1',
    'Name;Count\nCaf\u00e9;1',
    'Name;Count\n\u6771\u4eac;2',
    'Name;Count\n\U0001f4ca;3\r\n',
    b'Name;Count\nExample;1',
])
def test_attachment_round_trip(stats_report: ModuleType, content: str | bytes) -> None:
    part = stats_report.msg_attach(content, 'report.csv')
    wire = part.as_string()
    wire.encode('ascii')
    parsed = message_from_string(wire)
    expected = content.encode('utf-8') if isinstance(content, str) else content
    assert parsed.get_payload(decode=True) == expected
    assert parsed.get_filename() == 'report.csv'
    assert parsed.get_content_type() == 'application/octet-stream'


@pytest.mark.parametrize(('include_events', 'unicode_attachment', 'body'), [
    (False, None, 'Plain report'),
    (False, 'galaxies_cluster', 'Plain report'),
    (True, 'misp_events', 'Plain report'),
    (True, None, 'Rapport de qualit\u00e9'),
])
def test_report_mail_round_trip(stats_report: ModuleType, include_events: bool,
                               unicode_attachment: str | None, body: str,
                               monkeypatch: pytest.MonkeyPatch) -> None:
    names = [
        'misp_events', 'attr_type', 'attr_category', 'tags_tlp',
        'tags_misp_galaxy_mitre', 'tags_misp_galaxy',
        'tags_misp_galaxy_threat_actor', 'tags_type', 'galaxies',
        'galaxies_cluster', 'misp_tag', 'threat_actor', 'mitre_software',
        'mitre_group', 'mitre_tactics',
    ]
    attachments = {name: 'Name;Count\nExample;1' for name in names}
    if unicode_attachment:
        attachments[unicode_attachment] = 'Name;Count\nCaf\u00e9 \u6771\u4eac;1'
    monkeypatch.setattr(stats_report, 'args', SimpleNamespace(mail=True, mispevent=include_events), raising=False)
    monkeypatch.setattr(stats_report, 'ts_format', '%Y-%m-%d', raising=False)
    monkeypatch.setattr(stats_report, 'timeframe', '1d', raising=False)
    with patch.object(stats_report.smtplib, 'SMTP') as smtp:
        smtp.return_value.sendmail.side_effect = lambda sender, recipient, message: message.encode('ascii')
        stats_report.print_report(body, attachments, 'sender@example.invalid',
                                  'recipient@example.invalid', 'smtp.example.invalid',
                                  'https://misp.example.invalid')
        smtp.assert_called_once_with('smtp.example.invalid')
        smtp.return_value.sendmail.assert_called_once()
        sender, recipient, wire = smtp.return_value.sendmail.call_args.args
    assert sender == 'sender@example.invalid'
    assert recipient == 'recipient@example.invalid'
    parsed = message_from_string(wire)
    parts = list(parsed.walk())[1:]
    assert parts[0].get_payload(decode=True) == body.encode('utf-8')
    expected = dict(attachments)
    if not include_events:
        del expected['misp_events']
    assert len(parts[1:]) == len(expected)
    actual = {part.get_filename(): part.get_payload(decode=True) for part in parts[1:]}
    assert actual == {name + '.csv': content.encode('utf-8') for name, content in expected.items()}
