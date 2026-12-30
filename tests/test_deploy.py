import json
import runpy
import time
from pathlib import Path
import pytest
import yaml
from app import agent, config as c, db as d, enroll, net, security

ROOT = Path(__file__).parent.parent
observer = runpy.run_path(str(ROOT / 'deploy' / 'observer.py'))


def test_enrolling_gives_an_executor_everything_and_nothing_more(lab):
    j = enroll.enroll('spare')
    assert set(j) == {'id', 'agent-token', 'grant-public', 'cert', 'key'} and j['grant-public'] == security.grant_public()
    with d.connect() as db:
        assert security.secret(db, 'agent-spare-token') == j['agent-token']
        assert j['agent-token'] not in json.dumps([dict(r) for r in db.execute('SELECT * FROM audit')])
    assert Path(net.executor({'id': 'spare'})).read_text() == j['cert'] and net.pinned(net.executor({'id': 'spare'}))
    again = enroll.enroll('spare')
    assert again['agent-token'] != j['agent-token']
    with pytest.raises(SystemExit):
        enroll.enroll('../x')


def test_executor_reads_its_join_file(lab, monkeypatch, tmp_path):
    monkeypatch.setattr(c, 'SECRETS_DIR', tmp_path / 'j')
    (tmp_path / 'j').mkdir()
    assert agent.setting('agent-token') == ''
    (tmp_path / 'j' / 'join.json').write_text(json.dumps({'id': 'spare', 'agent-token': 't'}))
    assert agent.setting('agent-token') == 't'


def test_compose_files_keep_the_socket_out_of_the_core():
    doc = yaml.safe_load((ROOT / 'deploy' / 'compose.yaml').read_text())
    assert 'docker.sock' not in json.dumps(doc['services']['core']) and 'docker.sock' in json.dumps(doc['services']['executor'])
    for f in ('compose.yaml', 'executor.compose.yaml'):
        for s in yaml.safe_load((ROOT / 'deploy' / f).read_text())['services'].values():
            assert s['restart'] == 'unless-stopped' and 'healthcheck' not in s and 'privileged' not in s


def test_observer_alerts_once_recovers_once_and_respects_planned_sleep():
    w, t = observer['Watch'](), time.time()
    ok = {'status': 'ok', 'planned_sleep': None}
    assert w.step(ok, t) is None
    said = [w.step(None, t + 60 * i) for i in range(1, 12)]
    assert [bool(x) for x in said].count(True) == 1 and said[4][0] == 'DenOps has gone silent'
    assert w.step(ok, t + 900)[0] == 'DenOps is back' and w.step(ok, t + 960) is None
    w.step({'status': 'ok', 'planned_sleep': {'from': t + 1000, 'to': t + 30000}}, t + 970)
    assert not any(w.step(None, t + s) for s in range(1000, 31000, 60))
    late = [w.step(None, t + 30000 + 1500 + 60 * i) for i in range(1, 9)]
    assert [bool(x) for x in late].count(True) == 1


def test_example_configuration_is_generic():
    text = (ROOT / 'deploy' / 'lab.example' / 'lab.yaml').read_text()
    assert yaml.safe_load(text)['agents'][0]['id'] == 'local' and '192.168.' not in text
