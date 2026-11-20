import time

from library_agent.store import Store


def test_history_roundtrip(tmp_path):
    from pydantic_ai.messages import ModelRequest, ModelResponse, TextPart, UserPromptPart

    st = Store(tmp_path / 'state.db')
    msgs = [ModelRequest(parts=[UserPromptPart('salut')]), ModelResponse(parts=[TextPart('bonjour')])]
    st.save_history('thread1', msgs)
    loaded = st.load_history('thread1')
    assert len(loaded) == 2
    assert loaded[1].parts[0].content == 'bonjour'
    assert st.load_history('inconnu') == []
    st.close()


def test_history_corrupt_returns_empty(tmp_path):
    st = Store(tmp_path / 'state.db')
    st.db.execute("INSERT INTO conversations VALUES ('t', 'pas du json valide', 0)")
    st.db.commit()
    assert st.load_history('t') == []
    st.close()


def test_audit_and_purge(tmp_path):
    st = Store(tmp_path / 'state.db')
    st.audit('u1', 'message', 'texte')
    st.save_history('old_thread', [], now=time.time() - 40 * 86400)
    st.purge(retention_days=30, audit_retention_days=30)
    assert st.load_history('old_thread') == []
    assert st.db.execute('SELECT COUNT(*) FROM audit').fetchone()[0] == 1  # l'audit récent reste
    st.close()


def test_meta_roundtrip(tmp_path):
    st = Store(tmp_path / 'state.db')
    assert st.get_meta('k') is None
    st.set_meta('llm_tokens:2026-11-18', '1234')
    st.set_meta('llm_tokens:2026-11-18', '2000')  # update
    assert st.get_meta('llm_tokens:2026-11-18') == '2000'
    st.close()


def test_session_lifecycle(tmp_path):
    st = Store(tmp_path / 'state.db')
    st.create_session('h1', 'id-1', 'Marie', expires_at=2000.0)
    assert st.get_session('h1', now=1000.0) == ('id-1', 'Marie')
    assert st.get_session('h1', now=2000.0) is None  # expirée pile à l'échéance
    assert st.get_session('inconnu', now=1000.0) is None
    st.delete_session('h1')
    assert st.get_session('h1', now=1000.0) is None
    st.delete_session('h1')  # supprimer deux fois ne lève pas
    st.close()


def test_delete_user_sessions_ignores_case(tmp_path):
    st = Store(tmp_path / 'state.db')
    far = time.time() + 3600
    st.create_session('h1', 'id-1', 'Marie', far)
    st.create_session('h2', 'id-1', 'Marie', far)
    st.create_session('h3', 'id-2', 'Paul', far)
    assert st.delete_user_sessions('marie') == 2
    assert st.get_session('h1') is None and st.get_session('h3') == ('id-2', 'Paul')
    assert st.delete_user_sessions('personne') == 0
    st.close()


def test_delete_user_sessions_ignores_case_of_accented_names(tmp_path):
    # lower() de SQLite ne connaît que l'ASCII : « Éloïse » et « éloïse » doivent pourtant désigner le même compte
    st = Store(tmp_path / 'state.db')
    st.create_session('h1', 'id-1', 'Éloïse', time.time() + 3600)
    st.create_session('h2', 'id-2', 'Eloise', time.time() + 3600)
    assert st.delete_user_sessions('éloïse') == 1
    assert st.get_session('h1') is None and st.get_session('h2') == ('id-2', 'Eloise')
    st.close()


def test_purge_drops_expired_sessions_only(tmp_path):
    st = Store(tmp_path / 'state.db')
    st.create_session('old', 'id-1', 'Marie', expires_at=10.0)
    st.create_session('live', 'id-1', 'Marie', expires_at=10_000.0)
    st.purge(retention_days=0, audit_retention_days=0, now=100.0)  # rétention 0 = on garde tout le reste
    assert st.db.execute('SELECT token_hash FROM sessions').fetchall()[0]['token_hash'] == 'live'
    assert st.db.execute('SELECT COUNT(*) FROM sessions').fetchone()[0] == 1
    st.close()


def test_delete_history_removes_only_that_thread(tmp_path):
    from pydantic_ai.messages import ModelRequest, UserPromptPart

    st = Store(tmp_path / 'state.db')
    for thread in ('jf:marie', 'jf:paul'):
        st.save_history(thread, [ModelRequest(parts=[UserPromptPart('salut')])])
    st.delete_history('jf:marie')
    st.delete_history('jf:inconnu')  # ne lève pas
    assert st.load_history('jf:marie') == [] and len(st.load_history('jf:paul')) == 1
    st.close()


def test_followups_one_per_title_until_done_or_too_old(tmp_path):
    store = Store(tmp_path / 's.db')
    ref = {'app': 'radarr', 'id': 3}
    store.add_followup('jf:1', 'Marie', 'Dune', ref, now=1000.0)
    store.add_followup('jf:1', 'Marie', 'Dune', dict(reversed(ref.items())), now=2000.0)  # redemandé : repart de maintenant
    store.add_followup('jf:2', 'Paul', 'Dark, saison 1', {'app': 'sonarr', 'id': 7, 'season': 1}, now=2500.0)
    mine = store.open_followups('jf:1', now=3000.0)
    assert [(f['label'], f['created_at'], f['ref']) for f in mine] == [('Dune', 2000.0, ref)]
    assert [f['user_name'] for f in store.open_followups(now=3000.0)] == ['Paul', 'Marie']  # tout le monde, pour l'admin
    store.close_followup(mine[0]['id'])
    assert store.open_followups('jf:1', now=3000.0) == []
    assert store.open_followups('jf:2', now=2500.0 + 15 * 86400) == []  # trop vieux : on n'en parle plus
    store.close()


def test_admin_overview_counts_people_and_keeps_messages_private(tmp_path):
    store = Store(tmp_path / 's.db')
    now = 10_000_000.0
    for who, action, detail in (('Marie', 'login', 'sso'), ('Marie', 'message', 'texte privé'), ('Marie', 'signalement', 'From S1'),
                                ('Marie', 'remplacement', 'From -> ok'), ('Paul', 'message', 'autre texte privé')):
        store.audit(who, action, detail, now=now - 60)
    store.set_meta('llm_tokens:2027-01-15', '1234')
    store.add_followup('jf:1', 'Marie', 'From, saison 1', {'app': 'sonarr', 'id': 6, 'season': 1}, now=now - 30)
    view = store.admin_overview(now=now)
    people = {p['name']: (p['messages'], p['reports'], p['actions']) for p in view['people']}
    assert people == {'Marie': (1, 1, 1), 'Paul': (1, 0, 0)}
    assert [(e['name'], e['action']) for e in view['events']] == [('Marie', 'remplacement'), ('Marie', 'signalement')]
    assert 'privé' not in str(view)  # le texte des messages ne sort pas
    assert view['tokens'] == [{'day': '2027-01-15', 'tokens': '1234'}]
    assert view['pending'] == [{'name': 'Marie', 'label': 'From, saison 1', 'since': now - 30}]
    store.close()
