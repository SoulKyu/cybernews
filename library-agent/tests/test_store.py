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
