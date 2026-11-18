import time

from library_agent.store import Store


def test_mid_idempotent(tmp_path):
    st = Store(tmp_path / 'state.db')
    assert st.mark_mid('m1') is True
    assert st.mark_mid('m1') is False
    assert st.seen_mid('m1') and not st.seen_mid('m2')
    st.close()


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
    st.mark_mid('old', now=time.time() - 40 * 86400)
    st.save_history('old_thread', [], now=time.time() - 40 * 86400)
    st.purge(retention_days=30, audit_retention_days=30)
    assert not st.seen_mid('old')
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
