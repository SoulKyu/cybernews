from datetime import UTC, datetime

from cybernews_agent.store import Store


def test_seen_dedupe(tmp_path):
    st = Store(tmp_path / 'state.db')
    assert not st.is_seen('f', 'h1')
    st.mark_seen('f', ['h1'])
    assert st.is_seen('f', 'h1')
    assert not st.is_seen('other-feed', 'h1')
    st.mark_seen('f', ['h1'])  # idempotent
    assert st.is_seen('f', 'h1')
    st.close()


def test_save_and_run(tmp_path):
    st = Store(tmp_path / 'state.db')
    st.save_report('f', '2026-11-05', tmp_path / 'a.md', tmp_path / 'a.json', reviews=[])
    st.record_run(datetime(2026, 11, 5, tzinfo=UTC), ok=True, error=None, tokens=123)
    st.close()
    st2 = Store(tmp_path / 'state.db')  # reopen works (schema idempotent)
    st2.close()
