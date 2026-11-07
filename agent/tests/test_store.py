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


# --- PR-B : migration v3 (bot_commands + feed_state.paused_until) ---


def test_migration_v2_to_v4_adds_bot_tables(tmp_path):
    import sqlite3

    path = tmp_path / 'state.db'
    old = sqlite3.connect(str(path))
    old.executescript(
        """
        CREATE TABLE feed_state (
            feed TEXT PRIMARY KEY, etag TEXT, last_modified TEXT, last_success TEXT,
            consecutive_failures INTEGER NOT NULL DEFAULT 0, disabled_until TEXT
        );
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO feed_state (feed, consecutive_failures) VALUES ('cert-fr', 2);
        """
    )
    old.commit()
    old.close()

    st = Store(path)
    assert st.get_meta('schema_version') == '6'
    assert st.table_exists('bot_commands')
    assert st.feed_state('cert-fr')['consecutive_failures'] == 2  # état préservé
    assert st.feed_state('cert-fr')['paused_until'] is None
    st.close()


def test_bot_commands_purged_after_90_days(tmp_path):
    from datetime import timedelta

    st = Store(tmp_path / 'state.db')
    st.bot_command_record('old', 'stats', {}, guild_id='1', channel_id='2', user_id='3', status='ok')
    st._db.execute(
        'UPDATE bot_commands SET created_at = ? WHERE interaction_id = ?',
        ((datetime.now(UTC) - timedelta(days=91)).isoformat(), 'old'),
    )
    st._db.commit()
    st.bot_command_record('new', 'stats', {}, guild_id='1', channel_id='2', user_id='3', status='ok')
    st.close()

    st2 = Store(tmp_path / 'state.db')
    assert [r[0] for r in st2._db.execute('SELECT interaction_id FROM bot_commands')] == ['new']
    st2.close()


def test_feed_resume_clears_pause(tmp_path):
    st = Store(tmp_path / 'state.db')
    st.feed_pause('cert-fr', '2030-01-01T00:00:00+00:00')
    assert st.feed_state('cert-fr')['paused_until'] == '2030-01-01T00:00:00+00:00'
    st.feed_resume('cert-fr')
    assert st.feed_state('cert-fr')['paused_until'] is None
    st.close()
