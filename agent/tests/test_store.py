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
    assert st.get_meta('schema_version') == '8'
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


# --- couverture directe des familles peu testées ---


def test_feed_state_update_none_keeps_and_CLEAR_clears(tmp_path):
    """None conserve la valeur courante ; CLEAR met NULL (contrat documenté de feed_state_update)."""
    from cybernews_agent.store import CLEAR

    st = Store(tmp_path / 'state.db')
    st.feed_state_update('f', etag='e1', disabled_until='2030-01-01T00:00:00+00:00')
    st.feed_state_update('f', last_success='2026-11-05T00:00:00+00:00')  # etag/disabled_until conservés
    state = st.feed_state('f')
    assert state['etag'] == 'e1' and state['disabled_until'] == '2030-01-01T00:00:00+00:00'
    assert state['last_success'] == '2026-11-05T00:00:00+00:00'
    st.feed_state_update('f', disabled_until=CLEAR)
    assert st.feed_state('f')['disabled_until'] is None and st.feed_state('f')['etag'] == 'e1'
    st.close()


def test_feed_failure_transitions(tmp_path):
    from cybernews_agent.store import CLEAR

    st = Store(tmp_path / 'state.db')
    st.feed_state_update('f', consecutive_failures=2, disabled_until='2030-01-01T00:00:00+00:00')
    st.feed_state_update('f', consecutive_failures=0, disabled_until=CLEAR)  # backoff levé
    state = st.feed_state('f')
    assert state['consecutive_failures'] == 0 and state['disabled_until'] is None
    st.close()


def test_discord_messages_save_lookup_and_purge(tmp_path):
    st = Store(tmp_path / 'state.db')
    report_json = tmp_path / 'r.json'
    report_json.write_text('{}')
    st.discord_messages_save(['m1', 'm2'], report_json, 'f')
    assert st.discord_message_report('m1') == str(report_json)
    assert st.discord_message_report('inconnu') is None
    n = st.purge_qa_threads(30)
    assert n == 0  # entrées récentes : rien à purger
    st.close()


def test_alert_mark_marks_cves_and_drops_digest_queue(tmp_path):
    st = Store(tmp_path / 'state.db')
    subj = st.subject_resolve(['CVE-2026-1234'], 'k', 'titre', state=(0, 0, 0))
    st.queue_add(subj.id, 'h1', 'f', {'title': 't', 'link': 'l', 'guid': 'g', 'published': '',
                                      'summary': '', 'published_ts': 0.0, 'score': 1.0, 'cves': ['CVE-2026-1234'],
                                      'watch_tags': [], 'kind': 'new'})
    assert len(st.queue_all()) == 1
    st.alert_mark(['CVE-2026-1234'], 'k')
    assert st.queue_all() == []  # alerte livrée : plus de doublon au digest
    row = st._db.execute('SELECT alerted_at FROM subjects WHERE id = ?', (subj.id,)).fetchone()
    assert row[0] is not None
    cve_row = st._db.execute("SELECT alerted_at FROM subject_cves WHERE cve = 'CVE-2026-1234'").fetchone()
    assert cve_row[0] is not None
    st.close()
