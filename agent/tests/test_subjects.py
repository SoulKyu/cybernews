from cybernews_agent.store import Store
from cybernews_agent.subjects import Subject, decide, has_patch_hint, state_hash, title_key


def subj(**kw) -> Subject:
    base = dict(id=1, key='CVE-2026-1', title='t', state_hash='k0e0p0', alerted_at=None, digested_at=None)
    base.update(kw)
    return Subject(**base)


def test_title_key_stable_and_punctuation_insensitive():
    assert title_key('Foo: Bar!', 'h1') == title_key('foo  bar', 'h2')
    assert title_key('Foo', 'h1').startswith('title:')


def test_title_key_empty_title_never_merges():
    assert title_key('', 'h1') == 'item:h1'
    assert title_key('!!!', 'h2') == 'item:h2'
    assert title_key('', 'h1') != title_key('', 'h2')


def test_has_patch_hint():
    assert has_patch_hint('Fixed in 7.4.5')
    assert has_patch_hint('Un correctif est disponible')
    assert not has_patch_hint('No fix yet')


def test_state_hash_changes_on_kev_epss_bucket_or_patch():
    base = state_hash(kev=False, epss=0.05, patch_hint=False, epss_delta=0.2)
    assert base == state_hash(kev=False, epss=0.15, patch_hint=False, epss_delta=0.2)  # même palier
    assert base != state_hash(kev=True, epss=0.05, patch_hint=False, epss_delta=0.2)
    assert base != state_hash(kev=False, epss=0.25, patch_hint=False, epss_delta=0.2)
    assert base != state_hash(kev=False, epss=0.05, patch_hint=True, epss_delta=0.2)


def test_decide_critical():
    assert decide(subj(is_new=True), True) == 'alert'
    assert decide(subj(alerted_at='x'), True) == 'ignore'            # déjà alerté
    assert decide(subj(digested_at='x'), True) == 'escalade'         # publié au digest, devient critique
    assert decide(subj(), True) == 'alert'                           # en file, jamais publié


def test_decide_non_critical():
    assert decide(subj(is_new=True), False) == 'queue'
    assert decide(subj(), False) == 'queue'                          # en file, pas encore publié : ajoute la source
    assert decide(subj(digested_at='x'), False) == 'ignore'          # publié, rien de matériel
    assert decide(subj(digested_at='x', state_changed=True), False) == 'queue'
    assert decide(subj(alerted_at='x', state_changed=True), False) == 'queue'
    assert decide(subj(alerted_at='x'), False) == 'ignore'


def make_store(tmp_path):
    return Store(tmp_path / 'state.db')


def test_resolve_new_then_same_cve_across_feeds(tmp_path):
    st = make_store(tmp_path)
    a = st.subject_resolve(['CVE-2026-1'], 'title:x', 'T', 'k0e0p0')
    assert a.is_new and not a.state_changed
    b = st.subject_resolve(['cve-2026-1'], 'title:y', 'T2', 'k0e0p0')  # casse ignorée, autre titre
    assert b.id == a.id and not b.is_new and not b.state_changed


def test_resolve_state_change_flag_then_stable(tmp_path):
    st = make_store(tmp_path)
    a = st.subject_resolve(['CVE-2026-1'], 'title:x', 'T', 'k0e0p0')
    b = st.subject_resolve(['CVE-2026-1'], 'title:x', 'T', 'k1e0p0')
    assert b.state_changed
    c = st.subject_resolve(['CVE-2026-1'], 'title:x', 'T', 'k1e0p0')
    assert not c.state_changed and c.id == a.id


def test_resolve_without_cve_uses_fallback_key(tmp_path):
    st = make_store(tmp_path)
    a = st.subject_resolve([], 'title:abc', 'T', 'k0e0p0')
    b = st.subject_resolve([], 'title:abc', 'T', 'k0e0p0')
    c = st.subject_resolve([], 'item:h9', 'U', 'k0e0p0')
    assert a.id == b.id != c.id


def test_resolve_transitive_merge_keeps_earliest_alert_and_queue(tmp_path):
    st = make_store(tmp_path)
    a = st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', 'k0e0p0')
    b = st.subject_resolve(['CVE-2026-2'], 'title:b', 'B', 'k0e0p0')
    st.queue_add(b.id, 'h-b', 'feed2', {'title': 'B'})
    st.subject_mark_digested([b.id])
    st.queue_add(b.id, 'h-b2', 'feed2', {'title': 'B2'})
    merged = st.subject_resolve(['CVE-2026-1', 'CVE-2026-2'], 'title:c', 'C', 'k0e0p0')
    assert merged.id == a.id                      # plus petit id conservé
    assert merged.digested_at is not None         # l'historique de publication de B n'est pas perdu
    assert {r['subject_id'] for r in st.queue_all()} == {a.id}
    assert st.subject_resolve(['CVE-2026-2'], 'title:z', 'Z', 'k0e0p0').id == a.id


def test_mark_alerted_removes_queue_rows(tmp_path):
    st = make_store(tmp_path)
    s = st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', 'k0e0p0')
    st.queue_add(s.id, 'h1', 'f', {'title': 'A'})
    st.subject_mark_alerted([s.id])
    assert st.queue_all() == []
    assert st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', 'k0e0p0').alerted_at is not None


def test_queue_add_is_idempotent_and_clear(tmp_path):
    st = make_store(tmp_path)
    s = st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', 'k0e0p0')
    st.queue_add(s.id, 'h1', 'f', {'title': 'A'})
    st.queue_add(s.id, 'h1', 'f', {'title': 'A'})
    rows = st.queue_all()
    assert len(rows) == 1 and rows[0]['item'] == {'title': 'A'}
    st.queue_clear([rows[0]['id']])
    assert st.queue_all() == []
