from cybernews_agent.store import Store
from cybernews_agent.intel.subjects import Subject, decide, has_patch_hint, material_state, title_key


def subj(**kw) -> Subject:
    base = dict(id=1, key='CVE-2026-1', title='t', alerted_at=None, digested_at=None)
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


def test_material_state_components():
    assert material_state(kev=False, epss=0.05, patch_hint=False, epss_delta=0.2) == (0, 0, 0)
    assert material_state(kev=False, epss=0.15, patch_hint=False, epss_delta=0.2) == (0, 0, 0)  # même palier
    assert material_state(kev=True, epss=0.45, patch_hint=True, epss_delta=0.2) == (1, 2, 1)


def test_decide_critical():
    assert decide(subj(is_new=True), True) == 'alert'
    assert decide(subj(alerted_at='x'), True) == 'ignore'            # déjà alerté
    assert decide(subj(alerted_at='x', fresh_cve=True), True) == 'alert'  # 0-day citant une vieille CVE alertée
    assert decide(subj(digested_at='x'), True) == 'escalade'         # publié au digest, devient critique
    assert decide(subj(), True) == 'alert'                           # en file, jamais publié


def test_decide_non_critical():
    assert decide(subj(is_new=True), False) == 'queue'
    assert decide(subj(), False) == 'queue'                          # en file, pas encore publié : ajoute la source
    assert decide(subj(digested_at='x'), False) == 'ignore'          # publié, rien de matériel
    assert decide(subj(digested_at='x', state_changed=True), False) == 'queue'
    assert decide(subj(alerted_at='x', state_changed=True), False) == 'queue'
    assert decide(subj(alerted_at='x'), False) == 'ignore'


Z = (0, 0, 0)


def make_store(tmp_path):
    return Store(tmp_path / 'state.db')


def test_resolve_new_then_same_cve_across_feeds(tmp_path):
    st = make_store(tmp_path)
    a = st.subject_resolve(['CVE-2026-1'], 'title:x', 'T', Z)
    assert a.is_new and not a.state_changed
    b = st.subject_resolve(['cve-2026-1'], 'title:y', 'T2', Z)  # casse ignorée, autre titre
    assert b.id == a.id and not b.is_new and not b.state_changed


def test_resolve_state_change_flag_then_stable(tmp_path):
    st = make_store(tmp_path)
    a = st.subject_resolve(['CVE-2026-1'], 'title:x', 'T', Z)
    b = st.subject_resolve(['CVE-2026-1'], 'title:x', 'T', (1, 0, 0))
    assert b.state_changed
    c = st.subject_resolve(['CVE-2026-1'], 'title:x', 'T', (1, 0, 0))
    assert not c.state_changed and c.id == a.id


def test_resolve_without_cve_uses_fallback_key(tmp_path):
    st = make_store(tmp_path)
    a = st.subject_resolve([], 'title:abc', 'T', Z)
    b = st.subject_resolve([], 'title:abc', 'T', Z)
    c = st.subject_resolve([], 'item:h9', 'U', Z)
    assert a.id == b.id != c.id


def test_resolve_transitive_merge_keeps_earliest_alert_and_queue(tmp_path):
    st = make_store(tmp_path)
    a = st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', Z)
    b = st.subject_resolve(['CVE-2026-2'], 'title:b', 'B', Z)
    st.queue_add(b.id, 'h-b', 'feed2', {'title': 'B'})
    st.subject_mark_digested([b.id])
    st.queue_add(b.id, 'h-b2', 'feed2', {'title': 'B2'})
    merged = st.subject_resolve(['CVE-2026-1', 'CVE-2026-2'], 'title:c', 'C', Z)
    assert merged.id == a.id                      # plus petit id conservé
    assert merged.digested_at is not None         # l'historique de publication de B n'est pas perdu
    assert {r['subject_id'] for r in st.queue_all()} == {a.id}
    assert st.subject_resolve(['CVE-2026-2'], 'title:z', 'Z', Z).id == a.id


def test_mark_alerted_removes_queue_rows(tmp_path):
    st = make_store(tmp_path)
    s = st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', Z)
    st.queue_add(s.id, 'h1', 'f', {'title': 'A'})
    st.alert_mark(['CVE-2026-1'], 'title:a')
    assert st.queue_all() == []
    assert st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', Z).alerted_at is not None


def test_queue_add_is_idempotent_and_clear(tmp_path):
    st = make_store(tmp_path)
    s = st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', Z)
    st.queue_add(s.id, 'h1', 'f', {'title': 'A'})
    st.queue_add(s.id, 'h1', 'f', {'title': 'A'})
    rows = st.queue_all()
    assert len(rows) == 1 and rows[0]['item'] == {'title': 'A'}
    st.queue_clear([rows[0]['id']])
    assert st.queue_all() == []


def test_alert_mark_is_per_cve_and_survives_merge(tmp_path):
    st = make_store(tmp_path)
    st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', Z)
    st.subject_resolve(['CVE-2026-2'], 'title:b', 'B', Z)
    merged = st.subject_resolve(['CVE-2026-1', 'CVE-2026-2'], 'title:c', 'C', Z)   # fusion avant le marquage
    st.alert_mark(['CVE-2026-1', 'CVE-2026-2'], 'title:c')                          # résolu par CVE, pas par id obsolète
    again = st.subject_resolve(['CVE-2026-1', 'CVE-2026-2'], 'title:c', 'C', Z)
    assert again.id == merged.id and again.alerted_at is not None and not again.fresh_cve


def test_alerted_subject_with_new_cve_is_fresh(tmp_path):
    st = make_store(tmp_path)
    st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', Z)
    st.alert_mark(['CVE-2026-1'], 'title:a')
    old_only = st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', Z)
    assert old_only.alerted_at and not old_only.fresh_cve and decide(old_only, True) == 'ignore'
    zero_day = st.subject_resolve(['CVE-2026-1', 'CVE-2026-9'], 'title:z', 'Z', Z)  # cite l'ancienne + une nouvelle
    assert zero_day.alerted_at and zero_day.fresh_cve and decide(zero_day, True) == 'alert'


def test_state_is_sticky_and_only_increases(tmp_path):
    st = make_store(tmp_path)
    st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', Z)
    assert st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', (1, 0, 0)).state_changed        # KEV apparaît
    assert not st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', Z).state_changed             # panne/texte sans KEV : rien
    assert not st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', (1, 0, 0)).state_changed     # état collant
    assert st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', (1, 2, 0)).state_changed         # palier d'EPSS en hausse
    assert not st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', (1, 1, 0)).state_changed     # baisse : ignorée


def test_no_cve_subject_expires_after_ttl(tmp_path):
    st = make_store(tmp_path)
    a = st.subject_resolve([], 'title:patch-tuesday', 'Patch Tuesday', Z)
    assert not st.subject_resolve([], 'title:patch-tuesday', 'Patch Tuesday', Z).is_new
    st._db.execute("UPDATE subjects SET last_seen = '2000-01-01T00:00:00+00:00'")
    st._db.commit()
    b = st.subject_resolve([], 'title:patch-tuesday', 'Patch Tuesday', Z)
    assert b.is_new and b.id != a.id                                                            # le récap du mois suivant repart
