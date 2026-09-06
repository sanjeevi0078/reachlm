import time

from reachlm.vulndata.cache import HTTPCache


def test_set_get_roundtrip(tmp_path):
    cache = HTTPCache(tmp_path / "c.sqlite")
    cache.set("osv", "k", {"vulns": [1, 2, 3]})
    assert cache.get("osv", "k") == {"vulns": [1, 2, 3]}
    cache.close()


def test_namespaces_are_isolated(tmp_path):
    cache = HTTPCache(tmp_path / "c.sqlite")
    cache.set("osv", "k", "a")
    cache.set("epss", "k", "b")
    assert cache.get("osv", "k") == "a"
    assert cache.get("epss", "k") == "b"
    cache.close()


def test_ttl_expiry(tmp_path):
    cache = HTTPCache(tmp_path / "c.sqlite")
    cache.set("kev", "catalog", {"x": 1})
    # Within TTL -> hit; past TTL -> miss.
    assert cache.get("kev", "catalog", ttl_seconds=10) == {"x": 1}
    time.sleep(0.01)
    assert cache.get("kev", "catalog", ttl_seconds=0) is None
    cache.close()


def test_missing_key_returns_none(tmp_path):
    cache = HTTPCache(tmp_path / "c.sqlite")
    assert cache.get("osv", "nope") is None
    cache.close()
