import httpx
import pytest

from app.discovery.subdomains import (
    SubdomainError,
    clean_candidate,
    collect_crtsh,
    derive_roots,
    enumerate_subdomains,
    validate_domain,
)


def test_derive_roots_from_scope_rules():
    roots = derive_roots(["*.example.com", "https://api.example.org/v1", "10.0.0.5", "example.com"])
    assert roots == ["example.com", "api.example.org"]


def test_validate_domain_accepts_parent_child_and_equal():
    allow = ["www.example.com"]
    assert validate_domain("example.com", allow) == "example.com"
    assert validate_domain("www.example.com", allow) == "www.example.com"
    assert validate_domain("a.www.example.com", allow) == "a.www.example.com"


def test_validate_domain_rejects_unrelated_and_public_suffix():
    with pytest.raises(SubdomainError):
        validate_domain("other.com", ["www.example.com"])
    with pytest.raises(SubdomainError):
        validate_domain("edu.np", ["www.college.edu.np"])
    with pytest.raises(SubdomainError):
        validate_domain("not a domain", ["example.com"])


def test_clean_candidate_filters():
    assert clean_candidate("*.Dev.Example.com", "example.com") == "dev.example.com"
    assert clean_candidate("evil.com", "example.com") is None
    assert clean_candidate("notexample.com", "example.com") is None
    assert clean_candidate("user@example.com", "example.com") is None
    assert clean_candidate("", "example.com") is None


def _crt_client(payload, status=200):
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "crt.sh"
        return httpx.Response(status, json=payload)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_collect_crtsh_parses_multiline_and_filters_out_of_root():
    payload = [
        {"name_value": "a.example.com\n*.b.example.com"},
        {"name_value": "example.com"},
        {"name_value": "unrelated.net"},
    ]
    async with _crt_client(payload) as client:
        names = await collect_crtsh("example.com", client)
    assert names == {"a.example.com", "b.example.com", "example.com"}


async def test_collect_crtsh_raises_on_http_error_and_bad_shape():
    async with _crt_client([], status=502) as client:
        with pytest.raises(SubdomainError):
            await collect_crtsh("example.com", client)
    async with _crt_client({"oops": 1}) as client:
        with pytest.raises(SubdomainError):
            await collect_crtsh("example.com", client)


async def test_enumerate_passive_resolves_and_reports_unresolved():
    async def resolver(host):
        return ["203.0.113.5"] if host == "a.example.com" else []

    async with _crt_client([{"name_value": "a.example.com\nb.example.com"}]) as client:
        results = await enumerate_subdomains("example.com", client=client, resolver=resolver)
    by_host = {r.hostname: r for r in results}
    assert by_host["a.example.com"].ips == ["203.0.113.5"]
    assert by_host["b.example.com"].ips == []
    assert by_host["a.example.com"].sources == {"crt.sh"}


async def test_passive_failure_becomes_note_not_crash():
    async def resolver(host):
        return []

    notes: list[str] = []
    async with _crt_client([], status=500) as client:
        results = await enumerate_subdomains(
            "example.com", client=client, resolver=resolver, notes=notes
        )
    assert results == []
    assert any("crt.sh" in n for n in notes)


async def test_brute_force_finds_resolving_labels_only():
    async def resolver(host):
        return ["198.51.100.1"] if host in {"www.example.com", "api.example.com"} else []

    results = await enumerate_subdomains("example.com", passive=False, brute=True, resolver=resolver)
    assert [r.hostname for r in results] == ["api.example.com", "www.example.com"]
    assert all(r.sources == {"dns_wordlist"} for r in results)


async def test_wildcard_dns_discards_brute_results():
    async def resolver(host):
        return ["192.0.2.9"]  # everything resolves

    notes: list[str] = []
    results = await enumerate_subdomains(
        "example.com", passive=False, brute=True, resolver=resolver, notes=notes
    )
    assert results == []
    assert any("wildcard" in n.lower() for n in notes)
