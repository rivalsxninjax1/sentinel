from app.discovery.url_normalizer import (
    endpoint_key,
    host_key,
    is_static_asset,
    normalize,
    split_path_and_query,
)


def test_lowercases_scheme_and_host():
    assert normalize("HTTPS://App.Example.COM/x") == "https://app.example.com/x"


def test_strips_default_port():
    assert normalize("https://example.com:443/x") == "https://example.com/x"
    assert normalize("http://example.com:80/x") == "http://example.com/x"


def test_keeps_non_default_port():
    assert normalize("https://example.com:8443/x") == "https://example.com:8443/x"


def test_sorts_query_parameters():
    assert normalize("https://example.com/x?b=2&a=1") == normalize("https://example.com/x?a=1&b=2")


def test_drops_fragment():
    assert normalize("https://example.com/x#section") == "https://example.com/x"


def test_normalizes_trailing_slash_except_root():
    assert normalize("https://example.com/x/") == "https://example.com/x"
    assert normalize("https://example.com/") == "https://example.com/"


def test_empty_path_becomes_root():
    assert normalize("https://example.com") == "https://example.com/"


def test_endpoint_key_returns_host_and_path():
    assert endpoint_key("https://App.Example.com/foo/?a=1") == ("app.example.com", "/foo")



def test_host_key_keeps_non_default_port():
    assert host_key("http://localhost:8080/a/b") == "localhost:8080"
    assert host_key("https://App.Example.com:8443/x") == "app.example.com:8443"


def test_host_key_strips_default_ports_and_lowercases():
    assert host_key("https://App.Example.com:443/") == "app.example.com"
    assert host_key("http://example.com:80/") == "example.com"
    assert host_key("https://example.com/") == "example.com"


def test_host_key_non_default_port_for_wrong_scheme():
    # 80 is only "default" for http — https://host:80 is a real non-default port.
    assert host_key("https://example.com:80/") == "example.com:80"


def test_host_key_ipv6_literal():
    assert host_key("http://[::1]:3000/") == "[::1]:3000"



def test_split_path_and_query():
    assert split_path_and_query("http://h/rest/products/search?q=apple&x=") == (
        "/rest/products/search",
        [("q", "apple"), ("x", "")],
    )
    assert split_path_and_query("/a/b?k=v") == ("/a/b", [("k", "v")])
    assert split_path_and_query("http://h") == ("/", [])


def test_is_static_asset():
    assert is_static_asset("/main.js")
    assert is_static_asset("/assets/logo.PNG")
    assert is_static_asset("/fonts/a.woff2")
    assert not is_static_asset("/rest/products/search")
    assert not is_static_asset("/api/v1.2/items")  # a dot in a directory is not an extension
