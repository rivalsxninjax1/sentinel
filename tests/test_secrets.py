from app.intelligence.secrets import scan_js_for_secrets

# These are FAKE credentials used to exercise the scanner. They are assembled at runtime
# from fragments so that no secret-shaped literal appears in the source: GitHub push
# protection (and other secret scanners) cannot tell a test fixture from a leaked key.
AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
STRIPE_LIVE = "sk_" + "live_51H8xyzABCDEFGHIJKLMN"
STRIPE_TEST = "sk_" + "test_abcdefghijklmnop123456"
GITHUB_TOKEN = "gh" + "p_1234567890abcdefghij1234567890abcdef"
SLACK_TOKEN = "xox" + "b-1234567890-abcdefghijklmnop"
PEM_HEADER = "-----BEGIN " + "RSA PRIVATE KEY-----"
PEM_HEADER_PLAIN = "-----BEGIN " + "PRIVATE KEY-----"


def test_detects_aws_access_key_id():
    js = f'const cfg = {{ key: "{AWS_KEY}" }};'
    matches = scan_js_for_secrets(js)
    kinds = [m.kind for m in matches]
    assert "aws_access_key_id" in kinds


def test_detects_stripe_live_key():
    js = f'const stripeKey = "{STRIPE_LIVE}";'
    matches = scan_js_for_secrets(js)
    assert any(m.kind == "stripe_live_key" for m in matches)


def test_detects_github_token():
    js = f'fetch("/api", {{ headers: {{ auth: "{GITHUB_TOKEN}" }} }});'
    matches = scan_js_for_secrets(js)
    assert any(m.kind == "github_token" for m in matches)


def test_detects_slack_token():
    js = f'const t = "{SLACK_TOKEN}";'
    matches = scan_js_for_secrets(js)
    assert any(m.kind == "slack_token" for m in matches)


def test_detects_private_key_header():
    js = f"const pem = `{PEM_HEADER}\\nMIIEow...`;"
    matches = scan_js_for_secrets(js)
    match = next(m for m in matches if m.kind == "private_key_header")
    assert match.confidence == "high"


def test_detects_jwt_like_token():
    js = (
        'const token = "eyJhbGciOiJIUzI1NiJ9.'
        'eyJzdWIiOiIxMjM0NTY3ODkwIn0.'
        'dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";'
    )
    matches = scan_js_for_secrets(js)
    assert any(m.kind == "jwt_like_token" for m in matches)


def test_detects_generic_api_key_assignment():
    js = f'const apiKey = "{STRIPE_TEST}";'
    matches = scan_js_for_secrets(js)
    assert any(m.kind == "generic_api_key_assignment" for m in matches)


def test_detects_hardcoded_password_assignment():
    js = 'const password = "SuperSecret123";'
    matches = scan_js_for_secrets(js)
    assert any(m.kind == "hardcoded_password_assignment" for m in matches)


def test_detects_bearer_token_literal():
    js = "headers: { Authorization: 'Bearer abcdefghijklmnopqrstuvwxyz012345' }"
    matches = scan_js_for_secrets(js)
    assert any(m.kind == "bearer_token_literal" for m in matches)


def test_ignores_known_placeholder_values():
    js = 'const apiKey = "your_api_key_here"; const password = "changeme";'
    matches = scan_js_for_secrets(js)
    assert matches == []


def test_never_returns_full_secret_value():
    secret = AWS_KEY
    js = f'const key = "{secret}";'
    matches = scan_js_for_secrets(js)
    assert len(matches) == 1
    assert secret not in matches[0].redacted
    assert matches[0].redacted.startswith("AKIA")
    assert "*" in matches[0].redacted


def test_deduplicates_repeated_occurrences_in_one_file():
    secret = AWS_KEY
    js = f'const a = "{secret}"; const b = "{secret}"; const c = "{secret}";'
    matches = scan_js_for_secrets(js)
    aws_matches = [m for m in matches if m.kind == "aws_access_key_id"]
    assert len(aws_matches) == 1


def test_no_matches_in_clean_js():
    js = 'function add(a, b) { return a + b; } fetch("/api/users");'
    matches = scan_js_for_secrets(js)
    assert matches == []


def test_confidence_levels_are_valid():
    js = (
        f'const aws = "{AWS_KEY}"; '
        f'const pk = "{PEM_HEADER_PLAIN}"; '
        'const pw = "SuperSecret123";'
    )
    matches = scan_js_for_secrets(js)
    for m in matches:
        assert m.confidence in {"low", "medium", "high"}
