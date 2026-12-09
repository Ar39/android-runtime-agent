from __future__ import annotations

import pytest

from android_runtime.intents.uri import normalize_uri


def test_uri_normalization_preserves_duplicate_order_and_decodes_once():
    result = normalize_uri("HTTPS://Example.TEST:443/a%2Fb?x=1&x=2&flag&space=a+b&double=%252F")
    assert result.normalized_uri == "https://example.test/a%2Fb?x=1&x=2&flag&space=a+b&double=%252F"
    assert result.scheme == "https"
    assert result.host == "example.test"
    assert result.port == 443
    assert [item.value for item in result.query_parameters[:2]] == ["1", "2"]
    assert result.query_parameters[2].value is None
    assert result.query_parameters[3].value == "a b"
    assert result.query_parameters[4].value == "%2F"
    assert result.parameter_names == ["x", "flag", "space", "double"]
    assert result.has_double_encoding is True


def test_uri_userinfo_is_removed_but_fragment_is_preserved():
    result = normalize_uri("https://user:pass@Example.TEST/path#fragment")
    assert result.userinfo_present is True
    assert result.normalized_uri == "https://example.test/path#fragment"
    assert result.fragment == "fragment"


def test_uri_query_empty_values_and_duplicate_empty_names_are_preserved():
    result = normalize_uri("custom://host/path?a=&b&=x&&c=3")
    assert len(result.query_parameters) == 5
    assert result.query_parameters[0].raw_value == ""
    assert result.query_parameters[1].raw_value is None
    assert result.query_parameters[2].name == ""
    assert result.query_parameters[2].value == "x"
    assert result.query_parameters[3].name == ""
    assert result.parameter_names == ["a", "b", "", "c"]


def test_uri_ipv6_and_non_default_port_are_normalized_without_decoding_host_case():
    result = normalize_uri("http://[2001:DB8::1]:8080/p")
    assert result.host == "2001:db8::1"
    assert result.port == 8080
    assert result.normalized_uri == "http://[2001:db8::1]:8080/p"


def test_invalid_percent_encoding_is_reported_not_silently_repaired():
    result = normalize_uri("custom://host/%ZZ?value=%Q0")
    assert result.invalid_percent_encoding is True
    assert result.query_parameters[0].value == "%Q0"


@pytest.mark.parametrize("uri", ["custom://host/\n", "custom://host/\x00", "custom://host:bad", "custom://host:99999"])
def test_invalid_uri_is_rejected(uri):
    with pytest.raises(ValueError):
        normalize_uri(uri)


def test_oversized_uri_is_rejected():
    with pytest.raises(ValueError):
        normalize_uri("custom://host/" + "a" * 8193)
