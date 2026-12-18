import pytest

from tcp_scanner.ports import COMMON_PORTS, MAX_PORT, PortError, common_ports, parse_port, parse_ports


def test_single_port():
    assert parse_ports("22") == [22]


def test_list_and_ranges_are_sorted_and_deduplicated():
    assert parse_ports("80,22,20-23,22") == [20, 21, 22, 23, 80]


def test_whitespace_is_tolerated():
    assert parse_ports(" 22 , 80-82 ") == [22, 80, 81, 82]


def test_full_range():
    assert len(parse_ports("1-65535")) == MAX_PORT


@pytest.mark.parametrize(
    "spec",
    ["", "   ", "0", "65536", "-1", "-5", "abc", "1-", "22,,80", "22,", "80-22", "1-2-3", "1e3", "２２", "9" * 30],
)
def test_invalid_specs(spec):
    with pytest.raises(PortError):
        parse_ports(spec)


def test_non_string_spec():
    with pytest.raises(PortError):
        parse_ports(None)  # type: ignore[arg-type]


def test_parse_port():
    assert parse_port(" 443 ") == 443
    with pytest.raises(PortError):
        parse_port("http")


def test_common_ports_are_valid_and_sorted():
    ports = common_ports()
    assert ports == sorted(set(COMMON_PORTS))
    assert all(1 <= p <= MAX_PORT for p in ports)
    assert 22 in ports and 80 in ports and 443 in ports