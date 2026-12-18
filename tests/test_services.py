from tcp_scanner.services import PORT_SERVICES, UNKNOWN_SERVICE, lookup_service, service_name


def test_known_ports():
    assert lookup_service(22) == "ssh"
    assert lookup_service(443) == "https"
    assert service_name(3306) == "mysql"


def test_unknown_port():
    assert lookup_service(65000) is None
    assert service_name(65000) == UNKNOWN_SERVICE


def test_mapping_is_well_formed():
    for port, name in PORT_SERVICES.items():
        assert 1 <= port <= 65535
        assert name and name == name.lower()