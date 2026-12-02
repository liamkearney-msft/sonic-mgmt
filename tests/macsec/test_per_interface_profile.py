import pytest
import logging
import time
import random

from tests.common.utilities import wait_until
from tests.common.macsec.macsec_helper import (
    get_appl_db,
    get_ipnetns_prefix,
    get_mka_status,
    load_all_macsec_info,
    check_appl_db,
)
from tests.common.macsec.macsec_config_helper import (
    generate_macsec_profile,
    setup_macsec_multi_profile_configuration,
    disable_macsec_port,
    enable_macsec_port,
    delete_macsec_profile,
    replace_macsec_port,
    get_macsec_port_profile,
)

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.macsec_required,
    pytest.mark.topology("t0", "t2", "t0-sonic"),
]


def _profile_observation_matches(
        profile, dut_binding, peer_binding, status):
    if not status or not all((
            dut_binding == profile["name"],
            peer_binding == profile["name"],
            status.get("profile") == profile["name"],
            status.get("kay") == "active",
            status.get("mode") == "secured",
            status.get("failed") is False,
            status.get("config") == "in-sync",
    )):
        return False

    expected = {
        profile["primary_ckn"].lower(): "primary",
    }
    if profile.get("fallback_ckn"):
        expected[profile["fallback_ckn"].lower()] = "fallback"
    participants = status.get("participants", {})
    if set(participants) != set(expected):
        return False
    if sum(
            participant.get("principal") is True
            for participant in participants.values()) != 1:
        return False
    return all(all((
        participants[ckn].get("role") == role,
        participants[ckn].get("active") is True,
        (participants[ckn].get("live") or 0) >= 1,
    ))
        for ckn, role in expected.items())


def _port_profile_is_observed(duthost, dut_port, nbr, profile):
    dut_binding = get_macsec_port_profile(duthost, dut_port)
    peer_binding = get_macsec_port_profile(nbr["host"], nbr["port"])
    if "fallback_ckn" not in profile:
        return dut_binding == peer_binding == profile["name"]
    return _profile_observation_matches(
        profile, dut_binding, peer_binding, get_mka_status(duthost, dut_port))


def _surviving_link_is_protected(duthost, dut_port, nbr):
    port_table, egress_sc, ingress_sc, egress_sas, ingress_sas = \
        get_appl_db(
            duthost, dut_port, nbr["host"], nbr["port"])
    return all((
        bool(port_table),
        port_table.get("enable") == "true",
        bool(egress_sc),
        bool(ingress_sc),
        bool(egress_sas),
        bool(ingress_sas),
        duthost.iface_macsec_ok(dut_port),
        nbr["host"].iface_macsec_ok(nbr["port"]),
    ))


class TestPerInterfaceProfile():
    '''
    Tests specific to per-interface MACsec profile functionality.
    Validates behaviours that only exist when different ports use
    different profiles simultaneously.
    Requires ``--per_interface_macsec`` to be set.
    '''

    def test_unique_keys(
            self, duthost, ctrl_links, macsec_profile, port_profiles,
            wait_mka_establish):
        '''Verify unique per-port and per-role CAK/CKN pairs
        '''
        if not port_profiles:
            pytest.skip("Requires --per_interface_macsec")
        expected_roles = ["primary"]
        if macsec_profile.get("fallback_cak") and \
                macsec_profile.get("fallback_ckn"):
            expected_roles.append("fallback")

        seen = {"cak": {}, "ckn": {}}
        for dut_port, profile in port_profiles.items():
            assert ("fallback_cak" in profile) == \
                ("fallback" in expected_roles), \
                "Generated profile fallback schema does not match base profile"
            assert ("fallback_ckn" in profile) == \
                ("fallback" in expected_roles), \
                "Generated profile fallback schema does not match base profile"
            for role in expected_roles:
                for key_type in ("cak", "ckn"):
                    key = "{}_{}".format(role, key_type)
                    owner = seen[key_type].get(profile[key])
                    assert owner is None, \
                        "{} reused between {} and {}".format(
                            key_type.upper(), owner, profile["name"])
                    seen[key_type][profile[key]] = \
                        "{} {}".format(profile["name"], role)

            nbr = ctrl_links[dut_port]
            assert wait_until(
                60, 3, 0, _port_profile_is_observed,
                duthost, dut_port, nbr, profile), \
                "Generated profile is not the active public MKA state on {}".format(
                    dut_port)

    @pytest.mark.disable_loganalyzer
    def test_profile_isolation(self, duthost, ctrl_links, upstream_links,
                               port_profiles, policy, cipher_suite, send_sci, tbinfo, wait_mka_establish):
        '''Disable MACsec on one port and verify other ports remain operational
        '''
        if not port_profiles:
            pytest.skip("Requires --per_interface_macsec")
        ports = list(ctrl_links.keys())
        target_port = random.choice(ports)
        ports.remove(target_port)
        surviving_port = random.choice(ports)
        target_nbr = ctrl_links[target_port]
        target_profile = port_profiles[target_port]

        if surviving_port in upstream_links:
            up = upstream_links[surviving_port]
            ret = duthost.command(
                "{} ping -c 4 {}".format(
                    get_ipnetns_prefix(duthost, surviving_port),
                    up["local_ipv4_addr"]), module_ignore_errors=True)
            assert not ret["failed"], \
                "Pre disable ping failed on surviving port {}".format(surviving_port)

        disable_macsec_port(duthost, target_port)
        disable_macsec_port(target_nbr["host"], target_nbr["port"])

        # Allow some time for port channels to come back up
        time.sleep(30)

        try:
            surviving_nbr = ctrl_links[surviving_port]
            assert wait_until(
                60, 3, 5, _surviving_link_is_protected,
                duthost, surviving_port, surviving_nbr), \
                "Surviving port {} lost MACsec after disabling {}".format(
                    surviving_port, target_port)

            if surviving_port in upstream_links:
                up = upstream_links[surviving_port]
                ret = duthost.command(
                    "{} ping -c 4 {}".format(
                        get_ipnetns_prefix(duthost, surviving_port),
                        up["local_ipv4_addr"]), module_ignore_errors=True)
                assert not ret["failed"], \
                    "Ping failed on surviving port {}".format(surviving_port)
        finally:
            enable_macsec_port(duthost, target_port, target_profile["name"])
            enable_macsec_port(target_nbr["host"], target_nbr["port"],
                               target_profile["name"])

            assert wait_until(300, 3, 0,
                              lambda: duthost.iface_macsec_ok(target_port) and
                              target_nbr["host"].iface_macsec_ok(target_nbr["port"])), \
                "MACsec did not recover on {}".format(target_port)

            target_ctrl_links = {target_port: ctrl_links.get(target_port),
                                 surviving_port: ctrl_links.get(surviving_port)}
            assert wait_until(300, 3, 0,
                              check_appl_db, duthost, target_ctrl_links, policy, cipher_suite, send_sci), \
                "appl_db didnt recover"

        load_all_macsec_info(duthost, ctrl_links, tbinfo)

    @pytest.mark.disable_loganalyzer
    def test_profile_replace(self, duthost, ctrl_links, port_profiles,
                             cipher_suite, policy, send_sci, default_priority,
                             rekey_period, tbinfo, wait_mka_establish):
        '''Replace the profile on one port and verify other ports are unaffected
        '''
        if not port_profiles:
            pytest.skip("Requires --per_interface_macsec")
        ports = list(ctrl_links.keys())
        target_port = random.choice(ports)
        ports.remove(target_port)
        other_port = random.choice(ports)
        target_nbr = ctrl_links[target_port]
        other_nbr = ctrl_links[other_port]

        orig_other_dut_profile = get_macsec_port_profile(
            duthost, other_port)
        orig_other_peer_profile = get_macsec_port_profile(
            other_nbr["host"], other_nbr["port"])

        new_profile = generate_macsec_profile(
            port_name=target_port,
            cipher_suite=cipher_suite,
            priority=default_priority,
            policy=policy,
            send_sci=send_sci,
            rekey_period=rekey_period,
            include_fallback="fallback_cak" in port_profiles[target_port],
        )
        new_profile["name"] = "MACSEC_PROFILE_{}_NEW".format(target_port)

        new_port_profiles = {target_port: new_profile}
        setup_macsec_multi_profile_configuration(
            duthost, {target_port: target_nbr}, new_port_profiles, tbinfo)

        try:
            assert get_macsec_port_profile(
                duthost, target_port) == new_profile["name"], \
                "Target DUT port did not bind the replacement profile"
            assert get_macsec_port_profile(
                target_nbr["host"],
                target_nbr["port"]) == new_profile["name"], \
                "Target peer port did not bind the replacement profile"
            assert wait_until(
                300, 3, 0, check_appl_db, duthost,
                {target_port: target_nbr}, policy,
                cipher_suite, send_sci), \
                "Replacement profile did not establish protected SAs"

            pt, _, _, other_esa, _ = get_appl_db(
                duthost, other_port, other_nbr["host"], other_nbr["port"])
            assert other_esa, "Other port {} lost SA tables".format(other_port)
            assert pt["cipher_suite"] == port_profiles[other_port]["cipher_suite"], \
                "Other port cipher changed unexpectedly"
            assert duthost.iface_macsec_ok(other_port), \
                "Other DUT port lost MACsec protection"
            assert other_nbr["host"].iface_macsec_ok(
                other_nbr["port"]), \
                "Other peer port lost MACsec protection"
            assert get_macsec_port_profile(
                duthost, other_port) == orig_other_dut_profile, \
                "Other DUT port profile binding changed unexpectedly"
            assert get_macsec_port_profile(
                other_nbr["host"],
                other_nbr["port"]) == orig_other_peer_profile, \
                "Other peer port profile binding changed unexpectedly"
        finally:
            # Replace profile on port back to the original, and clean up the test profile
            orig_port_profile = port_profiles[target_port]
            replace_macsec_port(duthost, target_port, orig_port_profile["name"])
            replace_macsec_port(target_nbr["host"], target_nbr["port"], orig_port_profile["name"])
            delete_macsec_profile(duthost, new_profile["name"])
            delete_macsec_profile(target_nbr["host"], new_profile["name"])

            assert wait_until(300, 3, 0,
                              lambda: duthost.iface_macsec_ok(target_port) and
                              target_nbr["host"].iface_macsec_ok(target_nbr["port"])), \
                "MACsec did not recover on {}".format(target_port)

            assert wait_until(300, 3, 0,
                              check_appl_db, duthost,
                              {target_port: ctrl_links.get(target_port)}, policy, cipher_suite, send_sci), \
                "appl_db didnt recover"

        load_all_macsec_info(duthost, ctrl_links, tbinfo)
