import logging
import re
import secrets
import time
from passlib.hash import cisco_type7

from tests.common.macsec.macsec_helper import get_mka_session, getns_prefix
from tests.common.macsec.macsec_platform_helper import find_portchannel_from_member, get_portchannel
from tests.common.config_reload import config_reload
from tests.common.devices.eos import EosHost
from tests.common.utilities import wait_until

__all__ = [
    'enable_macsec_feature',
    'disable_macsec_feature',
    'get_macsec_feature_state',
    'setup_macsec_configuration',
    'cleanup_macsec_configuration',
    'set_macsec_profile',
    'delete_macsec_profile',
    'enable_macsec_port',
    'disable_macsec_port',
    'get_macsec_port_profile',
    'macsec_profile_exists',
    'get_macsec_enable_status',
    'get_macsec_profile',
    'wait_for_macsec_cleanup',
    'generate_macsec_profile',
    'update_macsec_profile_key',
    'setup_macsec_multi_profile_configuration',
    'cleanup_macsec_multi_profile_configuration',
]

logger = logging.getLogger(__name__)


def get_macsec_enable_status(host):
    # Retrieve the enable_macsec flag passed by user for this testrun
    request = host.duthosts.request
    return request.config.getoption("--enable_macsec", default=False)


def get_macsec_profile(host):
    # Retrieve the macsec_profile passed by user for this testrun
    request = host.duthosts.request
    return request.config.getoption("--macsec_profile", default=None)


def _profile_namespaces(host, namespace_option):
    if namespace_option is not None:
        return [namespace_option]
    return ["-n {}".format(ns) for ns in host.get_asic_namespace_list()] \
        if host.is_multi_asic else [""]


def set_macsec_profile(host, profile_name, priority, cipher_suite,
                       primary_cak, primary_ckn, policy, send_sci, rekey_period=0,
                       fallback_cak=None, fallback_ckn=None,
                       namespace_option=None):
    if isinstance(host, EosHost):
        eos_cipher_suite = {
            "GCM-AES-128": "aes128-gcm",
            "GCM-AES-256": "aes256-gcm",
            "GCM-AES-XPN-128": "aes128-gcm-xpn",
            "GCM-AES-XPN-256": "aes256-gcm-xpn"
        }
        lines = [
            'cipher {}'.format(eos_cipher_suite[cipher_suite]),
            'key {} 7 {}'.format(primary_ckn, primary_cak),
            ]
        if fallback_cak:
            lines.append('key {} 7 {} fallback'.format(fallback_ckn, fallback_cak))
        lines.append('mka key-server priority {}'.format(priority))
        if rekey_period:
            lines.append('mka session rekey-period {}'.format(rekey_period))
        if send_sci == 'true':
            lines.append('sci')
        result = host.eos_config(
            lines=lines,
            parents=['mac security', 'profile {}'.format(profile_name)],
            module_ignore_errors=True, verbose=False)
        assert not result.get("failed"), \
            "Unable to configure EOS MACsec profile"
        return

    macsec_profile = {
        "priority": priority,
        "cipher_suite": cipher_suite,
        "primary_cak": primary_cak,
        "primary_ckn": primary_ckn,
        "policy": policy,
        "send_sci" if send_sci == "true" else "no_send_sci": "",
        "rekey_period": rekey_period,
    }
    if fallback_cak:
        macsec_profile["fallback_cak"] = fallback_cak
        macsec_profile["fallback_ckn"] = fallback_ckn

    opts = ""
    for k, v in list(macsec_profile.items()):
        opts += " --{} {}".format(k, v)

    for namespace in _profile_namespaces(host, namespace_option):
        cmd = "config macsec {} profile add {} {}".format(
            namespace, profile_name, opts)
        result = host.command(
            cmd, module_ignore_errors=True, verbose=False)
        assert not result.get("failed") and result.get("rc", 0) == 0, \
            "Unable to configure MACsec profile"

    if send_sci == "false":
        # The MAC address of SONiC host is locally administrated
        # So, LLDPd will use an arbitrary fixed value (00:60:08:69:97:ef)
        # as the source MAC address of LLDP packet (https://lldpd.github.io/usage.html)
        # But the MACsec driver in Linux used by SONiC VM has a bug that
        # cannot handle the packet with different source MAC address to SCI if the send_sci = false
        # So, if send_sci = false and the neighbor device is SONiC VM,
        # LLDPd need to use the real MAC address as the source MAC address
        host.command("lldpcli configure system bond-slave-src-mac-type real")


def update_macsec_profile_key(
        host, profile_name, old_cak, old_ckn, new_cak, new_ckn,
        is_fallback=False, namespace_option=None):
    """Replace one primary or fallback key of a profile without unbinding its ports."""
    if isinstance(host, EosHost):
        suffix = " fallback" if is_fallback else ""
        result = host.eos_config(
            lines=['key {} 7 {}{}'.format(new_ckn, new_cak, suffix),
                   'no key {} 7 {}{}'.format(old_ckn, old_cak, suffix)],
            parents=['mac security', 'profile {}'.format(profile_name)],
            module_ignore_errors=True, verbose=False)
        assert not result.get("failed"), \
            "Unable to update EOS MACsec profile key"
        return

    opts = "--old_ckn {} --new_ckn {} --new_cak {}".format(old_ckn, new_ckn, new_cak)
    for namespace in _profile_namespaces(host, namespace_option):
        result = host.command(
            "config macsec {} profile update_cak {} {}".format(
                namespace, profile_name, opts),
            module_ignore_errors=True, verbose=False)
        assert not result.get("failed") and result.get("rc", 0) == 0, \
            "Unable to update MACsec profile key"


def is_macsec_configured(host, mac_profile, ctrl_links):
    is_profile_present = False
    is_port_profile_present = False
    profile_name = mac_profile['name']

    # Check macsec profile is configured in all namespaces
    if host.is_multi_asic:
        for ns in host.get_asic_namespace_list():
            CMD_PREFIX = "-n {}".format(ns) if ns is not None else " "
            cmd = "sonic-db-cli {} CONFIG_DB KEYS 'MACSEC_PROFILE|{}'".format(CMD_PREFIX, profile_name)
            output = host.command(cmd)['stdout'].strip()
            profile = output.split('|')[1] if output else None
            is_profile_present = (profile == profile_name)
    else:
        cmd = "sonic-db-cli CONFIG_DB KEYS 'MACSEC_PROFILE|{}'".format(profile_name)
        output = host.command(cmd)['stdout'].strip()
        profile = output.split('|')[1] if output else None
        is_profile_present = (profile == profile_name)

    # Check if macsec profile is configured on interfaces
    for port, nbr in ctrl_links.items():
        cmd = "sonic-db-cli {} CONFIG_DB HGET 'PORT|{}' 'macsec' ".format(getns_prefix(host, port), port)
        output = host.command(cmd)['stdout'].strip()
        is_port_profile_present = (output == profile_name)

    return is_profile_present and is_port_profile_present


def delete_macsec_profile(
        host, profile_name, namespace_option=None):
    if isinstance(host, EosHost):
        host.eos_config(
            lines=['no profile {}'.format(profile_name)],
            parents=['mac security'])
        return

    if namespace_option is not None:
        host.command(
            "config macsec {} profile del {}".format(
                namespace_option, profile_name))
    elif host.is_multi_asic:
        for ns in host.get_asic_namespace_list():
            CMD_PREFIX = "-n {}".format(ns) if ns is not None else " "
            cmd = "config macsec {} profile del {}".format(CMD_PREFIX, profile_name)
            host.command(cmd, module_ignore_errors=True)
    else:
        cmd = ("config macsec profile del {}".format(profile_name))
        host.command(cmd, module_ignore_errors=True)


def enable_macsec_port(host, port, profile_name):
    if isinstance(host, EosHost):
        host.eos_config(
            lines=['mac security profile {}'.format(profile_name)],
            parents=['interface {}'.format(port)])
        return

    pc = find_portchannel_from_member(port, get_portchannel(host))

    dnx_platform = host.facts.get("platform_asic") == 'broadcom-dnx'

    if dnx_platform and pc:
        host.command("sudo config portchannel {} member del {} {}".format(getns_prefix(host, port), pc["name"], port))

    cmd = "config macsec {} port add {} {}".format(getns_prefix(host, port), port, profile_name)
    host.command(cmd)

    if dnx_platform and pc:
        host.command("sudo config portchannel {} member add {} {}".format(getns_prefix(host, port), pc["name"], port))


def disable_macsec_port(host, port):
    if isinstance(host, EosHost):
        host.eos_config(
            lines=['no mac security profile'],
            parents=['interface {}'.format(port)])
        return

    pc = find_portchannel_from_member(port, get_portchannel(host))
    dnx_platform = host.facts.get("platform_asic") == 'broadcom-dnx'

    if dnx_platform and pc:
        host.command("sudo config portchannel {} member del {} {}".format(getns_prefix(host, port), pc["name"], port))

    cmd = "config macsec {} port del {}".format(getns_prefix(host, port), port)
    host.command(cmd)

    if dnx_platform and pc:
        host.command("sudo config portchannel {} member add {} {}".format(getns_prefix(host, port), pc["name"], port))


def get_macsec_port_profile(host, port):
    """Return the profile currently bound to one port, or None."""
    if isinstance(host, EosHost):
        result = host.eos_command(
            commands=["show running-config interfaces {}".format(port)], verbose=False)
        output = result["stdout"][0]
        profiles = re.findall(
            r"(?m)^\s*mac security profile\s+(\S+)\s*$",
            output)
        assert len(profiles) <= 1, \
            "Multiple MACsec profiles are bound to {} {}".format(
                host.hostname, port)
        return profiles[0] if profiles else None

    command = (
        "sonic-db-cli {} CONFIG_DB HGET 'PORT|{}' 'macsec'"
    ).format(getns_prefix(host, port), port)
    output = host.command(command, verbose=False)["stdout"].strip()
    return output or None


def macsec_profile_exists(
        host, profile_name, require_all_namespaces=False):
    """Return whether *profile_name* exists on any/all relevant namespaces."""
    if isinstance(host, EosHost):
        result = host.eos_command(
            commands=["show running-config section mac security"], verbose=False)
        return bool(re.search(
            r"(?m)^\s*profile\s+{}\s*$".format(
                re.escape(profile_name)),
            result["stdout"][0]))

    namespaces = host.get_asic_namespace_list() \
        if host.is_multi_asic else [None]
    found = []
    for namespace in namespaces:
        prefix = "-n {}".format(namespace) if namespace else ""
        command = "sonic-db-cli {} CONFIG_DB KEYS 'MACSEC_PROFILE|{}'".format(
            prefix, profile_name)
        found.append(bool(host.command(command)["stdout"].strip()))
    return all(found) if require_all_namespaces else any(found)


def replace_macsec_port(host, port, profile_name):
    disable_macsec_port(host, port)
    time.sleep(10)
    enable_macsec_port(host, port, profile_name)


def _macsec_sonic_hosts(duthost, macsec_nbrhosts):
    hosts = [duthost]
    hosts.extend(
        neighbor["host"] for neighbor in macsec_nbrhosts.values()
        if not isinstance(neighbor["host"], EosHost))
    return hosts


def _macsec_processes_running(host):
    num_asics = host.num_asics()
    containers = host.shell(
        "docker ps | grep macsec | grep -v grep",
        module_ignore_errors=True)["stdout_lines"]
    processes = host.shell(
        "ps -ef | grep macsecmgrd | grep -v grep",
        module_ignore_errors=True)["stdout_lines"]
    return len(containers) >= num_asics and len(processes) >= num_asics


def get_macsec_feature_state(host):
    features, succeeded = host.get_feature_status()
    state = features.get("macsec") if succeeded else None
    assert state in ("enabled", "disabled", "always_enabled", "always_disabled"), \
        "Unable to determine MACsec feature state on {}".format(host.hostname)
    return state


def _set_macsec_feature_state(host, state):
    result = host.command(
        "sudo config feature state macsec {}".format(state),
        module_ignore_errors=True)
    assert not result.get("failed") and result.get("rc", 0) == 0, \
        "Unable to set MACsec feature state to {} on {}".format(state, host.hostname)


def disable_macsec_feature(duthost, macsec_nbrhosts, hosts=None):
    targets = (
        list(hosts) if hosts is not None
        else _macsec_sonic_hosts(duthost, macsec_nbrhosts))
    first_error = None
    for host in reversed(targets):
        try:
            _set_macsec_feature_state(host, "disabled")
        except BaseException as error:
            if first_error is None:
                first_error = error
            else:
                logger.error(
                    "Additional MACsec feature cleanup failure on %s: %r",
                    host.hostname, error)
    if first_error is not None:
        raise first_error


def enable_macsec_feature(duthost, macsec_nbrhosts):
    hosts = _macsec_sonic_hosts(duthost, macsec_nbrhosts)
    initial = [(host, get_macsec_feature_state(host)) for host in hosts]
    assert all(state != "always_disabled" for _, state in initial), "MACsec is always_disabled on a selected host"
    changed_hosts = []
    try:
        for host, state in initial:
            if state == "disabled":
                changed_hosts.append(host)
                _set_macsec_feature_state(host, "enabled")
        assert wait_until(180, 5, 10, lambda: all(_macsec_processes_running(host) for host in hosts)), \
            "MACsec feature did not become ready"
    except BaseException:
        try:
            disable_macsec_feature(duthost, macsec_nbrhosts, hosts=changed_hosts)
        except Exception:
            logger.exception("MACsec feature rollback failed")
        raise
    return changed_hosts


def _wait_for_macsec_cleanup_with_vs_recovery(host, interfaces, is_dut):
    if wait_for_macsec_cleanup(host, interfaces):
        return False

    if host.facts["asic_type"] != "vs":
        return False

    logger.warning(
        "MACsec cleanup timed out on %s; reloading config to clear "
        "stale VS state",
        host.hostname,
    )
    if is_dut:
        config_reload(
            host,
            config_source="config_db",
            safe_reload=True,
            yang_validate=False,
        )
    else:
        host.shell("sudo config reload -y -f", executable="/bin/bash")
        assert wait_until(
            200, 10, 0, host.is_service_fully_started, "database"), \
            "Database did not recover on {}".format(host.hostname)
        assert wait_until(
            420, 10, 0, host.critical_processes_running, "swss"), \
            "Swss did not recover on {}".format(host.hostname)

    assert wait_for_macsec_cleanup(host, interfaces), \
        "MACsec entries remain on {} after config reload".format(host.hostname)
    return True


def _restore_macsec_feature_after_cleanup_recovery(
        duthost, ctrl_links):
    nbrhosts = {nbr["name"]: nbr for nbr in ctrl_links.values()}
    enable_macsec_feature(duthost, nbrhosts)


def cleanup_macsec_configuration(duthost, ctrl_links, profile_name):
    devices = set()
    if duthost.facts["asic_type"] == "vs":
        devices.add(duthost)

    logger.info("Cleanup macsec configuration step1: disable macsec port")
    for dut_port, nbr in list(ctrl_links.items()):
        time.sleep(3)
        disable_macsec_port(duthost, dut_port)
        disable_macsec_port(nbr["host"], nbr["port"])
        devices.add(nbr["host"])

    logger.info("Cleanup macsec configuration step2: delete macsec profile")
    # Delete the macsec profile once after it is removed from all interfaces.
    # On multi-asic the profile is removed from the DB in all namespaces.
    delete_macsec_profile(duthost, profile_name)

    # Delete the macsec profile in neighbors
    for d in devices:
        if d != duthost:
            delete_macsec_profile(d, profile_name)

    logger.info("Cleanup macsec configuration step3: wait for automatic cleanup")

    # Extract DUT interface names from ctrl_links and wait for automatic
    # MACsec cleanup on the DUT side.
    interfaces = list(ctrl_links.keys())
    recovered = _wait_for_macsec_cleanup_with_vs_recovery(
        duthost, interfaces, is_dut=True)

    # Also wait for neighbor devices to complete automatic cleanup for their
    # corresponding ports.
    for dut_port, nbr in list(ctrl_links.items()):
        neighbor_recovered = _wait_for_macsec_cleanup_with_vs_recovery(
            nbr["host"], [nbr["port"]], is_dut=False)
        recovered = neighbor_recovered or recovered

    if recovered:
        _restore_macsec_feature_after_cleanup_recovery(
            duthost, ctrl_links)

    logger.info("Cleanup macsec configuration finished")

    # Waiting for all MKA sessions to be cleared on neighbor devices.
    for d in devices:
        if isinstance(d, EosHost):
            continue
        assert wait_until(30, 1, 0, lambda d=d: not get_mka_session(d))


def setup_macsec_configuration(duthost, ctrl_links, profile_name, default_priority,
                               cipher_suite, primary_cak, primary_ckn, policy, send_sci, rekey_period, tbinfo,
                               fallback_cak=None, fallback_ckn=None):
    logger.info("Setup macsec configuration step1: set macsec profile")
    # 1. Set macsec profile. The profile is host-wide (no port arg), so the
    # profile is configured once on each host.
    set_macsec_profile(duthost, profile_name, default_priority,
                       cipher_suite, primary_cak, primary_ckn, policy,
                       send_sci, rekey_period, fallback_cak, fallback_ckn)
    neighbor_hosts = {}
    for nbr in ctrl_links.values():
        neighbor_hosts.setdefault(nbr["host"].hostname, nbr["host"])
    for i, nbrhost in enumerate(neighbor_hosts.values()):
        if i % 2 == 0:
            priority = default_priority - 1
        else:
            priority = default_priority + 1
        set_macsec_profile(
            nbrhost, profile_name, priority, cipher_suite, primary_cak,
            primary_ckn, policy, send_sci, rekey_period, fallback_cak, fallback_ckn)

    logger.info("Setup macsec configuration step2: enable macsec profile")
    # 2. Enable macsec profile
    for dut_port, nbr in list(ctrl_links.items()):
        time.sleep(3)
        enable_macsec_port(duthost, dut_port, profile_name)
        enable_macsec_port(nbr["host"], nbr["port"], profile_name)

    # 3. Wait for interface's macsec ready
    for dut_port, nbr in list(ctrl_links.items()):
        assert wait_until(300, 3, 0,
                          lambda: duthost.iface_macsec_ok(dut_port) and
                          nbr["host"].iface_macsec_ok(nbr["port"]))

    # Enabling macsec may cause link flap, which impacts LACP, BGP, etc
    # protocols. To hold some time for protocol recovery.
    time.sleep(60)
    logger.info("Setup macsec configuration finished")


def _generate_macsec_key_pair(cipher_suite):
    key_bytes = 16 if "128" in cipher_suite else 32
    cak = cisco_type7.hash(secrets.token_hex(key_bytes))
    ckn = secrets.token_hex(key_bytes)
    return cak, ckn


def generate_macsec_profile(
        port_name, cipher_suite="GCM-AES-128", priority=64,
        policy="security", send_sci="true", rekey_period=0,
        include_fallback=False):
    """Generate a MACsec profile with random CAK/CKN for a specific port.

    The profile is named ``MACSEC_PROFILE_<port_name>`` and the pre-shared keys
    are generated using ``secrets.token_hex`` so that every port receives a
    unique key pair.

    Args:
        port_name: Interface name (e.g. "Ethernet0"). Used in the profile name.
        cipher_suite: Cipher suite string. Determines key lengths.
        priority: MKA key-server priority (0-255).
        policy: "security" (encrypt) or "integrity" (auth only).
        send_sci: "true" or "false".
        rekey_period: Seconds between rekeying (0 = disabled).
        include_fallback: Generate a second independent CAK/CKN pair.

    Returns:
        dict: A profile dict compatible with set_macsec_profile().
    """

    cak, ckn = _generate_macsec_key_pair(cipher_suite)

    profile_name = "MACSEC_PROFILE_{}".format(port_name)
    profile = {
        "name": profile_name,
        "priority": priority,
        "cipher_suite": cipher_suite,
        "primary_cak": cak,
        "primary_ckn": ckn,
        "policy": policy,
        "send_sci": send_sci,
        "rekey_period": rekey_period,
    }
    if include_fallback:
        fallback_cak, fallback_ckn = \
            _generate_macsec_key_pair(cipher_suite)
        profile.update({
            "fallback_cak": fallback_cak,
            "fallback_ckn": fallback_ckn,
        })
    return profile


def setup_macsec_multi_profile_configuration(
        duthost, ctrl_links, port_profiles, tbinfo,
        created_profiles=None, modified_bindings=None):
    """Set up MACsec with a different profile per port.

    Each port in *ctrl_links* is configured with its own profile from
    *port_profiles*.  The DUT uses ``default_priority`` from the profile while
    neighbors alternate between ``priority - 1`` and ``priority + 1`` so the
    DUT is elected MKA key-server on most links.

    Args:
        duthost: DUT host object.
        ctrl_links: dict ``{dut_port: {name, host, port, ...}}``.
        port_profiles: dict ``{dut_port: profile_dict}`` where each
            ``profile_dict`` has keys matching ``generate_macsec_profile``
            output.
        tbinfo: Testbed info dict.
        created_profiles: Mutable list populated with profiles created by
            this setup, including partial creates discovered after failure.
        modified_bindings: Mutable list populated before each port binding
            attempt so partial failures can be restored safely.
    """
    logger.info("Multi-profile setup step 1: set per-port macsec profiles")
    created_profiles = [] if created_profiles is None else created_profiles
    modified_bindings = [] if modified_bindings is None else modified_bindings

    def _create_profile(host, profile, priority):
        name = profile["name"]
        if macsec_profile_exists(host, name):
            raise RuntimeError(
                "Refusing to overwrite existing MACsec profile {} on {}".format(
                    name, host.hostname))
        try:
            set_macsec_profile(
                host, name, priority,
                profile["cipher_suite"], profile["primary_cak"],
                profile["primary_ckn"], profile["policy"],
                profile["send_sci"], profile["rekey_period"],
                profile.get("fallback_cak"),
                profile.get("fallback_ckn"))
        except BaseException:
            if macsec_profile_exists(host, name):
                created_profiles.append((host, name))
            raise
        if not macsec_profile_exists(
                host, name, require_all_namespaces=True):
            if macsec_profile_exists(host, name):
                created_profiles.append((host, name))
            raise RuntimeError(
                "MACsec profile {} was not created on {}".format(
                    name, host.hostname))
        created_profiles.append((host, name))

    for dut_port, profile in port_profiles.items():
        _create_profile(duthost, profile, profile["priority"])
    i = 0
    for dut_port, nbr in ctrl_links.items():
        profile = port_profiles[dut_port]

        if i % 2 == 0:
            nbr_priority = profile["priority"] - 1
        else:
            nbr_priority = profile["priority"] + 1
        _create_profile(nbr["host"], profile, nbr_priority)
        i += 1
        time.sleep(3)

    logger.info("Multi-profile setup step 2: enable per-port macsec")

    for dut_port, nbr in list(ctrl_links.items()):
        profile = port_profiles[dut_port]
        time.sleep(3)
        modified_bindings.append((duthost, dut_port))
        enable_macsec_port(duthost, dut_port, profile["name"])
        if get_macsec_port_profile(duthost, dut_port) != profile["name"]:
            raise RuntimeError(
                "MACsec profile {} was not bound to {} {}".format(
                    profile["name"], duthost.hostname, dut_port))
        modified_bindings.append((nbr["host"], nbr["port"]))
        enable_macsec_port(nbr["host"], nbr["port"], profile["name"])
        if get_macsec_port_profile(
                nbr["host"], nbr["port"]) != profile["name"]:
            raise RuntimeError(
                "MACsec profile {} was not bound to {} {}".format(
                    profile["name"], nbr["host"].hostname, nbr["port"]))

    logger.info("Multi-profile setup step 3: wait for macsec ready on each port")

    for dut_port, nbr in list(ctrl_links.items()):
        assert wait_until(300, 3, 0,
                          lambda dp=dut_port, n=nbr: duthost.iface_macsec_ok(dp) and
                          n["host"].iface_macsec_ok(n["port"]))

    # Hold time for protocol recovery after link flaps.
    time.sleep(60)
    logger.info("Multi-profile setup finished")


def cleanup_macsec_multi_profile_configuration(
        duthost, ctrl_links, port_profiles,
        created_profiles=None, modified_bindings=None):
    """Clean up per-port MACsec profiles.

    Disables MACsec on every controlled port, then deletes each unique profile
    from CONFIG_DB on both the DUT and neighbor devices.

    Args:
        duthost: DUT host object.
        ctrl_links: dict ``{dut_port: {name, host, port, ...}}``.
        port_profiles: dict ``{dut_port: profile_dict}``.
        created_profiles: Profiles owned by this fixture. When omitted,
            preserve the historical cleanup behavior for direct callers.
        modified_bindings: Port bindings attempted by this fixture. When
            omitted, preserve the historical cleanup behavior.
    """
    legacy_cleanup = created_profiles is None and modified_bindings is None
    devices = set([nbr["host"] for nbr in ctrl_links.values()])
    if duthost.facts["asic_type"] == "vs":
        devices.add(duthost)

    if modified_bindings is None:
        modified_bindings = []
        for dut_port, nbr in ctrl_links.items():
            modified_bindings.extend([
                (duthost, dut_port),
                (nbr["host"], nbr["port"]),
            ])
    if created_profiles is None:
        created_profiles = []
        for dut_port, nbr in ctrl_links.items():
            profile_name = port_profiles[dut_port]["name"]
            created_profiles.extend([
                (duthost, profile_name),
                (nbr["host"], profile_name),
            ])

    logger.info("Multi-profile cleanup step 1: disable modified macsec ports")
    for host, port in modified_bindings:
        time.sleep(3)
        disable_macsec_port(host, port)

    logger.info("Multi-profile cleanup step 2: delete created profiles")
    for host, profile_name in created_profiles:
        delete_macsec_profile(host, profile_name)

    logger.info("Multi-profile cleanup step 3: wait for automatic cleanup")

    interfaces = [
        port for host, port in modified_bindings
        if host is duthost
    ]
    recovered = False
    if interfaces:
        recovered = _wait_for_macsec_cleanup_with_vs_recovery(
            duthost, interfaces, is_dut=True)

    for dut_port, nbr in ctrl_links.items():
        if (nbr["host"], nbr["port"]) not in modified_bindings:
            continue
        neighbor_recovered = _wait_for_macsec_cleanup_with_vs_recovery(
            nbr["host"], [nbr["port"]], is_dut=False)
        recovered = neighbor_recovered or recovered

    if recovered:
        _restore_macsec_feature_after_cleanup_recovery(
            duthost, ctrl_links)

    logger.info("Multi-profile cleanup finished")

    if legacy_cleanup and modified_bindings:
        for d in devices:
            if isinstance(d, EosHost):
                continue
            assert wait_until(
                30, 1, 0, lambda d=d: not get_mka_session(d))


def wait_for_macsec_cleanup(host, interfaces, timeout=90):
    """Wait for MACsec daemon to automatically clean up all MACsec entries.

    This function implements proper synchronization to wait for the automatic
    cleanup process to complete, preserving the intended MACsec cleanup behavior.

    Args:
        host: SONiC DUT or neighbor host object
        interfaces: List of interface names to check
        timeout: Maximum time to wait in seconds for MACsec cleanup to finish (default: 90).

    Returns:
        bool: True if cleanup completed, False if timeout
    """
    if isinstance(host, EosHost):
        # EOS hosts don't use Redis databases
        logger.info("EOS host detected, skipping Redis cleanup verification")
        return True

    logger.info(f"Waiting for automatic MACsec cleanup (timeout: {timeout}s)")

    start_time = time.time()
    # Poll at most ~10 times over the full timeout, capped at 10 seconds between checks.
    poll_interval = min(10, max(1, timeout / 10.0))

    # We only care about APPL_DB and STATE_DB for MACsec tables. Instead of
    # trying to reverse-engineer numeric DB IDs from CONFIG_DB, rely on
    # sonic-db-cli with logical DB names and the same namespace logic used
    # elsewhere in MACsec helpers.

    while time.time() - start_time < timeout:
        all_clean = True
        remaining_entries = {}

        for interface in interfaces:
            ns_prefix = getns_prefix(host, interface)

            for db_name, sep in (("APPL_DB", ":"), ("STATE_DB", "|")):
                pattern = f"MACSEC_*{sep}{interface}*"
                cmd = f"sonic-db-cli {ns_prefix} {db_name} KEYS '{pattern}'"

                try:
                    result = host.command(cmd, verbose=False)
                    out_lines = result.get("stdout_lines", [])
                except Exception as e:
                    logger.warning(
                        "Failed to query MACsec keys on host %s, DB %s, interface %s: %r",
                        getattr(host, 'hostname', host),
                        db_name,
                        interface,
                        e,
                    )
                    # If we cannot query Redis for this DB/interface, be
                    # conservative and assume cleanup is not complete yet.
                    all_clean = False
                    continue

                keys = [k.strip() for k in out_lines if k.strip()]
                if keys:
                    all_clean = False
                    remaining_entries.setdefault((db_name, interface), []).extend(keys)

        elapsed = time.time() - start_time

        if all_clean:
            logger.info(
                f"Automatic MACsec cleanup completed successfully in {elapsed:.1f}s"
            )
            return True

        # Log progress every 30 seconds to reduce verbosity
        if int(elapsed) % 30 == 0 and elapsed > 0:
            logger.info(f"Still waiting for cleanup... ({elapsed:.0f}s elapsed)")

        time.sleep(poll_interval)

    # Timeout reached
    elapsed = time.time() - start_time
    logger.warning(f"Automatic MACsec cleanup timeout after {elapsed:.1f}s")

    # Log summary of remaining entries
    total_remaining = sum(len(entries) for entries in remaining_entries.values())
    if total_remaining > 0:
        logger.warning(
            f"  {total_remaining} MACsec entries still remain after timeout"
        )

    return False
