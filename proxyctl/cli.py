"""Command line for the domain list, DNS, redsocks, and the health checks."""

from __future__ import annotations

import argparse
import os
import sys

from proxyctl import __version__
from proxyctl.apply import ApplyError, commit, plan
from proxyctl.checks import doctor, names_for_test, run_check, run_test
from proxyctl.discover import discover
from proxyctl.model import Config, load, merge_configs, new_rule, read_bundle, save, write_bundle
from proxyctl.paths import (
    BIN,
    DNSMASQ_CONF,
    DOMAINS_CONF,
    NFTABLES_CONF,
    REDSOCKS_CONF,
    REDSOCKS_OVERRIDE,
)
from proxyctl.render import static_prefixes
from proxyctl.systemio import import_domains, parse_nftset_file, settings_from_system
from proxyctl.util import run
from proxyctl.watch import watch
from proxyctl.cgroup import running_comms
from proxyctl.validate import normalize_domain, normalize_prefix, normalize_process_name, parent_covering


def _config() -> Config:
    try:
        return load()
    except (OSError, ValueError) as exc:
        print(exc, file=sys.stderr)
        raise SystemExit(2) from exc


def _save(config: Config) -> int:
    try:
        save(config)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


def cmd_status(_args: argparse.Namespace) -> int:
    config = _config()
    for unit in ("dnsmasq", "redsocks"):
        proc = run(["systemctl", "is-active", unit], timeout=5)
        print(f"{unit:<16} {proc.stdout.strip() or 'unknown'}")
    from proxyctl.checks import listening_ports

    ports = listening_ports(run(["ss", "-ltnH"], timeout=5).stdout)
    redsocks = config.settings.redsocks
    interesting = [53, redsocks.local_port, redsocks.local_port6, redsocks.proxy_port]
    up = [str(port) for port in interesting if port in ports]
    down = [str(port) for port in interesting if port not in ports]
    print(f"{'listening':<16} {', '.join(up) or 'none'}")
    if down:
        print(f"{'not listening':<16} {', '.join(down)}")
    deployed_text = DOMAINS_CONF.read_text(encoding="utf-8") if DOMAINS_CONF.exists() else ""
    deployed = parse_nftset_file(deployed_text)
    print(f"{'saved domains':<16} {len(config.domains)}")
    print(f"{'deployed':<16} v4 {len(deployed.v4)}, v6 {len(deployed.v6)}")
    if deployed.v4 == deployed.v6:
        print(f"{'parity':<16} v4 and v6 match")
    else:
        print(f"{'parity':<16} v4 and v6 differ")
    print(f"{'dns':<16} {', '.join(config.settings.dns_servers)}")
    print(f"{'addresses':<16} {', '.join(config.settings.addresses) or 'none'}")
    print(f"{'processes':<16} {', '.join(config.settings.processes) or 'none'}")
    state = "on" if redsocks.ipv6_enabled else "off"
    print(
        f"{'redsocks':<16} {redsocks.local_ip}:{redsocks.local_port} -> "
        f"{redsocks.proxy_ip}:{redsocks.proxy_port} {redsocks.proxy_type}; ipv6 {state}"
    )
    for rule in config.settings.rules:
        print(
            f"{rule.name:<16} :{rule.local_port} -> {rule.proxy_ip}:{rule.proxy_port} "
            f"{rule.proxy_type}  {rule.set_v4}{'  auth' if rule.login else ''}"
        )
    return 0


def cmd_doctor(_args: argparse.Namespace) -> int:
    return doctor(_config())


def cmd_test(args: argparse.Namespace) -> int:
    config = _config()
    mode = "all" if args.all else "sample"
    if args.domains and args.all:
        print("Pass either domain names or --all.", file=sys.stderr)
        return 2
    try:
        extra = [normalize_domain(name) for name in args.domains]
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    names = names_for_test(config, mode, extra)
    return run_test(config, names, timeout=args.timeout)


def cmd_check(args: argparse.Namespace) -> int:
    return run_check(_config(), timeout=args.timeout)


def cmd_diff(_args: argparse.Namespace) -> int:
    config = _config()
    try:
        text, problems = plan(config)
    except (OSError, ApplyError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    if problems:
        for problem in problems:
            print(f"FAIL  {problem}", file=sys.stderr)
        return 1
    if not text.strip():
        print("No changes.")
        return 0
    print(text, end="" if text.endswith("\n") else "\n")
    return 0


def cmd_apply(args: argparse.Namespace) -> int:
    if args.commit:
        return commit()
    config = _config()
    try:
        text, problems = plan(config)
    except (OSError, ApplyError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    if problems:
        for problem in problems:
            print(f"FAIL  {problem}", file=sys.stderr)
        return 1
    if not text.strip():
        print("No changes.")
        return 0
    print(text, end="" if text.endswith("\n") else "\n")
    if not args.yes:
        if not sys.stdin.isatty():
            print("Re-run with --yes to install this.")
            return 2
        answer = input("Reload dnsmasq and restart redsocks with this? [y/N] ")
        if answer.strip().lower() not in {"y", "yes"}:
            print("Not applied.")
            return 2
    if os.geteuid() == 0:
        return commit()
    os.execvp("sudo", ["sudo", str(BIN), "apply", "--commit"])
    return 1


def cmd_domains_list(_args: argparse.Namespace) -> int:
    config = _config()
    names = config.names()
    for entry in config.domains:
        parent = parent_covering(entry.name, names)
        suffix = f"  (covered by {parent})" if parent else ""
        group = entry.group or "-"
        rule = entry.rule or (config.settings.rules[0].name if config.settings.rules else "throne")
        print(f"{group:<16} {rule:<12} {entry.name}{suffix}")
    return 0


def cmd_domains_add(args: argparse.Namespace) -> int:
    config = _config()
    try:
        config.add_domain(args.domain, args.group or "", args.rule or "")
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    code = _save(config)
    if code == 0:
        print("Saved. Apply installs this name into the nft sets of its rule.")
    return code


def cmd_domains_remove(args: argparse.Namespace) -> int:
    config = _config()
    try:
        config.remove_domain(args.domain)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    code = _save(config)
    if code == 0:
        print("Saved. Apply to stop new lookups from adding it.")
        print("Addresses already in the nft sets stay until the proxy table is rebuilt.")
    return code


def cmd_domains_rule(args: argparse.Namespace) -> int:
    config = _config()
    try:
        config.set_rule(args.domain, args.rule)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    code = _save(config)
    if code == 0:
        print("Saved. Apply to move this name onto that rule's sets.")
    return code


def cmd_rules_list(_args: argparse.Namespace) -> int:
    config = _config()
    counts: dict[str, int] = {}
    default = config.settings.rules[0].name if config.settings.rules else "throne"
    for entry in config.domains:
        name = entry.rule or default
        counts[name] = counts.get(name, 0) + 1
    for rule in config.settings.rules:
        print(
            f"{rule.name:<16} :{rule.local_port} -> {rule.proxy_ip}:{rule.proxy_port} "
            f"{rule.proxy_type:<12} {counts.get(rule.name, 0):>4} names  {rule.set_v4}"
            f"{'  auth' if rule.login else ''}"
        )
    return 0


def cmd_rules_add(args: argparse.Namespace) -> int:
    config = _config()
    try:
        rule = new_rule(args.name, config.settings.rules)
        if args.proxy_ip:
            rule.proxy_ip = args.proxy_ip
        if args.proxy_port:
            rule.proxy_port = args.proxy_port
        if args.proxy_type:
            rule.proxy_type = args.proxy_type
        rule.login = args.login
        rule.password = args.password
        config.settings.rules.append(rule)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    code = _save(config)
    if code == 0:
        print(f"Saved {rule.name} on :{rule.local_port} -> {rule.proxy_ip}:{rule.proxy_port}.")
        print("Assign domains with: proxyctl domains rule example.com " + rule.name)
    return code


def cmd_rules_remove(args: argparse.Namespace) -> int:
    config = _config()
    rule = config.settings.rule_named(args.name)
    if rule is None:
        print(f"unknown rule: {args.name}", file=sys.stderr)
        return 2
    if rule.set_v4 == "proxied_v4":
        print("The throne rule stays. It owns proxied_v4.", file=sys.stderr)
        return 2
    used = [entry.name for entry in config.domains if entry.rule == rule.name]
    if used:
        print("Move these names to another rule first:", file=sys.stderr)
        print("\n".join(used), file=sys.stderr)
        return 2
    config.settings.rules = [item for item in config.settings.rules if item.name != rule.name]
    return _save(config)


def cmd_rules_set(args: argparse.Namespace) -> int:
    config = _config()
    rule = config.settings.rule_named(args.name)
    if rule is None:
        print(f"unknown rule: {args.name}", file=sys.stderr)
        return 2
    allowed = {"local_port", "local_port6", "proxy_ip", "proxy_port", "proxy_type", "login", "password"}
    for item in args.assignments:
        if "=" not in item:
            print(f"expected key=value, got {item}", file=sys.stderr)
            return 2
        key, raw = item.split("=", 1)
        if key not in allowed:
            print(f"unknown setting {key}", file=sys.stderr)
            return 2
        current = getattr(rule, key)
        try:
            setattr(rule, key, _coerce(current, raw))
        except ValueError as exc:
            print(f"{key}: {exc}", file=sys.stderr)
            return 2
    code = _save(config)
    if code == 0:
        print("Saved. Apply restarts redsocks and updates the nft redirects.")
    return code


def cmd_domains_prune(_args: argparse.Namespace) -> int:
    config = _config()
    removed = config.prune()
    if not removed:
        print("Nothing redundant.")
        return 0
    code = _save(config)
    if code != 0:
        return code
    for name, parent in removed:
        print(f"removed {name} (covered by {parent})")
    print("Saved. Apply to install the shorter list.")
    return 0


def cmd_dns_list(_args: argparse.Namespace) -> int:
    config = _config()
    for server in config.settings.dns_servers:
        print(server)
    return 0


def cmd_dns_set(args: argparse.Namespace) -> int:
    config = _config()
    config.settings.dns_servers = list(args.servers)
    code = _save(config)
    if code == 0:
        print("Saved. Apply to make dnsmasq use this list.")
    return code


def cmd_dns_add(args: argparse.Namespace) -> int:
    config = _config()
    config.settings.dns_servers.append(args.server)
    code = _save(config)
    if code == 0:
        print("Saved. Apply to install it.")
    return code


def cmd_processes_list(_args: argparse.Namespace) -> int:
    config = _config()
    for name in config.settings.processes:
        print(name)
    return 0


def cmd_processes_suggest(_args: argparse.Namespace) -> int:
    for name in running_comms():
        print(name)
    return 0


def cmd_processes_add(args: argparse.Namespace) -> int:
    config = _config()
    try:
        name = normalize_process_name(args.name)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    if name in config.settings.processes:
        print(f"{name} is already listed.")
        return 0
    config.settings.processes.append(name)
    code = _save(config)
    if code != 0:
        return code
    running = running_comms()
    if name not in running:
        close = [item for item in running if name.lower() in item.lower()][:8]
        extra = f" Running now: {', '.join(close)}." if close else ""
        print(f"Saved {name}. It is not running.{extra} Apply to redirect it.")
    else:
        print(f"Saved {name}. Apply to redirect it and its children.")
    return 0


def cmd_processes_remove(args: argparse.Namespace) -> int:
    config = _config()
    try:
        name = normalize_process_name(args.name)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    if name not in config.settings.processes:
        print(f"{name} is not in the list", file=sys.stderr)
        return 2
    config.settings.processes.remove(name)
    code = _save(config)
    if code == 0:
        print(f"Saved. Apply to stop redirecting {name}.")
    return code


def cmd_cgroup_run(_args: argparse.Namespace) -> int:
    if os.geteuid() != 0:
        print("cgroup-run needs root", file=sys.stderr)
        return 2
    from proxyctl.cgroup import serve

    serve()
    return 0


def cmd_addresses_list(_args: argparse.Namespace) -> int:
    from proxyctl.prefixes import load_cloud_prefixes

    config = _config()
    for prefix in config.settings.addresses:
        print(prefix)
    published = load_cloud_prefixes()
    if published:
        print(f"# {len(published)} published prefixes in config/prefixes, set cloud_v4")
    return 0


def cmd_addresses_add(args: argparse.Namespace) -> int:
    config = _config()
    try:
        prefix = normalize_prefix(args.prefix)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    if prefix in config.settings.addresses:
        print(f"{prefix} is already listed.")
        return 0
    config.settings.addresses.append(prefix)
    code = _save(config)
    if code == 0:
        print(f"Saved {prefix}. Apply to insert it into the live sets.")
    return code


def cmd_addresses_remove(args: argparse.Namespace) -> int:
    config = _config()
    try:
        prefix = normalize_prefix(args.prefix)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    if prefix not in config.settings.addresses:
        print(f"{prefix} is not in the list", file=sys.stderr)
        return 2
    config.settings.addresses.remove(prefix)
    code = _save(config)
    if code == 0:
        print(f"Saved. Apply to remove {prefix} from the live sets.")
    return code


def cmd_dns_remove(args: argparse.Namespace) -> int:
    config = _config()
    try:
        config.settings.dns_servers.remove(args.server)
    except ValueError:
        print(f"{args.server} is not in the list", file=sys.stderr)
        return 2
    code = _save(config)
    if code == 0:
        print("Saved. Apply to install it.")
    return code


def _coerce(current: object, raw: str) -> object:
    if isinstance(current, bool):
        value = raw.lower()
        if value in {"1", "true", "on", "yes"}:
            return True
        if value in {"0", "false", "off", "no"}:
            return False
        raise ValueError(f"expected true or false, got {raw}")
    if isinstance(current, int) and not isinstance(current, bool):
        return int(raw)
    return raw


def cmd_redsocks_show(_args: argparse.Namespace) -> int:
    config = _config()
    redsocks = config.settings.redsocks
    for key, value in redsocks.__dict__.items():
        if key == "password" and value:
            print(f"{key}=***")
            continue
        print(f"{key}={value}")
    return 0


def cmd_redsocks_set(args: argparse.Namespace) -> int:
    config = _config()
    redsocks = config.settings.redsocks
    if not args.assignments:
        print("Pass key=value pairs.", file=sys.stderr)
        return 2
    for item in args.assignments:
        if "=" not in item:
            print(f"expected key=value, got {item}", file=sys.stderr)
            return 2
        key, raw = item.split("=", 1)
        if not hasattr(redsocks, key):
            print(f"unknown setting {key}", file=sys.stderr)
            return 2
        try:
            setattr(redsocks, key, _coerce(getattr(redsocks, key), raw))
        except ValueError as exc:
            print(f"{key}: {exc}", file=sys.stderr)
            return 2
    if config.settings.rules:
        rule = config.settings.rules[0]
        rule.local_port = redsocks.local_port
        rule.local_port6 = redsocks.local_port6
        rule.proxy_ip = redsocks.proxy_ip
        rule.proxy_port = redsocks.proxy_port
        rule.proxy_type = redsocks.proxy_type
        rule.login = redsocks.login
        rule.password = redsocks.password
    code = _save(config)
    if code == 0:
        print("Saved. Apply to restart redsocks with this.")
    return code


def cmd_discover(args: argparse.Namespace) -> int:
    result = discover(
        args.query,
        certificate=not args.no_certificate,
        transparency=args.ct,
        timeout=args.timeout,
    )
    for note in result.notes:
        print(note)
    config = _config()
    names = config.names()
    fresh = []
    for item in result.suggestions:
        listed = item.domain in names or parent_covering(item.domain, names) is not None
        mark = "listed" if listed else "new"
        print(f"{mark:<8} {item.domain:<42} {item.source:<14} {item.detail}")
        if not listed and (item.source != "transparency" or args.include_ct):
            fresh.append(item.domain)
    if not args.add:
        return 0
    if not fresh:
        print("Nothing new to add.")
        return 0
    if not args.yes:
        if not sys.stdin.isatty():
            print("Re-run with --yes to add these names.")
            return 2
        answer = input(f"Add {len(fresh)} names to group {args.group or '(none)'}? [y/N] ")
        if answer.strip().lower() not in {"y", "yes"}:
            print("Not added.")
            return 2
    for domain in fresh:
        config.add_domain(domain, args.group or "")
    code = _save(config)
    if code == 0:
        print(f"Added {len(fresh)}. Apply when you want them installed.")
    return code


def cmd_export(args: argparse.Namespace) -> int:
    config = _config()
    try:
        write_bundle(args.path, config)
    except (OSError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print(
        f"Wrote {args.path} ({len(config.domains)} domains, "
        f"{len(config.settings.addresses)} static addresses)."
    )
    return 0


def cmd_import_bundle(args: argparse.Namespace) -> int:
    if args.merge == args.replace:
        print("Choose either --merge or --replace.", file=sys.stderr)
        return 2
    try:
        incoming = read_bundle(args.path)
    except (OSError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    if args.merge:
        config = merge_configs(_config(), incoming)
    else:
        config = incoming
    code = _save(config)
    if code != 0:
        return code
    if args.merge:
        print(
            f"Merged into the saved config "
            f"({len(config.domains)} domains, {len(config.settings.addresses)} static addresses). "
            "redsocks settings on this machine were kept."
        )
    else:
        print("Replaced the saved config with the file.")
    if not args.apply:
        print("Apply when you want it installed.")
        return 0
    return cmd_apply(argparse.Namespace(commit=False, yes=args.yes))


def cmd_import(_args: argparse.Namespace) -> int:
    try:
        domains = import_domains(DOMAINS_CONF.read_text(encoding="utf-8"))
        override = REDSOCKS_OVERRIDE.read_text(encoding="utf-8") if REDSOCKS_OVERRIDE.exists() else ""
        settings = settings_from_system(
            DNSMASQ_CONF.read_text(encoding="utf-8"),
            REDSOCKS_CONF.read_text(encoding="utf-8"),
            override,
        )
        if NFTABLES_CONF.exists():
            settings.addresses = static_prefixes(NFTABLES_CONF.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    config = Config(domains, settings)
    # Keep the hand-maintained groups if import produced the same names.
    current = _config()
    if {entry.name for entry in current.domains} == {entry.name for entry in domains}:
        groups = {entry.name: entry.group for entry in current.domains}
        for entry in config.domains:
            entry.group = groups.get(entry.name, entry.group)
    code = _save(config)
    if code == 0:
        print(
            f"Imported {len(config.domains)} domains, "
            f"{len(config.settings.addresses)} static addresses, and the current DNS and redsocks settings."
        )
    return code


def cmd_watch(args: argparse.Namespace) -> int:
    return watch(args.name, once=args.once)


def cmd_tui(_args: argparse.Namespace) -> int:
    from proxyctl.tui import run

    return run()


def cmd_gui(_args: argparse.Namespace) -> int:
    from proxyctl.gui import run

    return run()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="proxyctl",
        description="Edit the selective proxy list and check that it still works.",
    )
    parser.add_argument("--version", action="version", version=f"proxyctl {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    status = sub.add_parser("status", help="services, listeners, and v4/v6 list sizes")
    status.set_defaults(func=cmd_status)
    doctor_parser = sub.add_parser("doctor", help="look for DNS loops and configuration drift")
    doctor_parser.set_defaults(func=cmd_doctor)
    check = sub.add_parser("check", help="doctor, then a short reachability sample")
    check.add_argument("--timeout", type=int, default=8)
    check.set_defaults(func=cmd_check)
    test = sub.add_parser("test", help="resolve listed names and compare transparent HTTPS with SOCKS")
    test.add_argument("domains", nargs="*")
    test.add_argument("--all", action="store_true", help="test every saved name, not one per group")
    test.add_argument("--timeout", type=int, default=8)
    test.set_defaults(func=cmd_test)
    diff = sub.add_parser("diff", help="show what apply would change")
    diff.set_defaults(func=cmd_diff)
    apply_parser = sub.add_parser("apply", help="install the saved config and reload dnsmasq and redsocks")
    apply_parser.add_argument("--yes", action="store_true", help="do not prompt")
    apply_parser.add_argument("--commit", action="store_true", help=argparse.SUPPRESS)
    apply_parser.set_defaults(func=cmd_apply)

    domains = sub.add_parser("domains", help="edit the saved domain list")
    domain_sub = domains.add_subparsers(dest="domains_cmd", required=True)
    domain_list = domain_sub.add_parser("list")
    domain_list.set_defaults(func=cmd_domains_list)
    domain_add = domain_sub.add_parser("add")
    domain_add.add_argument("domain")
    domain_add.add_argument("--group", default="")
    domain_add.add_argument("--rule", default="", help="proxy rule; empty uses the first rule")
    domain_add.set_defaults(func=cmd_domains_add)
    domain_rule = domain_sub.add_parser("rule", help="send a saved name through a proxy rule")
    domain_rule.add_argument("domain")
    domain_rule.add_argument("rule")
    domain_rule.set_defaults(func=cmd_domains_rule)
    domain_remove = domain_sub.add_parser("remove")
    domain_remove.add_argument("domain")
    domain_remove.set_defaults(func=cmd_domains_remove)
    domain_prune = domain_sub.add_parser("prune", help="drop names already covered by a parent")
    domain_prune.set_defaults(func=cmd_domains_prune)

    dns = sub.add_parser("dns", help="edit dnsmasq's upstream resolvers")
    dns_sub = dns.add_subparsers(dest="dns_cmd", required=True)
    dns_list = dns_sub.add_parser("list")
    dns_list.set_defaults(func=cmd_dns_list)
    dns_set = dns_sub.add_parser("set", help="replace the upstream list")
    dns_set.add_argument("servers", nargs="+")
    dns_set.set_defaults(func=cmd_dns_set)
    dns_add = dns_sub.add_parser("add")
    dns_add.add_argument("server")
    dns_add.set_defaults(func=cmd_dns_add)
    dns_remove = dns_sub.add_parser("remove")
    dns_remove.add_argument("server")
    dns_remove.set_defaults(func=cmd_dns_remove)

    rules = sub.add_parser("rules", help="proxy rules: one redsocks listener and one upstream each")
    rule_sub = rules.add_subparsers(dest="rules_cmd", required=True)
    rule_list = rule_sub.add_parser("list")
    rule_list.set_defaults(func=cmd_rules_list)
    rule_add = rule_sub.add_parser("add")
    rule_add.add_argument("name")
    rule_add.add_argument("--proxy-ip", default="")
    rule_add.add_argument("--proxy-port", type=int, default=0)
    rule_add.add_argument("--proxy-type", default="", choices=["", "socks5", "socks4", "http-connect", "http-relay"])
    rule_add.add_argument("--login", default="", help="username for the upstream proxy")
    rule_add.add_argument("--password", default="", help="password for the upstream proxy")
    rule_add.set_defaults(func=cmd_rules_add)
    rule_remove = rule_sub.add_parser("remove")
    rule_remove.add_argument("name")
    rule_remove.set_defaults(func=cmd_rules_remove)
    rule_set = rule_sub.add_parser("set")
    rule_set.add_argument("name")
    rule_set.add_argument("assignments", nargs="+", metavar="key=value")
    rule_set.set_defaults(func=cmd_rules_set)

    addresses = sub.add_parser("addresses", help="edit IPs and prefixes inserted directly into the nft sets")
    address_sub = addresses.add_subparsers(dest="addresses_cmd", required=True)
    address_list = address_sub.add_parser("list")
    address_list.set_defaults(func=cmd_addresses_list)
    address_add = address_sub.add_parser("add")
    address_add.add_argument("prefix")
    address_add.set_defaults(func=cmd_addresses_add)
    address_remove = address_sub.add_parser("remove")
    address_remove.add_argument("prefix")
    address_remove.set_defaults(func=cmd_addresses_remove)

    processes = sub.add_parser("processes", help="redirect every IPv4 TCP connection from a process and its children")
    process_sub = processes.add_subparsers(dest="processes_cmd", required=True)
    process_list = process_sub.add_parser("list")
    process_list.set_defaults(func=cmd_processes_list)
    process_suggest = process_sub.add_parser("suggest", help="print process names that are running now")
    process_suggest.set_defaults(func=cmd_processes_suggest)
    process_add = process_sub.add_parser("add")
    process_add.add_argument("name")
    process_add.set_defaults(func=cmd_processes_add)
    process_remove = process_sub.add_parser("remove")
    process_remove.add_argument("name")
    process_remove.set_defaults(func=cmd_processes_remove)

    watcher = sub.add_parser("cgroup-run", help="keep saved process names in the proxyctl cgroup")
    watcher.set_defaults(func=cmd_cgroup_run)

    redsocks = sub.add_parser("redsocks", help="edit redsocks settings")
    redsocks_sub = redsocks.add_subparsers(dest="redsocks_cmd", required=True)
    redsocks_show = redsocks_sub.add_parser("show")
    redsocks_show.set_defaults(func=cmd_redsocks_show)
    redsocks_set = redsocks_sub.add_parser("set")
    redsocks_set.add_argument("assignments", nargs="+", metavar="key=value")
    redsocks_set.set_defaults(func=cmd_redsocks_set)

    found = sub.add_parser("discover", help="suggest domains for a service; review them before adding")
    found.add_argument("query", help="service name, or a domain whose certificate should be read")
    found.add_argument("--ct", action="store_true", help="also query Certificate Transparency (slow, noisy)")
    found.add_argument("--no-certificate", action="store_true")
    found.add_argument("--timeout", type=float, default=12)
    found.add_argument("--add", action="store_true", help="add new non-CT suggestions to the saved list")
    found.add_argument("--include-ct", action="store_true", help="with --add, include CT names too")
    found.add_argument("--group", default="")
    found.add_argument("--yes", action="store_true")
    found.set_defaults(func=cmd_discover)

    exported = sub.add_parser("export", help="write domains, DNS, redsocks, and static addresses to one JSON file")
    exported.add_argument("path")
    exported.set_defaults(func=cmd_export)
    bundle = sub.add_parser(
        "import-file",
        help="load a file from export, then merge it or replace the saved config",
    )
    bundle.add_argument("path")
    mode = bundle.add_mutually_exclusive_group(required=True)
    mode.add_argument("--merge", action="store_true", help="add names, upstreams, and prefixes; keep local redsocks")
    mode.add_argument("--replace", action="store_true", help="use the file as the saved config")
    bundle.add_argument("--apply", action="store_true", help="install after merging or replacing")
    bundle.add_argument("--yes", action="store_true", help="with --apply, do not prompt")
    bundle.set_defaults(func=cmd_import_bundle)
    watched = sub.add_parser(
        "watch",
        help="attach to processes by name and list the TCP connections they still hold",
    )
    watched.add_argument("name")
    watched.add_argument("--once", action="store_true", help="print the current sockets and exit")
    watched.set_defaults(func=cmd_watch)
    imported = sub.add_parser("import", help="replace the saved config with what is installed in /etc")
    imported.set_defaults(func=cmd_import)
    tui = sub.add_parser("tui", help="terminal UI")
    tui.set_defaults(func=cmd_tui)
    gui = sub.add_parser("gui", help="Qt UI")
    gui.set_defaults(func=cmd_gui)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)
