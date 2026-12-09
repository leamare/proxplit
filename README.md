# proxyctl

Edits the selective-proxy list for dnsmasq, nftables, and redsocks, and checks that the path still works.

Applications use dnsmasq on `127.0.0.1`. Each saved name belongs to one proxy rule. dnsmasq sends that name's addresses into the rule's nftables sets, and nftables redirects TCP/80 and TCP/443 for those addresses to that rule's redsocks port. The first rule, `throne`, uses `proxied_v4` and `proxied_v6` and forwards to Throne's SOCKS port. Another rule gets its own listener, its own sets, and its own local or remote proxy.

```sh
./proxplit-ctl
./proxplit-ctl doctor
./proxplit-ctl check
./proxplit-ctl test --all
```

`./proxplit-ctl` with no arguments opens the Qt window. The same commands work through `bin/proxyctl`. The desktop file is `share/proxyctl.desktop`.

Edits are stored in `config/domains.list` and `config/settings.json`. Saving from the Qt window writes those files and then asks for administrator rights to install them. `apply` does the same install after showing the diff. When the DNS or redsocks files change, it runs `systemctl daemon-reload` and restarts dnsmasq and redsocks. Static addresses are written into the `elements` blocks of `proxied_v4` and `proxied_v6` and inserted into the live sets. nftables is not restarted, and Throne is not edited.

Review `bin/proxyctl diff` before the first apply. That apply rewrites `/etc/dnsmasq.d/proxy-domains.conf`, adds a marked block to `/etc/dnsmasq.conf`, and rewrites `/etc/redsocks.conf` into the managed form. A backup is kept under `/var/backups/proxyctl/`. If `dnsmasq --test` or `redsocks -t` fails, the previous files are put back.

## Commands

| Command | What it does |
| --- | --- |
| `status` | Services, listen ports, and whether the v4 and v6 lists match |
| `doctor` | DNS-loop checks, set parity, listener and nftables mismatches |
| `check` | `doctor`, then one HTTPS check per group |
| `test` | Resolve names, check nft set membership, compare transparent HTTPS with SOCKS |
| `test --all` | Same check for every saved name, plus `api2.cursor.sh` when Cursor is listed |
| `diff` | Show the `/etc` update without installing it |
| `apply` | Install the saved config, reload systemd, and restart dnsmasq and redsocks |
| `watch NAME` | Attach to matching processes and list the TCP connections they still hold |
| `domains list\|add\|remove\|prune` | Edit the saved names. `add --rule NAME` picks a proxy rule |
| `domains rule DOMAIN NAME` | Send one saved name through a proxy rule |
| `rules list\|add\|remove\|set` | One redsocks listener and one upstream per rule |
| `dns list\|set\|add\|remove` | Edit dnsmasq's upstream resolvers |
| `addresses list\|add\|remove` | Edit IPs and prefixes inserted directly into the nft sets |
| `redsocks show\|set key=value` | Edit redsocks |
| `discover QUERY` | Suggest names. `--ct` adds Certificate Transparency. `--add` writes the ones you accept |
| `export FILE` | Write domains, DNS, redsocks, and static addresses to one JSON file |
| `import-file FILE --merge` | Add that file's names, upstreams, and prefixes. redsocks on this machine stays |
| `import-file FILE --replace` | Use the file as the saved config |
| `import-file FILE --replace --apply` | Replace the saved config and install it |
| `import` | Read the current `/etc` files back into `config/` |
| `tui` / `gui` | Same edits in a terminal UI or a Qt window |

`domains prune` removes names already covered by a parent. dnsmasq's `nftset=/example.com` line already matches `example.com` and every subdomain.

A line in `domains.list` can be `example.com` or `example.com work`. The second word is the rule. A bare name uses the first rule. `rules add work --proxy-ip 10.0.0.1 --proxy-port 1080 --login alice --password secret` creates a second listener. `--login` and `--password` are sent to that upstream. SOCKS5 and HTTP CONNECT use both; SOCKS4 uses the username. `rules set work login=alice password=secret` changes them later. Apply adds its sets and redirect with `nft add`, and removes them the same way when the rule is gone. It does not flush the table. Static prefixes stay on the throne sets.

A removed name stops getting new addresses. Addresses already in the nft set stay until the proxy table is rebuilt, because those addresses are often shared by names that are still listed.

`watch cursor` attaches to processes whose name or command line contains `cursor` and prints every TCP socket they still hold. The kernel drops a connection when the process closes it, so this cannot recover older ones. It keeps printing new sockets until Ctrl-C. `--once` prints the current list and exits.

`addresses add 1.2.3.4` saves a host prefix. `addresses add 160.79.104.0/21` saves a prefix. Apply updates only the saved elements in `/etc/nftables.conf` and in the running throne sets. It does not flush addresses that dnsmasq inserted.

`config/prefixes/*.txt` holds published IPv4 prefixes (EC2, Global Accelerator, and Cloudflare). Apply puts them in the set `cloud_v4` and redirects TCP/80 and TCP/443 for that set to the throne port. That set is separate from `proxied_v4`, so a prefix can cover an address dnsmasq already inserted. IPv6 prefixes are not loaded. The files are a snapshot; they are not refreshed during apply.

`processes add cursor` saves a process name. The Processes tab suggests names that are running now. Apply redirects every IPv4 TCP connection from a matching process and from its children to redsocks, by moving them into the cgroup `proxyctl`. The program is not modified. Loopback stays direct. IPv6 is unchanged. The watcher is `proxyctl-cgroup.service`.

## Checks

`doctor` fails when dnsmasq could forward to itself. The setup avoids that with `no-resolv` in dnsmasq and `nameserver 127.0.0.1` in `/etc/resolv.conf`. Upstream resolvers have to be real addresses, not `127.0.0.1`.

`test` looks up each name through dnsmasq, checks that the answers landed in the matching nft set, then requests HTTPS directly and through `socks5h://127.0.0.1:1080`. Set membership needs root or passwordless `sudo`. A redsocks log line for the destination address confirms the proxy hop. SOCKS succeeding while the direct request fails is the symptom of a redirect or Throne process-rule problem. proxyctl does not change Throne; its Direct DNS should stay `9.9.9.9`.

The installed redsocks 0.5 is IPv4-only. nftables still redirects `proxied_v6` to port 31339, and nothing from redsocks can accept that. `doctor` reports it. Listed names are written to both sets anyway. IPv6 connections to those names fail and clients that fall back to IPv4 still get the proxy. Apply refuses a config that tries to listen on `::1`.

## Finding names

`discover cursor` shows the local notes for that service. `discover claude.ai` also reads the certificate presented by that host. `--ct` asks crt.sh for names under the guessed parent domain. All three sources miss names and include stale ones. Check the list, then add it. A parent you already have makes most of the children redundant.
