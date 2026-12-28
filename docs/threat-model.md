# Threat model

Work package 0.5. It belongs to the section "Security design" of the plan (PLAN.md, which is not part of this repository). A test in `xtask` checks that every threat of the plan has a row here, and that every test named here exists.

## What is protected

| Asset | Where | Harm if it is lost |
| --- | --- | --- |
| Correct answers | `dns` | Users land on servers of an attacker |
| Configuration, rules and lists | `control`, `versions/` | Protection is off without anybody noticing |
| Logins and app passwords | `control/` | Somebody else decides about the network |
| Keys: API, encrypted DNS, own certificate authority | `control/tls`, `tls/`, and offline | Somebody else can pretend to be this gateway, or any host with a URL rule |
| Query log, devices, leases | `log/`, `control/`, `dhcp/` | It shows who does what and when |
| Audit log | `control/audit` | Nobody can say who changed what |
| Network access itself | all processes | Without DNS or addresses, nothing works |

## Attackers

| Short name | Who | What they can do |
| --- | --- | --- |
| Internet | Owner of a domain, a web server or a list, or somebody on the way to them | Choose answers, names, web pages and content of lists; change packets on the way |
| Device | A device in the own network, also a guest or one with malware | Send any packet, choose names, MAC address and identifiers, flood |
| User | Somebody with a login and a role | Everything that the role allows, and tries for more |
| Browser | A web page in the browser of an administrator | Send requests in their name |
| Process | Somebody who has taken over one process of the gateway | Everything that this process can do |
| Holder | Somebody with a copy: backup, disk, repository | Read and change it, without time pressure |

## Trust boundaries

1. Network to process: every byte from outside goes through a parser with a limit, which is fuzzed.
2. Process to process: `dns`, `dhcp`, `gateway` and `control` run as different users. `control` writes the configuration, the others read it. None of the three can tell `control` what to do.
3. Lists: they can only block, and not everything.
4. `root`: whoever is `root` on the machine is trusted. Nothing here protects against that person, except that a copy of the audit log on another machine stays.

## Threats, measures and tests

"Open" means that the work package is not finished, or that something needs people or devices.

| Threat | Attacker | Work package | Test |
| --- | --- | --- | --- |
| Memory errors | Internet, Device | 0.1, 1.1 | `xtask/tests/repository.rs: only_sys_may_contain_unsafe`; fuzz targets |
| Malformed DNS, DHCP, HTTP or list input | Internet, Device | 1.1, 2.1, 6.1, 7.1 | `wire/tests/compare.rs: random_bytes_never_panic`, `lists/tests/parse.rs: any_bytes_are_read`, `dhcp/src/message.rs: damaged_messages_and_relays_are_refused`; fuzz targets `wire`, `list`, `dhcp`, `api` |
| Forged DNS answers | Internet | 1.3, 4.1, 4.3 | `dns/tests/forward.rs: forged_answers_are_ignored`, `resolver/tests/dnssec.rs: signatures_decide`, `resolver/tests/encrypted.rs: plain_servers_are_never_mixed_with_encrypted_ones` |
| Use as an open resolver or for amplification | Internet, Device | 1.2 | `dns/tests/forward.rs: strangers_get_no_answer_and_floods_are_limited` |
| Break-in through one process | Process | 3.5 | `sys/tests/sandbox.rs: dns_reads_no_key_and_writes_no_configuration`, `sys/tests/sandbox.rs: dhcp_opens_no_socket_and_reaches_no_other_process`, `sys/tests/sandbox.rs: control_starts_only_its_own_program` |
| Theft of the gateway key | Process, Holder | 8.2 | `gateway/src/authority.rs: devices_accept_only_hosts_with_rules`, `gateway/src/authority.rs: a_stolen_key_makes_no_other_authority`, `pacod-gate/tests/ca.rs: an_authority_is_made_and_signs_for_the_hosts_with_rules`; Chromium and Firefox with the real gateway in `packaging/tests/browsers.py` (by hand, ADR 0046). Phones and an own user for the process are open |
| Gateway misused as a proxy | Device | 8.3, 8.5 | `pacod-gate/tests/gateway.rs: groups_without_inspection_never_reach_the_gateway`, `gateway/tests/proxy.rs: servers_must_be_the_right_ones` (private addresses, own address), `gateway/tests/proxy.rs: one_client_cannot_take_all_places` |
| Weak checks behind the gateway | Internet | 8.3 | Certificates of servers: `gateway/tests/proxy.rs: servers_must_be_the_right_ones`. Revoked ones: `gateway/tests/proxy.rs: a_revoked_certificate_is_refused`, `gateway/tests/proxy.rs: a_list_that_says_nothing_closes_nothing_but_is_counted` |
| Manipulated list | Internet | 2.1, 3.2 | `lists/tests/parse.rs: a_block_list_can_neither_allow_nor_redirect`, `pacod-gate/tests/update.rs: a_large_change_waits_for_confirmation`, `pacod-gate/tests/update.rs: a_list_cannot_block_protected_names` |
| Stolen or guessed login | Internet, Device | 6.1, 6.2 | `pacod-gate/tests/login.rs: a_login_needs_all_three_and_gets_slower`, `control/src/login/limit.rs: attempts_get_slower_but_never_impossible`, `pacod-gate/tests/login.rs: every_call_with_every_role` |
| Unnoticed changes | User, Holder | 6.3 | `control/src/audit_tests.rs: every_change_of_the_files_is_noticed`, `pacod-gate/tests/audit.rs: receivers_get_every_entry_even_the_one_that_ends_the_copy` |
| Supply chain | Internet | 0.1, 4.4 | `cargo xtask check` runs `cargo deny`; the signatures of CI are open until the repository is public |
| Privacy | Holder, User | 3.3 | `qlog/tests/log.rs: hidden_data_is_not_in_any_file`, `commands/src/gateway.rs: hidden_data_does_not_reach_the_log`, `pacod-gate/tests/report.rs: a_debug_report_contains_no_passwords_keys_or_client_data` |
| Attack through DHCP | Device | 7.1, 7.5 | `sys/tests/sandbox.rs: dhcp_opens_no_socket_and_reaches_no_other_process`, `dhcp/src/book.rs: nobody_takes_a_name_away`; fuzz target `dhcp` |
| Exhausted address range | Device | 7.2 | `dhcp/src/server.rs: too_many_new_devices`, `control/src/service.rs: conditions_of_the_dhcp_server` |
| Stolen app password | Holder | 6.6 | `pacod-gate/tests/login.rs: every_call_with_app_passwords`, `pacod-gate/tests/login.rs: an_app_password_ends_at_once_and_with_its_owner` |
| Lost backup file | Holder | 6.8 | `control/src/backup/sealed.rs: only_the_passphrase_opens_it_and_every_file_has_its_own_key` |
| Internal names visible to guests | Device | 2.10, 7.5 | `dns/tests/local.rs: a_hidden_zone_looks_like_a_missing_one`, `dns/tests/local.rs: hidden_devices_look_like_missing_ones` |
| Misuse of firewall rights | Process | 5.3 | `config/src/bypass.rs: nobody_can_write_own_rules`; `packaging/tests/firewall.sh` |
| Attack through an administrator’s browser | Browser | 6.1, 6.4 | `pacod-gate/tests/login.rs: requests_of_other_pages_and_for_other_names_are_refused`, `pacod-gate/tests/login.rs: only_a_new_login_may_change_users_or_have_a_backup`; for inspection and `reroute`, only app passwords are tested: `pacod-gate/tests/login.rs: every_call_with_app_passwords` |
| Hostile names in log and UI | Device, Internet | 3.3, 6.4 | `control/src/answers.rs: hostile_text_is_shown_and_does_nothing`; `ui/test/pages.test.mjs` |
| Disguised requests at the gateway | Device, Internet | 8.1, 8.3 | Addresses: `urlmatch/tests/rules.rs: tricks_do_not_help`, `urlmatch/tests/rules.rs: another_spelling_is_never_treated_better`; fuzz target `url`. Requests: `gateway/tests/proxy.rs: no_request_hides_in_another_one`, `gateway/tests/proxy.rs: tricks_with_addresses_fail_here_too`; fuzz target `http` |
| Control process misused to reach internal systems | User | 3.2, 5.5 | `pacod-gate/tests/update.rs: only_trusted_public_servers_are_asked`, `pacod-gate/tests/alerts.rs: no_file_of_the_gateway_leaves_it_as_a_token` |
| Forged, old or foreign policy for a follower | Internet, Holder | 9.1 | `pacod-gate/tests/bundle.rs: old_foreign_and_changed_bundles_are_refused`, `pacod-gate/tests/bundle.rs: only_instances_get_the_bundle_and_nothing_else`, `control/src/bundle.rs: only_the_right_key_opens_a_bundle_and_no_byte_can_change`; fuzz target `bundle` |

## Accepted limits

- **A device that wants around the filter can do so**: with a VPN, an own DNS server over HTTPS on an unknown address, or a mobile network. The firewall rules of 5.3 stop the known ways.
- A device can take the MAC address of another one, and with it its group, lease and name. Only the network itself can prevent this, for example with 802.1X.
- Any device can pretend to be a DHCP server or a router. This is reported, but not prevented.
- Whoever has the disk can read the query log. It is not encrypted; the level of the log decides what is in it.
- The manufacturer names, the public suffixes and the list of known DNS servers are as old as the program or its files.
- An intruder who is `root` can do everything. Signatures of releases, the audit copy on another machine and backups help afterwards.
- URL inspection opens the content of connections. It is therefore off, and later only for one managed group (ADR 0001).
