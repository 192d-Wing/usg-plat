# RFC Compliance

Per-requirement status of the translator against the NAT64 / SIIT / NAT
behaviour RFCs. Paths are relative to `crates/`; test names are
`file::test` in the crate named. Tests ran on the macOS development host
(`make test` green after fix round 3; on branch `feat/cluster-ha`, `make test`
471 passed, 0 failed after its fix round 1; on branch
`feat/protocol-completeness`, `make test` 557 passed, 0 failed, 0 ignored
after its fix round 2, macOS, 2026-10-29).
Deviations are stated in the row and tracked in [`POAM.md`](POAM.md) or in
"Protocol deviations" below. Cluster (HA) rows describe the uncommitted
`feat/cluster-ha` working tree and are tested in-process only. Fragment and
ICMP-generation rows describe the uncommitted `feat/protocol-completeness`
working tree (stacked on `feat/cluster-ha`). Statements about
`steering.mode = "forward"` and deviations 16 to 18 describe the uncommitted
`feat/cluster-steer-forward` working tree (after v0.5.1).

## Address mapping (RFC 6052, RFC 6890, RFC 8215)

| RFC | Requirement | Status | Location / test |
|-----|-------------|--------|-----------------|
| 6052 §2.2 | Prefix lengths 32/40/48/56/64/96; bits 64–71 (u-octet) zero | Implemented. Config rejects other lengths and a non-zero u-octet in the prefix. A destination inside the prefix with a non-zero u-octet is not extracted and is dropped as `dst_not_translatable` (`Prefix6052::extract`). | `plat-xlat/src/rfc6052.rs::rfc6052_table1`, `roundtrip_all_lengths`, `rejects_bad_prefixes`; `plat-common/src/config.rs::rejects_bad_prefix_len` |
| 6052 §3.1 | The Well-Known Prefix (WKP) 64:ff9b::/96 must not represent non-global IPv4 | Implemented (conformant by default). Under the WKP both destinations and IPv4 sources are refused for the full RFC 6890 Global=False table: 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24 except 192.0.0.9 and 192.0.0.10, 192.0.2/24, 192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24, 224/4, 240/4. Config rejects the WKP combined with a pool that holds any non-global address. **Optional deviation**: `translation.wkp_non_global_icmp_errors` (default `false`) translates ICMPv4 errors from non-global router addresses under the WKP so traceroute and PMTUD hops stay visible; enabling it is a risk acceptance (POAM-022). | `rfc6052.rs` `is_non_global_v4`; `plat-nat64/src/engine.rs` `dst_forbidden`, `inbound_v4`; `rfc6052.rs::non_global_table`; `plat-nat64/tests/engine.rs::wkp_refuses_every_non_global_destination`; `plat-nat64/tests/hardening.rs::wkp_non_global_icmp_error_source_needs_switch`; `plat-common/tests/config_edges.rs::translation_edges` |
| 6890 (policy, SC-7) | Non-global IPv4 under a network-specific prefix (NSP) | Implemented, deny by default. `translation.allow_non_global_destinations` (default `false`) denies RFC 6890 non-global IPv4 destinations under every prefix, for data and for ICMPv6-error relay, and refuses non-global IPv4 **sources** of inbound data packets; ICMPv4 errors from non-global routers are still accepted under an NSP (PMTUD). The cluster's own `nat64.pool` is exempt from the non-global test in both directions, so a non-global pool still hairpins. Separately, a wire IPv4 packet whose source is inside this node's own pool slice is refused as `src_not_allowed` (SEC-301), including ICMPv4 errors (acceptable: this node never sends a packet sourced from its own slice onto the wire, RFC-302); sources in other nodes' slices are refused too unless `translation.cross_node_hairpin = true` (deviations 11 and 12: intentional BCP 38 filtering, silent drop, no ICMP error). Never-translatable space is always denied; the WKP ignores the opt-in. Release note: an NSP deployment that must reach RFC 1918, 100.64/10 or documentation space sets `allow_non_global_destinations = true`. The shipped example uses `64:ff9b:1::/96` (RFC 8215 local-use space, not subject to §3.1). | `engine.rs` `dst_forbidden`, `non_global_foreign`, `inbound_v4`; `hardening.rs::non_global_destinations_are_denied_by_default`, `non_global_sources_are_refused_under_default_policy`; `hardening.rs::wire_source_in_own_pool_slice_is_refused`; `config_edges.rs::non_global_destination_switch` |

## Stateful NAT64 (RFC 6146)

| RFC | Requirement | Status | Location / test |
|-----|-------------|--------|-----------------|
| 6146 §3.5.1 | Endpoint-independent mapping | Implemented. With HA the mapping is also kept across a takeover: the backup adopts the replicated BIBs, so a subscriber's `k6 → k4` is unchanged on the new owner. With `cluster.ha.session_hints = "tcp"` (default, `feat/session-hints`, v0.5.0) the backup also learns the remote endpoints of ESTABLISHED TCP sessions (at most 4 per BIB) and restores them as sessions on adoption (deviation 15). With the opt-in `session_hints = "tcp_udp"` (`feat/udp-hints`, v0.5.0) the same applies to UDP sessions that have seen traffic in both directions and are at least `udp_hint_after_secs` old (at most 4 remotes per BIB); a restored UDP session is refreshed by packets from either side (RFC 4787 REQ-6), so outbound-only keepalives after a takeover keep the same `(v4, port4)`. With `"tcp"` UDP sessions are not replicated. With `steering.mode = "forward"` a packet that reaches a member which does not own the subscriber's block is sent to the owner, so the mapping is the same through every member; a subscriber with a second home has one mapping per home (deviation 18). | `tests/engine.rs::udp_mapping_reply_and_block_log`, `per_subscriber_port_limit_and_paired_pooling`; `plat-nat64/tests/cluster.rs::export_import_round_trip`, `snapshot_hints_round_trip`, `chunked_restore_matches_single_shot`, `udp_snapshot_hints_round_trip`, `qa_udp_export_import_round_trip`, `restored_udp_outbound_only_keeps_mapping`, `restored_udp_refreshed_by_either_side`; `services/platd/src/cluster/tests.rs::join_replicate_takeover_rejoin_failback` (same v4:port on the new owner); `plat-nat64/tests/steer.rs::every_traffic_kind_reaches_the_owner`, `no_second_home_while_slices_move` |
| 6146 §3.5.1.2 | Filtering: address-dependent (default); endpoint-independent and address-and-port-dependent options | Implemented. The ADF check is O(1) through a per-BIB remote-address index, kept only under ADF. ICMPv4 errors need a live session under ADF/APDF and only the BIB under EIF. Residual (RFC-102): under ADF, *other* expired sessions to the same IPv4 address stay in the index until the next sweep, at most `dataplane.sweep_interval_ms` (default 1 s, maximum 60 s). With HA: a restored (hinted) TCP session admits inbound-first IPv4 segments from its remote under ADF/APDF after a takeover; with `session_hints = "tcp_udp"` (opt-in) a restored UDP session admits inbound-first datagrams from its remote under ADF/APDF the same way. This reopens inbound permission on the new owner without new IPv6 traffic, for at most `udp_secs` minus the hint's age (a hint with no time left is refused `aged`), so it is never longer than the old owner could still have allowed. Not restored, and so filtered under ADF/APDF until the subscriber sends again: UDP with `"tcp"` (default) or `"off"`, UDP flows younger than `udp_hint_after_secs` or one-way, hints deferred by the per-worker bucket or evicted (over 4 per BIB), and all UDP when the adopter runs `"tcp"` (POAM-028). | `plat-nat64/src/state.rs` `inbound`; `plat-nat64/tests/cluster.rs::hinted_tcp_session_accepts_inbound_first_after_takeover` (ADF and APDF), `udp_inbound_first_accepted_after_takeover` (ADF, APDF, EIF), `dns_like_and_one_way_flows_never_hint`, `tcp_mode_adopter_ignores_udp_hints`, `restored_udp_aged_hint_refused`; `services/platd/src/cluster/tests.rs::udp_hint_keeps_inbound_first_across_takeover`, `qa_udp_hint_keeps_inbound_first_across_planned_failback`; `tests/engine.rs::address_dependent_filtering`, `endpoint_independent_filtering_option`; `hardening.rs::adf_remote_index_follows_session_expiry`, `icmp4_error_requires_session_unless_eif` |
| 6146 §3.5.2 | TCP state machine | Implemented, with deviations 13, 14, 15 and 16 (POAM-008 closed). A RST in V6/V4 INIT, BOTH-FIN-RCV or TRANS keeps the state and its deadline; a RST in ESTABLISHED or V6/V4 FIN-RCV moves to TRANS. A SYN retransmit from the opening side refreshes the transitory timer. **Reopened 5-tuple (deviation 16):** a SYN (ACK/RST/FIN clear) in V6 FIN + V4 FIN RCV starts a new connection (V6 INIT or V4 INIT, TCP_TRANS). The RFC forwards all packets in this state and gives expiry as the only exit, so the new connection would end when TCP_TRANS of the closed one expires. A non-SYN packet creates no BIB, port or audit record; an expired session needs a new SYN. **Simultaneous open (§3.5.2.2, `nat64.tcp_simultaneous_open`, default true):** an inbound wire SYN (SYN set, ACK/RST/FIN clear; URG/PSH/ECE/CWR allowed) that ADF/APDF refuses on a port that has a BIB is held for `held_syn_secs` (6..=60, default 6, TCP_INCOMING_SYN) and never forwarded. A subscriber SYN from that BIB to the held remote address and port within the lifetime discards the stored SYN and creates the session ESTABLISHED with the TCP_EST lifetime. Other packets from a held remote in V4 INIT are not forwarded (policy). Not held (silent drop): SYNs to a port with no BIB (policy under the §3.5.2.2 security-policy clause), hairpinned or fragmented SYNs, SYN+FIN and other combinations with ACK/RST/FIN, SYNs over the caps (`held_syn_limit`), and all SYNs under EIF (translated as before). One slot per remote IPv4 address per BIB: a retransmit from the same port is consumed (`tcp_syn_held_dup`), another port is refused; an expired, unswept slot of that remote is reused in place (its expiry ICMP is still sent when `held_syn_unreachable` is on). **SC-5 trade-off (RFC-006):** peers sharing one public IPv4 address (behind a NAT/CGN) or a P2P application using several ports get only one held SYN per BIB at a time; later ones fall back to the silent drop (`simopen.rs::one_slot_per_remote_address`). Residual (SEC-001, accepted): many sources, or one source spread over many BIBs, can fill `max_held_syns`; this fails closed to the old silent drop, existing flows are unaffected, detection is `plat_drops_total{reason="held_syn_limit"}`. On expiry the slot is deleted; ICMPv4 Port Unreachable (3/3) quoting the stored SYN only with `held_syn_unreachable` (default false, deviation 13), only for a slot that reached its lifetime with no session, from an active slice, under the per-worker ICMP bucket; a slot cleared early by BIB reap or slice release sends nothing (RFC 5382 REQ-4). **Deviation with HA (POAM-028 Partial, RFC 6146 §3.5.2.2, deviation 15):** after a takeover, restored hinted sessions start in `Pickup` on the `tcp_adopt_secs` window, and on an *adopted* BIB inside the window an outbound non-SYN, non-RST segment can create a session (state `Pickup`, or `PickupFin` for a FIN) on the transitory timer; after an in-sync, hinted adoption only a FIN, or any segment on a hint-incomplete BIB, does so. Inbound IPv4 never creates one, RST never does. Locally created BIBs keep the strict SYN rule. | `plat-nat64/src/tcp.rs`; `tcp.rs::handshake_and_close`, `syn_after_both_fins_starts_a_new_connection`, `every_return_from_trans_makes_a_hint_due`, `rst_and_syn_retransmit_in_each_state`, `rst_goes_transitory_and_non_syn_cannot_create`; `plat-nat64/tests/engine_edges.rs::tcp_non_syn_creates_no_binding`, `reopened_five_tuple_outlives_the_closed_connection`, `closed_session_is_extended_by_a_new_syn_only`, `closed_five_tuple_simultaneous_open_and_repeated_v4_syn`; `plat-nat64/tests/cluster.rs::reopened_connection_is_hinted_again`, `reopened_connection_is_restored_on_takeover`, `stray_rst_during_a_snapshot_does_not_lose_the_connection`, `reopen_loop_does_not_flood_the_ring`; `tests/engine.rs::tcp_requires_syn`; `plat-nat64/src/held.rs`; `state.rs` `hold_syn`, `take_held`, `expire_held`; `engine.rs` `inbound_v4`, `held_icmp`; `plat-nat64/tests/simopen.rs::held_syn_is_consumed_and_opens_nothing`, `simultaneous_open_across_workers`, `no_bib_and_non_syn_are_never_held`, `eif_translates_the_syn_and_holds_nothing`, `duplicate_does_not_extend_and_expired_slot_never_promotes`, `other_remote_does_not_match`, `promotion_refused_by_session_quota_clears_the_slot`, `expiry_is_silent_by_default`, `expiry_port_unreachable_quotes_the_stored_syn`, `no_icmp_when_a_session_was_opened_meanwhile`, `one_slot_per_remote_address`, `expired_unswept_slot_is_reused_in_place`, `hairpinned_and_fragmented_syns_are_not_held`, `qa_odd_syn_flag_combinations`; `plat-nat64/tests/cluster.rs::held_syn_expiry_icmp_only_from_an_active_slice`, `qa_held_syn_on_adopted_bib_after_takeover`; markers `state.rs:2236` (`State::pickup`), `adopt.rs:1093` (`restore_sessions`), `adopt.rs:632`, `repl.rs:1449` (POAM-028); `plat-nat64/src/tcp.rs::pickup_needs_the_v4_side`, `fin_pickup_waits_for_v4`, `hint_is_due_on_becoming_established`; `plat-nat64/tests/cluster.rs::tcp_pickup_window_only_on_adopted_bibs`, `tcp_pickup_is_transitory_until_the_v4_side_answers`, `hinted_tcp_session_accepts_inbound_first_after_takeover`, `restored_session_needs_the_v4_side`, `not_in_sync_or_unhinted_adoption_keeps_pickup`, `evicted_hint_keeps_pickup_on_its_bib_and_fin_is_picked_up`, `strict_fin_pickup_needs_the_v4_side_to_reach_tcp_est`, `hints_older_than_tcp_est_are_not_restored`, `qa_off_mode_equivalent_except_for_hints` |
| 6146 §3.5.3, 7915 §5.2 | ICMPv6 error handling and validation | Implemented. Errors are dispatched before the client-prefix check, so they are accepted from any IPv6 source **outside** the NAT64 prefix, including routers outside the client prefixes (BNG, CPE WAN). A source inside the NAT64 prefix (`prefix.contains`, so a non-zero u-octet does not bypass it) is dropped as `src_not_allowed`. The outer destination must equal the quoted source; the quoted IPv4 server passes the same destination policy as data; the quoted destination must be a client; a client-prefix source may report only about its own `subscriber_prefix_len` block; a live session `(server, port)` must match. Errors about hairpinned flows are not translated. A fragmented ICMPv6 error is reassembled first (see RFC 6146 §3.4 row) only when its quoted destination is a client and a client sender reports on its own subscriber prefix; an unfragmented error that still carries a Fragment Header is dropped as `fragment`. Non-client sources may report about any subscriber: this relies on SAVI/uRPF at the access edge (POAM-014). Keep WAN-link pools out of `client_prefixes`, or align `subscriber_prefix_len`. | `engine.rs` `icmp6_error`; `engine_edges.rs::icmp6_error_from_router_outside_client_prefixes_is_translated`, `icmp6_error_cannot_target_another_subscribers_mapping`; `hardening.rs::icmp6_error_requires_matching_live_session`, `icmp6_error_cannot_reach_forbidden_ipv4_destinations`, `icmp6_error_subscriber_scope`, `icmp6_error_outer_source`, `in_prefix_error_source_with_nonzero_u_octet_is_dropped`; `plat-nat64/tests/fragments.rs::fragmented_icmpv6_error_is_reassembled_and_translated`; `fragments_qa.rs::reassembly_requires_authorisation` |
| 6146 §3.5.4 | Session lifetime | Implemented. A session whose lifetime has expired but that the sweeper has not yet removed neither passes filtering nor is refreshed: inbound goes through filtering again, outbound re-creates the session, and TCP needs a new SYN. | `state.rs` `drop_expired`; `hardening.rs::expired_unswept_session_is_not_revived`; `tests/engine.rs::expiry_releases_bib_and_block` |
| 6146 §3.4 | Fragment handling | Implemented, with residuals POAM-034 and POAM-035 (see "Fragments" below). First fragments of TCP/UDP take the normal mapping path and store their translation in a per-worker fragment table; non-first fragments are translated by a header rewrite with that mapping (no shard lock) in both directions, re-split when too big, and re-checked against the slice per fragment. Fragments that arrive before their first fragment are held in a bounded buffer (FRAGMENT_MIN: `translation.fragments.timeout_ms`, default 2000, range 2000..=60 000 and below the UDP and ICMP timeouts, so 60 000 is refused with the minimum ICMP timeout). Fragmented ICMP echo (both directions), fragmented ICMP errors (both directions) and fragmented zero-checksum IPv4 UDP are reassembled in bounded slots and then take the normal path. With `steering.mode = "forward"`, each outbound fragment of a subscriber that is unknown here and homed on another member is sent on as it is, before the fragment table and in any order; reassembly and translation happen only on the owner. | `plat-nat64/src/frag.rs`; `engine.rs` `steer_fragment`, `outbound_first_frag`, `outbound_nonfirst`, `inbound_first_frag`, `inbound_nonfirst`, `reasm_first_v6`, `reasm_error_v6`, `reasm_first_v4`; `plat-nat64/tests/fragments.rs::udp6_three_fragments_in_order`, `udp6_fragments_out_of_order_are_held_then_flushed`, `udp4_fragments_reverse_order_reach_the_subscriber`, `large_ipv4_non_first_fragment_is_resplit_for_ipv6`, `unmatched_non_first_fragment_times_out`, `fragmented_icmp_echo_is_reassembled_both_ways`, `fragmented_icmpv6_error_is_reassembled_and_translated`, `hairpinned_fragments`, `arbitrary_fragment_sequences`, `fragmented_translation_matches_whole`; `fragments_qa.rs::last_fragment_first_v6_and_v4`, `pass_through_entry_expires_after_timeout`, `non_first_fragments_create_no_audit_or_state`; `engine_edges.rs::ipv6_first_fragment_translates_with_mf_and_valid_checksum`; `plat-nat64/tests/cluster.rs::fragments_respect_slice_fencing`; `config_edges.rs::fragment_timeout_versus_session_timeouts_and_ceiling` |
| 6146 §3.8, 4787 REQ-9 | Hairpinning | Implemented, with deviation 11 (cross-node hairpin off by default), including a non-global pool under the default policy (the cluster pool is exempt from the non-global test for the destination and for the hairpinned packet's source). The WKP with a non-global pool is a config error (RFC 6052 §3.1). Errors about hairpinned flows are not translated. Own-node hairpin is looped back in-process; cross-node hairpin arrives from the wire and is refused by default like any pool-sourced wire packet, silently (POAM-024, deviations 11 and 12); `translation.cross_node_hairpin = true` accepts other nodes' slices (this node's own slice stays refused, SEC-301), with the host forward policy limiting pool sources to `translation.cluster_interfaces`. | `engine.rs` `outbound_v6` (hairpin branch), `inbound_v4`; `tests/engine.rs::hairpinning`; `hardening.rs::wire_source_in_own_pool_slice_is_refused`, `cross_node_hairpin_refused_off_accepted_on`; `hardening.rs::hairpin_with_non_global_pool_under_default_policy`; `config_edges.rs::translation_edges`; `platd/src/hairpin_guard.rs` tests |
| 6146 §4 | Timer minimums: UDP 2 min, TCP established 2 h 4 min, TCP transitory 4 min, ICMP 60 s | Implemented. Config rejects lower values; all timers are capped at 86 400 s. Defaults: UDP 300 s, TCP established 7440 s, transitory 240 s, ICMP 60 s. With HA and `session_hints = "tcp"`, `cluster.ha.tcp_adopt_secs` (the life of a restored or picked-up session until the IPv4 side speaks) must be ≥ `tcp_transitory_secs` and ≤ 3600; 0 is refused. A restored session is below TCP_EST until confirmed (deviation 15); hints older than TCP_EST are not restored. With `"tcp_udp"`, `cluster.ha.udp_hint_after_secs` (1..=60, default 2) must be below `udp_secs` and `udp_hints_per_sec` is 1..=100 000 (default 2000 per worker); both are validated in every mode. A restored UDP session lives `udp_secs` minus the hint's age (hints are re-sent once per `udp_secs`, so this is a lower bound on what the old owner had left) and any packet then refreshes it to the full `udp_secs`; it is never extended beyond the UDP timeout. | `config.rs::rejects_short_udp_timeout`; `config_edges.rs::limits_and_timers_edges`, `ha_numeric_edges`, `qa_tcp_adopt_secs_follows_tcp_transitory_secs`, `qa_udp_hint_keys_bounds_every_mode`; `plat-nat64/tests/cluster.rs::hints_older_than_tcp_est_are_not_restored`, `restored_udp_aged_hint_refused`, `abandon_keeps_age_of_unconfirmed_udp_restore` |

## Header and ICMP translation (RFC 7915, RFC 6791, RFC 4443)

| RFC | Requirement | Status | Location / test |
|-----|-------------|--------|-----------------|
| 7915 §4 | Translator fragmentation of DF=0 IPv4 packets | Implemented. A DF=0 packet whose IPv6 translation exceeds `translation.lowest_ipv6_mtu` (default 1280, range 1280..=`ipv6_mtu`) is split into IPv6 fragments; Fragment Header Identification = IPv4 Identification; the transport checksum is computed over the whole datagram; an IPv4 first fragment keeps M=1. The worker transmits every fragment in order. IPv4 fragments (first and non-first) whose IPv6 translation exceeds `lowest_ipv6_mtu` are re-split with the original Identification and offsets; their DF bit is ignored, as for any fragment. Warning: a value above the real IPv6 path MTU black-holes large DF=0 traffic. | `plat-xlat/src/siit.rs` `v4_to_v6_fragments`; `engine.rs` `inbound_v4`; `hardening.rs::df0_packets_are_fragmented_to_1280`, `lowest_ipv6_mtu_raises_the_fragmentation_threshold`; `services/platd/src/run.rs::worker_transmits_every_fragment` |
| 7915 §4.1, §5.1 | Header translation | Implemented. DF rule (IPv6→IPv4 result ≤ 1260 bytes → DF=0); IPv4 options dropped; flow label 0. Unexpired LSRR/SSRR is discarded (`source_route`); ICMPv4 3/5 only with `translation.send_source_route_failed` (default `false`, deviation 3). Hop-by-Hop accepted only as the first extension header (RFC 8200 §4.1). `translation.copy_tos` (default `true`) copies TOS/Traffic Class; `false` zeroes it on data packets and on the outer and quoted headers of translated ICMP errors; locally generated errors always use 0. TTL / Hop Limit model (RFC-007): the kernel decrements when it forwards into the TUN and again on egress and the translator copies the value, so the PLAT counts as two hops, and as four when a packet is steered to another member (deviation 17; more if routers lie between the members); a packet arriving with TTL / Hop Limit ≤ 1 gets Time Exceeded (§4.4/§5.4 row) instead of being forwarded. IPv4 Identification (RFC 7739 §5.3, closes POAM-011 / RFC-016): per-worker table of 4096 16-bit counters with random initial values, indexed by a keyed hash (keyed multiply-xorshift, per-engine random key; not a cryptographic MAC) of (source, destination, protocol), each advanced by a random step of 1..=8, plus a keyed per-flow offset. The same scheme sources the IDs of locally generated ICMPv4 errors and translated ICMPv6→v4 errors; a fragmented IPv6 datagram gets one fresh IPv4 ID shared by all its fragments (RFC-004). RFC 6864 uniqueness holds per counter for at least 8192 packets (65536 / 8), not per flow for the MSL (deviation 8). | `siit.rs`; `plat-packet/src/ip.rs`; `plat-nat64/src/ident.rs`; `plat-xlat/tests/translate.rs::small_packets_clear_df_large_set_df`, `ipv4_options_are_dropped`, `tcp_v6_to_v4_and_back`; `ip.rs::v4_source_route_options`, `v6_hop_by_hop_only_first`; `hardening.rs::unexpired_source_route_is_dropped`, `copy_tos_switch`, `copy_tos_switch_applies_to_icmp_errors`; `ident.rs::per_flow_ids_advance_by_a_bounded_random_step`, `flows_on_other_counters_do_not_reveal_each_other`, `offsets_differ_and_key_differs_between_instances`; `fragments.rs::ipv4_identification_uses_a_randomized_counter_table`; `fragments_qa.rs::ipv4_ids_across_flows_look_random`, `v6_fragments_get_a_fresh_ipv4_id_per_datagram` |
| 7915 §5.1 | Routing header with Segments Left ≠ 0 is not translated | Implemented. The packet is dropped (`unsupported_proto`) and answered with ICMPv6 Parameter Problem 4/0, pointer = offset of Segments Left (`send_param_problem`, default `true`), only for a client source with a translatable destination and not about an ICMP error or a non-first fragment. Parameter Problem is generated **only** for this case (deviation 9). | `ip.rs::v6_rejects_active_routing_header`; `engine.rs` `v6_unparsed`; `fragments.rs::active_routing_header_gets_parameter_problem` |
| 7915 §4.2, §5.2 | ICMP type/code/pointer/MTU mapping, plateau table | Implemented. An IPv6 PTB below 1280 is raised to 1280 before subtracting 20, or 28 when a Fragment Header is involved (both directions). An IPv6 atomic fragment (RFC 8021) gets +20, which is 8 bytes generous (RFC-105(b)). | `plat-xlat/src/icmp.rs`; `translate.rs::packet_too_big_v6_to_frag_needed_v4`, `frag_needed_v4_to_ptb_v6_with_plateau`; `hardening.rs::icmp6_ptb_mtu_floor` |
| 7915 §4.3, §5.3 | Translate the quoted packet; never translate errors about errors | Implemented. An ICMP error quoting a non-first fragment is translated header-only (the IPv4→IPv6 quote gets a Fragment Header) when it maps to a fragment this worker sent (`Sent4`/`Sent6` aliases in the fragment table): inbound requires the stored pool index to be served (`check_idx_in`), the inbound filter to admit (server, port) for the quoted mapping (a live session under ADF/APDF, the BIB under EIF) and the subscriber to match. Otherwise it is dropped as `icmp_quote_unmatched` (also when it lands on another worker, POAM-035). | `plat-xlat/src/icmp.rs` `quoted_v6`, `quoted_v4`; `engine.rs` `icmp4_error`, `icmp6_error`; `translate.rs::icmp_error_about_error_is_dropped`; `tests/engine.rs::icmp_frag_needed_reaches_subscriber`; `fragments.rs::icmp_errors_quoting_sent_non_first_fragments_translate`; `hardening.rs::icmp_errors_quoting_untracked_non_first_fragments_are_unmatched` |
| 7915 §4.4, §5.4, 6146 §3.5 | Generate ICMP errors | Implemented, with deviations 1–5, 7, 9 and 17. All share the per-worker bucket (next row); none is sent about an ICMP error, and none about a non-first fragment except the Packet Too Big for a steered packet below; the drop reason is still counted when an error is sent. **Packet Too Big** (2/0) for an IPv6 packet > 1280 bytes too big for `ipv4_mtu`: from the synthesized server address (or `icmp_source_v6`), MTU = `ipv4_mtu` − 20 + extension headers, at least 1280; no state is created. **IPv4 fragmentation**: an IPv6 packet of ≤ 1280 bytes (or a datagram this worker reassembled) whose translation exceeds `ipv4_mtu` is sent as IPv4 fragments with DF=0 (`fragmented_v6_to_v4`); own-node hairpins are looped back whole. **Fragmentation Needed** (3/4) for an unfragmented DF IPv4 packet too big for the IPv6 MTU: decided before the session update (closes POAM-023), only when the read-only `State::filter_inbound` admits it, else dropped `no_binding` / `filtered` (deviation 2); from the pool address, MTU = `ipv6_mtu` − 20; an IPv4 fragment is never answered with Frag Needed (it is translated with a Fragment Header and re-split). **Time Exceeded**: outbound Hop Limit ≤ 1 → ICMPv6 3/0, only for a client source with a translatable destination; inbound TTL ≤ 1 → ICMPv4 11/0 from the pool address, after the pool, slice and source checks, never for hairpinned packets, only when `filter_inbound` admits it, else `no_binding` / `filtered` (deviation 2). `send_time_exceeded = false` keeps the silent `hop_limit` drop. **Destination Unreachable**: outbound ICMPv6 1/3 when no mapping can be created (`subscriber_limit`, `subscriber_table_full`, `aggregate_subscriber_limit`, `session_limit`, and `port_exhausted` in legacy mode only, deviation 7), no BIB, port or audit record created (`send_unreachable`, default `true`); inbound ICMPv4 3/1 (no binding) and 3/13 (filtered) for UDP and ICMP only with `send_inbound_unreachable` (default `false`, deviation 4); TCP stays silent. **Source Route Failed** (3/5) only with `send_source_route_failed` (default `false`, deviation 3), for an owned active slice, and only when `filter_inbound` admits the packet. **Packets to be steered** (`steering.mode = "forward"`): the first member answers one longer than `ipv6_mtu` with Packet Too Big (MTU `ipv6_mtu`, so never below 1280) and one with Hop Limit ≤ 2 with Time Exceeded, both quoting the client's original destination, so no member's kernel answers with a steering address when the members are directly connected. Packet Too Big is also sent about first and later fragments; later ICMPv6 fragments and ICMPv6 errors are dropped silently (`too_big`, `hop_limit`). `ipv4_mtu` is checked first and may report a larger value; the next packet then gets the smaller one. **Parameter Problem**: see the RFC 7915 §5.1 Routing-header row. ICMPv6 error source: `translation.icmp_source_v6` when set (validated: unicast, not loopback, link-local or IPv4-mapped, outside the NAT64 and client prefixes and every `steer_prefix`), else the synthesized destination (deviation 1). | `engine.rs` `steer_out`, `too_big_v6`, `split_out`, `frag_needed_v4`, `time_exceeded_v6`, `time_exceeded_v4`, `no_mapping_v6`, `inbound_refused`, `v4_unparsed`, `local_error_v6`, `local_error_v4`; `state.rs` `filter_inbound`; `hardening.rs::df_too_big_v4_gets_frag_needed`, `too_big_v6_gets_ptb_and_no_state`, `unexpired_source_route_is_dropped`; `fragments.rs::hop_limit_one_gets_time_exceeded`, `ttl_one_inbound_gets_time_exceeded_from_the_pool`, `inbound_unreachable_is_off_by_default_and_gated`, `frag_needed_comes_before_the_session_update`; `fragments_qa.rs::port_exhaustion_sends_unreachable_without_binding_or_audit`, `time_exceeded_can_be_disabled`, `inbound_ttl_one_on_icmp_error_or_non_first_fragment_is_silent`, `too_big_packet_does_not_refresh_session`, `frag_needed_requires_filter_admission`, `inbound_time_exceeded_requires_filter_admission`, `icmp_source_v6_is_used_and_validated`; `plat-nat64/tests/steer/qa.rs::hop_limit_edges`, `mtu_edges`, `a_packet_over_the_ipv6_mtu_is_answered_not_sent_on`; `plat-xlat/tests/translate.rs::split_v4_and_v6_cover_the_payload_with_aligned_offsets`; `plat-nat64/tests/cluster.rs` tests expecting `Err(PortExhausted)` in sliced mode |
| 4443 §2.4(f), 1812 §4.3.2.8 | Rate-limit locally generated ICMP errors | Implemented. Token bucket per worker shared by every locally generated error: `translation.icmp_errors_per_sec` (default 100; 0 or 4..=100 000) with burst equal to the rate; node ceiling = workers × rate. The refill keeps the fractional remainder. A quarter of the bucket (rate / 4) is reserved for Packet Too Big and Fragmentation Needed: other errors stop at that floor, so they get at most 3/4 of the rate (deviation 5). `0` disables generation, which turns DF too-big drops into silent PMTUD black holes. Translated (router-originated) errors are not rate-limited (deviation 5). | `engine.rs` `icmp_token`; `hardening.rs::local_icmp_errors_are_rate_limited_per_worker`, `icmp_token_refill_keeps_the_remainder`; `fragments.rs::local_errors_share_the_token_bucket`; `fragments_qa.rs::token_bucket_refills`, `pmtu_errors_keep_a_reserved_share_of_the_bucket`, `icmp_rate_below_four_is_refused` |
| 7915 §4.5 | IPv4 UDP zero checksum: compute it | Implemented. Unfragmented: computed. Fragmented: reassembled (after the inbound filter admits it) and computed, by default (`translation.fragments.udp_zero_checksum = "reassemble"`); `"drop"` drops it as `fragment`. An IPv6 UDP datagram with a zero checksum is dropped (RFC 8200 §8.1). | `translate.rs::zero_udp_checksum_v4_is_computed_for_v6`, `zero_udp_checksum_v6_rejected`; `fragments.rs::fragmented_zero_checksum_udp4_is_reassembled_or_dropped` |
| 6791 | Source address for ICMPv4 errors translated from non-translatable IPv6 sources | Implemented. The outer IPv4 source is always the affected mapping's pool address; the sender cannot choose it. ICMPv6 errors whose source is inside the NAT64 prefix are dropped. | `engine.rs` `icmp6_error`; `hardening.rs::icmp6_error_outer_source` |

## Fragments (RFC 6146 §3.4, RFC 7915, RFC 5722, RFC 7112, RFC 1858)

Per worker, preallocated at start from `[translation.fragments]` (no
allocation per packet, no shared state). Validation and bounds:
`config.rs` `validate_fragments`.

| RFC | Requirement | Status | Location / test |
|-----|-------------|--------|-----------------|
| 6146 §3.4 | Bounded buffering of out-of-order fragments; FRAGMENT_MIN | Implemented. `max_buffered_fragments` (default 64, 0..=1024; 0 disables) slots of `buffer_slot_bytes` (1280..=9216); entries never refresh their expiry (`born + timeout_ms`). Outbound non-first fragments are held only from client sources (including ICMPv6), so early fragments of an ICMPv6 error from a router outside the client prefixes are not held (deviation 6). Per-source caps (derived, not configured): live entries max(`max_entries` / 16, 4) per source bucket (IPv6 sources masked to `subscriber_prefix_len`), a quarter of the buffer, half of the reassembly slots; eviction prefers the heaviest load bucket, then the oldest entry, and evicts quote aliases last. Buckets are randomly keyed; sources whose buckets collide share one budget. An insert evicts only a pass-through or poisoned entry of its own bucket, a pass-through or poisoned quote alias, or an entry (pass-through, poisoned, buffered or reassembly) of a bucket with strictly more live entries; a quote alias only replaces another pass-through or poisoned alias and is otherwise skipped (not counted). With nothing eligible the insert is refused; `fragment_table_full` counts both evictions and refusals. | `frag.rs` `FragTable`; `frag.rs::insert_lookup_expiry`, `housekeeping_expires_without_traffic`, `eviction_prefers_pass_through_and_spares_buffered`, `eviction_spares_quote_aliases`, `flood_is_bounded`, `one_source_cannot_fill_the_table_or_evict_others`, `heavier_source_is_refused_rather_than_evicting_a_lighter_pass_entry`, `poisoned_entry_follows_the_load_rule`, `alias_never_evicts_bucketed_entries`, `alias_replaces_the_oldest_alias`, `aliases_cannot_churn_another_sources_entries`, `buffer_flood_from_one_source_does_not_block_another`, `reassembly_slot_is_reclaimed_from_another_source`; `fragments.rs::fragment_flood_is_bounded_and_counted`; `fragments_qa.rs::fragment_flood_from_one_subscriber_does_not_block_another`, `too_many_fragments_per_datagram` |
| 7915 §4.5, 6146 §3.4 | Reassemble only where translation needs it | Implemented. Reassembled: fragmented ICMP echo and ICMP errors (checksum covers the whole message / pseudo-header) and zero-checksum IPv4 UDP; all other TCP/UDP fragments are forwarded per fragment. `reassembly_slots` (default 4, 0..=64; 0 drops those classes as `fragment`) of at most `max_reassembly_bytes` (1280..=65535). Authorisation before reassembly (SEC-001): inbound echo and zero-checksum UDP must pass `filter_inbound`; an inbound fragmented ICMP error must quote a source equal to the outer destination (an owned, active pool address); an outbound fragmented ICMPv6 error must quote a client destination, and a client sender may report only on its own subscriber prefix. | `engine.rs` `reasm_first_v6`, `reasm_error_v6`, `reasm_first_v4`, `reasm_first`; `fragments_qa.rs::reassembly_limits`, `reassembly_requires_authorisation` |
| 5722 | Overlapping fragments discard the whole datagram | Implemented, and applied to IPv4 as well. Each entry keeps up to 8 merged byte ranges (exact detection); an intersection or duplicate poisons the entry and every later fragment of the datagram is dropped (`fragment_overlap`) until it expires (or until a full set evicts it for a lighter load bucket or its own; later fragments then start a fresh entry that cannot complete without the first fragment and expire as `fragment_timeout`); more than 8 gaps gives `fragment_too_many`. | `frag.rs::overlap_and_duplicate_poison`, `completion_in_any_order`, `end_mismatch_and_too_many`; `fragments.rs::duplicate_and_overlapping_fragments_poison_the_datagram`; `fragments_qa.rs::v4_teardrop_and_duplicate_poison_inbound` |
| 7112, 1858, 3128 | Tiny fragments; whole header chain in the first fragment | Implemented. A first fragment short of the L4 header, an IPv6 first fragment whose header chain runs past its end (`ParseError::TinyFragment`) and an IPv4 TCP fragment at offset 1 are dropped (`fragment_tiny`). Non-last fragments must be a multiple of 8 bytes and nothing may reach past 65535 (`malformed`). Extension headers after the Fragment Header are not supported: dropped as `unsupported_proto` (deviation 10). | `plat-packet/src/ip.rs::v6_first_fragment_must_hold_header_chain`, `v6_non_first_fragment_stops_at_fragment_header`; `fragments.rs::tiny_fragments_are_refused`; `fragments_qa.rs::misaligned_non_last_fragment_is_dropped`, `fragment_past_65535_is_dropped` |
| 7915 §4.1, §5.1 | Fragment header translation | Implemented. v6→v4: Identification = a fresh per-datagram ID from the RFC 7739 table (RFC-004), offset and MF copied, every fragment re-checked against the slice; v4→v6: a Fragment Header with the IPv4 Identification; re-split to fit `ipv4_mtu` / `lowest_ipv6_mtu`. Hairpinned fragments pass both entries. | `plat-xlat/src/siit.rs` `v6_frag_to_v4`, `v4_frag_to_v6`, `split_v4`, `split_v6`; `translate.rs::non_first_fragment_header_translation`, `split_v4_and_v6_cover_the_payload_with_aligned_offsets`; `fragments.rs::hairpinned_fragments` |
| — | Fragments across workers | Not handled (POAM-035): fragment state is per worker; a fragment on another worker is dropped (`fragment_unmatched` / `icmp_quote_unmatched`). Linux multiqueue TUN kept every fragment of 64 IPv4 and 64 IPv6 datagrams on one queue (LINUX_VERIFICATION L24). | `frag.rs` module header |
| — | Stale mapping after an explicit BIB release | Residual (POAM-034): an entry stores no BIB generation; within `timeout_ms` remaining fragments may use a released mapping. | `plat-nat64/tests/cluster.rs::poam_034_stale_fragment_mapping_within_timeout` |

## Protocol deviations (feat/protocol-completeness)

Each is a deliberate choice, implemented as stated and covered by the cited
tests in the rows above.

1. **ICMPv6 error source** (RFC 4443 §2.2, RFC-001): without
   `translation.icmp_source_v6` the source of a locally generated ICMPv6
   error is the synthesized destination of the offending packet, which can
   make IPv6 traceroute show the IPv4 destination at the PLAT hop.
2. **Filter-gated errors** (NIST-002/004, SEC-005): Fragmentation Needed,
   inbound Time Exceeded and Source Route Failed are sent only when the
   read-only inbound filter would admit the packet. Otherwise the packet is
   dropped silently as `no_binding` / `filtered` (Source Route Failed keeps
   `source_route`), so they are no binding-activity oracle. Inbound TTL ≤ 1
   packets that were counted `hop_limit` before are now counted `no_binding`
   / `filtered` when refused.
3. **Source Route Failed off by default** (`send_source_route_failed =
   false`): source-routed IPv4 is dropped silently unless enabled.
4. **Inbound Destination Unreachable off by default** (user decision Q1,
   RFC 6146 §3.5.2.2/§3.5.4 SHOULD): `send_inbound_unreachable = false`,
   so pool scans get no answer; TCP is always silent.
5. **ICMP rate limits**: a quarter of the per-worker bucket is reserved for
   PMTU errors (Packet Too Big, Fragmentation Needed), so other local errors
   get at most 3/4 of `icmp_errors_per_sec`, which must be 0 or ≥ 4.
   Translated (router-originated) errors are not rate-limited; each needs a
   validated live mapping.
6. **Fragment authorisation and caps**: early non-first fragments of
   ICMPv6 errors from non-client routers are not held (they need the first
   fragment to arrive first); per-source caps are fixed fractions of the
   configured limits; inbound reassembly requires the filter to admit the
   datagram.
7. **No Unreachable for `port_exhausted` in a sliced pool** (RFC-003,
   NIST-005): in a cluster slice pool `port_exhausted` gets no ICMPv6
   Destination Unreachable, because during failover it is also what a node
   without an active or reserve-backed slice reports, which is transient;
   other limit reasons still answer, and legacy pools answer 1/3. The
   cluster drops `cluster_fenced`, `missteered` and `steer_loop` are silent
   too.
8. **IPv4 Identification uniqueness** (RFC 6864): unique per counter for at
   least 8192 packets (65536 / maximum step 8), not tracked per flow. With
   the XDP fast path (POAM-016 Phase 1, wired in WU5, `[xdp]` off by default), the fast path
   (per-CPU `IDENT` table, `crates/plat-xdp-core/src/ident.rs`) and the slow
   path (per-worker table) draw IDs independently, so a flow that switches
   paths has only probabilistic uniqueness across the switch (POAM-038).
   DF = 1 packets send ID 0 on both paths and are not affected.
9. **Parameter Problem scope** (RFC-005): generated only for an active
   Routing header; other unsupported extension headers (Hop-by-Hop not
   first, duplicate Fragment Header) are silent drops.
10. **Extension headers after the Fragment Header** (RFC-006): refused as
   `unsupported_proto`, because they would shift every later fragment's
   offset in the IPv4 result.
11. **Cross-node hairpin off by default** (RFC 4787 REQ-9, RFC 6146 §3.8
   MUST; RFC-001 of the POAM-020/024/013 review, user decision): with
   `translation.cross_node_hairpin = false` (default) every wire IPv4
   packet sourced inside `nat64.pool` is refused as `src_not_allowed`
   (POAM-024), which includes a hairpin between two cluster nodes.
   Single-node deployments and same-node hairpins conform (they are looped
   back in-process). A cluster that must hairpin across nodes sets
   `cross_node_hairpin = true` and `translation.cluster_interfaces`; platd
   then refuses to start unless the host forward policy drops pool sources
   arriving outside those interfaces (`hairpin_guard.rs`).
12. **Pool-source filtering is intentional (BCP 38 / RFC 2827, RFC-002/003)**:
   a pool-sourced IPv4 packet from the wire is spoofed unless it is a
   guarded cross-node hairpin, so it is dropped silently (`src_not_allowed`,
   no ICMP error is generated, so the refusal is no oracle and cannot be
   reflected).
13. **Held-SYN expiry ICMP off by default** (user decision 2026-10-30,
   RFC 6146 §3.5.2.2): `nat64.held_syn_unreachable = false`, same rationale
   as `send_inbound_unreachable`. When enabled the node answers spoofable
   SYNs with a delayed ICMP to their claimed source (a delayed reflector,
   SEC-002), bounded by the caps, the ring and the ICMP token bucket.
14. **Simultaneous open scope** (policy, §3.5.2.2 security-policy clause):
   SYNs to ports with no BIB are dropped silently, not held; other V4 INIT
   packets from a held remote are not forwarded; hairpinned, fragmented and
   SYN+FIN SYNs are not held. Under EIF nothing is held (the SYN is
   translated).

15. **HA session pickup and restored sessions** (RFC 6146 §3.5.2.2,
    §3.5.2, RFC 7857 §3.3; POAM-028 Partial; user decisions 2026-11-10 and
    2026-11-16, 2026-11-17; `feat/session-hints` and `feat/udp-hints`,
    unreleased). After an HA takeover,
    during `cluster.ha.tcp_adopt_secs` (default 300 s) on an adopted BIB,
    an outbound non-SYN, non-RST TCP segment can create a session; a RST
    never creates one, and an inbound IPv4 segment never does. If the
    adoption was not in sync, or `session_hints = "off"` on either node,
    any such segment creates one. In strict mode (in sync and hinted, hints
    on locally) only a FIN does, or any segment on a BIB whose hint set was
    incomplete (more than 4 sessions with the oldest evicted, or a hint
    older than TCP_EST, 7440 s by default); other segments are refused
    `tcp_no_state`, and an incomplete hint set makes the whole BIB lenient
    (SEC-005). There are two internal states: `Pickup` (non-FIN) and
    `PickupFin` (an unconfirmed V6 FIN RCV). Both run on the transitory
    timer (4 min); IPv6 packets and RSTs keep the deadline without
    refreshing it. The first IPv4 packet moves `Pickup` to ESTABLISHED (V4
    FIN RCV on a FIN) and `PickupFin` to V6 FIN RCV (BOTH FIN RCV on a
    FIN). Restored hinted sessions also start in `Pickup`, with the
    `tcp_adopt_secs` window as their deadline, so they reach TCP_EST only
    after the IPv4 side speaks; a flow whose IPv4 side stays silent for the
    window expires although the previous owner had it ESTABLISHED. This is
    stricter than RFC 6146 and conforms to RFC 7857 §3.3 (for TCP).
    **UDP** (`session_hints = "tcp_udp"`, opt-in, `feat/udp-hints`,
    unreleased): a worker sends one hint per UDP session once it has seen
    traffic from both sides and is at least `udp_hint_after_secs` old (the
    hint fires within [after, after + about 1.07 s], never earlier, because
    ages are kept in 1.024 s units), then re-sends it once per `udp_secs`
    while the flow lives; DNS-like one-shot and one-way flows never hint.
    Hints are rate-limited by a per-worker token bucket
    (`udp_hints_per_sec`); a deferred flow retries on a later packet. On
    adoption, only an adopter running `"tcp_udp"` with ADF or APDF restores
    them (a `"tcp"` adopter stores UDP hints in its shadow but restores
    none; under EIF none are restored because the BIB alone admits
    inbound). A restored UDP session
    lives `udp_secs` minus the hint's age and is refused `aged` when that
    is ≤ 0, so it cannot outlive what the old owner could have allowed
    (RFC 6146 §3.5.1, RFC 4787 REQ-5). Packets from either side refresh it
    as for any UDP session (RFC 4787 REQ-6); this is not stricter than
    §3.5.1. It differs from §3.5.1.2 only in that an IPv4 remote's
    permission exists on the new owner without fresh IPv6 traffic. Until
    the IPv4 side speaks the session is "unconfirmed": it is not exported
    to the next backup (if this adopter also fails before then, the
    remote's inbound permission is lost again; outbound still works) and
    is not installed in the XDP fast path. An abandoned adoption returns
    unconfirmed UDP restores to the shadow with their original age. UDP
    hints never change TCP strictness on the same `(v4, port4)`.
    Not covered: closing TCP flows (FIN RCV, TRANS) are not exported; UDP
    under the default `"tcp"`; own-node hairpin sessions are not restored;
    an abandoned adoption returns its TCP `Pickup` and ESTABLISHED
    sessions to the shadow with their age restarted. Tests:
    `tcp.rs::pickup_needs_the_v4_side`,
    `fin_pickup_waits_for_v4`;
    `plat-nat64/tests/cluster.rs::restored_session_needs_the_v4_side`,
    `strict_fin_pickup_needs_the_v4_side_to_reach_tcp_est`,
    `evicted_hint_keeps_pickup_on_its_bib_and_fin_is_picked_up`,
    `hints_older_than_tcp_est_are_not_restored`,
    `not_in_sync_or_unhinted_adoption_keeps_pickup`; UDP:
    `udp_hint_after_bidirectional_and_age`,
    `dns_like_and_one_way_flows_never_hint`,
    `qa_udp_hint_never_before_after_secs`,
    `qa_udp_hint_age_quantised_within_one_unit`,
    `udp_hint_across_mark_s_wrap`, `udp_hint_rate_bounded_and_deferred`,
    `udp_inbound_first_accepted_after_takeover`,
    `restored_udp_refreshed_by_either_side`,
    `restored_udp_outbound_only_keeps_mapping`,
    `restored_udp_aged_hint_refused`,
    `abandon_keeps_age_of_unconfirmed_udp_restore`,
    `tcp_mode_adopter_ignores_udp_hints`,
    `udp_hints_never_change_tcp_strictness`,
    `qa_udp_hint_cannot_loosen_tcp_on_same_v4_port`;
    `repl.rs::qa_udp_hint_bucket_delivers_configured_rate`.

16. **SYN after both FINs starts a new connection** (RFC 6146 §3.5.2.2,
    RFC 7857 §2 SHOULD). In V6 FIN + V4 FIN RCV both RFCs forward all
    packets and give lifetime expiry as the only exit. Here a SYN without
    ACK, FIN or RST, from either side, starts a new connection on the same
    session: V6 INIT or V4 INIT on TCP_TRANS, then ESTABLISHED as usual.
    Every other packet leaves state and deadline unchanged. Reasons:
    otherwise a live connection on a reused 5-tuple ends with the 240 s
    timer of the closed one, against RFC 5382 REQ-5; and RFC 5382 §4.3
    permits an inbound SYN in TIME_WAIT to open a new connection.
    **Exposure (SC-10, SC-5):** each such SYN keeps a closed session, its
    port and its block for another 240 s, without limit on repetition.
    Under endpoint-independent and address-dependent filtering any port of
    the remote address could already do that. Under
    `address_port_dependent` it is new, for the exact remote endpoint, and
    a forged source is enough. Nothing new is created, and TCP_EST still
    needs the subscriber's SYN.
    **Residual (RFC-V02, not a regression):** on a *half-closed* session
    (one FIN seen) a SYN keeps the state, as the RFC says, and the old FIN
    stays counted. The first FIN of the new connection from the other side
    then starts the 240 s timer, which traffic does not refresh, and the
    connection is lost when it expires. This holds in both directions (old
    V6 FIN, then a V4 FIN; old V4 FIN, then a V6 FIN). It needs a peer that
    accepts the SYN without a challenge ACK and a half-closed transfer
    longer than 240 s. Such a session is not replicated to the backup
    either while it is in a FIN state.
    Tests: `tcp.rs::syn_after_both_fins_starts_a_new_connection`;
    `engine_edges.rs::reopened_five_tuple_outlives_the_closed_connection`,
    `closed_session_is_extended_by_a_new_syn_only`,
    `closed_five_tuple_simultaneous_open_and_repeated_v4_syn` (all three
    filtering modes). The residual has no test.

17. **Steering between cluster members** (`steering.mode = "forward"`,
    opt-in; RFC 8200 §3 and §8.1, RFC 7915 §5.1, RFC 4443 §2.4(c)). The
    member that receives a packet of a subscriber homed elsewhere replaces
    the NAT64 prefix of the destination with the owner's /96 steering prefix
    (RFC 6052 §2.2 form) and forwards the packet; the owner restores it.
    On the link between the members:
    - The packet is not a valid end-to-end IPv6 packet: its transport
      checksum still covers the original destination. The owner restores the
      address before any use. Connection tracking that verifies checksums
      calls such packets invalid, so **hosts whose firewall drops
      conntrack-invalid packets are not supported** with `forward`.
      `plat-tun-setup.sh` warns, but not in every case (README).
    - The packet uses two extra hops, plus one per router between the
      members. Such a router can answer with an ICMPv6 error that quotes the
      steering address, which the client cannot match.
    - `translation.ipv6_mtu` is also the largest steered packet. If it is
      above the path MTU between the members, larger packets are lost
      without a usable Packet Too Big; the setup script warns at start only.
    - The owner restores the address with its own `translation.nat64_prefix`.
      If members differ, the checksum is wrong after translation and the
      server drops the packet. Nothing compares the prefix between members.
    - A destination with non-zero bits after the embedded IPv4 address is
      not steered, because the owner could not rebuild it.
    - Fragmented ICMPv6 errors are not steered; they are dropped as
      `no_binding`. Errors are at most 1280 bytes, so a conforming sender
      does not fragment them.
    Tests: `plat-nat64/tests/steer/qa.rs::steered_packet_known_answer`,
    `icmpv6_errors_about_steered_flows`, `hop_limit_edges`, `mtu_edges`,
    `every_kind_of_loop_stops_after_one_hop`,
    `steered_round_trip_keeps_payload_and_ports`;
    `deploy-scripts-test.sh` (conntrack and MTU warnings, with stubs).
    Kernel behaviour between the members was seen on one arm64 VM bed only
    (LINUX_VERIFICATION.md).

18. **Second home in a cluster** (RFC 4787 REQ-1, REQ-2; RFC 6888 REQ-2,
    REQ-3). A subscriber (a /64 by default) can hold blocks on two members
    at once. It then has two IPv4 addresses, a different mapping for the
    same source port on each member, and its limits once per member. It
    lasts until the subscriber is idle on one of them; homes are not merged.
    With `steering.mode = "forward"` the remaining causes are: first packets
    that reach two members before the first home announcement arrives, which
    includes an edge that splits one source over several members (seen on
    the VMs while the edge had not resolved the link-layer addresses of its
    next hops: up to three addresses per subscriber; one each with them
    resolved; LINUX_VERIFICATION, F15); a lost
    announcement or a full directory; a wait for homes that ran out at
    start; a member still on `drop`, `count` or an older version; homes
    doubled earlier by `count`. With `count` it is the normal result for a
    subscriber that reaches the wrong member; with `drop` it can follow a
    slice move. `forward` is refused with `paired_pooling = false`, because
    the mapping of a live flow could then change. Attribution holds: each
    block is logged by the member that holds it (POAM-017 (b)).
    Tests: `plat-nat64/tests/steer.rs::no_second_home_while_slices_move`,
    `the_windows_are_real_in_drop_mode`;
    `services/platd/src/cluster/tests/steer/qa.rs::a_second_home_is_counted`;
    `config_edges.rs::forward_mode_needs_paired_pooling`.

Also: an IPv4 fragment is never answered with Fragmentation Needed (its DF
bit is ignored and it is re-split); an IPv6 fragment whose IPv4 translation
exceeds `ipv4_mtu` is split as IPv4 fragments (DF=0) rather than answered
with Packet Too Big; a hairpinned ≤ 1280-byte packet above `ipv4_mtu` is
looped back whole.

## XDP fast path (POAM-016 Phase 1, `[xdp]`, off by default)

Scope: `main` @ `9a9c752` (WU1–WU5, WU7). Only established UDP sessions
take the fast path; every other packet is passed unmodified to the slow
path, whose rows above apply unchanged. "Equivalent" means the fast path's
output is byte-identical to today's wire output (the engine's output after
both kernel hops), with the random IPv4 Identification substituted
(`plat-xdp-core/tests/diff_engine.rs`, level 1, in `make test`; level 2
compares the compiled object under `BPF_PROG_TEST_RUN`, VM).

| RFC | Requirement | Status | Location / test |
| --- | --- | --- | --- |
| 7915 §5.1 | IPv6 → IPv4 header: DF set iff the IPv4 packet is longer than 1260 B, ID 0 with DF, TOS from Traffic Class only with `copy_tos`, no options, TTL from Hop Limit | Implemented, equivalent to the slow path, including its two-hop TTL model (output = input − 2, RFC-007) | `plat-xdp-core/src/rewrite.rs`; `tests/diff_engine.rs::canonical_outbound_is_redirected_identically`, `sizes_at_every_mtu_threshold_match_the_engine`, `ipv4_id_comes_from_the_counter_only_without_df`; `plat-xdp/tests/test_run.rs::ident_ids_are_random_and_df_is_zero` (VM) |
| 7915 §4.1 | IPv4 → IPv6 header: Traffic Class from TOS per `copy_tos`, flow label 0, no Fragment Header | Implemented; fragments and IPv4 options always pass to the slow path | `tests/diff_engine.rs::canonical_inbound_is_redirected_identically`; `tests/qa_gaps.rs::flow_label_is_ignored_outbound_and_zero_inbound`; `tests/malformed.rs::fragments_extension_headers_and_other_protocols`, `ihl_other_than_5` |
| 7915 §4.5, 768 | Zero-checksum IPv4 UDP | Passed to the slow path (which applies `[translation.fragments] udp_zero_checksum`) | `tests/diff_engine.rs::zero_udp_checksum_never_redirects` |
| 7915 §4.5 / §5.1, 1624 | UDP checksum after translation | Implemented: incremental update, bit-exact port of `plat-packet::checksum` including the `0x0000` / `0xFFFF` edges, applied only to frames whose full checksum verified (see the first bullet below) | `tests/csum_equiv.rs::rfc1624_edge_vectors`, `udp_nonzero_exhaustive`; `tests/csum_partial.rs::decision_declines_partial_and_accepts_full` |
| 7915 §4, §5 (size) | Packets above the MTU limits (fragment, Packet Too Big, Frag Needed) | Passed to the slow path, which fragments or answers as today; thresholds `mtu4`, `mtu6`, `lowest_ipv6_mtu` and the TUN MTU match the engine within ±2 B | `tests/diff_engine.rs::sizes_at_every_mtu_threshold_match_the_engine` |
| 6146 §3.5.1, 4787 REQ-6 | UDP session lookup and lifetime refresh in both directions | Implemented (see "Session refresh" below). With `cluster.ha.session_hints = "tcp_udp"` (opt-in, `feat/udp-hints`, v0.5.0) a new UDP session is installed in the fast path only after its hint is sent (about 2 s of bidirectional traffic, longer while the hint bucket defers it) and a restored session only after the IPv4 side confirms it, so such flows stay on the slow path until then; the sweeper re-hints a mirrored flow once per `udp_secs` from the fast-path seen read-back. Other modes are unchanged | `plat-xdp` `glue::tests::expiry_is_one_timeout_after_the_last_fast_path_packet`; `plat-nat64/tests/mirror.rs::expiry_retires_and_seen_read_back_extends`, `tcp_udp_defers_mirror_install_until_the_hint`, `sweeper_rehints_mirrored_udp_flow`; `deploy/tests/xdp/e2e.sh run` fast_path_keepalive (VM) |
| 6146 §3.5.1.2 | Filtering | Stricter than every configured mode: the fast path forwards only an exact 5-tuple of an existing session (APDF-strict); a new remote always goes to the slow path's filter | `tests/diff_engine.rs::dead_slot_or_echo_mismatch_never_redirects`; `plat-nat64/tests/mirror_qa.rs::adf_inbound_created_session_is_mirrored_and_unsolicited_is_not` |
| 6146 §3.5.4 | Session expiry | Implemented: only the slow path's sweeper expires sessions; it retires the fast-path entry (slot `DEAD` under `bib4`, entries deleted by the publisher) | `plat-nat64/tests/mirror.rs::expiry_retires_and_seen_read_back_extends`, `read_back_on_the_packet_path_and_drop_expired_retires`; `deploy/tests/xdp/e2e.sh run` idle_expiry (VM) |
| 6146 §4 | UDP timer ≥ 2 min | Unchanged (config); fast-path activity is recorded at 1 s granularity and read back rounded up, so a session never expires early | `tests/diff_engine.rs::seen_is_refreshed_at_most_once_a_second`; `glue::tests::seen_is_clamped_to_now_and_never_zero_for_a_use` |
| 6146 §3.8, 4787 REQ-9 | Hairpinning | Slow path only: hairpin sessions are never installed | `tests/diff_engine.rs::hairpin_is_never_installed` |
| 4787 REQ-1, REQ-2, REQ-8 | Endpoint-independent mapping, paired pooling, mapping refresh | Unchanged: mappings are created only by the slow path; the fast path uses the stored mapping | `plat-nat64/tests/mirror.rs::udp_session_is_mirrored_after_its_audit_record` |
| 6052 §2.2, §3.1 | Address mapping and the §3.1 checks | Implemented by construction: the `OUT6` key holds the canonical `prefix.embed(dst4)` computed by `plat-xlat`, so a non-canonical suffix misses; §3.1 and the non-global checks ran when the session was created. The RFC 6052 prefix and its length are bound into the `CONFIG` digest | `tests/diff_engine.rs::non_canonical_destination_never_redirects`; `tests/qa_gaps.rs::every_prefix_length_canonical_only`; `plat-xdp/src/load.rs::digest_binds_object_and_parameters` |
| 1812 §5.3.1, 8200 §3 | TTL / Hop Limit expiry | TTL or Hop Limit ≤ 2 passes, so the kernel (value 1) or `platd` (value 2) sends Time Exceeded as today | `tests/diff_engine.rs::hop_limit_two_or_less_never_redirects` |
| 8200 §4 | Extension headers | Never in the fast path (passed) | `tests/malformed.rs::fragments_extension_headers_and_other_protocols` |
| 6864, 7739 §5.3 | IPv4 Identification uniqueness | **Deviation (POAM-038)**: the fast path and the slow path draw IDs from independent tables (same RFC 7739 §5.3 scheme); DF = 0 only | `plat-xdp-core/src/ident.rs`; `tests/abi.rs::ident_matches_the_engine_scheme` |
| 6888 §4, REQ-12, REQ-14, 7422 | Logging of mappings | Unchanged: port-block and BIB records come from the slow path, and a session is mirrored only after its attributing record was queued (rule 4; `drop_and_alert` exception). No per-packet or per-session records from the fast path, so no destination is logged (REQ-12) and the log volume is unchanged (REQ-14) | `plat-nat64/tests/mirror.rs::udp_session_is_mirrored_after_its_audit_record`, `drop_and_alert_installs_even_when_the_record_is_lost` |

Paths in the table are in `crates/plat-xdp-core/` unless they name another
crate or start with `deploy/`.

- **UDP checksum (RFC 768, RFC 8200 §8.1, RFC 7915 §4.5 / §5.1, RFC
  1624).** The fast path updates the UDP checksum incrementally (RFC 1624),
  which is correct only for a complete checksum. Before it takes a frame it
  verifies the full checksum (pseudo-header, header, payload; datagrams up
  to 1536 B, `bpf_xdp_load_bytes` + `bpf_csum_diff`) and passes anything
  that does not verify to the slow path (`udp_csum_unverified`). That
  covers `CHECKSUM_PARTIAL` frames, whose field holds only the
  pseudo-header sum: local or container senders with TX checksum offload
  on a veth or tap, and generic (SKB) mode; on the TUN the kernel completes
  their checksum and `platd` translates them correctly. Larger datagrams
  (jumbo frames) and IPv4 UDP with checksum 0 also take the slow path.
  Evidence: `plat-xdp-core/tests/qa_gaps.rs`, `tests/csum_partial.rs`,
  level-2 vectors `v6_udp_csum_partial` / `v4_udp_csum_bad`,
  `deploy/tests/xdp/e2e.sh run` with `E2E_TX_OFFLOAD=on` (every delivered
  checksum verified in the receiver captures).
- **Session refresh (RFC 6146 §3.5.1, RFC 4787 REQ-6).** Fast-path packets
  refresh the session through `SLOT.seen_ns`, read back by the engine when
  its own timer runs out; rounded up plus one coarse-clock tick, so a
  session never expires before one timeout after its last packet
  (RFC-002; `plat-xdp` `glue::tests::expiry_is_one_timeout_after_the_last_fast_path_packet`).
- **Reordering at the publish switch (RFC-003).** A flow's first packets go
  through the TUN; once its entries are published (about 1 ms later) later
  packets take the fast path, so a packet still queued on the TUN can
  leave after a newer fast-path packet. Allowed for UDP; to be bounded
  before TCP or ICMP use the fast path (Phases 2-3).
- **In flight after retire (RFC-005).** A program run that read a `LIVE`
  record just before the `DEAD` store may still forward its one packet, a
  few microseconds after the session expired (at most one packet per CPU,
  within one RCU grace period).

## NAT behaviour (RFC 4787, RFC 5382, RFC 7857, RFC 6056, RFC 6888, RFC 7422)

| RFC | Requirement | Status | Location / test |
|-----|-------------|--------|-----------------|
| 4787 REQ-1 | Endpoint-independent mapping | Implemented. In a cluster it holds for a subscriber with one home; see deviation 18 | `tests/engine.rs::udp_mapping_reply_and_block_log` |
| 4787 REQ-2 | Paired pooling (`nat64.paired_pooling`, default `true`) | Implemented. With HA and an in-sync backup, blocks come only from the backup-acked reservation; a strictly paired subscriber that is starved records its address, and the next top-up serves that address first (RFC-004). `steering.mode = "forward"` keeps the address across failback, growth and takeover and requires `paired_pooling = true`. In a cluster a subscriber can still get a second home, and so a second address: deviation 18. | `tests/engine.rs::per_subscriber_port_limit_and_paired_pooling`; `plat-nat64/src/pool.rs::blocks_and_paired_pooling`, `topup_serves_strictly_paired_waiters_first`; `plat-nat64/tests/steer.rs::no_second_home_while_slices_move`; `config_edges.rs::forward_mode_needs_paired_pooling` |
| 4787 REQ-3 | No port overloading | Implemented: each subscriber's ports come from its own blocks. | `tests/engine.rs::concurrent_workers_never_share_a_port` |
| 4787 REQ-3a (RECOMMENDED) | Port range preservation | **Not implemented (deviation, RFC-015)**. `nat64.port_min` must be ≥ 1024, so internal source ports 0–1023 map to 1024 or above. | `config.rs` `validate` |
| 4787 REQ-4 (RECOMMENDED) | Port parity preservation | **Not implemented (deviation, RFC-015)**. Ports are chosen at random inside the subscriber's block (RFC 6056). | `state.rs` `Block::alloc` |
| 5382 REQ-4, 6146 §4 TCP_INCOMING_SYN | No ICMP Port Unreachable for an unsolicited SYN for at least 6 s | Implemented. A held SYN gets no response while held; `held_syn_secs` is validated 6..=60 so the lifetime is never below 6 s; with `held_syn_unreachable` the 3/3 is sent only for slots whose lifetime has elapsed (a slot cleared earlier by BIB reap or slice release is silent). Default: no ICMP at all (deviation 13). | `config.rs::held_syn_keys_defaults_and_ranges`; `simopen.rs::expiry_is_silent_by_default`, `expiry_port_unreachable_quotes_the_stored_syn`, `reaping_a_bib_never_answers_a_young_held_syn`, `qa_zero_cap_with_icmp_on_is_inert`; `qa_check_config.rs::held_syn_check_config_end_to_end` |
| 5382 REQ-5 | Idle timeout: established ≥ 2 h 4 min, transitory ≥ 4 min | Implemented. `tcp_established_secs` (default 7440) and `tcp_transitory_secs` (default 240) are validated against these minimums. A connection that reopens the 5-tuple of a closed one gets its own TCP_EST (deviation 16; up to v0.5.1 it ended with the 240 s timer of the closed connection although it was in use). Residuals: a connection reopened on a half-closed session (deviation 16); a session restored after a takeover runs on `tcp_adopt_secs` until the IPv4 side speaks (deviation 15). | `plat-nat64/src/tcp.rs` `step`; `config_edges.rs::limits_and_timers_edges`; `engine_edges.rs::reopened_five_tuple_outlives_the_closed_connection` |
| 7857 §2 (SHOULD) | TCP state machine of Figure 1 | Implemented through the RFC 6146 §3.5.2 state machine, with the same deviations. Figure 1 also gives expiry as the only exit once both FINs were seen; here a SYN starts a new connection (deviation 16). | `plat-nat64/src/tcp.rs::syn_after_both_fins_starts_a_new_connection`, `handshake_and_close` |
| 4787 REQ-9 | Hairpinning | See RFC 6146 §3.8 above (deviation 11: cross-node hairpin off by default). | — |
| 6146 §3.5.1, 7857 | ICMP query identifiers | Mapped like ports. | `tests/engine.rs::icmp_echo_roundtrip` |
| 6056 | Port randomisation | Implemented within the subscriber's block: a uniformly chosen free port, from an OS-seeded keyed RNG. Randomness is not statistically tested. In-block randomness is log2(`port_block_size`) bits (9 at 512, 8 at 256, 7 at 128); smaller blocks weaken port guessing resistance (RFC 6888 REQ-15), a known trade-off documented in `docs/performance.md` "Port-block sizing" (add pool addresses first). `check-config` shows the bits for each suggested layout. | `state.rs` `Block::alloc`; `engine_edges.rs::top_of_port_range_maps_and_returns` |
| 6888 REQ-3, REQ-4 | Per-subscriber limits | Implemented. Per-subscriber session and block limits (per node: a subscriber with two homes in a cluster, deviation 18, has them once on each node; steered packets count at the owner only); `nat64.max_subscribers` (default 1 000 000) with `subscriber_table_limit` records. A new subscriber is refused before any entry is created when the pool has no free block (`pool_exhausted` record). Aggregate-prefix limit (POAM-013 closed): at most `nat64.max_subscribers_per_aggregate` (default 256) subscribers per `nat64.aggregate_prefix_len` (default 56) prefix; a new subscriber over it is refused before any entry or block exists (`aggregate_subscriber_limit` drop and record); counts follow sweeper expiry, adoption and handover. Spoofed sources spread over many aggregates are bounded only by `nat64.max_subscribers` (SEC-I1; access-edge SAVI, POAM-014). `platd check-config` prints the block capacity of this node's share of the pool (blocks, subscribers served at 1 block and at `max_blocks_per_subscriber`) and warns when it is below `max_subscribers`; a warning, not a validation error. After that warning it prints smaller-layout hints (256 and 128 ports per block, same maximum ports per subscriber, subscribers at 1 block and in-block randomness bits); with HA enabled it warns when `port_block_size × reserve_ahead_blocks < 4096`. Advisory output only; exit codes unchanged. | `plat-common/src/config.rs::pool_capacity`, `pool_capacity_alternative_layouts`; `services/platd/src/main.rs::capacity_summary_suggests_smaller_blocks`, `reserve_ahead_advisory_scales_with_block_size`; `platd/tests/qa_check_config.rs::pool_capacity_is_reported_and_undersized_pool_warns`, `smaller_block_hint_boundaries_end_to_end`, `ha_reserve_ahead_advisory_end_to_end`; `hardening.rs::aggregate_subscriber_limit`; `cluster.rs::aggregate_counts_survive_adoption_and_handover`; `config.rs::aggregate_limit_is_validated`; `tests/engine.rs::per_subscriber_port_limit_and_paired_pooling`; `hardening.rs::subscriber_table_is_bounded`, `failed_allocation_leaves_no_subscriber_entry`; `engine_edges.rs::pool_exhaustion_is_reported_and_recovers` |
| 6888 §4, REQ-14, 7422 | Port-block allocation and logging | Implemented with caveats. §4 lists the attribution fields (informational, not a requirement); REQ-14 (minimise log volume) is met by logging one record per port block rather than per mapping (`audit.mode = "block"`, the default). The allocation record is queued before the block is used. A lingering empty block (60 s) returns to the pool only after its release record is queued; until then it stays with its subscriber. Released blocks cool down before reuse (REQ-8 row). With HA, a taken-over block is logged as `nat_port_block_adopt` (original allocation time, epoch, previous owner) before the new owner uses it, a planned handover logs a release with `plat.release_reason` `handover`, and the cool-down carries across a takeover. Caveat: live blocks get no release record at shutdown or crash (POAM-009, narrowed for handover). | `state.rs` `alloc_port`, `sweep`, `adopt_slice`; `pool.rs` `Pool::release`, `Pool::promote`; `tests/engine.rs::udp_mapping_reply_and_block_log`; `hardening.rs::block_is_not_reused_before_its_release_record_is_queued`; `pool.rs::cooldown_holds_released_block`; `plat-nat64/tests/cluster.rs::block_cooldown_in_sliced_mode_and_release_is_replicated`, `recent_releases_finish_their_cooldown_after_takeover`, `adoption_is_logged_before_use_and_refused_without_queue_room`, `handover_release_logs_and_clears_the_slice`; `SIEM_LOGGING.md` |
| 6888 REQ-8 | Deallocated external port not reallocated for at least 120 s; time and maximum count configurable | Partial. A released block cools down for `nat64.block_cooldown_secs` (default 120 s, 120..=3600, so never below the 120 s floor) before it can be allocated again, in legacy and sliced mode and across a takeover (RFC-013; POAM-010 closed on `feat/cluster-ha`). None of the MAY exceptions (immediate TCP reuse, static assignment, address-dependent filtering) is used. Gap: the maximum number of ports held in cool-down is not separately configurable; it is bounded only by this node's share of the pool. Cited as REQ-12 before `fix/rfc6888-req12-citations`. | `pool.rs` `Pool::release`, `Pool::promote`; `plat-common/src/config.rs` `block_cooldown_secs`; `pool.rs::cooldown_holds_released_block`, `sliced_reset_holds_and_cools`; `plat-nat64/tests/cluster.rs::block_cooldown_in_sliced_mode_and_release_is_replicated`, `recent_releases_finish_their_cooldown_after_takeover`; `plat-common/tests/config_edges.rs::block_cooldown_edges` |
| 6888 REQ-12 | SHOULD NOT log destination addresses or ports | Implemented (by construction). No translation record carries a destination: port-block records and, with `audit.mode = "session"`, `nat_binding_create` / `nat_binding_delete` hold only the subscriber IPv6 source, its port, the pool address and port (the BIB is endpoint-independent; the session table, which holds destinations, is never logged). There is no option to log destinations. The only `destination.*` fields in the schema are on `audit_remote_loss` and name the operator's own syslog collector, not translated traffic. | `plat-audit/src/event.rs` `Event::BibCreate`, `Event::BibDelete`, port-block events; `tests/engine.rs::session_mode_logs_bindings`; `SIEM_LOGGING.md` (`nat_binding_create`: "Destinations are deliberately not logged") |
| 6877 | PLAT role | Implemented (stateful NAT64; no CLAT-specific behaviour). Scale-out with HA does not change PLAT behaviour; steering of each subscriber's IPv6 traffic to its home node remains a deployment duty (with HA a mis-steer is detected and dropped by default, which can cut the subscriber off; `steering.mode = "forward"`, opt-in, sends the packets to the owner: POAM-017(b), deviation 17). | `engine.rs` `steer_out`; `plat-nat64/tests/steer.rs::every_traffic_kind_reaches_the_owner` |
| 4271, 5880 (external) | Route announcement on takeover (BGP, BFD) | Not implemented in platd by design: out-of-process `announce`/`withdraw` hooks (argv `<slice-cidr> <epoch> <reason>`) and `state_dir/announce.d/`; the shipped FRR example hooks are tested with a stub `vtysh` only. Exercised against an FRR BGP/BFD edge on three VMs (LINUX_VERIFICATION L19–L23). | `services/platd/src/cluster/hooks.rs::hook_directories_are_checked`, `timeout_kills_the_process_group_and_recheck_refuses`, `normal_exit_kills_the_process_group`; `deploy/hooks/frr-{announce,withdraw}.sh`; `deploy/tests/deploy-scripts-test.sh` §5 |
| 1624 | Incremental checksum update | Implemented | `plat-packet/src/checksum.rs::incremental_matches_full`; `translate.rs::roundtrip_preserves_payload_and_checksums` |
| 5424, 6587, 5426 | Syslog format; TCP octet counting; UDP one message per datagram | Implemented | `plat-audit/src/format.rs::cef_and_syslog`; `plat-audit/tests/outputs.rs::tcp_syslog_uses_octet_counting_framing` |
| 5425 | Syslog over TLS | See "TLS and certificate revocation" below. | — |

## TLS and certificate revocation (RFC 8446, RFC 5425, RFC 5280, RFC 6960, RFC 9110/9112)

Code in `crates/plat-tls` (policy, verification, revocation),
`crates/plat-audit` (TLS syslog) and `services/platd/src/mgmt.rs` (mTLS
management). Tests ran on the macOS development host (`make test` after the
`feat/fips-tls` fix round 2: 38 suites, 0 failed, 0 ignored).

### TLS profile (RFC 8446, RFC 9325)

| RFC | Requirement | Status | Location / test |
|-----|-------------|--------|-----------------|
| 8446 | TLS 1.3 | Implemented, TLS 1.3 **only** everywhere (the rustls `tls12` feature is not built). Cipher suites: the provider's TLS 1.3 suites that report FIPS (2). Key exchange: X25519MLKEM768 (hybrid, offered first by default), secp256r1, secp384r1; `tls.pq_hybrid = false` removes the hybrid. Every built config is asserted FIPS. No 0-RTT. Server: no tickets, no session cache; client: resumption disabled, so every connection re-validates the peer chain and its revocation status. NDcPP note: an evaluated configuration must set `pq_hybrid = false` (NIST_800-53_MAPPING.md). | `plat-tls/src/policy.rs`; `policy.rs::suites_and_groups`; `plat-tls/tests/handshake.rs::mutual_tls13_with_hybrid_kx`, `classic_groups_when_pq_off`; `plat-tls/tests/qa_load.rs::tls12_only_server_is_refused` |
| 9325 §4.1–4.3 | No version below 1.2; AEAD only; no static RSA/DH | Implemented (TLS 1.3 only). | as above |
| 6125 / 9525 | Server identity check | Implemented through webpki: the collector certificate must carry `server_name` in its SAN and chain to the configured `ca_file` only (no system roots). | `handshake.rs::server_verification_failures` |
| 8446 §4.4.2.4, mTLS | Client authentication on the management listener | Implemented: client certificate required (no anonymous mode); chain to `client_ca_file`; full-chain revocation; exact, typed allow-list (`cn:`, `dns:`, `uri:`, `sha256:`). Resource bounds before and during the handshake: `max_connections`, `max_connections_per_ip` (default 2; IPv4 per address, IPv6 per /64, IPv4-mapped counted as IPv4), ClientHello within 2 s, hard `handshake_timeout_ms` deadline. | `services/platd/src/mgmt.rs`; `mgmt/tests.rs::allow_listed_client_gets_metrics_and_healthz`, `rejected_clients_are_refused_and_audited_once`, `per_ip_cap_and_client_hello_deadline`; `handshake.rs::client_certificate_required_and_chained` |
| 6066 §8, 8446 §4.4.2.1 | OCSP stapling (syslog client) | Implemented for the collector leaf: a stapled response is validated by the same pipeline as a fetched one; intermediates are always checked from the cache, a fetch or a CRL. Stapled responses are ignored when `require_nonce = true` (they cannot carry our nonce). | `plat-tls/tests/ocsp.rs::stapled_response`; `revocation_fallback.rs::syslog_handshake_uses_staple_for_leaf` |

### Syslog over TLS (RFC 5425)

| RFC | Requirement | Status | Location / test |
|-----|-------------|--------|-----------------|
| 5425 §4.2 | TLS MUST be used; implementations MUST support TLS 1.2 and `TLS_RSA_WITH_AES_128_CBC_SHA` | **Deviation (RFC-007, user decision Q5): TLS 1.3 only.** The mandatory suite is static-RSA CBC, which RFC 9325 §4.1/§4.2 rule out, and the FIPS build without `tls12` does not offer it. Collectors must support TLS 1.3; a TLS 1.2-only collector is refused. | `qa_load.rs::tls12_only_server_is_refused` |
| 5425 §4.3, 6587 | Octet-counting framing | Implemented (shared with TCP). | `plat-audit/tests/tls_syslog.rs::records_arrive_octet_counted_over_tls` |
| 5425 §4.4 | Close with `close_notify` | Implemented (bounded by 2 s). | `tls_syslog.rs::records_arrive_octet_counted_over_tls` (collector sees a clean close) |
| 5425 §5.1, §5.2 | Certificate-based authentication of the collector; subject name matching | Implemented: CA-pinned path validation, name = `server_name`, full-chain revocation; optional client certificate for mutual authentication. Fingerprint-only authentication (§5.2 alternative) is not offered. | `tls_syslog.rs::wrong_ca_or_name_rejects_collector_and_accounts_loss`, `revoked_collector_chain_is_refused`, `mutual_tls_to_collector` |
| 5425 §4.2.1 (loss) | — | Reconnect with 5 s back-off; every undelivered record counted and recorded as `audit_remote_loss` with `plat.reason`. | `tls_syslog.rs::reconnects_after_outage_and_accounts_every_missing_record` |

### Certificate path and CRL processing (RFC 5280)

| RFC | Requirement | Status | Location / test |
|-----|-------------|--------|-----------------|
| 5280 §6.1 | Path validation | Implemented by webpki (rustls). For revocation, plat-tls rebuilds the path (subject/issuer DER equality plus FIPS signature check, depth ≤ 8, ≤ 16 intermediates, ≤ 64 signature checks) and checks every non-root certificate; the trust anchor is not checked. Residual (SEC-007, info): the rebuilt path checks names and signatures only, not basicConstraints/validity, so with cross-certificates it could differ from the path webpki accepted. | `plat-tls/src/revocation/chain.rs`; `plat-tls/tests/chain.rs::rebuild_zero_one_two_intermediates`, `candidate_with_wrong_key_is_skipped`, `missing_issuer_and_depth_cap` |
| 5280 §6.3.3 | CRL validity: issuer, signature, cRLSign | Implemented: CRL issuer DER must equal the certificate issuer's subject (`wrong_issuer`, fatal); issuer keyUsage must include cRLSign when present (`no_crl_sign`); signature verified in the FIPS module (`bad_signature`, fatal; SHA-1 rejected). | `crl/parse.rs` `verify`; `tests/crl.rs::forged_crls_are_fatal`, `issuer_without_crl_sign` |
| 4055 §2.1, §3.1, 5280 §4.1.1.2 | RSASSA-PSS signatures (CRL, OCSP, path rebuild) | Implemented: parameters decoded structurally (RFC 4055 §3.1); hash SHA-256/384/512 with parameters absent or NULL (§2.1); MGF1 with the same hash; saltLength = hash length; an explicit trailerField (even 1) is rejected (X.690 §11.5 DER); SHA-1 defaults (absent hash/MGF) rejected. Keys must be rsaEncryption; id-RSASSA-PSS SPKIs are refused. | `revocation/sig.rs` `pss_algorithm`; unit tests `pss_*` |
| 5280 §5.1.2.4–5, §6.3.3(a) | thisUpdate / nextUpdate | Implemented: nextUpdate required (`no_next_update`); past nextUpdate beyond `clock_skew_secs` → `stale`; thisUpdate in the future beyond the skew → `not_yet_valid` (RFC-003). Stale data is never used, even under `soft_fail`. | `tests/crl.rs::stale_rejected_even_in_soft_fail`, `missing_next_update_is_unusable`, `unsupported_features_are_unusable` |
| 5280 §5.2.4, §6.3.3(b)(1) | Full and delta CRLs | Full CRLs only. A delta CRL (deltaCRLIndicator) is unusable (`delta`) (POAM-025). | `tests/crl.rs::unsupported_features_are_unusable` |
| 5280 §5.2.5, §6.3.3(b)(2) | IssuingDistributionPoint scope | Implemented: indirect CRLs (IDP indirectCRL or an entry certificateIssuer) rejected (`indirect`, POAM-025); onlySomeReasons rejected (partial CRL); onlyContainsAttributeCerts, or onlyUser together with onlyCA, → `scope_mismatch`; onlyContainsUserCerts / onlyContainsCACerts applied per certificate. **Named IDP (RFC-001):** if the IDP names a distribution point, the CRL is used only when (a) fetched from a CDP URI that is one of the IDP names, or an IDP directoryName equals a directoryName in the certificate's CDP (RFC-101, fixed), (b) from a configured `crl.urls`/`crl.files` source and an IDP name equals a fullName of the certificate's CDP (DPs carrying cRLIssuer excluded), or (c) the certificate has no CDP and an IDP directoryName equals the certificate's issuer; otherwise `scope_mismatch`, so a partitioned CRL never answers for another partition. A nameRelativeToCRLIssuer IDP, or an IDP with more than 64 names, fails closed. | `crl/parse.rs` `CrlEntry::covers`, `idp_scope`; `tests/crl.rs::partitioned_crl_never_answers_for_another_partition`, `directory_name_idp_scope`, `unsupported_features_are_unusable` |
| 5280 §5.2.3 | cRLNumber monotonic | Implemented: the highest cRLNumber per (issuer key, IDP scope) is kept from every source; a lower number, or a CRL without a number after a numbered one, is refused (`rollback`) and audited (`revocation_source_refresh` `rollback_rejected`). With `cache_dir` set the marks are persisted in `cache_dir/crl-numbers` (0600, atomic write) and reloaded at start. Writers are serialised and the snapshot is taken under the same lock, so the file only moves forward; temp files are unique per write; a failed write re-arms the mark and is retried at the next store. A rejected file (oversize, unreadable, not UTF-8, bad lines) or a failed write is reported (`revocation_source_refresh` `state_rejected` / `state_persist_failed`, `plat_crl_state_errors_total`, operational warning). Residual: marks lost before a successful write still depend on `cache_dir` being writable. The CRL disk cache fsyncs the directory after each atomic rename (best effort; a failure is counted in `plat_crl_state_dir_sync_failures_total` and warned, not audited); a rejected `crl-numbers` that is a regular file is moved to `crl-numbers.rejected.<ts>` with an exclusive destination name (RENAME_NOREPLACE, or link+unlink) and then set to 0600 with fchmod on an O_NOFOLLOW descriptor; non-regular entries (directory, symlink) are left in place and counted, warned and audited; a failed move-aside is counted in `plat_crl_state_errors_total`; retention keeps the just-moved file plus the 2 newest other rejected files, and pruning touches regular files only (a best-effort forensic copy, the authoritative record is the hash-chained `state_rejected` audit event); at start, only this daemon's own regular temp files older than start − 60 s are removed. Residual: power loss after a rename whose directory fsync failed can lose the latest marks. | `crl/cache.rs` `check_hwm`; `crl/disk.rs` `load_hwm`, `store_hwm`; `cache.rs::high_water_mark_across_sources`; `tests/crl.rs::crl_number_high_water_mark_persists`, `crl_number_state_problems_are_surfaced`; `revocation_fallback.rs::refresher_drops_stale_and_refuses_rollback`; `crl/disk.rs::store_syncs_dir`, `rejected_hwm_is_moved_aside_and_bounded`, `stale_tmp_removed`, `future_dated_rejected_never_prunes_new`, `non_regular_hwm_is_left_in_place` |
| 5280 §4.2, §5.2 | Extension handling | Implemented: unknown critical CRL or entry extensions → `critical_ext`; a duplicate extension in crlExtensions or crlEntryExtensions → `malformed` (RFC-005); extensions in a v1 CRL → `malformed`; removeFromCRL → `malformed`. v1 CRLs without a version field do not decode and are `malformed` (CAs conforming to RFC 5280 issue v2). | `tests/crl.rs::unsupported_features_are_unusable` |
| 5280 §4.2.1.13 | CRL distribution points | `http://` fullName URIs only, at most 4 per certificate; LDAP and other schemes and nameRelativeToCRLIssuer are ignored (POAM-025). Configured sources are tried before CDPs. | `crl/mod.rs`; `tests/crl.rs::cdp_unavailable`, `configured_files_der_and_pem` |

### OCSP (RFC 6960, RFC 5019, RFC 8954)

| RFC | Requirement | Status | Location / test |
|-----|-------------|--------|-----------------|
| 6960 §4.1 | Request syntax | Implemented: one CertID per request, SHA-256 by default; `cert_id_hash = "sha1"` for RFC 5019 responders. | `ocsp/request.rs`; `tests/ocsp.rs::get_method_and_sha1_cert_id` |
| 6960 App. A | HTTP GET/POST, media types | Implemented: POST by default (`application/ocsp-request`), GET optional (base64, percent-encoded); response must be `application/ocsp-response`; body ≤ 16 KiB. | `tests/ocsp.rs::get_method_and_sha1_cert_id`, `transport_failures_are_unavailable` |
| 6960 §3.2 | Client checks: CertID match, signature, authorized signer, thisUpdate recent, nextUpdate > now | Implemented: strict DER; CertID (hash OID, both hashes, serial) must match (`cert_id_mismatch`, fatal); signature verified in the FIPS module (fatal on failure; SHA-1 rejected); future thisUpdate or past nextUpdate → `stale`; without nextUpdate stale after `max_age_secs`. Unknown critical extensions → `malformed`. | `ocsp/response.rs`; `tests/ocsp.rs::bad_signature_is_fatal`, `cert_id_mismatch_is_fatal`, `stale_or_future_never_soft_accepted` |
| 6960 §4.2.2.2 | Authorized responders | Implemented: the issuer itself, or a delegate issued directly by the issuer with id-kp-OCSPSigning, valid now ± skew, matching responderID (`unauthorized_responder`, fatal). The delegate's own revocation status is not checked (id-pkix-ocsp-nocheck assumed; POAM-025). | `tests/ocsp.rs::delegated_responders` |
| 6960 §2.3 | Non-successful responseStatus | Treated as `malformed` (non-fatal; unsigned, so not an attack indicator). | `tests/ocsp.rs::transport_failures_are_unavailable` |
| 8954 | Nonce | Implemented: 32-byte nonce from the FIPS DRBG, on by default; an echoed nonce must match (fatal); a missing nonce is accepted unless `require_nonce = true`. | `tests/ocsp.rs::nonce_rules` |
| 5019 | Lightweight profile interop | SHA-1 CertID option; responses still need a non-SHA-1 signature, so SHA-1-signing responders fail closed. | `tests/ocsp.rs::get_method_and_sha1_cert_id` |
| — | Caching | Positive entries until `min(nextUpdate, thisUpdate + max_age)`; failures and `unknown` negatively cached for 10 s; fatal results not cached; single-flight per (issuer key, serial); bounded by `cache_entries`. | `tests/ocsp.rs::good_then_cached`, `negative_cache`, `cache_bound_evicts`, `single_flight` |

Decision order (both roles, every non-root certificate): OCSP (stapled,
cache, fetch), then CRL; `revoked` is final; attack-class failures (bad
signature, unauthorized responder, nonce or CertID mismatch, wrong CRL
issuer) reject in every mode with no fallback; `hard_fail` (default) rejects
when nothing is conclusive; `soft_fail` accepts only when no data at all
could be obtained (an accepted-risk setting: an on-path attacker who blocks
the plaintext responders makes the check pass, SEC-009); one shared
`budget_ms` per chain. Tests: `plat-tls/tests/chain.rs`,
`revocation_fallback.rs` (14 tests).

### HTTP fetcher for OCSP and CRL (RFC 9110, RFC 9112)

| RFC | Requirement | Status | Location / test |
|-----|-------------|--------|-----------------|
| 9112 §2.3 | Status line | HTTP/1.0 requests (`Connection: close`); responses `HTTP/1.0` or `HTTP/1.1` only; any status other than 200 is an error, so redirects are not followed. | `revocation/http.rs`; `tests/http.rs::faults` |
| 9110 §5.1, §5.6.2; 9112 §5.1 | Field names are tokens; no whitespace between name and colon | Implemented: a field name must be 1*tchar; empty names, whitespace before the colon and non-tchar names → `malformed` (RFC-002). | `http.rs` `is_token`; `tests/qa_parsers.rs::header_name_whitespace_rejected` |
| 9112 §5.2 | obs-fold: a user agent receiving it in a response MUST replace each obs-fold with SP | **Deviation (RFC-105): a header line that starts with whitespace (obs-fold) is rejected as `malformed`.** Deliberate anti-smuggling choice; for a revocation fetcher it fails closed (the source is unavailable, `hard_fail` rejects). | `http.rs` `rejects_hostile_shapes`; `tests/qa_parsers.rs::header_name_whitespace_rejected` |
| 9112 §6.1, §6.3 | Transfer-Encoding / Content-Length | `Transfer-Encoding` of any kind rejected; duplicate, signed, hex, empty or otherwise non-decimal `Content-Length` rejected; a short body is an error; without `Content-Length` the body is read to close within the cap. | `tests/qa_parsers.rs::chunked_and_te_variants_refused`, `content_length_shapes`, `no_length_exactly_max_then_close_ok` |
| — | Bounds | Header block ≤ 8 KiB; body ≤ 16 KiB (OCSP) or `crl.max_bytes` (default 10 MiB), checked against `Content-Length` before reading and while reading; connect/read/write under the caller's deadline. DNS resolution is also bounded: IP literals skip it, other names go to the built-in hickory resolver on the `plat-dns` thread under the same deadline (cancelled there; queue 64, 32 lookups, POAM-025 (a) closed). DNS transport per RFC 1035 §4.2.1 / RFC 7766 (UDP, TCP on truncation), RFC 5452 (random ID and source port), RFC 2308 negative caching capped at 60 s; no DNSSEC; nsswitch bypassed (POAM-045). | `revocation/dns.rs` tests; `tests/dns_fake_server.rs`; `tests/qa_parsers.rs::slowloris_header_trickle_bounded_by_deadline`, `slowloris_body_trickle_bounded_by_deadline`; `tests/crl.rs::size_caps` |
| — | Content type | OCSP: `application/ocsp-response`; CRL: `application/pkix-crl` or `application/octet-stream` (parameters ignored, case-insensitive); PEM only from files. | `tests/ocsp.rs::transport_failures_are_unavailable`; `http.rs` tests |

### Known deviations and limits (TLS and PKI)

- **RFC-007**: TLS 1.3 only, against RFC 5425 §4.2 (TLS 1.2 and
  `TLS_RSA_WITH_AES_128_CBC_SHA` mandatory). NDcPP also expects TLS 1.2.
- **RFC-105**: obs-fold header lines rejected instead of replaced by SP
  (RFC 9112 §5.2). Fails closed.
- **RFC-102**: directoryNames (IDP, CDP, issuer) are compared as DER bytes,
  not with the RFC 5280 §7.1 name-comparison rules; names that differ only
  in case or string type do not match. Fails closed.
- **RFC-103**: an IDP with more than 64 names (`MAX_IDP_NAMES`) makes the
  CRL unusable (`scope_mismatch`); only the first 16 names of a
  certificate's CDP (`MAX_CDP_NAMES`) are compared. Both fail closed.
- Delta and indirect CRLs, LDAP distribution points and the delegated OCSP
  responder's own status are not supported (POAM-025).
- v1 CRLs and OCSP non-successful responses are `malformed`; SHA-1
  signatures on OCSP responses and CRLs are `bad_signature` (fatal).
- `soft_fail` with plaintext HTTP responders is an accepted-risk setting
  (SEC-009); `hard_fail` is the default.

## Drop reasons relevant to conformance

`plat_drops_total{reason=...}` and `dataplane_counter` records name the
reason for each conformance-related drop:

- `source_route`: unexpired IPv4 LSRR/SSRR.
- `fragment`: reassembly disabled (`reassembly_slots = 0`) for a class
  that needs it, fragmented zero-checksum IPv4 UDP under
  `udp_zero_checksum = "drop"`, and other fragment shapes the translator
  cannot handle (for example an ICMPv6 error reaching the unfragmented error
  path with a Fragment Header).
- `fragment_timeout`, `fragment_overlap`, `fragment_tiny`,
  `fragment_too_many`, `fragment_table_full`, `fragment_buffer_full`,
  `reassembly_full`, `reassembly_too_big`, `fragment_unmatched`,
  `icmp_quote_unmatched`: see "Fragments" above.
- `src_not_allowed`: non-client IPv6 sources, ICMPv6 errors from inside the
  NAT64 prefix, never-translatable IPv4 sources, and non-global IPv4 data
  sources under the default policy.
- `dst_forbidden`: never-translatable destinations, and non-global
  destinations under the WKP or under an NSP without the opt-in.
- `dst_not_translatable`: destinations outside the prefix or with a non-zero
  u-octet.
- `subscriber_table_full`: `nat64.max_subscribers` reached.
- `aggregate_subscriber_limit`: the new subscriber's `nat64.aggregate_prefix_len` prefix already holds `nat64.max_subscribers_per_aggregate` subscribers.
- `wrong_node`: traffic for a pool address this node does not own (another
  node's slice).
- `cluster_fenced` (HA): the slice is fenced or still adopting on this node;
  with `steering.mode = "forward"` also while the subscriber's home slice is
  changing hands. Silent.
- `missteered` (HA): with `steering.mode = "drop"`, a new subscriber whose
  home is another member; with `"forward"`, a packet for another member that
  could not be sent on.
- `steer_loop` (HA): a packet another member steered here whose subscriber is
  homed elsewhere again; it is never sent on twice. Silent.
- `too_big`, `hop_limit`: see RFC 7915 §4.4/§5.4; they also cover packets that
  would have been steered. A counted drop may also
  have been answered with an ICMP error.

The `/metrics` counters `icmp_errors_generated`, `icmp_errors_rate_limited`,
`icmp_errors_translated`, `icmp_time_exceeded_sent`, `icmp_unreachable_sent`
(includes Source Route Failed), `icmp_param_problem_sent`,
`fragmented_v4_to_v6`, `fragmented_v6_to_v4`, `fragments_in_v6`,
`fragments_in_v4`, `fragments_forwarded`, `fragments_buffered` and
`datagrams_reassembled`, and the gauge `plat_fragment_entries`, count ICMP
error generation, rate limiting, translation, translator fragmentation and
fragment handling.
