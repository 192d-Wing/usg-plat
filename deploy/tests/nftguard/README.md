# nftguard: POAM-024 residual (b) on a real kernel

Evidence for LINUX_VERIFICATION L25: the `plat-pool-source-guard` nft rule
and platd's `cross_node_hairpin` start gate, checked with real nftables in
three network namespaces. Results: `report.md`.

Run as root in a disposable Linux VM (it creates and deletes the netns
`ng-plat`, `ng-ext`, `ng-cl`; needs nftables, iproute2, tcpdump, python3
with scapy), after `cargo build --release -p platd`:

    sh deploy/tests/nftguard/mkconf.sh config/platd.example.toml deploy/tests/nftguard
    sudo bash deploy/tests/nftguard/run-case.sh B
    sudo bash deploy/tests/nftguard/startcheck.sh deploy/tests/nftguard/cfgB.toml \
        deploy/tests/nftguard/stateB/nftd/plat.nft.expected B-snapshot
    sudo ip netns del ng-plat; sudo ip netns del ng-ext; sudo ip netns del ng-cl

Set `NFTGUARD_WORK` to keep generated files elsewhere.

## Steering prefixes (POAM-017 (b))

`steer-case.sh` does the same for `cluster.members.steer_prefix`: the rules
that admit steered IPv6 packets only through `cluster_interfaces`, and the
start gate `services/platd/src/steer_guard.rs`. It needs openssl (throwaway
test certificates) but not scapy or tcpdump, writes its own configuration,
removes its namespaces and exits 1 if a check fails:

    sudo bash deploy/tests/nftguard/steer-case.sh

Steered packets are invalid for connection tracking (their transport checksum
is stale until the owner has restored the address). `steering.mode =
"forward"` does not support a host firewall that drops invalid packets, as
firewalld does by default; `plat-tun-setup.sh` warns about such rules,
and about iptables-nft conntrack rules whose states nft does not show. Neither
the warning nor the loss is part of `steer-case.sh`.

`steer-rules.nft` holds the rules the setup script must write and the gate must
accept (used by `deploy-scripts-test.sh` and platd's unit tests). `model.py`
evaluates a generated policy for one packet without nft; it is a model used by
`deploy-scripts-test.sh`, not evidence of kernel behaviour.
