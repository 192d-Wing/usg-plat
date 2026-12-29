#!/usr/bin/env python3
"""Traffic generator and meter for the cluster/HA tests (plan §8.2).

server:  TCP echo + UDP echo on <bind>:<port> (run in netns `inet` on the edge)
client:  from netns `cli`, through the translators to the server's NAT64 address
  - <flows> long-lived TCP flows, each sending one 8-byte probe every 100 ms
    and expecting the echo; per-flow max gap and survival are recorded
  - a UDP stream with sequence numbers at <udp-pps>, echoed by the server
  - <cps> new short TCP connections per second (success / failure)
  - <push-flows> server-speaks-first TCP flows (POAM-028 session hints): the
    client never sends after the handshake; the server (port + 1) pushes one
    8-byte probe every 100 ms, so after a takeover the new owner sees the
    IPv4 side first (only a restored session passes ADF/APDF)
  - <idle-flows> idle-then-push TCP flows: silent in both directions for
    <idle-secs> after the handshake (across the takeover), then the server
    (port + 2) pushes as above
  - <udp-push-flows> server-speaks-first UDP flows (QUIC-like, POAM-028 UDP
    hints with session_hints = "tcp_udp"): each client socket sends one
    datagram every 100 ms for <udp-warm-secs> (so the flow is bidirectional
    and older than udp_hint_after_secs), then only listens; the server
    (UDP port + 1) pushes one datagram every 100 ms to every peer it heard
  - <dns-qps> one-shot UDP exchanges per second (DNS-like churn): each from
    a new socket (new source port) to the UDP echo port; these must never
    be hinted
  Source addresses rotate over <sources> subscriber /64s (2001:db8:100:<n>::10),
  so subscribers spread over both nodes by the edge ECMP hash.
upload:  from netns `cli`, for each of <sources> subscribers in turn (root):
  - <upload-bytes> over TCP to port + 3 with full-size segments; the server
    answers with the number of bytes it got
  - one UDP datagram that makes a 1500-byte packet, repeated until the server
    has answered with its size (the kernel fragments it to the path MTU)
  - packets of exactly <probe-size> bytes regardless of the known path MTU;
    the Packet Too Big messages received are recorded with their MTU and the
    destination of the packet they quote, which must be the NAT64 address
syslog:  UDP syslog sink appending each message's JSON payload to a file
  (the SIEM copy of the audit stream used by attrib-check.sh)

Writes one JSON summary (client) to --out. Test tool only; stdlib only.
"""
import argparse
import errno
import json
import os
import selectors
import socket
import struct
import time

PROBE_MS = 100
# A flow without an answer for this many seconds at the end of a run is lost.
END_SILENCE = 3.0
IPV6_MTU_DISCOVER = 23
IPV6_PMTUDISC_PROBE = 3


def listener(sel, args, port, kind):
    lt = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lt.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lt.bind((args.bind, port))
    lt.listen(4096)
    lt.setblocking(False)
    sel.register(lt, selectors.EVENT_READ, kind)


def server(args):
    sel = selectors.DefaultSelector()
    listener(sel, args, args.port, "accept")
    # Pushed flows: socket -> monotonic time of the next probe.
    pushed = {}
    listener(sel, args, args.port + 1, ("push", 0.0))
    listener(sel, args, args.port + 2, ("push", float(args.idle_secs)))
    us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    us.bind((args.bind, args.port))
    us.setblocking(False)
    sel.register(us, selectors.EVENT_READ, "udp")
    # UDP push: peer -> monotonic time of the next datagram.
    up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    up.bind((args.bind, args.port + 1))
    up.setblocking(False)
    sel.register(up, selectors.EVENT_READ, "udp_push")
    upeers = {}
    # Uploads: bytes received per TCP connection; answered at the end.
    listener(sel, args, args.port + 3, "sink")
    sunk = {}
    ub = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ub.bind((args.bind, args.port + 3))
    ub.setblocking(False)
    sel.register(ub, selectors.EVENT_READ, "udp_size")
    while True:
        t = time.monotonic()
        for peer, due in list(upeers.items()):
            if t >= due:
                try:
                    up.sendto(b"upush\x00\x00\x00", peer)
                except OSError:
                    pass
                upeers[peer] = t + PROBE_MS / 1000
        for c, due in list(pushed.items()):
            if t < due:
                continue
            try:
                c.send(b"push\x00\x00\x00\x00")
                pushed[c] = t + PROBE_MS / 1000
            except BlockingIOError:
                pushed[c] = t + PROBE_MS / 1000
            except OSError:
                del pushed[c]
                sel.unregister(c)
                c.close()
        for key, _ in sel.select(PROBE_MS / 2000):
            if isinstance(key.data, tuple):
                try:
                    c, _ = key.fileobj.accept()
                except OSError:
                    continue
                c.setblocking(False)
                pushed[c] = time.monotonic() + key.data[1]
                sel.register(c, selectors.EVENT_READ, "pushed")
            elif key.data == "pushed":
                c = key.fileobj
                try:
                    d = c.recv(4096)
                except OSError:
                    d = b""
                if not d:
                    pushed.pop(c, None)
                    sel.unregister(c)
                    c.close()
            elif key.data == "sink":
                try:
                    c, _ = key.fileobj.accept()
                except OSError:
                    continue
                c.setblocking(False)
                sunk[c] = 0
                sel.register(c, selectors.EVENT_READ, "sunk")
            elif key.data == "sunk":
                c = key.fileobj
                try:
                    d = c.recv(65536)
                    sunk[c] += len(d)
                    if d:
                        continue
                    c.send(struct.pack("!Q", sunk[c]))
                except BlockingIOError:
                    continue
                except OSError:
                    pass
                del sunk[c]
                sel.unregister(c)
                c.close()
            elif key.data == "udp_size":
                try:
                    d, peer = ub.recvfrom(4096)
                    ub.sendto(struct.pack("!I", len(d)), peer)
                except OSError:
                    pass
            elif key.data == "accept":
                try:
                    c, _ = key.fileobj.accept()
                except OSError:
                    continue
                c.setblocking(False)
                sel.register(c, selectors.EVENT_READ, "tcp")
            elif key.data == "udp":
                try:
                    d, peer = us.recvfrom(2048)
                    us.sendto(d, peer)
                except OSError:
                    pass
            elif key.data == "udp_push":
                try:
                    _, peer = up.recvfrom(2048)
                    upeers.setdefault(peer, time.monotonic())
                except OSError:
                    pass
            else:
                c = key.fileobj
                try:
                    d = c.recv(4096)
                except OSError:
                    d = b""
                if not d:
                    sel.unregister(c)
                    c.close()
                    continue
                try:
                    c.send(d)
                except OSError:
                    pass


def ended(f, t):
    """Ends the accounting of flow f at time t: a flow is lost if it was
    closed, never got its first push, or got no answer for the last
    END_SILENCE seconds (its client sees no error when the mapping is gone)."""
    silent = t - f["last"]
    if silent > END_SILENCE or (f["kind"] != "echo" and not f["seen"]):
        f["alive"] = False
    if f["alive"]:
        f["gap"] = max(f["gap"], silent)


def src(i, n):
    return "2001:db8:100:%x::10" % (i % n + 1)


def sub_id(i, n):
    """Hex group of the subscriber /64 that src(i, n) is in."""
    return "%x" % (i % n + 1)


def client(args):
    now = time.monotonic
    sel = selectors.DefaultSelector()
    flows = {}
    # Connect every flow in parallel with one 5 s deadline (a serial 5 s
    # timeout per flow made a blackholed run last up to flows * 5 s).
    pending = {}
    csel = selectors.DefaultSelector()
    kinds = [("echo", args.port)] * args.flows
    kinds += [("push", args.port + 1)] * args.push_flows
    kinds += [("idle", args.port + 2)] * args.idle_flows
    for i, (kind, port) in enumerate(kinds):
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.bind((src(i, args.sources), 0))
        s.setblocking(False)
        if s.connect_ex((args.target, port)) not in (0, errno.EINPROGRESS):
            s.close()
            continue
        pending[s] = (kind, sub_id(i, args.sources))
        csel.register(s, selectors.EVENT_WRITE)
    deadline = now() + 5
    while pending and now() < deadline:
        for key, _ in csel.select(max(0.0, deadline - now())):
            s = key.fileobj
            csel.unregister(s)
            kind, sub = pending.pop(s)
            if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) != 0:
                s.close()
                continue
            flows[s] = {"last": now(), "gap": 0.0, "alive": True, "kind": kind, "seen": False, "sub": sub,
                        "port": s.getsockname()[1]}
            sel.register(s, selectors.EVENT_READ, "tcp")
    for s in pending:
        s.close()
    csel.close()
    us = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    us.bind((src(0, args.sources), 0))
    us.connect((args.target, args.port))
    us.setblocking(False)
    sel.register(us, selectors.EVENT_READ, "udp")
    # UDP push flows: socket -> stats; the client sends only while warming.
    uflows = {}
    for i in range(args.udp_push_flows):
        u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        u.bind((src(i, args.sources), 0))
        u.connect((args.target, args.port + 1))
        u.setblocking(False)
        uflows[u] = {"last": 0.0, "gap": 0.0, "alive": True, "kind": "udp_push", "seen": False,
                     "sub": sub_id(i, args.sources), "port": u.getsockname()[1]}
        sel.register(u, selectors.EVENT_READ, "udp_push")
    dns = {}
    dns_ok = dns_fail = 0
    # Per subscriber: [answered, finished] one-shot UDP exchanges.
    dns_sub = {}
    dns_idx = 0

    start = now()
    next_dns = start
    next_uwarm = start
    for f in uflows.values():
        f["last"] = start + args.udp_warm_secs
    # The connect phase can last up to its 5 s deadline: measure gaps from
    # here, not from each flow's own connect time.
    for f in flows.values():
        # Idle flows are measured from the end of their silence.
        f["last"] = start + (args.idle_secs if f["kind"] == "idle" else 0)
    end = start + args.duration
    next_probe = start
    next_udp = start
    next_new = start
    seq = 0
    udp_last = now()
    udp_gap = 0.0
    udp_recv = 0
    new_ok = new_fail = 0
    newc = {}
    new_idx = 0
    while now() < end:
        t = now()
        if t >= next_probe:
            for s, f in flows.items():
                # Pushed flows never send after the handshake.
                if f["alive"] and f["kind"] == "echo":
                    try:
                        s.send(b"probe\x00\x00\x00")
                    except BlockingIOError:
                        pass
                    except OSError:
                        f["alive"] = False
            next_probe = t + PROBE_MS / 1000
        if uflows and t >= next_uwarm and t < start + args.udp_warm_secs:
            for u in uflows:
                try:
                    u.send(b"uwarm\x00\x00\x00")
                except OSError:
                    pass
            next_uwarm = t + PROBE_MS / 1000
        if args.dns_qps and t >= next_dns:
            q = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            try:
                q.bind((src(dns_idx, args.sources), 0))
                q.connect((args.target, args.port))
                q.setblocking(False)
                q.send(b"dnsq")
                dns[q] = (t + 1.0, sub_id(dns_idx, args.sources))
                sel.register(q, selectors.EVENT_READ, "dns")
            except OSError:
                q.close()
                dns_fail += 1
            dns_idx += 1
            next_dns = t + 1 / args.dns_qps
        for q, (dl, sub) in list(dns.items()):
            if t >= dl:
                sel.unregister(q)
                q.close()
                del dns[q]
                dns_fail += 1
                dns_sub.setdefault(sub, [0, 0])[1] += 1
        if args.udp_pps and t >= next_udp:
            try:
                us.send(struct.pack("!Q", seq))
            except OSError:
                pass
            seq += 1
            next_udp = t + 1 / args.udp_pps
        if args.cps and t >= next_new:
            # Non-blocking: a failing new connection must not stall the
            # probe/echo loop (a blocking 0.3-1 s connect per iteration
            # inflated the measured flow gaps).
            n = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            n.setblocking(False)
            try:
                n.bind((src(new_idx, args.sources), 0))
                if n.connect_ex((args.target, args.port)) in (0, errno.EINPROGRESS):
                    newc[n] = t + 1.0
                    sel.register(n, selectors.EVENT_WRITE, "new")
                else:
                    n.close()
                    new_fail += 1
            except OSError:
                n.close()
                new_fail += 1
            new_idx += 1
            next_new = t + 1 / args.cps
        for n, dl in list(newc.items()):
            if t >= dl:
                sel.unregister(n)
                n.close()
                del newc[n]
                new_fail += 1
        for key, _ in sel.select(0.01):
            s = key.fileobj
            if key.data == "new":
                sel.unregister(s)
                newc.pop(s, None)
                if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                    new_ok += 1
                else:
                    new_fail += 1
                s.close()
                continue
            if key.data == "dns":
                sel.unregister(s)
                e = dns_sub.setdefault(dns.pop(s)[1], [0, 0])
                e[1] += 1
                try:
                    s.recv(64)
                    dns_ok += 1
                    e[0] += 1
                except OSError:
                    dns_fail += 1
                s.close()
                continue
            if key.data == "udp_push":
                f = uflows[s]
                try:
                    while s.recv(64):
                        t2 = now()
                        if f["seen"]:
                            f["gap"] = max(f["gap"], t2 - f["last"])
                        f["last"] = t2
                        f["seen"] = True
                except OSError:
                    pass
                continue
            if key.data == "udp":
                try:
                    while us.recv(64):
                        t2 = now()
                        udp_gap = max(udp_gap, t2 - udp_last)
                        udp_last = t2
                        udp_recv += 1
                except OSError:
                    pass
                continue
            f = flows[s]
            try:
                d = s.recv(4096)
            except BlockingIOError:
                continue
            except OSError:
                d = b""
            if not d:
                f["alive"] = False
                sel.unregister(s)
                continue
            t2 = now()
            f["gap"] = max(f["gap"], t2 - f["last"])
            f["last"] = t2
            f["seen"] = True
    t = now()
    for f in list(flows.values()) + list(uflows.values()):
        ended(f, t)
    if args.udp_pps:
        udp_gap = max(udp_gap, t - udp_last)
    # Each lost flow, so that a report can name it.
    lost = [
        {"kind": f["kind"], "sub": f["sub"], "port": f["port"], "silent_ms": int((t - f["last"]) * 1000)}
        for f in list(flows.values()) + list(uflows.values())
        if not f["alive"]
    ]

    def of(kind):
        return [f for f in flows.values() if f["kind"] == kind]

    def gap_ms(fs):
        return int(max((f["gap"] for f in fs if f["alive"]), default=0) * 1000)

    # Per subscriber: [flows alive, flows established] over all TCP kinds.
    by_sub = {}
    for f in flows.values():
        e = by_sub.setdefault(f["sub"], [0, 0])
        e[0] += f["alive"]
        e[1] += 1

    echo = of("echo")
    out = {
        "tcp_flows": len(echo),
        "tcp_requested": args.flows,
        "tcp_survived": sum(1 for f in echo if f["alive"]),
        "tcp_max_gap_ms": gap_ms(echo),
        "push_flows": len(of("push")),
        "push_requested": args.push_flows,
        "push_survived": sum(1 for f in of("push") if f["alive"]),
        "push_max_gap_ms": gap_ms(of("push")),
        "idle_flows": len(of("idle")),
        "idle_requested": args.idle_flows,
        "idle_survived": sum(1 for f in of("idle") if f["alive"]),
        "udp_sent": seq,
        "udp_recv": udp_recv,
        "udp_max_gap_ms": int(udp_gap * 1000),
        "new_ok": new_ok,
        "new_fail": new_fail,
        "udp_push_flows": len(uflows),
        "udp_push_survived": sum(1 for f in uflows.values() if f["alive"]),
        "udp_push_max_gap_ms": int(max((f["gap"] for f in uflows.values() if f["alive"]), default=0) * 1000),
        "dns_ok": dns_ok,
        "dns_fail": dns_fail,
        "lost": lost,
        "tcp_by_subscriber": by_sub,
        "dns_by_subscriber": dns_sub,
    }
    with open(args.out + ".tmp", "w") as fh:
        json.dump(out, fh)
    os.replace(args.out + ".tmp", args.out)


def quoted(msg):
    """(MTU, destination of the quoted packet) of an ICMPv6 Packet Too Big."""
    if len(msg) < 48 or msg[0] != 2 or msg[8] >> 4 != 6:
        return None
    return struct.unpack("!I", msg[4:8])[0], socket.inet_ntop(socket.AF_INET6, msg[32:48])


def icmp_socket():
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    s.setblocking(False)
    return s


def drain(raw, seen):
    """Adds the Packet Too Big messages received to seen: "mtu dst" -> count."""
    while raw is not None:
        try:
            q = quoted(raw.recv(2048))
        except OSError:
            return
        if q:
            k = "%d %s" % q
            seen[k] = seen.get(k, 0) + 1


def upload_tcp(args, addr):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.settimeout(args.upload_secs)
    r = {"sent": args.upload_bytes, "got": 0}
    t0 = time.monotonic()
    try:
        s.bind((addr, 0))
        s.connect((args.target, args.port + 3))
        r["mss_start"] = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)
        s.sendall(b"u" * args.upload_bytes)
        s.shutdown(socket.SHUT_WR)
        # Python's timeout is per call: bounds the wait for the answer.
        d = s.recv(8)
        r["got"] = struct.unpack("!Q", d)[0] if len(d) == 8 else 0
        r["mss_end"] = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)
    except OSError as e:
        r["error"] = str(e)
    r["ms"] = int((time.monotonic() - t0) * 1000)
    s.close()
    return r


def upload_udp(args, addr):
    """Datagrams sent until a 1500-byte packet's worth was answered; 0: never."""
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    n = 0
    try:
        s.bind((addr, 0))
        s.connect((args.target, args.port + 3))
        s.settimeout(0.5)
        for i in range(1, 11):
            try:
                s.send(b"u" * (1500 - 48))
                if s.recv(64) == struct.pack("!I", 1500 - 48):
                    n = i
                    break
            except OSError:
                time.sleep(0.05)
    except OSError:
        pass
    s.close()
    return n


def probe_size(args, addr, raw):
    """Sends packets of <probe-size> bytes whatever path MTU is known."""
    seen = {}
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IPV6, IPV6_MTU_DISCOVER, IPV6_PMTUDISC_PROBE)
    s.bind((addr, 0))
    s.connect((args.target, args.port + 3))
    s.settimeout(0.3)
    answered = 0
    for _ in range(3):
        try:
            s.send(b"p" * (args.probe_size - 48))
            answered += len(s.recv(64)) == 4
        except OSError:
            time.sleep(0.05)
    s.close()
    drain(raw, seen)
    return {"answered": answered, "too_big": seen}


def upload(args):
    raw = icmp_socket()
    out = {}
    for i in range(args.sources):
        addr = src(i, args.sources)
        seen = {}
        drain(raw, {})
        r = {"tcp": upload_tcp(args, addr), "udp_1500": upload_udp(args, addr)}
        drain(raw, seen)
        r["too_big"] = seen
        r["probe"] = probe_size(args, addr, raw)
        out[sub_id(i, args.sources)] = r
    with open(args.out + ".tmp", "w") as fh:
        json.dump(out, fh)
    os.replace(args.out + ".tmp", args.out)


def syslog(args):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((args.bind, args.port))
    with open(args.out, "a", buffering=1) as fh:
        while True:
            d = s.recv(65535).decode("utf-8", "replace")
            i = d.find("{")
            if i >= 0:
                fh.write(d[i:].rstrip("\n") + "\n")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["server", "client", "upload", "syslog"])
    p.add_argument("--bind", default="0.0.0.0")
    p.add_argument("--port", type=int, default=5201)
    p.add_argument("--target", default="64:ff9b:1::cb00:710a")
    p.add_argument("--duration", type=float, default=60)
    p.add_argument("--flows", type=int, default=200)
    p.add_argument("--udp-pps", type=float, default=200)
    p.add_argument("--cps", type=float, default=20)
    p.add_argument("--sources", type=int, default=8)
    p.add_argument("--push-flows", type=int, default=0)
    p.add_argument("--idle-flows", type=int, default=0)
    p.add_argument("--idle-secs", type=float, default=20)
    p.add_argument("--udp-push-flows", type=int, default=0)
    p.add_argument("--udp-warm-secs", type=float, default=3)
    p.add_argument("--dns-qps", type=float, default=0)
    p.add_argument("--upload-bytes", type=int, default=262144)
    p.add_argument("--upload-secs", type=float, default=10)
    p.add_argument("--probe-size", type=int, default=1450)
    p.add_argument("--out", default="/run/plat-flows.json")
    a = p.parse_args()
    {"server": server, "client": client, "upload": upload, "syslog": syslog}[a.mode](a)


if __name__ == "__main__":
    main()
