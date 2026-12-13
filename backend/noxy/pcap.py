"""Pure-Python reader for classic pcap files: DNS queries and answers, HTTP requests, TLS SNI, TCP connection starts,
UDP flows, and per-connection byte counts (out = from the side that opened the connection).

Why not tshark: captures are attacker-controlled input. Wireshark's C dissectors have a long CVE history; this
reader is memory-safe, bounds-checks every field, needs no dependency and is easy to test. It extracts only what
noxy shows. For deep packet work, open the capture in Wireshark yourself.
"""
import ipaddress
import re
import struct

MAX_RECORD = 262144
HTTP_RE = re.compile(rb"^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE) (\S{1,8192}) HTTP/\d\.\d\r?\n")
UDP_IGNORE = {53, 67, 68, 123, 137, 138, 1900, 5353, 5355}
QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
          64: "SVCB", 65: "HTTPS", 255: "ANY"}
TLS_FIRST_BYTES = 16384
PARSER_VERSION = 2                     # bump when parse_file's output changes: ingest re-reads files parsed before
SERVER_PORTS = {20, 21, 22, 23, 25, 43, 53, 80, 110, 143, 443, 465, 587, 853, 993, 995, 3389, 8080, 8443}
MAX_FLOWS = 200000


class PcapError(Exception):
    pass


def _records(fh):
    head = fh.read(24)
    if len(head) < 24:
        return
    magic = head[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        raise PcapError("pcapng format is not supported: convert with `editcap -F pcap in.pcapng out.pcap`")
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise PcapError("not a pcap file")
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(endian + "I", head[20:24])[0] & 0x0FFFFFFF
    rec = struct.Struct(endian + "IIII")
    div = 1e9 if nano else 1e6
    while True:
        h = fh.read(16)
        if len(h) < 16:
            return
        sec, frac, incl, _orig = rec.unpack(h)
        if incl > MAX_RECORD:
            return                                   # corrupt or hostile length: stop reading this file
        data = fh.read(incl)
        if len(data) < incl:
            return                                   # file still being written
        yield sec + frac / div, linktype, data


def _l3(linktype, d):
    """Returns (ethertype-ish 'v4'/'v6', payload) or (None, None)."""
    try:
        if linktype == 1:                            # Ethernet
            off, etype = 14, struct.unpack(">H", d[12:14])[0]
            while etype in (0x8100, 0x88A8):
                etype = struct.unpack(">H", d[off + 2:off + 4])[0]
                off += 4
        elif linktype == 113:                        # Linux cooked v1
            off, etype = 16, struct.unpack(">H", d[14:16])[0]
        elif linktype == 276:                        # Linux cooked v2
            off, etype = 20, struct.unpack(">H", d[0:2])[0]
        elif linktype in (101, 12, 14):              # raw IP
            v = d[0] >> 4
            return ("v4" if v == 4 else "v6" if v == 6 else None), d
        elif linktype == 228:
            return "v4", d
        elif linktype == 229:
            return "v6", d
        elif linktype == 0:                          # BSD loopback
            fam = struct.unpack("<I", d[:4])[0]
            return ("v4" if fam == 2 else "v6" if fam in (24, 28, 30) else None), d[4:]
        else:
            return None, None
    except (struct.error, IndexError):
        return None, None
    return ("v4" if etype == 0x0800 else "v6" if etype == 0x86DD else None), d[off:]


def _l4(ver, p):
    """Returns (proto, src, dst, l4 bytes) or None. Non-first IPv4 fragments are skipped."""
    try:
        if ver == "v4":
            ihl = (p[0] & 0x0F) * 4
            total = struct.unpack(">H", p[2:4])[0]
            frag = struct.unpack(">H", p[6:8])[0] & 0x1FFF
            if frag or ihl < 20:
                return None
            proto = p[9]
            src, dst = str(ipaddress.IPv4Address(p[12:16])), str(ipaddress.IPv4Address(p[16:20]))
            end = total if 0 < total <= len(p) else len(p)
            return proto, src, dst, p[ihl:end], total or len(p)
        if ver == "v6":
            nh, off = p[6], 40
            plen = struct.unpack(">H", p[4:6])[0]
            src = ipaddress.IPv6Address(p[8:24])
            dst = ipaddress.IPv6Address(p[24:40])
            for _ in range(8):
                if nh in (0, 43, 60):
                    nh, off = p[off], off + (p[off + 1] + 1) * 8
                elif nh == 44:
                    if struct.unpack(">H", p[off + 2:off + 4])[0] & 0xFFF8:
                        return None
                    nh, off = p[off], off + 8
                else:
                    break
            s = str(src.ipv4_mapped or src.compressed)
            t = str(dst.ipv4_mapped or dst.compressed)
            end = 40 + plen if 0 < 40 + plen <= len(p) else len(p)
            return nh, s, t, p[off:end], 40 + plen
    except (struct.error, IndexError, ValueError):
        return None
    return None


def parse_dns_query(b):
    """UDP payload -> (qname, qtype) for a query, else None."""
    if len(b) < 17:
        return None
    flags, qd = struct.unpack(">HH", b[2:6])
    if flags & 0x8000 or qd < 1:
        return None
    labels, i = [], 12
    while i < len(b):
        n = b[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 or n > 63 or i + 1 + n > len(b):
            return None
        labels.append(b[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
        if sum(len(x) + 1 for x in labels) > 255:
            return None
    else:
        return None
    if i + 2 > len(b):
        return None
    qtype = struct.unpack(">H", b[i:i + 2])[0]
    return ".".join(labels).lower() or ".", QTYPES.get(qtype, str(qtype))


def _read_name(b, i, depth=0):
    """DNS name at offset i, following compression pointers (bounded). Returns (name, next offset) or (None, None)."""
    labels, jumped, nxt = [], False, None
    for _ in range(128):
        if i >= len(b):
            return None, None
        n = b[i]
        if n == 0:
            nxt = nxt if jumped else i + 1
            return ".".join(labels).lower(), nxt
        if n & 0xC0 == 0xC0:
            if i + 1 >= len(b) or depth > 16:
                return None, None
            ptr = ((n & 0x3F) << 8) | b[i + 1]
            if not jumped:
                nxt = i + 2
            jumped, i, depth = True, ptr, depth + 1
            continue
        if n > 63 or i + 1 + n > len(b):
            return None, None
        labels.append(b[i + 1:i + 1 + n].decode("ascii", "replace"))
        if sum(len(x) + 1 for x in labels) > 255:
            return None, None
        i += 1 + n
    return None, None


def parse_dns_answers(b):
    """UDP payload of a DNS response -> (qname, [addresses]) for A and AAAA answers, else None."""
    try:
        if len(b) < 12:
            return None
        flags, qd, an = struct.unpack(">HHH", b[2:8])
        if not flags & 0x8000 or qd != 1 or an == 0 or flags & 0x000F:
            return None
        qname, i = _read_name(b, 12)
        if qname is None:
            return None
        i += 4
        addrs = []
        for _ in range(min(an, 64)):
            _n, i = _read_name(b, i)
            if i is None or i + 10 > len(b):
                break
            rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", b[i:i + 10])
            i += 10
            rd = b[i:i + rdlen]
            if len(rd) < rdlen:
                break
            if rtype == 1 and rdlen == 4:
                addrs.append(str(ipaddress.IPv4Address(rd)))
            elif rtype == 28 and rdlen == 16:
                addrs.append(ipaddress.IPv6Address(rd).compressed)
            i += rdlen
        return (qname or ".", addrs) if addrs else None
    except (struct.error, ValueError, IndexError):
        return None


def _loopback(ip):
    return ip.startswith("127.") or ip == "::1"


def parse_sni(b):
    """First bytes of a TCP stream -> SNI from a TLS ClientHello, else None."""
    try:
        if len(b) < 9 or b[0] != 0x16 or b[5] != 0x01:
            return None
        i = 5 + 4 + 2 + 32                           # handshake header, version, random
        i += 1 + b[i]                                # session id
        i += 2 + struct.unpack(">H", b[i:i + 2])[0]  # cipher suites
        i += 1 + b[i]                                # compression
        end = i + 2 + struct.unpack(">H", b[i:i + 2])[0]
        i += 2
        while i + 4 <= min(end, len(b)):
            etype, elen = struct.unpack(">HH", b[i:i + 4])
            if etype == 0:
                j = i + 4 + 2
                if b[j] == 0:
                    n = struct.unpack(">H", b[j + 1:j + 3])[0]
                    name = b[j + 3:j + 3 + n]
                    if len(name) == n and 0 < n <= 255:
                        return name.decode("ascii", "replace").lower()
                return None
            i += 4 + elen
    except (IndexError, struct.error):
        return None
    return None


def parse_http(b):
    """TCP payload starting a request -> (method, uri, host, ua), else None."""
    m = HTTP_RE.match(b[:8400])
    if not m:
        return None
    head = b[m.end():m.end() + 8192].split(b"\r\n\r\n", 1)[0]
    host = ua = ""
    for line in head.split(b"\n")[:100]:
        k, _, v = line.partition(b":")
        k = k.strip().lower()
        if k == b"host":
            host = v.strip().decode("latin-1")[:255]
        elif k == b"user-agent":
            ua = v.strip().decode("latin-1")[:512]
    return m.group(1).decode(), m.group(2).decode("latin-1"), host, ua


def parse_file(path, since=None, until=None):
    """Returns dict of lists: syn, dns, http, tls, udp (aggregated). Raises PcapError / OSError."""
    out = {"syn": [], "dns": [], "http": [], "tls": [], "udp": {}, "answer": [], "packets": 0, "first": None, "last": None}
    streams = {}
    flows = {}
    with open(path, "rb") as fh:
        for ts, lt, data in _records(fh):
            if (since and ts < since) or (until and ts > until):
                continue
            out["packets"] += 1
            out["first"] = ts if out["first"] is None else out["first"]
            out["last"] = ts
            ver, l3 = _l3(lt, data)
            if not ver:
                continue
            r = _l4(ver, l3)
            if not r:
                continue
            proto, src, dst, l4, size = r
            if proto in (6, 17) and len(l4) >= 8 and not (_loopback(src) or _loopback(dst)):
                sp, dp = struct.unpack(">HH", l4[:4])
                if proto == 6 or not ({sp, dp} & UDP_IGNORE):
                    _count(flows, proto, src, sp, dst, dp, ts, size, l4[13] if proto == 6 and len(l4) >= 14 else 0)
            if proto == 6 and len(l4) >= 20:
                sport, dport, seq = struct.unpack(">HHI", l4[:8])
                off = (l4[12] >> 4) * 4
                flags = l4[13]
                if flags & 0x02 and not flags & 0x10:
                    out["syn"].append({"ts": ts, "src": src, "sport": sport, "dst": dst, "dport": dport})
                payload = l4[off:]
                if payload:
                    h = parse_http(payload) if payload[:1].isalpha() else None
                    if h:
                        out["http"].append({"ts": ts, "src": src, "sport": sport, "dst": dst, "dport": dport,
                                            "method": h[0], "uri": h[1], "name": h[2], "ua": h[3]})
                    key = (src, sport, dst, dport)
                    st = streams.get(key)
                    if st is None and payload[:1] == b"\x16":
                        st = streams[key] = {"ts": ts, "segs": {}, "size": 0}
                    if st is not None and st["size"] < TLS_FIRST_BYTES and seq not in st["segs"]:
                        st["segs"][seq] = payload
                        st["size"] += len(payload)
            elif proto == 17 and len(l4) >= 8:
                sport, dport = struct.unpack(">HH", l4[:4])
                payload = l4[8:]
                if dport == 53:
                    q = parse_dns_query(payload)
                    if q:
                        out["dns"].append({"ts": ts, "src": src, "sport": sport, "dst": dst, "dport": dport,
                                           "name": q[0], "qtype": q[1]})
                elif sport == 53:
                    a = parse_dns_answers(payload)
                    if a:
                        for ip in a[1][:16]:
                            out["answer"].append({"ts": ts, "src": src, "dst": dst, "dport": dport, "name": a[0], "answer": ip})
                elif dport not in UDP_IGNORE and sport not in (53, 5353, 67, 68):
                    k = (src, dst, dport)
                    a = out["udp"].get(k)
                    if a:
                        a["count"] += 1
                        a["last_ts"] = ts
                    else:
                        out["udp"][k] = {"ts": ts, "src": src, "dst": dst, "dport": dport, "count": 1, "last_ts": ts}
    for (src, sport, dst, dport), st in streams.items():
        segs = sorted(st["segs"].items())
        buf, nxt = b"", None
        for seq, pl in segs:
            if nxt is None or seq == nxt:
                buf += pl
                nxt = (seq + len(pl)) & 0xFFFFFFFF
            elif seq > nxt:
                break
        sni = parse_sni(buf)
        if sni:
            out["tls"].append({"ts": st["ts"], "src": src, "sport": sport, "dst": dst, "dport": dport, "name": sni})
    out["udp"] = list(out["udp"].values())
    out["flow"] = [_flow_row(f) for f in flows.values()]
    return out


def _count(flows, proto, src, sp, dst, dp, ts, size, tcp_flags):
    a, b = (src, sp), (dst, dp)
    key = (proto,) + ((a + b) if a <= b else (b + a))
    f = flows.get(key)
    if f is None:
        if len(flows) >= MAX_FLOWS:
            return
        f = flows[key] = {"proto": proto, "ts": ts, "last": ts, "first_from": a, "client": None, "bytes": {}, "pkts": {}}
    f["last"] = ts
    f["bytes"][a] = f["bytes"].get(a, 0) + size
    f["pkts"][a] = f["pkts"].get(a, 0) + 1
    if proto == 6 and tcp_flags & 0x02:
        if not tcp_flags & 0x10:
            f["client"] = a                          # SYN: a opened it
        elif f["client"] is None:
            f["client"] = b                          # SYN-ACK: b opened it


def _flow_row(f):
    ends = list(f["bytes"]) or [f["first_from"]]
    other = [e for e in ends if e != f["first_from"]]
    if f["client"]:
        client, how = f["client"], "syn"
    else:                                            # opened before the capture: guess from the ports
        a = f["first_from"]
        b = other[0] if other else a
        if b[1] in SERVER_PORTS and a[1] not in SERVER_PORTS or (a[1] > 1023 >= b[1]):
            client = a
        elif a[1] in SERVER_PORTS and b[1] not in SERVER_PORTS or (b[1] > 1023 >= a[1]):
            client = b
        else:
            client = a                               # whoever spoke first
        how = "ports"
    server = next((e for e in ends if e != client), client)
    return {"ts": f["ts"], "last_ts": f["last"], "proto": "tcp" if f["proto"] == 6 else "udp",
            "src": client[0], "sport": client[1], "dst": server[0], "dport": server[1],
            "bytes_out": f["bytes"].get(client, 0), "bytes_in": f["bytes"].get(server, 0) if server != client else 0,
            "pkts_out": f["pkts"].get(client, 0), "pkts_in": f["pkts"].get(server, 0) if server != client else 0,
            "method": how}


# ------------------------------------------------------------------ writer (tests and fixtures only)

def write_pcap(path, packets, linktype=1):
    """packets: list of (ts, bytes). Classic pcap, microsecond resolution."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for ts, data in packets:
            sec = int(ts)
            usec = int(round((ts - sec) * 1e6))
            f.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
            f.write(data)
