import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass
class PacketInfo:
    ts: float
    proto: str          # "tcp" or "udp"
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    ip_len: int
    payload_len: int
    tcp_flags: int      # 0 for UDP
    payload: bytes      # first up to 512 bytes


@dataclass
class Flow:
    proto: str
    server_ip: str
    server_port: int
    client_ip: str
    client_port: int
    packets: List[Tuple[float, int, int, int, int, bytes]] = field(default_factory=list)
    # tuple: (ts, dir [+1 c2s, -1 s2c], ip_len, payload_len, tcp_flags, payload_prefix)


def _ip_str(b: bytes) -> str:
    return f"{b[0]}.{b[1]}.{b[2]}.{b[3]}"


def parse_pcap(path: str, server_ip: str = "2.26.137.58") -> Dict[Tuple[str, int, str, int], Flow]:
    """Pure-Python PCAP parser supporting Ethernet (1), Raw IP (101), Linux SLL (113), SLL2 (276)."""
    with open(path, "rb") as f:
        ghdr = f.read(24)
        if len(ghdr) < 24:
            return {}
        magic = ghdr[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
            nano = (magic == b"\x4d\x3c\xb2\xa1")
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
            nano = (magic == b"\xa1\xb2\x3c\x4d")
        else:
            raise ValueError(f"Unsupported PCAP magic: {magic.hex()}")

        _, _, _, _, _, linktype = struct.unpack(endian + "HHiIII", ghdr[4:24])
        flows: Dict[Tuple[str, int, str, int], Flow] = {}

        while True:
            phdr = f.read(16)
            if len(phdr) < 16:
                break
            ts_sec, ts_sub, incl_len, orig_len = struct.unpack(endian + "IIII", phdr)
            raw = f.read(incl_len)
            if len(raw) < incl_len:
                break
            ts = ts_sec + (ts_sub / 1e9 if nano else ts_sub / 1e6)

            # Parse L2 -> IPv4 offset
            ip_off = None
            if linktype == 1:  # Ethernet
                if len(raw) >= 14:
                    eth_type = struct.unpack("!H", raw[12:14])[0]
                    if eth_type == 0x0800:
                        ip_off = 14
                    elif eth_type == 0x8100 and len(raw) >= 18:
                        if struct.unpack("!H", raw[16:18])[0] == 0x0800:
                            ip_off = 18
            elif linktype == 113:  # Linux cooked SLL
                if len(raw) >= 16 and struct.unpack("!H", raw[14:16])[0] == 0x0800:
                    ip_off = 16
            elif linktype == 276:  # Linux SLL2
                if len(raw) >= 20 and struct.unpack("!H", raw[0:2])[0] == 0x0800:
                    ip_off = 20
            elif linktype == 101:  # Raw IP
                ip_off = 0

            if ip_off is None or len(raw) < ip_off + 20:
                continue

            ver_ihl = raw[ip_off]
            if (ver_ihl >> 4) != 4:
                continue
            ihl = (ver_ihl & 0x0F) * 4
            total_len = struct.unpack("!H", raw[ip_off + 2 : ip_off + 4])[0]
            proto_num = raw[ip_off + 9]
            src_ip = _ip_str(raw[ip_off + 12 : ip_off + 16])
            dst_ip = _ip_str(raw[ip_off + 16 : ip_off + 20])
            l4_off = ip_off + ihl
            ip_end = min(len(raw), ip_off + total_len)

            if proto_num == 6:  # TCP
                if len(raw) < l4_off + 20:
                    continue
                sport, dport = struct.unpack("!HH", raw[l4_off : l4_off + 4])
                data_off = ((raw[l4_off + 12] >> 4) & 0x0F) * 4
                flags = raw[l4_off + 13]
                pay_off = l4_off + data_off
                payload = raw[pay_off:ip_end] if pay_off <= ip_end else b""
                payload_len = max(0, total_len - ihl - data_off)
                pstr = "tcp"
            elif proto_num == 17:  # UDP
                if len(raw) < l4_off + 8:
                    continue
                sport, dport, ulen = struct.unpack("!HHH", raw[l4_off : l4_off + 6])
                flags = 0
                pay_off = l4_off + 8
                payload = raw[pay_off:ip_end] if pay_off <= ip_end else b""
                payload_len = max(0, ulen - 8)
                pstr = "udp"
            else:
                continue

            if dst_ip == server_ip:
                direction = +1  # c2s
                cli_ip, cli_port, srv_port = src_ip, sport, dport
            elif src_ip == server_ip:
                direction = -1  # s2c
                cli_ip, cli_port, srv_port = dst_ip, dport, sport
            else:
                continue

            key = (pstr, srv_port, cli_ip, cli_port)
            fl = flows.get(key)
            if fl is None:
                fl = Flow(proto=pstr, server_ip=server_ip, server_port=srv_port, client_ip=cli_ip, client_port=cli_port)
                flows[key] = fl
            fl.packets.append((ts, direction, total_len, payload_len, flags, payload[:512]))

    return flows
