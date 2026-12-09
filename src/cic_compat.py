"""Align CICFlowMeter 0.5.0 packet measurements with the flow schema.

The models were trained on CIC-IDS2017 (Java CICFlowMeter), which measures
*payload* bytes (TCP/UDP data) and takes "header length" from the TCP/UDP
header. Python CICFlowMeter 0.5.0 instead uses ``len(packet)`` (the whole
Ethernet frame) and the IP header length. For a bare SYN probe that gives
58 bytes instead of 0, which pushes every packet-length feature far outside
the training distribution and hides port scans from the models.

The session can also add its first packet twice and emit timestamps in the
host's timezone. ``apply()`` corrects these behaviors in-process.
"""

from datetime import datetime, timezone
from threading import Lock


CIC_ADAPTER_VERSION = 2
_PATCH_LOCK = Lock()


class _PayloadLenPacket:
    """Delegates to a scapy packet but reports ``len()`` as payload bytes."""

    __slots__ = ("_p", "_n", "_initial")

    def __init__(self, packet, *, initial=False):
        object.__setattr__(self, "_p", packet)
        object.__setattr__(self, "_n", _payload_len(packet))
        object.__setattr__(self, "_initial", initial)

    def __len__(self):
        return self._n

    def __getitem__(self, item):
        return self._p[item]

    def __contains__(self, item):
        return item in self._p

    def __getattr__(self, name):
        return getattr(self._p, name)


def _payload_len(packet):
    for layer in ("TCP", "UDP", "IP"):
        if layer not in packet:
            continue
        payload = packet[layer].payload
        if payload.name == "Padding":
            return 0
        # The original decoded payload excludes padding appended by outer layers.
        return len(payload.original) if payload.original else len(payload)
    return 0


def _transport_header_len(packet):
    if "TCP" in packet:
        return int(packet["TCP"].dataofs or 5) * 4
    if "UDP" in packet:
        return 8
    return int(packet["IP"].ihl or 5) * 4 if "IP" in packet else 0


def apply():
    from cicflowmeter.flow import Flow
    from cicflowmeter.features.packet_length import PacketLength
    from cicflowmeter.features.flow_bytes import FlowBytes
    from cicflowmeter.features.packet_time import PacketTime

    with _PATCH_LOCK:
        if getattr(Flow, "_argus_compat_applied", False):
            return
        original_init = Flow.__init__
        original_add = Flow.add_packet

        def init(self, packet, direction, *args, **kwargs):
            original_init(self, _PayloadLenPacket(packet, initial=True), direction, *args, **kwargs)

        def add_packet(self, packet, direction):
            if len(self.packets) == 1:
                first_packet, first_direction = self.packets[0]
                if (
                    isinstance(first_packet, _PayloadLenPacket)
                    and first_packet._initial and first_packet._p is packet
                    and first_direction == direction
                ):
                    # FlowSession adds the same object already seeded by Flow.
                    # Run add_packet once so its bulk and subflow updates still apply.
                    self.packets.pop()
            original_add(self, _PayloadLenPacket(packet), direction)

        def header_length(self, packet_direction=None):
            return [
                _transport_header_len(p)
                for p, d in self.flow.packets
                if packet_direction is None or d == packet_direction
            ]

        def flow_header_size(self, packet):
            return _transport_header_len(packet)

        def timestamp(self):
            captured_at = float(self.flow.packets[0][0].time)
            return datetime.fromtimestamp(captured_at, tz=timezone.utc).isoformat()

        Flow.__init__ = init
        Flow.add_packet = add_packet
        PacketLength.get_header_length = header_length
        FlowBytes._header_size = flow_header_size
        PacketTime.get_timestamp = timestamp
        Flow._argus_compat_applied = True
