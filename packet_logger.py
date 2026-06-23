import os
from dataclasses import dataclass
from typing import Optional


@dataclass
class PacketInfo:
    """Simple data container for captured packet details."""
    packet_number: int
    timestamp: str
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: Optional[int]
    dst_port: Optional[int]
    length: int


class PacketLogger:
    """Logger responsible for saving packet summaries to a text file."""

    def __init__(self, log_dir: str = "logs", log_filename: str = "packets.log"):
        self.log_dir = log_dir
        self.log_path = os.path.join(log_dir, log_filename)
        os.makedirs(self.log_dir, exist_ok=True)
        self._ensure_log_file()

    def _ensure_log_file(self) -> None:
        """Create the log file if it does not already exist."""
        if not os.path.exists(self.log_path):
            with open(self.log_path, "w", encoding="utf-8") as log_file:
                log_file.write("# Basic Network Sniffer packet capture log\n")

    def _format_packet_info(self, packet_info: PacketInfo) -> str:
        """Return a plain text string representation of the packet details."""
        return (
            "==================================================\n"
            f"Packet #{packet_info.packet_number}\n"
            f"Time: {packet_info.timestamp}\n"
            f"Source IP: {packet_info.src_ip}\n"
            f"Destination IP: {packet_info.dst_ip}\n"
            f"Protocol: {packet_info.protocol}\n"
            f"Source Port: {self._format_port(packet_info.src_port)}\n"
            f"Destination Port: {self._format_port(packet_info.dst_port)}\n"
            f"Packet Length: {packet_info.length} Bytes\n"
            "==================================================\n"
        )

    @staticmethod
    def _format_port(port: Optional[int]) -> str:
        """Format port output for logging and display."""
        return str(port) if port is not None else "N/A"

    def log_packet(self, packet_info: PacketInfo) -> None:
        """Append a packet summary to the log file."""
        packet_entry = self._format_packet_info(packet_info)
        with open(self.log_path, "a", encoding="utf-8") as log_file:
            log_file.write(packet_entry)
