"""Basic network sniffer using Scapy and Colorama."""

import datetime
import sys

from colorama import Fore, Style, init
from scapy.all import ICMP, IP, TCP, UDP, conf, sniff

from packet_logger import PacketInfo, PacketLogger


# Initialize Colorama for colored terminal output on Windows and Linux.
init(autoreset=True)


class PacketSniffer:
    """A modular packet sniffer that captures, displays, and logs packets."""

    def __init__(self, logger: PacketLogger):
        self.logger = logger
        self.packet_counter = 0

    def extract_packet_info(self, packet) -> PacketInfo:
        """Extract common packet details from Scapy packet layers."""
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        src_ip = packet[IP].src if packet.haslayer(IP) else "N/A"
        dst_ip = packet[IP].dst if packet.haslayer(IP) else "N/A"
        protocol = "OTHER"
        src_port = None
        dst_port = None

        if packet.haslayer(TCP):
            protocol = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif packet.haslayer(UDP):
            protocol = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
        elif packet.haslayer(ICMP):
            protocol = "ICMP"

        packet_length = len(packet)

        return PacketInfo(
            packet_number=self.packet_counter,
            timestamp=timestamp,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            src_port=src_port,
            dst_port=dst_port,
            length=packet_length,
        )

    @staticmethod
    def format_packet_output(packet_info: PacketInfo) -> str:
        """Create a readable packet summary string for terminal output."""
        return (
            f"{Fore.CYAN}{'=' * 50}{Style.RESET_ALL}\n"
            f"{Fore.GREEN}Packet #{packet_info.packet_number}{Style.RESET_ALL}\n"
            f"Time: {Fore.YELLOW}{packet_info.timestamp}{Style.RESET_ALL}\n"
            f"Source IP: {Fore.MAGENTA}{packet_info.src_ip}{Style.RESET_ALL}\n"
            f"Destination IP: {Fore.MAGENTA}{packet_info.dst_ip}{Style.RESET_ALL}\n"
            f"Protocol: {Fore.BLUE}{packet_info.protocol}{Style.RESET_ALL}\n"
            f"Source Port: {Fore.WHITE}{packet_info.src_port if packet_info.src_port is not None else 'N/A'}{Style.RESET_ALL}\n"
            f"Destination Port: {Fore.WHITE}{packet_info.dst_port if packet_info.dst_port is not None else 'N/A'}{Style.RESET_ALL}\n"
            f"Packet Length: {Fore.YELLOW}{packet_info.length} Bytes{Style.RESET_ALL}\n"
            f"{Fore.CYAN}{'=' * 50}{Style.RESET_ALL}\n"
        )

    def packet_callback(self, packet) -> None:
        """Callback function called for every captured packet."""
        self.packet_counter += 1
        packet_info = self.extract_packet_info(packet)

        output = self.format_packet_output(packet_info)
        print(output)
        self.logger.log_packet(packet_info)

    def start(self) -> None:
        """Start packet capture and run until the user stops with Ctrl+C."""
        print(f"{Fore.GREEN}Starting Basic Network Sniffer... Press Ctrl+C to stop.{Style.RESET_ALL}")

        try:
            sniff(prn=self.packet_callback, store=False, filter="ip", L2socket=conf.L3socket)
        except KeyboardInterrupt:
            print(f"\n{Fore.YELLOW}Capture stopped by user. Total packets: {self.packet_counter}{Style.RESET_ALL}")
        except PermissionError:
            print(f"{Fore.RED}Permission denied: run this script as Administrator or with elevated privileges.{Style.RESET_ALL}")
            sys.exit(1)
        except Exception as exc:
            print(f"{Fore.RED}An unexpected error occurred: {exc}{Style.RESET_ALL}")
            print(f"{Fore.YELLOW}If the error persists, install WinPcap/Npcap or use an elevated terminal.{Style.RESET_ALL}")
            sys.exit(1)


def main() -> None:
    """Program entry point for the Basic Network Sniffer."""
    packet_logger = PacketLogger()
    sniffer = PacketSniffer(packet_logger)
    sniffer.start()


if __name__ == "__main__":
    main()
