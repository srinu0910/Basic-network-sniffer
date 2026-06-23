# Basic Network Sniffer

A beginner-friendly Python project that captures network traffic in real time using Scapy and displays packet details in a readable format.

## Project Overview

This internship-level project builds a basic network sniffer that:
- captures live packets from the network interface
- extracts timestamp, source/destination IP, protocol, ports, and length
- displays packet details in a clean colored output
- saves the packet log to `logs/packets.log`
- counts the total number of captured packets
- handles exceptions and responds to `Ctrl+C`

## Prerequisites

- Python 3.10+
- Windows environment (run as Administrator for packet capture)
- `scapy`
- `colorama`

## Installation

Open a terminal in the `network_sniffer` folder and run:

```bash
pip install scapy
pip install colorama
```

 or install from `requirements.txt`:

```bash
pip install -r requirements.txt
```

## Running the Sniffer

```bash
python network_sniffer.py
```

To stop capturing, press `Ctrl+C`.

## Files Included

- `network_sniffer.py` - main application
- `packet_logger.py` - packet logging utility
- `requirements.txt` - required Python packages
- `README.md` - project documentation
- `logs/packets.log` - captured packet history

## How Packet Sniffing Works

Packet sniffing is the process of capturing and analyzing packets as they move through a network interface. A sniffer listens to traffic and extracts packet details without modifying the data.

### How Scapy Captures Packets

Scapy uses low-level OS packet capture APIs to intercept packets on the network interface. It constructs Python objects from raw packet data and makes protocol parsing easy with built-in packet layers.

### Protocol Basics

- **TCP**: Connection-oriented transport layer protocol. Used for reliable, ordered delivery (e.g. HTTPS, SSH).
- **UDP**: Connectionless transport layer protocol. Used for lightweight traffic with minimal overhead (e.g. DNS, VoIP).
- **ICMP**: Internet Control Message Protocol used for network diagnostics and control messages (e.g. ping).

### TCP/IP Layer Involved

The sniffer primarily inspects the IP layer (network layer) and the transport layer (TCP/UDP/ICMP). The main layers involved are:
- Layer 3: IP (Internet Protocol)
- Layer 4: TCP/UDP/ICMP (Transport Protocols)

## Cybersecurity Use Cases

- Detecting suspicious traffic patterns
- Monitoring network services and protocol usage
- Troubleshooting connectivity problems
- Learning how attackers use packet-level tools

## Ethical Considerations

Packet sniffing can expose sensitive information. Always:
- get permission before capturing traffic
- work only on networks you own or are authorized to monitor
- avoid capturing private data without explicit consent

## Code Walkthrough

### `network_sniffer.py`

- Imports required modules and initializes terminal colors.
- Defines a `PacketSniffer` class for modular packet collection and display.
- `extract_packet_info()` parses packet layers and returns a structured object.
- `packet_callback()` formats output and logs each packet.
- `main()` starts the sniffer and handles `KeyboardInterrupt` and other exceptions.

### `packet_logger.py`

- Uses `PacketInfo` dataclass to store packet metadata.
- Creates a logs directory and log file automatically.
- Appends formatted packet entries to `logs/packets.log`.

## Future Enhancements

- Add command-line options for interface selection and packet count limit
- Support IPv6 packet fields
- Filter packets by protocol, IP address, or port
- Add a GUI or web dashboard for real-time monitoring
- Write logs in CSV or JSON formats for easier analysis
- Add packet statistics charts or histograms

## Interview / Viva Questions

1. **What is packet sniffing?**
   - Packet sniffing is capturing network packets in transit to analyze headers and payloads.

2. **How does Scapy capture packets?**
   - Scapy uses OS packet capture APIs to intercept network traffic and decode packet layers into Python objects.

3. **What are TCP, UDP, and ICMP?**
   - TCP is a reliable connection-oriented transport protocol. UDP is a fast connectionless transport protocol. ICMP is used for diagnostics and control messages.

4. **Which TCP/IP layer does this sniffer inspect?**
   - It inspects Layer 3 (IP) and Layer 4 (transport protocols such as TCP, UDP, ICMP).

5. **What are cybersecurity use cases for packet sniffing?**
   - Network monitoring, intrusion detection, performance troubleshooting, and threat analysis.

6. **What ethical rules apply to packet sniffing?**
   - Only capture traffic on authorized networks, avoid intercepting private data, and respect privacy and compliance requirements.
