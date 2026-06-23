from scapy.all import sniff

print("Capturing 5 packets...")
sniff(count=5)

print("Done!")