from scapy.all import sniff, IP, TCP, UDP, ICMP


# Function to process each captured packet
def packet_callback(packet):

    print("\n==============================")
    print(" New Packet Captured ")
    print("==============================")

    # Check if packet contains IP layer
    if packet.haslayer(IP):

        # Extract Source and Destination IP
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        print(f"Source IP      : {src_ip}")
        print(f"Destination IP : {dst_ip}")

        # Detect Protocol Type
        if packet.haslayer(TCP):
            print("Protocol       : TCP")

        elif packet.haslayer(UDP):
            print("Protocol       : UDP")

        elif packet.haslayer(ICMP):
            print("Protocol       : ICMP")

        else:
            print("Protocol       : Other")

        # Extract Payload Data
        payload = bytes(packet.payload)

        print(f"Payload Size   : {len(payload)} bytes")

        try:
            print(f"Payload Data   : {payload[:50]}")
        except:
            print("Could not decode payload")


# Main Program
print("===================================")
print(" Starting Network Packet Sniffer ")
print("===================================")
print("Press CTRL + C to Stop\n")

# Start Packet Sniffing
sniff(prn=packet_callback, store=False)