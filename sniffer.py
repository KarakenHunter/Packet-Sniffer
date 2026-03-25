from scapy.all import *

def process_packet(packet):
    print("\n-----------------------------")

    # IP Layer
    if packet.haslayer('IP'):
        ip = packet['IP']
        print(f"[IP] {ip.src} → {ip.dst}")

    # Protocol Detection
    if packet.haslayer('TCP'):
        print("[Protocol] TCP")

    elif packet.haslayer('UDP'):
        print("[Protocol] UDP")

    # DNS Detection
    if packet.haslayer('DNS'):
        try:
            query = packet['DNS'].qd.qname.decode()
            print(f"[DNS] Query: {query}")
        except:
            pass

    # HTTP Detection (Raw payload)
    if packet.haslayer('Raw'):
        payload = packet['Raw'].load

        if b"GET" in payload or b"POST" in payload:
            try:
                print("[HTTP] Request Detected")
                print(payload.decode(errors="ignore")[:100])
            except:
                pass

sniff(prn=process_packet, store=False)