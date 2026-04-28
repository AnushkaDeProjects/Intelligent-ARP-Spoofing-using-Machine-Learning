import time
import csv
import sys
import statistics
import os
from scapy.all import sniff, ARP

# ==========================================
# CONFIGURATION
# ==========================================
WINDOWS_INTERFACE = "Ethernet 3"
# CHANGE THIS BEFORE RUNNING! ("normal" OR "arp_spoofing")
LABEL = "arp_spoofing" 
# ==========================================

csv_file = "custom_arp_dataset.csv"
headers = [
    "bidirectional_packets", "bidirectional_duration_ms", 
    "bidirectional_mean_piat_ms", "bidirectional_mean_ps", "label"
]

# Create file and write headers if it doesn't exist
if not os.path.exists(csv_file):
    with open(csv_file, mode='w', newline='') as file:
        writer = csv.writer(file)
        writer.writerow(headers)

packet_times = []
packet_sizes = []
window_start_time = time.time()
rows_logged = 0

def calculate_mean_piat(times_list):
    """Calculates Packet Inter-Arrival Time in milliseconds"""
    if len(times_list) < 2: return 0.0
    gaps = [times_list[i] - times_list[i-1] for i in range(1, len(times_list))]
    return statistics.mean(gaps) * 1000

def process_packet(pkt):
    global window_start_time, packet_times, packet_sizes, rows_logged

    if ARP in pkt:
        packet_times.append(float(pkt.time))
        # Enforce 60-byte minimum for physical ethernet realism
        packet_sizes.append(max(len(pkt), 60))

    # Every 5 seconds, calculate flow stats and save to CSV
    if time.time() - window_start_time >= 5:
        if len(packet_times) > 0:
            total_packets = len(packet_times)
            
            if total_packets > 1:
                duration_ms = (max(packet_times) - min(packet_times)) * 1000
            else:
                duration_ms = 0.0
                
            mean_piat_ms = calculate_mean_piat(packet_times)
            mean_ps = statistics.mean(packet_sizes)

            # Write the row
            with open(csv_file, mode='a', newline='') as file:
                writer = csv.writer(file)
                writer.writerow([total_packets, round(duration_ms, 2), round(mean_piat_ms, 4), round(mean_ps, 2), LABEL])
            
            rows_logged += 1
            sys.stdout.write(f"\r[+] Logged Window #{rows_logged} -> Pkts: {total_packets} | PIAT: {round(mean_piat_ms, 2)}ms | Label: {LABEL}   ")
            sys.stdout.flush()

        # Reset for next 5 seconds
        packet_times.clear()
        packet_sizes.clear()
        window_start_time = time.time()

print(f"[*] Starting Custom Flow Collector on {WINDOWS_INTERFACE}...")
print(f"[*] Currently gathering data for label: [{LABEL.upper()}]")
print("[*] Leave this running... (Press Ctrl+C to stop)")

sniff(iface=WINDOWS_INTERFACE, filter="arp", prn=process_packet)