import time
import joblib
import sys
import statistics
import warnings
from scapy.all import sniff, ARP

# Suppress sklearn warnings
warnings.filterwarnings("ignore", category=UserWarning)

# ==========================================
# CONFIGURATION
# ==========================================
WINDOWS_INTERFACE = "Ethernet 3" 
# ==========================================

try:
    model = joblib.load("arp_model.pkl")
    print("[+] Successfully loaded Flow-Based Kaggle Brain.")
except FileNotFoundError:
    print("[-] Error: 'arp_model.pkl' not found.")
    sys.exit()

# Memory to store packet data for the current 5-second window
packet_times = []
packet_sizes = []
window_start_time = time.time()
anomaly_count = 0

def calculate_mean_piat(times_list):
    """Calculates the Packet Inter-Arrival Time in milliseconds"""
    if len(times_list) < 2: 
        return 0.0
    # Calculate gap between each consecutive packet
    gaps = [times_list[i] - times_list[i-1] for i in range(1, len(times_list))]
    # Return the mean of the gaps, converted to milliseconds
    return statistics.mean(gaps) * 1000

def process_live(pkt):
    global window_start_time, packet_times, packet_sizes, anomaly_count

    if ARP in pkt:
        packet_times.append(float(pkt.time))
        
        # Apply the Kaggle 60-byte padding fix to the length
        packet_sizes.append(max(len(pkt), 60))

    # Every 5 seconds, process the flow and ask the model
    if time.time() - window_start_time >= 5:
        if len(packet_times) > 0:
            
            # --- 1. bidirectional_packets ---
            total_packets = len(packet_times)
            
            # --- 2. bidirectional_duration_ms ---
            duration_s = max(packet_times) - min(packet_times)
            duration_ms = duration_s * 1000
            
            # --- 3. bidirectional_mean_piat_ms ---
            mean_piat_ms = calculate_mean_piat(packet_times)
            
            # --- 4. bidirectional_mean_ps ---
            mean_ps = statistics.mean(packet_sizes)

            # MUST match the exact order of your new training script
            live_features = [total_packets, duration_ms, mean_piat_ms, mean_ps]
            
            # Predict
            prediction = model.predict([live_features])[0]
            
            if prediction == 1:
                anomaly_count += 1
                sys.stdout.write(f"\r[!!!] FLOOD DETECTED: {total_packets} packets in {round(duration_ms)}ms! (Alerts: {anomaly_count}) [!!!]\n")
                sys.stdout.flush()
            else:
                sys.stdout.write(f"\r[+] Network Secure. Window Traffic: {total_packets} ARP packets.   ")
                sys.stdout.flush()

        # Reset the memory for the next 5-second window
        packet_times.clear()
        packet_sizes.clear()
        window_start_time = time.time()

print(f"[*] Monitoring live flow traffic on {WINDOWS_INTERFACE}...")
print("[*] Evaluating network health every 5 seconds... (Press Ctrl+C to stop)")

sniff(iface=WINDOWS_INTERFACE, filter="arp", prn=process_live)