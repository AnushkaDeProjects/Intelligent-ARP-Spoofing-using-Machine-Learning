import time
import joblib
import sys
import statistics
import warnings
import pandas as pd
from scapy.all import sniff, ARP
import matplotlib.pyplot as plt
from matplotlib.animation import FuncAnimation
from threading import Thread

# Suppress sklearn warnings about feature names
warnings.filterwarnings("ignore", category=UserWarning)

# ==========================================
# CONFIGURATION
# ==========================================
WINDOWS_INTERFACE = "Ethernet 3" 
WINDOW_SIZE = 2.0  # Look at the last 2 seconds of traffic
# ==========================================

try:
    model = joblib.load("arp_model.pkl")
    print("[+] Model loaded successfully.")
    print(f"[*] Monitoring {WINDOWS_INTERFACE} in High-Responsiveness Mode...")
except Exception as e:
    print(f"[-] Error loading model: {e}")
    sys.exit()

# Shared Global Data
plot_data = pd.DataFrame(columns=['pkts', 'piat', 'status'])
all_packet_timestamps = [] 

def process_packet(pkt):
    """Background thread function to catch every ARP packet"""
    global all_packet_timestamps
    if ARP in pkt:
        all_packet_timestamps.append(float(pkt.time))

def analyze_network():
    """Independent thread that evaluates network health every 1 second"""
    global all_packet_timestamps, plot_data
    
    while True:
        now = time.time()
        
        # 1. SLIDING WINDOW: Remove timestamps older than 2 seconds
        all_packet_timestamps = [t for t in all_packet_timestamps if now - t <= WINDOW_SIZE]
        pkts = len(all_packet_timestamps)
        
        # 2. LOGIC GUARD: If there's barely any traffic, it's NOT an attack
        # This prevents the "0.0 PIAT" ghost attacks when traffic stops.
        if pkts <= 3:
            status = 'Normal'
            piat = 0.0
        else:
            # Sort timestamps for accurate gap calculation
            sorted_ts = sorted(all_packet_timestamps)
            gaps = [sorted_ts[i] - sorted_ts[i-1] for i in range(1, len(sorted_ts))]
            piat = statistics.mean(gaps) * 1000

            # 3. AI CLASSIFICATION
            # Features: [Total Packets, Duration (ms), Mean PIAT (ms), Mean Packet Size]
            live_features = [pkts, WINDOW_SIZE * 1000, piat, 60.0]
            pred = model.predict([live_features])[0]
            status = 'Attack' if pred == 1 else 'Normal'
        
        # 4. Update the Dashboard history (Keep last 30 seconds of history)
        new_row = pd.DataFrame([{'pkts': pkts, 'piat': piat, 'status': status}])
        plot_data = pd.concat([plot_data, new_row], ignore_index=True).tail(30)
        
        time.sleep(1) # Re-analyze the flow every second

# --- UI Setup ---
fig, ax = plt.subplots(figsize=(10, 6))

def update_ui(i):
    if plot_data.empty: return
    ax.clear()
    
    # Visual Zones
    ax.axhspan(0, 50, color='red', alpha=0.1) # Dangerously fast speed
    ax.axvspan(500, 10000, color='red', alpha=0.1) # Dangerously high volume
    
    # Plot historical points
    colors = plot_data['status'].map({'Normal': 'green', 'Attack': 'red'})
    ax.scatter(plot_data['pkts'], plot_data['piat'], c=colors, s=120, edgecolor='white', linewidth=1)

    # Dynamic Title and Labels
    latest = plot_data.iloc[-1]
    title_col = 'red' if latest['status'] == 'Attack' else 'green'
    ax.set_title(f"SYSTEM STATUS: {latest['status'].upper()}\nPackets in Window: {latest['pkts']}", 
                 color=title_col, fontsize=16, fontweight='bold')
    
    ax.set_xlabel('Packet Volume (Last 2 Seconds)')
    ax.set_ylabel('Traffic Speed (Mean PIAT in ms)')
    
    # Fixed limits so the graph doesn't jump around during the demo
    ax.set_xlim(-100, 8000)
    ax.set_ylim(-10, 1200)
    ax.grid(True, linestyle='--', alpha=0.6)

# --- Start the Engine ---
# Thread 1: The Sniffer (Layer 2 listener)
sniffer_t = Thread(target=lambda: sniff(iface=WINDOWS_INTERFACE, filter="arp", prn=process_packet))
sniffer_t.daemon = True
sniffer_t.start()

# Thread 2: The Logic/AI Analyzer
analysis_t = Thread(target=analyze_network)
analysis_t.daemon = True
analysis_t.start()

# Main Thread: The Animation/UI
ani = FuncAnimation(fig, update_ui, interval=1000, cache_frame_data=False)
plt.tight_layout()
plt.show()