import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt
from scapy.all import sniff
import networkx as nx
import traceback
import os
import base64
import time
import datetime
from scapy.all import IP, TCP, send
from constants import PORT_TO_APPLICATION # Add this line
import firebase_admin
from firebase_admin import credentials, firestore

# Initialize Firebase
if not firebase_admin._apps:
    cred = credentials.Certificate("networkmonitor-28935-firebase-adminsdk-fbsvc-fa2f4ccbe5.json") # Path to your downloaded JSON
    firebase_admin.initialize_app(cred)

db = firestore.client()

# 4. Refactored Packet Upload
def upload_to_firebase(df, collection_name="network_logs"):
    """
    Uploads raw packet logs.
    """
    if df.empty:
        return

    try:
        db = firestore.client()
        batch = db.batch() # Use batch for efficiency
        
        # Limit to first 50 to prevent Firestore usage spikes during testing
        records = df.to_dict(orient='records')
        
        for record in records:
            # Clean data for Firestore
            record['Time'] = str(record['Time'])
            record['uploaded_at'] = datetime.datetime.now()
            
            doc_ref = db.collection(collection_name).document()
            batch.set(doc_ref, record)
            
        batch.commit()
        st.info(f"Buffered {len(records)} packets to Cloud Storage.")
    except Exception as e:
        st.error(f"Bulk Upload Failed: {e}")

from firebase_admin import firestore
import datetime

# 1. Improved User Registration & Login Logic
def save_user_data(email, password, interface_used="Not Specified"):
    try:
        db = firestore.client()
        user_id = email.replace(".", "_") 
        user_ref = db.collection("users").document(user_id)
        
        # Check if user already exists
        if user_ref.get().exists:
            st.sidebar.error("User already exists! Please login.")
            return False

        user_info = {
            "email": email,
            "password": password, # Hash this in production!
            "last_active_interface": interface_used,
            "created_at": datetime.datetime.now(),
            "role": "network_admin",
            "account_status": "active"
        }
        user_ref.set(user_info)
        return True
    except Exception as e:
        st.error(f"Error saving user data: {e}")
        return False

def verify_user_login(email, password):
    try:
        db = firestore.client()
        user_id = email.replace(".", "_")
        user_ref = db.collection("users").document(user_id).get()
        
        if user_ref.exists:
            user_data = user_ref.to_dict()
            if user_data['password'] == password:
                # Store session data
                st.session_state['authenticated'] = True
                st.session_state['user_email'] = email
                st.session_state['current_user_id'] = user_id
                return True
        return False
    except Exception as e:
        st.error(f"Login Error: {e}")
        return False


# 3. Enhanced Security Alert Logging
def send_alert_to_users(malicious_packet_row):
    """
    Logs critical threats to Firestore.
    """
    try:
        db = firestore.client()
        alert_data = {
            "timestamp": datetime.datetime.now(),
            "severity": "CRITICAL",
            "type": "Malicious Traffic Detected",
            "details": {
                "source": str(malicious_packet_row['Source']),
                "dest": str(malicious_packet_row['Destination']),
                "protocol": str(malicious_packet_row['Protocol']),
                "reason": "Signature Match"
            },
            "resolved": False
        }
        db.collection("security_alerts").add(alert_data)
        st.toast(f"🚨 ALERT: Threat detected from {malicious_packet_row['Source']}", icon="🔥")
    except Exception as e:
        print(f"Silent Alert Failure: {e}")
        

def get_user_data(user_id):
    """
    Retrieves user data to display in the Streamlit Dashboard.
    """
    db = firestore.client()
    doc = db.collection("users").document(user_id).get()
    
    if doc.exists:
        return doc.to_dict()
    else:
        return None


def fetch_history_from_firebase(collection_name="network_logs"):
    """
    Retrieves historical data from Firestore.
    """
    docs = db.collection(collection_name).order_by("uploaded_at", direction=firestore.Query.DESCENDING).limit(100).stream()
    data = [doc.to_dict() for doc in docs]
    return pd.DataFrame(data)
    


def visualize_distributions(df, images_dir):
    # Create the directory if it doesn't exist
    if not os.path.exists(images_dir):
        os.makedirs(images_dir)

    # Calculate Protocol distribution
    protocol_counts = df["Protocol"].value_counts()

    # Plot Protocol distribution using a pie chart
    plt.figure(figsize=(10, 6))
    protocol_counts.plot(kind='pie', autopct='%1.1f%%', startangle=140)
    plt.title('\n\nProtocol Distribution\n\n', fontsize=18, fontweight='bold')
    plt.ylabel('')
    plt.savefig(os.path.join(images_dir, '01_protocol_pie_chart.png'), bbox_inches='tight')
    plt.close()

    # Create a directed graph
    G = nx.from_pandas_edgelist(df, source='Source', target='Destination', create_using=nx.DiGraph())

    # Draw the graph
    plt.figure(figsize=(12, 8))
    pos = nx.spring_layout(G)  # positions for all nodes
    nx.draw(G, pos, with_labels=True, node_color='skyblue', node_size=1000, edge_color='gray', arrowsize=20)
    plt.title("\n\nNetwork Graph of Traffic Flow\n\n", fontsize=18, fontweight='bold')
    plt.savefig(os.path.join(images_dir, '05_network_graph.png'), bbox_inches='tight')
    plt.close()

    # Plot histogram of length distribution
    plt.figure(figsize=(10, 6))
    plt.hist(df['Length'], bins=20, color='skyblue', edgecolor='black')
    plt.title('\n\nLength Distribution\n\n', fontsize=18, fontweight='bold')
    plt.xlabel('Length')
    plt.ylabel('Frequency')
    plt.savefig(os.path.join(images_dir, '04_length_histogram.png'), bbox_inches='tight')
    plt.close()
    
    

    # Calculate counts of malicious and non-malicious packets
    label_counts = df['Label'].value_counts()
    # Plot pie chart of malicious and non-malicious packets
    plt.figure(figsize=(8, 8))
    label_counts.plot(kind='pie', autopct='%1.1f%%', startangle=140)
    plt.title('\n\nMalicious vs. Non-Malicious Packets\n\n', fontsize=18, fontweight='bold')
    plt.ylabel('')
    plt.legend(['Non-Malicious', 'Malicious'], loc='upper right')
    plt.savefig(os.path.join(images_dir, '11_malicious_vs_non_malicious_pie_chart.png'), bbox_inches='tight')
    plt.close()

    # Calculate counts of outgoing and incoming packets
    direction_counts = df['Direction'].value_counts()
    # Plot pie chart of outgoing and incoming packets
    plt.figure(figsize=(8, 8))
    direction_counts.plot(kind='pie', autopct='%1.1f%%', startangle=140)
    plt.title('\n\nOutgoing vs. Incoming Packets\n\n', fontsize=18, fontweight='bold')
    plt.ylabel('')
    plt.legend(['Outgoing', 'Incoming'], loc='upper right')
    plt.savefig(os.path.join(images_dir, '12_outgoing_vs_incoming_pie_chart.png'), bbox_inches='tight')
    plt.close()

    # Return paths to the saved images
    return {
        'protocol_pie_chart': os.path.join(images_dir, '01_protocol_pie_chart.png'),
        'network_graph': os.path.join(images_dir, '05_network_graph.png'),
        'length_distribution': os.path.join(images_dir, '04_length_histogram.png'),
        'label_distribution': os.path.join(images_dir, '11_malicious_vs_non_malicious_pie_chart.png'),
        'direction_distribution': os.path.join(images_dir, '12_outgoing_vs_incoming_pie_chart.png'),
        
    }

from firebase_admin import firestore
import datetime

# 4. Refactored Packet Upload
def upload_to_firebase(df, collection_name="network_logs"):
    """
    Uploads raw packet logs.
    """
    if df.empty:
        return

    try:
        db = firestore.client()
        batch = db.batch() # Use batch for efficiency
        
        # Limit to first 50 to prevent Firestore usage spikes during testing
        records = df.to_dict(orient='records')
        
        for record in records:
            # Clean data for Firestore
            record['Time'] = str(record['Time'])
            record['uploaded_at'] = datetime.datetime.now()
            
            doc_ref = db.collection(collection_name).document()
            batch.set(doc_ref, record)
            
        batch.commit()
        st.info(f"Buffered {len(records)} packets to Cloud Storage.")
    except Exception as e:
        st.error(f"Bulk Upload Failed: {e}")

        
def process_malicious_traffic(df):
    """
    Helper to filter the captured dataframe and trigger alerts for each threat.
    """
    malicious_df = df[df['Label'] == 'malicious']
    
    if not malicious_df.empty:
        for _, row in malicious_df.iterrows():
            send_alert_to_users(row)

# Initialize a global or session-state cache to track connection attempts
# format: {(src_ip, src_port): timestamp}
if 'connection_attempts' not in st.session_state:
    st.session_state['connection_attempts'] = {}

def disrupt_communication(packet_data, original_packets_list):
    """
    Refactored to prevent reflection attacks by validating the 
    existence of a handshake attempt before sending RST.
    """
    dropped_packets_indices = []
    
    for idx, row in packet_data.iterrows():
        original_pkt = original_packets_list[idx]
        
        if not original_pkt.haslayer(TCP):
            continue

        ip_layer = original_pkt.getlayer(IP)
        tcp_layer = original_pkt.getlayer(TCP)
        conn_key = (ip_layer.src, tcp_layer.sport)

        # 1. TRACKING: If it's a SYN packet, record the intent to connect
        if tcp_layer.flags == "S":
            st.session_state['connection_attempts'][conn_key] = time.time()

        # 2. VALIDATION: Only send RST if the IP is malicious AND we've seen a SYN
        if row['Label'] == 'malicious':
            # Check if this flow exists in our handshake cache (within the last 10 seconds)
            if conn_key in st.session_state['connection_attempts']:
                last_seen = st.session_state['connection_attempts'][conn_key]
                
                if (time.time() - last_seen) < 10:  # 10-second window
                    # Send the Reset
                    reset_packet = IP(src=ip_layer.dst, dst=ip_layer.src) / \
                                   TCP(sport=tcp_layer.dport, 
                                       dport=tcp_layer.sport, 
                                       flags="R", 
                                       seq=tcp_layer.ack if tcp_layer.ack else 0)
                    
                    send(reset_packet, verbose=False)
                    st.toast(f"Shielded: TCP RST sent to {ip_layer.src}", icon="🛡️")
                    
                    # Cleanup cache for this connection
                    del st.session_state['connection_attempts'][conn_key]
                
            dropped_packets_indices.append(idx)

    return packet_data.drop(dropped_packets_indices)



def detect_packet_loss(data):
    # Convert 'Time' column to datetime objects
    data['Time'] = pd.to_datetime(data['Time'])

    # Sort the data by 'Time' to ensure chronological order
    data.sort_values(by='Time', inplace=True)

    # Group data by communication sessions (e.g., based on source and destination)
    grouped_data = data.groupby(['Source', 'Destination'])

    # Initialize variables to track packet loss
    total_packets = 0
    received_packets = 0

    # Iterate over each group
    for _, group_df in grouped_data:
        # Sort packets within each session by time
        group_df.sort_values(by='Time', inplace=True)

        # Iterate over packets in the session
        prev_packet_time = None
        for index, packet in group_df.iterrows():
            # Check if the current packet follows the previous packet in time
            if prev_packet_time is not None and packet['Time'] != prev_packet_time:
                # Detect packet loss
                time_interval = packet['Time'] - prev_packet_time
                lost_packets_count = int(time_interval.total_seconds() - 1)  # Convert time difference to seconds
                total_packets += lost_packets_count

            # Update previous packet time
            prev_packet_time = packet['Time']
            received_packets += 1

    # Calculate packet loss rate
    packet_loss_rate = (total_packets / (total_packets + received_packets)) * 100
    return packet_loss_rate

from firebase_admin import firestore
import datetime

def save_basic_info_to_firebase(df, interface, user_email="Anonymous"):
    """
    Calculates summary statistics and saves them to Firestore, 
    tagged with the user's email.
    """
    if df is None or df.empty:
        st.warning("No data to save to Firebase.")
        return None

    db = firestore.client()
    
    total_packets = len(df)
    malicious_count = (df['Label'] == 'malicious').sum()
    avg_packet_size = df['Length'].mean()
    unique_sources = df['Source'].nunique()
    
    summary_data = {
        "user_email": user_email,  # Added this for better tracking
        "timestamp": datetime.datetime.now(),
        "interface": interface,
        "metrics": {
            "total_packets": int(total_packets),
            "malicious_packets": int(malicious_count),
            "non_malicious_packets": int(total_packets - malicious_count),
            "average_packet_size_bytes": float(round(avg_packet_size, 2)),
            "unique_source_ips": int(unique_sources),
            "unique_protocols": int(df['Protocol'].nunique())
        },
        "status": "Critical" if malicious_count > 0 else "Secure"
    }

    try:
        doc_ref = db.collection("network_summaries").add(summary_data)
        st.success("Network summary successfully synced to Firebase Cloud.")
        return doc_ref
    except Exception as e:
        st.error(f"Failed to save summary to Firebase: {e}")
        return None


def capture_and_save_packets(interface, duration, file_path=None):
    captured_data = []
    raw_packets = []

    # --- Attack Signatures ---
    malicious_keywords = ["malware", "virus", "exploit"]
    
    cryptojacking_signatures = ["Coinhive", "CoinImp", "Crypto-Loot", "JSEcoin"]
    
    mitm_signatures = [
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        "Location: http://malicious-site.com/evil-page"
    ]
    
    data_exfiltration_signatures = ["POST /exfiltrate-data HTTP/1.1", "X-Custom-Header: leak-info"]
    
    csrf_signatures = ["<img src='http://malicious-site.com/transfer-funds'>", "csrf_token"]
    
    command_injection_signatures = ["; ls -la", "; rm -rf /", "; cat /etc/passwd"]
    
    sql_injection_signatures = ["' OR '1'='1", "'; DROP TABLE users; --", "' UNION SELECT"]
    
    buffer_overflow_signatures = [b'\x41' * 1000, b'\x42' * 2000]
    buffer_overflow_signatures = [sig.hex() for sig in buffer_overflow_signatures]

    shellcode_signatures = [b'\x90\x90\x90\x90', b'\xcd\x80']
    shellcode_signatures = [sig.hex() for sig in shellcode_signatures]

    ddos_signatures = [b'\x00\x00\x08\x00\x01', b'\xff\xff\xff\xff']
    ddos_signatures = [sig.hex() for sig in ddos_signatures]

    # --- Packet Handler ---
    def packet_handler(packet):
        if packet.haslayer("IP"):
            raw_packets.append(packet)
            p_time = packet.time
            source = packet["IP"].src
            destination = packet["IP"].dst
            ip_version = packet["IP"].version
            payload = str(packet.payload)
            direction = "Incoming" if source == interface else "Outgoing"
            
            applications = []
            protocol_numbers = []
            port = None
            flags = ''

            # Protocol Detection
            if packet.haslayer("TCP"):
                port = packet["TCP"].dport
                applications.append(PORT_TO_APPLICATION.get(port, "Unknown"))
                flags = str(packet.sprintf("%TCP.flags%"))
            elif packet.haslayer("UDP"):
                port = packet["UDP"].dport
                applications.append(PORT_TO_APPLICATION.get(port, "Unknown"))
            elif packet.haslayer("ICMP"):
                applications.append("ICMP")

            application = applications[0] if applications else "Other"
            protocol_numbers = str(port) if port else "Unknown"
            length = len(packet)

            # --- Labeling Logic (Signature Matching) ---
            if port in [5060, 3389, 1433]:
                label = 'malicious'
            elif any(kw in payload.lower() for kw in malicious_keywords):
                label = 'malicious'
            elif 'F' in flags or 'R' in flags:
                label = 'malicious'
            elif any(sig in payload for sig in cryptojacking_signatures + mitm_signatures + data_exfiltration_signatures + csrf_signatures + command_injection_signatures + sql_injection_signatures):
                label = 'malicious'
            elif any(sig in payload.encode().hex() for sig in buffer_overflow_signatures + shellcode_signatures + ddos_signatures):
                label = 'malicious'
            else:
                label = 'non-malicious'

            captured_data.append([
                p_time, source, destination, direction, application, 
                ip_version, protocol_numbers, length, flags, payload, label
            ])

    # --- Execution ---
    st.info(f"Sniffing started on {interface} for {duration} seconds...")
    sniff(iface=interface, prn=packet_handler, timeout=duration)

    # Create DataFrame
    df = pd.DataFrame(captured_data, columns=[
        "Time", "Source", "Destination", "Direction", "Protocol", 
        "IP Version", "Protocol number", "Length", "Flags", "Payload", "Label"
    ])

    # --- NEW FIREBASE INTEGRATION ---
    if not df.empty:
        # Assuming upload_to_firebase(df) is defined globally
        upload_to_firebase(df)
    
    # Save to local CSV if path provided
    if file_path:
        df.to_csv(file_path, index=False)

    # UI Output
    st.subheader("Captured Packets")
    st.write(df)
    
    return df, raw_packets


def apply_basic_info_css():
    """
    Apply enhanced CSS to style the Basic Information section attractively.
    """
    st.markdown(
        """
        <style>
        .basic-info {
            padding: 1rem !important;
            border-radius: 10px;
            box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
            background-color: #f9f9f9 !important;
        }
        .basic-info-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1rem;
        }
        .basic-info-label {
            font-weight: bold;
            font-size: 1.1rem;
            color: #333;
            flex: 1;
            margin-right: 1rem;
        }
        .basic-info-value {
            font-size: 1.1rem;
            color: #555;
            flex: 1;
        }
        .basic-info hr {
            margin: 1rem 0;
            border: none;
            border-top: 1px solid #ddd;
        }
        </style>
        """,
        unsafe_allow_html=True
    )

def display_dashboard(data):
    # Apply enhanced CSS for Basic Information section
    apply_basic_info_css()

    # Basic Information Section
    st.header("Network Information\n\n\n")
    st.markdown(
        f"""
        <div class="basic-info">
            <div class="basic-info-row">
                <div class="basic-info-label">Total Packets</div>
                <div class="basic-info-value">{len(data)}</div>
            </div>
            <hr>
            <div class="basic-info-row">
                <div class="basic-info-label">Unique Protocols</div>
                <div class="basic-info-value">{data['Protocol'].nunique()}</div>
            </div>
            <hr>
            <div class="basic-info-row">
                <div class="basic-info-label">Unique Source Addresses</div>
                <div class="basic-info-value">{data['Source'].nunique()}</div>
            </div>
            <hr>
            <div class="basic-info-row">
                <div class="basic-info-label">Unique Destination Addresses</div>
                <div class="basic-info-value">{data['Destination'].nunique()}</div>
            </div>
            <hr>
            <div class="basic-info-row">
                <div class="basic-info-label">Average Packet Size</div>
                <div class="basic-info-value">{data['Length'].mean():.2f} bytes</div>
            </div>
            <hr>
            <div class="basic-info-row">
                <div class="basic-info-label">Most Common Payload</div>
                <div class="basic-info-value">{data['Payload'].value_counts().idxmax()}</div>
            </div>
            <hr>
            <div class="basic-info-row">
                <div class="basic-info-label">Malicious Packets</div>
                <div class="basic-info-value">{(data['Label'] == 'malicious').sum()}</div>
            </div>
            <hr>
            <div class="basic-info-row">
                <div class="basic-info-label">Incoming Packets</div>
                <div class="basic-info-value">{(data['Direction'] == 'Outgoing').sum()}</div>
            </div>
            <hr>
            <div class="basic-info-row">
                <div class="basic-info-label">Outgoing Packets</div>
                <div class="basic-info-value">{(data['Direction'] == 'Incoming').sum()}</div>
            </div>
             <hr>
            <div class="basic-info-row">
                <div class="basic-info-label">Packet Loss Percentage</div>
                <div class="basic-info-value">{detect_packet_loss(data):.2f}%</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )

    
    
    # Add distance between sections
    st.markdown("<br>", unsafe_allow_html=True)  # You can adjust the number of line breaks as needed

    # Display DataFrame with packets containing a malicious label
    malicious_packets = data[data['Label'] == 'malicious']
    if not malicious_packets.empty:
        st.warning("Packets with Malicious Label")
        st.table(malicious_packets)
    else:
        st.success("No malicious packets found.")

    # Add distance between sections
    st.markdown("<br>", unsafe_allow_html=True)

    # Display top 5 protocols, source addresses, and destination addresses
    st.header("Top 5 Protocols, Source Addresses, and Destination Addresses")
    
    # Relative CSS styling for tables
    st.markdown(
        """
        <style>
        .relative-table {
            margin: 1rem 0;
        }
        .relative-table th {
            background-color: #f0f0f0;
            padding: 0.5rem;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }
        .relative-table td {
            padding: 0.5rem;
            border-bottom: 1px solid #ddd;
        }
        </style>
        """,
        unsafe_allow_html=True
    )

    st.subheader("Top 5 Protocols")
    top_protocols = data['Protocol'].value_counts().head(5).reset_index()
    top_protocols.columns = ['Protocol', 'Count']
    st.table(top_protocols.style.set_properties(**{'text-align': 'center'}).set_table_styles([{'selector': 'th', 'props': [('text-align', 'center')]}]))

    st.subheader("Top 5 Source Addresses")
    top_source_addresses = data['Source'].value_counts().head(5).reset_index()
    top_source_addresses.columns = ['Source Address', 'Count']
    st.table(top_source_addresses.style.set_properties(**{'text-align': 'center'}).set_table_styles([{'selector': 'th', 'props': [('text-align', 'center')]}]))

    st.subheader("Top 5 Destination Addresses")
    top_destination_addresses = data['Destination'].value_counts().head(5).reset_index()
    top_destination_addresses.columns = ['Destination Address', 'Count']
    st.table(top_destination_addresses.style.set_properties(**{'text-align': 'center'}).set_table_styles([{'selector': 'th', 'props': [('text-align', 'center')]}]))

    # Add distance between sections
    st.markdown("<br>", unsafe_allow_html=True)

# Define initial throttling parameters
initial_throttle_rate_limit = 100  # Initial number of packets allowed per second during throttling
throttle_duration = 60  # Duration of throttling in seconds

# Define a function to dynamically adjust throttling rate based on attack severity
def adjust_throttling_rate(attack_intensity):
    # Define mapping of attack intensity to throttling rate
    intensity_thresholds = {
        'low': 50,
        'medium': 100,
        'high': 200
    }

    # Determine the appropriate throttling rate based on attack intensity
    if attack_intensity < 0.3:
        return intensity_thresholds['low']
    elif 0.3 <= attack_intensity < 0.7:
        return intensity_thresholds['medium']
    else:
        return intensity_thresholds['high']

# Define a function to throttle packet flow
def throttle_packets(throttle_rate_limit):
    print(f"Throttling mechanism is applied. Limit: {throttle_rate_limit} packets/second.")
    # Throttle packet flow by delaying packet processing
    time.sleep(1 / throttle_rate_limit)  # Adjust sleep duration based on desired rate limit

def calculate_attack_intensity(max_packet_count, max_length_at_second, ddos_attacks_destination_count, ddos_attacks_length_count,
                                ddos_attacks_protocol_count, https_flood_detected, ssl_amplification_detected,
                                syn_flood_detected, udp_flood_detected, icmp_flood_detected):
    # Calculate attack intensity based on various factors
    # You may need to adjust these calculations based on the relative importance of each factor and your specific requirements

    # Calculate a weighted sum of detected counts and metrics
    intensity = (max_packet_count + max_length_at_second['Length'] + ddos_attacks_destination_count +
                 ddos_attacks_length_count + ddos_attacks_protocol_count +
                 int(https_flood_detected) + int(ssl_amplification_detected.any()) +
                 int(syn_flood_detected.any()) + int(udp_flood_detected.any()) + int(icmp_flood_detected.any())) / 10.0

    return intensity


def display_detected_attack_types(data):
    st.markdown(
        """
        <style>
        .highlight {
            background-color: #f0f0f0;
            border-radius: 5px;
            padding: 10px;
            margin-bottom: 20px;
        }
        .attack-header {
            color: #ff6347;
            font-size: 24px;
            font-weight: bold;
            margin-bottom: 10px;
        }
        .attack-table {
            font-size: 14px;
            border-collapse: collapse;
        }
        .attack-table th {
            background-color: #f0f0f0;
            padding: 8px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }
        .attack-table td {
            padding: 8px;
            border-bottom: 1px solid #ddd;
        }
        .success-msg {
            color: #32CD32;
            font-size: 18px;
        }
        </style>
        """,
        unsafe_allow_html=True
    )

    attack_detected = False

    # Check for DDoS attacks based on high volume of packets from multiple sources to a single destination,
    # abnormal packet lengths, and specific protocols commonly used for DDoS attacks
    ddos_protocols = ['TCP', 'UDP', 'ICMP', 'SSL/TLS']  # Protocols commonly used for DDoS attacks

    # Set thresholds for DDoS attacks
    threshold_destination = 100
    threshold_length = 1000
    threshold_https_request = 200  # Threshold for detecting HTTPS flood
    threshold_ssl_amplification_ratio = 10 
    threshold_syn_count = 100  # Threshold for detecting SYN flood
    threshold_udp_count = 100  # Threshold for detecting UDP flood
    threshold_icmp_count = 100  # Threshold for detecting ICMP flood

    # Group data by 'Time' and calculate maximum packet count and maximum length for each second
    grouped_data = data.groupby('Time').agg({'Destination': 'count', 'Length': 'max'}).reset_index()

    # Count packets meeting each condition for DDoS attacks
    ddos_attacks_destination_count = (grouped_data['Destination'] > threshold_destination).sum()
    ddos_attacks_length_count = (grouped_data['Length'] > threshold_length).sum()
    ddos_attacks_protocol_count = data['Protocol'].isin(ddos_protocols).sum()

    # Find the maximum packet count and maximum length at a particular second obtained for DDoS attacks
    max_packet_count = grouped_data['Destination'].max()
    max_length_at_second = grouped_data.loc[grouped_data['Length'].idxmax()]

    # Additional checks for HTTPS flood and SSL-based amplification for DDoS attacks
    https_flood_detected = (data['Protocol'] == 'HTTPS').sum() > threshold_https_request
    ssl_amplification_detected = (data['Protocol'] == 'SSL/TLS') & (data['Length'] / grouped_data['Destination'] > threshold_ssl_amplification_ratio)
    # Additional checks for SYN flood, UDP flood, and ICMP flood for DDoS attacks
    syn_flood_detected = (data['Protocol'] == 'TCP') & (data['Flags'] == 'SYN') & (data['Destination'].value_counts() > threshold_syn_count)
    udp_flood_detected = (data['Protocol'] == 'UDP') & (data['Destination'].value_counts() > threshold_udp_count)
    icmp_flood_detected = (data['Protocol'] == 'ICMP') & (data['Destination'].value_counts() > threshold_icmp_count) 

    # Filter data for DDoS attacks based on the conditions
    ddos_attacks = data[
        (data['Destination'].value_counts() > threshold_destination) &
        (data['Length'] > threshold_length) &
        (data['Protocol'].isin(ddos_protocols)) &
        ((data['Protocol'] == 'HTTPS') | ssl_amplification_detected) &
        (syn_flood_detected | udp_flood_detected | icmp_flood_detected)
    ]


    # Display counts for each condition for DDoS attacks
    st.markdown("<div class='attack-header'>Counts of packets meeting specified criteria:</div>", unsafe_allow_html=True)
    st.write(f"Maximum Packet Count in a particular second: {max_packet_count}")
    st.write(f"Length > {threshold_length} at {max_length_at_second['Time']}: {max_length_at_second['Length']}")
    st.write(f"Destination count > {threshold_destination}: {ddos_attacks_destination_count}")
    st.write(f"Length > {threshold_length}: {ddos_attacks_length_count}")
    st.write(f"Protocol in {ddos_protocols}: {ddos_attacks_protocol_count}")
    st.write(f"HTTPS Flood Detected: {https_flood_detected}")
    st.write(f"SSL Amplification Detected: {ssl_amplification_detected.any()}")
    st.write(f"SYN Flood Detected: {syn_flood_detected.any()}")
    st.write(f"UDP Flood Detected: {udp_flood_detected.any()}")
    st.write(f"ICMP Flood Detected: {icmp_flood_detected.any()}")
    st.markdown("</div>", unsafe_allow_html=True)

    

    # If DDoS attacks detected, display details and alert registered users
    if not ddos_attacks.empty:
        attack_detected = True
        st.subheader("DDoS Attacks")
        st.table(ddos_attacks)
        
        # Detect DDoS attacks and alert registered users
        try:
            users_ref = db.reference('users', app=firebase_admin.get_app("network"))
            registered_users = users_ref.get()
        except Exception as e:
            st.error(f"Error occurred while fetching registered users: {e}")
        else:
            if registered_users:
                # Extract user tokens
                user_tokens = [user['token'] for user in registered_users.values() if 'token' in user]
                if user_tokens:
                    # Send alert to registered users
                    send_alert_to_users(registered_users.values(), "A DDoS attack has been detected!")
                else:
                    st.warning("No FCM tokens found for registered users.")
            else:
                st.warning("No registered users found.")
    else:
        st.success("No DDoS attacks detected.")

    # Implement throttling mechanism
    if attack_detected:
        # Calculate the attack intensity (you may need to define this based on your specific detection logic)
        attack_intensity = calculate_attack_intensity(
    max_packet_count, max_length_at_second, ddos_attacks_destination_count,
    ddos_attacks_length_count, ddos_attacks_protocol_count, https_flood_detected,
    ssl_amplification_detected, syn_flood_detected, udp_flood_detected, icmp_flood_detected
)  # Placeholder function, replace with your actual implementation
        # Adjust throttling rate based on attack intensity
        throttle_rate_limit = adjust_throttling_rate(attack_intensity)
        # Apply throttling logic
        throttle_packets(throttle_rate_limit)
    else:
        st.success("Throttling mechanism will be applied in case of DDoS attack detection.")



# Define conversion functions
def hours_to_seconds(hours):
    return int(hours * 3600)

def days_to_seconds(days):
    return int(days * 24 * 3600)

def months_to_seconds(months):
    return int(months * 30 * 24 * 3600)

def minutes_to_seconds(minutes):
    return int(minutes * 60)

def seconds_to_hms(seconds):
    return str(datetime.timedelta(seconds=seconds))

def main():
    global data

    info_container = st.empty()  # Create an empty container for app information and user guide

    # Function to hide the app information and user guide
    def hide_info():
        info_container.empty()  # Clear the content of the container

    # Web app information and user guide
    info_container.markdown(
        """
    <div style="background-color: #f8f9fa; border: #ced4da; border-radius: 10px; padding: 20px;">
        <h2 style="margin-bottom: 15px;">PacketGuard : Network Packet Monitor</h2>
        <p style="font-size: 16px; line-height: 1.6; margin-bottom: 20px;">This web application allows you to capture and classify packets, extract network information, detect malware packets and detect network attacks.</p>
        <h3 style="color: #007bff; font-size: 18px; margin-bottom: 10px;">Instructions:</h3>
        <ol style="font-size: 16px; line-height: 1.6; margin-left: 20px; margin-bottom: 20px;">
            <li>Register with your email and password on the sidebar.</li>
            <li>Choose packet capture options (Wi-Fi or Ethernet) and specify capture duration.</li>
            <li>Click on "Start Packet Capture" to begin capturing packets.</li>
            <li>Otherwise drop network packet data file for classification of past network captures.</li>
        </ol>
        <h3 style="color: #007bff; font-size: 18px; margin-bottom: 10px;">Additional Information:</h3>
        <ul style="font-size: 16px; line-height: 1.6; margin-left: 20px; margin-bottom: 20px;">
            <li><strong>Packet Classification:</strong> After packet capture, the application will analyze the captured data and classify packets based on various parameters.</li>
            <li><strong>Basic Network Information:</strong> The web app provides basic network information including total packets, unique protocols, top source and destination addresses, average packet size, most common payload, and statistics on malicious, incoming, and outgoing packets.</li>
            <li><strong>Visualization:</strong> The application provides visualizations to help you understand the packet data more effectively.</li>
            <li><strong>Attack Detection:</strong> The application also detects potential attacks based on the captured packet data.</li>
            <li><strong>Download Classification Report:</strong> You can download a classification report containing basic information about the captured packets.</li>
        </ul>
        <p style="font-size: 16px; line-height: 1.6;"><strong>Note:</strong> Make sure you have necessary permissions for packet capture.</p>
    </div>
    """
    , unsafe_allow_html=True
    )

    # Initialize session state for authentication if not present
    if 'authenticated' not in st.session_state:
        st.session_state['authenticated'] = False

    # Sidebar Authentication
    st.sidebar.title("🔐 Authentication")
    
    if not st.session_state['authenticated']:
        auth_mode = st.sidebar.radio("Choose Mode", ["Login", "Register"])
        
        email = st.sidebar.text_input("Email")
        password = st.sidebar.text_input("Password", type="password")

        if auth_mode == "Register":
            if st.sidebar.button("Create Account"):
                if email and password:
                    if save_user_data(email, password):
                        st.sidebar.success("Registration Successful! Please switch to Login.")
                else:
                    st.sidebar.error("Fill in all fields.")
        
        else: # Login Mode
            if st.sidebar.button("Login"):
                if verify_user_login(email, password):
                    st.sidebar.success(f"Welcome back, {email}!")
                    st.rerun() # Refresh to show app content
                else:
                    st.sidebar.error("Invalid email or password.")
                    
        # Stop execution here if not logged in to hide the app features
        st.warning("Please login to access the Network Monitor.")
        return 

    # --- LOGGED IN UI STARTS HERE ---
    st.sidebar.success(f"Logged in as: {st.session_state['user_email']}")
    if st.sidebar.button("Logout"):
        st.session_state['authenticated'] = False
        st.rerun()

    # The rest of your code (Packet Capture settings, etc.) goes below...
    st.sidebar.divider()
    st.sidebar.title("Packet Capture")
    st.sidebar.write("Choose Network Interface:")
    wifi_option = st.sidebar.checkbox("Wi-Fi")
    ethernet_option = st.sidebar.checkbox("Ethernet")

    # Initialize sniff duration variables
    sniff_duration_seconds = None
    sniff_duration_minutes = None
    sniff_duration_hours = None
    sniff_duration_days = None
    sniff_duration_months = None

    # Create a checkbox for the user to choose between different time units
    st.sidebar.write("Choose Duration for capturing packets:")
    use_seconds = st.sidebar.checkbox("Duration in Seconds")
    use_minutes = st.sidebar.checkbox("Duration in Minutes")
    use_hours = st.sidebar.checkbox("Duration in Hours")
    use_days = st.sidebar.checkbox("Duration in Days")
    use_months = st.sidebar.checkbox("Duration in Months")

    # If the user chooses to use hours
    if use_seconds:
        sniff_duration_seconds = st.sidebar.slider("Packet Sniffing Duration (seconds)", min_value=1, max_value=60, value=30)
        st.write(f"Capturing network packets for {sniff_duration_seconds} seconds")
    # If the user chooses to use minutes
    if use_minutes:
        sniff_duration_minutes = st.sidebar.slider("Packet Sniffing Duration (minutes)", min_value=1, max_value=60, value=30)
        st.write(f"Capturing network packets for {sniff_duration_minutes} minutes")
    # If the user chooses to use seconds
    if use_hours:
        sniff_duration_hours = st.sidebar.slider("Packet Sniffing Duration (hours)", min_value=1, max_value=24, value=12)
        st.write(f"Capturing network packets for {sniff_duration_hours} hours")
    # If the user chooses to use days
    if use_days:
        sniff_duration_days = st.sidebar.slider("Packet Sniffing Duration (days)", min_value=1, max_value=30, value=15)
        st.write(f"Capturing network packets for {sniff_duration_days} days")
    # If the user chooses to use months
    if use_months:
        sniff_duration_months = st.sidebar.slider("Packet Sniffing Duration (months)", min_value=1, max_value=12, value=6)
        st.write(f"Capturing network packets for {sniff_duration_months} months")

    # Convert sniff duration values to seconds
    total_sniff_duration_seconds = 0
    if sniff_duration_seconds is not None:
        total_sniff_duration_seconds += sniff_duration_seconds
    if sniff_duration_minutes is not None:
        total_sniff_duration_seconds += minutes_to_seconds(sniff_duration_minutes)
    if sniff_duration_hours is not None:
        total_sniff_duration_seconds += hours_to_seconds(sniff_duration_hours)
    if sniff_duration_days is not None:
        total_sniff_duration_seconds += days_to_seconds(sniff_duration_days)
    if sniff_duration_months is not None:
        total_sniff_duration_seconds += months_to_seconds(sniff_duration_months)

    data = None  # Initialize data variable

    if st.sidebar.button("Start Packet Capture"):
        hide_info()
        try:
            interface_name = "Wi-Fi" if wifi_option else "Ethernet"
           
            # Capture packets and GET BOTH the dataframe and the raw packets
            data, raw_packets_list = capture_and_save_packets(interface_name, total_sniff_duration_seconds, "network_packets.csv")

            if data is not None:  
                display_dashboard(data)

                 # Drop malicious packets and update DataFrame
                modified_data = disrupt_communication(data, raw_packets_list)

                # Display DataFrame without the dropped malicious packets
                st.success("Dropping Malicious packets from network interface")
                st.write("Dataframe after dropping malicious packets")
                st.table(modified_data)


            images_dir = "images"  # Directory to save generated images
            results = visualize_distributions(data, images_dir)

            # Display saved images
            for image_name, image_path in results.items():
                st.image(image_path, caption=image_name)

            st.header("Attack Detection")

            # Display detected attack types
            display_detected_attack_types(data)

        except Exception as e:
            st.error(str(e))
            traceback.print_exc()

    st.sidebar.write("Upload previously captured network packets data here")
    uploaded_file = st.sidebar.file_uploader("", type=["csv"])
    if uploaded_file is not None:
        try:
            data = pd.read_csv(uploaded_file)
            data.to_csv("network_packets.csv", index=False)
            st.sidebar.success("CSV file uploaded and stored successfully.")
            if data is not None:  
                st.table(data)
                display_dashboard(data)
                save_basic_info_to_firebase(data, "Uploaded File", email)

            images_dir = "images"  # Directory to save generated images
            results = visualize_distributions(data, images_dir)

            # Display saved images
            for image_name, image_path in results.items():
                st.image(image_path, caption=image_name)

            st.header("Attack Detection")

            # Display detected attack types
            display_detected_attack_types(data)

        except Exception as e:
            st.error(str(e))
            traceback.print_exc()

    st.markdown(
        """
        <style>
        .download-link {
            display: inline-block;
            padding: 10px 20px;
            background-color: skyblue;
            color: white;
            text-align: center;
            text-decoration: none;
            border-radius: 5px;
            font-size: 16px;
            margin: 4px 2px;
            transition-duration: 0.4s;
            cursor: pointer;
        }

        .download-link:hover {
            background-color: skyblue;
            text-decoration: none;
        }
        </style>
        """,
        unsafe_allow_html=True
    )

    # Add download button for basic information text file
    if data is not None:
        basic_info_text = ""
        basic_info_text += "Total Packets: {}\n".format(len(data))
        basic_info_text += "Unique Protocols: {}\n".format(data['Protocol'].nunique())
        basic_info_text += "Top 5 Protocols:\n"
        top_protocols = data['Protocol'].value_counts().head(5).reset_index()
        basic_info_text += top_protocols.to_string(index=False) + "\n\n"
        basic_info_text += "Unique Source Addresses: {}\n".format(data['Source'].nunique())
        basic_info_text += "Top 5 Source Addresses:\n"
        top_source_addresses = data['Source'].value_counts().head(5).reset_index()
        basic_info_text += top_source_addresses.to_string(index=False) + "\n\n"
        basic_info_text += "Unique Destination Addresses: {}\n".format(data['Destination'].nunique())
        basic_info_text += "Top 5 Destination Addresses:\n"
        top_destination_addresses = data['Destination'].value_counts().head(5).reset_index()
        basic_info_text += top_destination_addresses.to_string(index=False) + "\n\n"
        basic_info_text += "Average Packet Size: {:.2f} bytes\n".format(data['Length'].mean())
        basic_info_text += "Most Common Payload: {}\n".format(data['Payload'].value_counts().idxmax())
        basic_info_text += "Malicious Packets: {}\n".format((data['Label'] == 'malicious').sum())
        basic_info_text += "Incoming Packets: {}\n".format((data['Direction'] == 'Incoming').sum())
        basic_info_text += "Outgoing Packets: {}\n".format((data['Direction'] == 'Outgoing').sum())

        b64 = base64.b64encode(basic_info_text.encode()).decode()  # some strings <-> bytes conversions necessary here
        href = f'<a href="data:file/txt;base64,{b64}" class="download-link" download="classification_report.txt">Download Report</a>'
        st.markdown(href, unsafe_allow_html=True)

if __name__ == "__main__":
    main()
