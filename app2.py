import streamlit as st
import pandas as pd
import joblib
import subprocess
import re

# Set page layout and title
st.set_page_config(
    page_title="Government Public Wi-Fi Rogue Detector", 
    page_icon="📡", 
    layout="wide"
)

st.title("📡 Government Public Wi-Fi Rogue Detector")

# ==========================================
# 1. LOAD THE TRAINED MODEL PIPELINE
# ==========================================
@st.cache_resource
def load_model():
    return joblib.load('random_forest_model.pkl')

try:
    model = load_model()
    st.sidebar.success("✅ Model pipeline loaded!")
except Exception as e:
    st.error(f"❌ Error loading model file: {e}")
    st.stop()

# ==========================================
# 2. FAST WI-FI SCAN FUNCTION
# ==========================================
def scan_wifi_networks(target_gok_only=True):
    try:
        # Run netsh with a quick timeout so it never hangs indefinitely
        raw_output = subprocess.check_output(
            ["netsh", "wlan", "show", "networks", "mode=bssid"], 
            shell=True, 
            text=True, 
            encoding='latin-1',
            errors='ignore',
            timeout=5  # Forces exit if Windows hangs longer than 5 seconds
        )
        
        networks = []
        current_ssid = None
        current_bssid = None
        current_signal_pct = None
        current_channel = 1
        current_security = "Open"
        
        TARGET_GOK_SSIDS = ['gok_wifi', 'gok_public_wifi', 'gkonnect hotspot']
        
        for line in raw_output.split('\n'):
            line = line.strip()
            
            if line.startswith("SSID "):
                parts = line.split(":", 1)
                if len(parts) > 1:
                    current_ssid = parts[1].strip()
            
            elif line.startswith("Authentication"):
                parts = line.split(":", 1)
                if len(parts) > 1:
                    auth = parts[1].strip()
                    current_security = "Open" if "Open" in auth else "WPA2-PSK"
            
            elif line.startswith("BSSID "):
                parts = line.split(":", 1)
                if len(parts) > 1:
                    current_bssid = parts[1].strip().lower()
            
            elif line.startswith("Signal"):
                parts = line.split(":", 1)
                if len(parts) > 1:
                    pct_str = re.sub(r'[^\d]', '', parts[1])
                    if pct_str:
                        current_signal_pct = int(pct_str)
            
            elif line.startswith("Channel"):
                parts = line.split(":", 1)
                if len(parts) > 1:
                    chan_str = re.sub(r'[^\d]', '', parts[1])
                    if chan_str:
                        current_channel = int(chan_str)
            
            if current_bssid and current_signal_pct is not None and current_ssid:
                ssid_lower = current_ssid.lower()
                
                if not target_gok_only or (ssid_lower in TARGET_GOK_SSIDS):
                    rssi_dbm = int((current_signal_pct / 2) - 100)
                    networks.append({
                        'SSID (Wi-Fi Name)': current_ssid,
                        'BSSID (MAC Address)': current_bssid,
                        'RSSI (Signal Strength)': rssi_dbm,
                        'Channel': current_channel,
                        'Security': current_security
                    })
                
                current_bssid = None
                current_signal_pct = None

        df_scan = pd.DataFrame(networks)
        if not df_scan.empty:
            df_scan = df_scan.drop_duplicates(subset=['BSSID (MAC Address)'])
        return df_scan

    except subprocess.TimeoutExpired:
        st.error("⏰ Wi-Fi scan timed out. Windows took too long to return network data.")
        return pd.DataFrame()
    except Exception as e:
        st.error(f"Failed to scan airwaves: {e}")
        return pd.DataFrame()

# ==========================================
# 3. USER INTERFACE
# ==========================================
tab1, tab2 = st.tabs(["📡 Targeted Scan", "🎛️ Manual Input Simulation"])

with tab1:
    st.subheader("Government Public Wi-Fi Scanner")
    st.info("Filtering for **GOK_WIFI**, **GOK_PUBLIC_WIFI**, and **GKonnect Hotspot**.")
    
    scan_all = st.checkbox("Include all other available Wi-Fi networks too")

    # The scan will ONLY run when this button is clicked
    if st.button("🔄 Scan Nearby Networks Now", use_container_width=True):
        with st.spinner("Scanning Wi-Fi channels..."):
            scanned_df = scan_wifi_networks(target_gok_only=not scan_all)
            
            if scanned_df.empty:
                st.warning("⚠️ No matching Wi-Fi networks were detected nearby.")
            else:
                predictions = model.predict(scanned_df)
                probabilities = model.predict_proba(scanned_df)
                
                scanned_df['Status'] = ['🔴 ROGUE DETECTED' if p == 1 else '🟢 GENUINE' for p in predictions]
                scanned_df['Rogue Risk (%)'] = [round(prob[1] * 100, 1) for prob in probabilities]
                
                c1, c2 = st.columns(2)
                c1.metric("APs Found", len(scanned_df))
                c2.metric("Rogue Threats Detected", sum(predictions), delta_color="inverse")
                
                st.dataframe(scanned_df, use_container_width=True)

with tab2:
    st.subheader("Manual Input Testing")
    col1, col2 = st.columns(2)

    with col1:
        ssid = st.text_input("SSID (Wi-Fi Name)", value="GOK_PUBLIC_WIFI")
        bssid = st.text_input("BSSID (MAC Address)", value="e4:9d:73:b6:0d:ec")
        security = st.selectbox("Security Type", options=["Open", "WPS", "WPA2-PSK", "WPA3"])

    with col2:
        rssi = st.slider("RSSI (Signal Strength in dBm)", min_value=-100, max_value=-20, value=-45)
        channel = st.number_input("Channel", min_value=1, max_value=165, value=40, step=1)

    if st.button("🔍 Analyze Manual Input", use_container_width=True):
        input_data = pd.DataFrame([{
            'SSID (Wi-Fi Name)': ssid,
            'BSSID (MAC Address)': bssid,
            'RSSI (Signal Strength)': rssi,
            'Channel': channel,
            'Security': security
        }])

        prediction = model.predict(input_data)[0]
        probabilities = model.predict_proba(input_data)[0]
        
        st.markdown("---")
        if prediction == 1:
            st.error("⚠️ **ROGUE / EVIL TWIN DETECTED!**")
            st.metric(label="Rogue Confidence", value=f"{probabilities[1]*100:.1f}%")
        else:
            st.success("🟢 **GENUINE ACCESS POINT**")
            st.metric(label="Genuine Confidence", value=f"{probabilities[0]*100:.1f}%")