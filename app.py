import os
import struct
import random
from datetime import datetime
import streamlit as st
import pandas as pd
import plotly.express as px
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag

st.set_page_config(page_title='SIMS | Secure Monitoring', page_icon='🛡️', layout='wide')

class Session:
    def __init__(self, bits):
        self.bits = bits
        server = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        device = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        # Trusted public keys are provisioned directly in this local simulation.
        oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
        key = AESGCM.generate_key(bit_length=bits)
        self.sid = os.urandom(16)
        challenge = os.urandom(32)
        wrapped = server.public_key().encrypt(key, oaep)
        transcript = b'node-01' + self.sid + challenge + wrapped
        signature = device.sign(transcript, pss, hashes.SHA256())
        device.public_key().verify(signature, transcript, pss, hashes.SHA256())
        recovered = server.decrypt(wrapped, oaep)
        assert recovered == key
        self.sender = AESGCM(key)
        self.receiver = AESGCM(recovered)
        self.aad = b'node-01' + self.sid
        self.prefix = os.urandom(4)
        self.counter = 0
        self.last = -1
        self.packet = None
        self.accepted = 0
        self.rejected = 0
        self.history = []
        self.events = []
        self.log('SESSION', 'RSA-OAEP key recovered; RSA-PSS signature verified')

    def log(self, status, message):
        self.events.insert(0, {'Time': datetime.now().strftime('%H:%M:%S'), 'Status': status, 'Event': message})
        self.events = self.events[:100]

    def create_packet(self):
        values = (random.uniform(22, 28), random.uniform(225, 235), random.uniform(1, 4))
        payload = struct.pack('!ddd104x', *values)
        nonce = self.prefix + self.counter.to_bytes(8, 'big')
        self.counter += 1
        return nonce + self.sender.encrypt(nonce, payload, self.aad)

    def receive(self, packet, wrong_key=False):
        nonce, ciphertext = packet[:12], packet[12:]
        try:
            receiver = AESGCM(AESGCM.generate_key(bit_length=self.bits)) if wrong_key else self.receiver
            payload = receiver.decrypt(nonce, ciphertext, self.aad)
        except InvalidTag:
            self.rejected += 1
            self.log('REJECTED', 'Invalid authentication tag')
            return False
        seq = int.from_bytes(nonce[4:], 'big')
        if nonce[:4] != self.prefix or seq <= self.last:
            self.rejected += 1
            self.log('REJECTED', 'Replay or invalid sequence detected')
            return False
        self.last = seq
        t, v, a = struct.unpack('!ddd104x', payload)
        self.accepted += 1
        self.history.append({'Time': datetime.now(), 'Temperature (°C)': t, 'Voltage (V)': v, 'Current (A)': a})
        self.history = self.history[-120:]
        self.log('ACCEPTED', f'Message {seq}: authenticated and decrypted')
        return True

    def send(self):
        packet = self.create_packet()
        if self.receive(packet):
            self.packet = packet

    def tamper(self):
        packet = bytearray(self.create_packet())
        packet[12] ^= 1
        return self.receive(bytes(packet))

    def replay(self):
        if self.packet is None:
            self.send()
        return self.receive(self.packet)

st.sidebar.title('🛡️ SIMS')
st.sidebar.caption('Secure Intelligent Monitoring System')
page = st.sidebar.radio('Navigation', ['Dashboard', 'Attack simulation', 'Performance analysis', 'Architecture'])
bits = st.sidebar.selectbox('AES key size', [128, 256])


import time

# Session initialization
reset = st.sidebar.button("Reset session")

if (
    "crypto_session" not in st.session_state
    or st.session_state.crypto_session.bits != bits
    or reset
):
    st.session_state.crypto_session = Session(bits)

session = st.session_state.crypto_session

st.sidebar.divider()
st.sidebar.success("Cryptographic session active")
st.sidebar.caption(f"AES-{bits}-GCM | RSA-2048")

# DASHBOARD
if page == "Dashboard":
    st.title("Secure Monitoring Dashboard")
    st.caption("Real-time simulated IoT telemetry")

    live = st.toggle("Live monitoring", value=True)

    @st.fragment(run_every=1 if live else None)
    def monitoring():
        if live or not session.history:
            session.send()

        latest = session.history[-1]

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "Temperature",
            f"{latest['Temperature (°C)']:.2f} °C",
            border=True
        )
        c2.metric(
            "Voltage",
            f"{latest['Voltage (V)']:.2f} V",
            border=True
        )
        c3.metric(
            "Current",
            f"{latest['Current (A)']:.2f} A",
            border=True
        )

        st.subheader("Live telemetry")

        df = pd.DataFrame(session.history)

        for column, color in [
            ("Temperature (°C)", "#A78BFA"),
            ("Voltage (V)", "#60A5FA"),
            ("Current (A)", "#34D399")
        ]:
            fig = px.line(
                df,
                x="Time",
                y=column,
                markers=True,
                color_discrete_sequence=[color]
            )
            fig.update_layout(
                height=230,
                margin=dict(l=10, r=10, t=10, b=10)
            )
            st.plotly_chart(
                fig,
                use_container_width=True,
                key=column
            )

        st.subheader("Cryptographic security")

        c1, c2, c3 = st.columns(3)
        c1.metric("Payload size", "128 B", border=True)
        c2.metric("Encrypted packet", "156 B", border=True)
        c3.metric("AES key size", f"{bits} bits", border=True)

        c1, c2 = st.columns(2)
        c1.metric("Accepted messages", session.accepted)
        c2.metric("Rejected messages", session.rejected)

        st.subheader("Security event log")
        st.dataframe(
            pd.DataFrame(session.events),
            use_container_width=True,
            hide_index=True
        )

    monitoring()

# ATTACK SIMULATION
elif page == "Attack simulation":
    st.title("Cybersecurity Attack Simulation")
    st.caption("Controlled security validation environment")

    st.info(
        "All attacks are simulated locally against "
        "synthetic telemetry packets."
    )

    c1, c2, c3 = st.columns(3)

    with c1:
        st.subheader("Tampering")
        st.write("Modify an encrypted message.")
        if st.button("Simulate tampering"):
            if not session.tamper():
                st.success("Tampered message rejected.")
            else:
                st.error("Security validation failed.")

    with c2:
        st.subheader("Replay attack")
        st.write("Resend a previously accepted packet.")
        if st.button("Simulate replay"):
            if not session.replay():
                st.success("Replay attack rejected.")
            else:
                st.error("Security validation failed.")

    with c3:
        st.subheader("Invalid key")
        st.write("Attempt decryption with an incorrect key.")
        if st.button("Simulate invalid key"):
            packet = session.create_packet()
            if not session.receive(packet, wrong_key=True):
                st.success("Invalid key rejected.")
            else:
                st.error("Security validation failed.")

    st.divider()

    c1, c2 = st.columns(2)
    c1.metric("Accepted messages", session.accepted)
    c2.metric("Rejected messages", session.rejected)

    st.subheader("Security event log")
    st.dataframe(
        pd.DataFrame(session.events),
        use_container_width=True,
        hide_index=True
    )

# PERFORMANCE ANALYSIS
elif page == "Performance analysis":
    st.title("Cryptographic Performance Analysis")
    st.caption("AES-128-GCM vs AES-256-GCM")

    iterations = st.slider(
        "Number of iterations",
        100, 5000, 1000, step=100
    )

    if st.button("Run benchmark", type="primary"):
        results = []

        for key_size in [128, 256]:
            key = AESGCM.generate_key(bit_length=key_size)
            aes = AESGCM(key)
            payload = os.urandom(128)
            prefix = os.urandom(4)

            encryption_times = []
            decryption_times = []

            for i in range(iterations):
                nonce = prefix + i.to_bytes(8, "big")

                start = time.perf_counter_ns()
                encrypted = aes.encrypt(nonce, payload, None)
                encryption_times.append(
                    (time.perf_counter_ns() - start) / 1000
                )

                start = time.perf_counter_ns()
                decrypted = aes.decrypt(nonce, encrypted, None)
                decryption_times.append(
                    (time.perf_counter_ns() - start) / 1000
                )

                assert decrypted == payload

            results.append({
                "Algorithm": f"AES-{key_size}-GCM",
                "Encryption (µs)": sum(encryption_times) / iterations,
                "Decryption (µs)": sum(decryption_times) / iterations
            })

        st.session_state["benchmark_results"] = results

    if "benchmark_results" in st.session_state:
        df = pd.DataFrame(
            st.session_state["benchmark_results"]
        )

        st.dataframe(df, hide_index=True)

        fig = px.bar(
            df,
            x="Algorithm",
            y=["Encryption (µs)", "Decryption (µs)"],
            barmode="group",
            color_discrete_sequence=["#A78BFA", "#60A5FA"]
        )

        st.plotly_chart(fig, use_container_width=True)

        st.download_button(
            "Download experimental results",
            df.to_csv(index=False),
            file_name="aes_benchmark.csv",
            mime="text/csv"
        )

    st.caption(
        "Measurements reflect the cloud execution environment "
        "and exclude network latency and RSA session initialization."
    )

# ARCHITECTURE
elif page == "Architecture":
    st.title("System Architecture")
    st.caption("Secure Intelligent Monitoring System")

    st.graphviz_chart("""
    digraph {
        rankdir=TB
        bgcolor="transparent"
        node [
            shape=box,
            style="rounded,filled",
            fillcolor="#191D2D",
            fontcolor="#E2E8F0",
            color="#A78BFA",
            fontname="Arial"
        ]
        edge [color="#A78BFA", fontcolor="#E2E8F0"]

        T [label="Temperature"]
        V [label="Voltage"]
        C [label="Electric Current"]
        M [label="Microcontroller\\n128-byte payload"]
        E [label="AES-GCM Encryption"]
        W [label="Simulated Wireless Channel"]
        R [label="Central Monitoring Unit\\nAuthentication and Decryption"]

        {rank=same; T; V; C}

        T -> M
        V -> M
        C -> M
        M -> E
        E -> W
        W -> R
    }
    """)

    st.subheader("Security mechanisms")

    st.markdown("""
    - **RSA-2048-OAEP:** session key transport.
    - **RSA-PSS:** digital signature verification.
    - **AES-GCM:** confidentiality and integrity.
    - **Sequence validation:** replay protection.
    - **Authentication tag:** tampering detection.
    """)

    st.info(
        "The microcontroller, sensors and wireless channel "
        "are simulated. Cryptographic operations are real."
    )

