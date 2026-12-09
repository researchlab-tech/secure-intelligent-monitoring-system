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
