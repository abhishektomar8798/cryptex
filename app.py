# app.py
from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

# Crypto libs (PyCryptodome)
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256

import base64
import os

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET", "dev-secret-change-me")

# ---------------- Database ----------------
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'  # file in project root
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

#  Models
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)  # hashed
    rsa_private = db.Column(db.Text, nullable=False)      # PEM private key (text)
    rsa_public = db.Column(db.Text, nullable=False)       # PEM public key (text)
    aes_key = db.Column(db.Text, nullable=False)          # base64-encoded AES key

with app.app_context():
    db.create_all()

# ---------------- Crypto Helpers ----------------

# RSA helpers
def generate_rsa_keypair(bits=2048):
    key = RSA.generate(bits)
    priv_pem = key.export_key().decode('utf-8')
    pub_pem = key.publickey().export_key().decode('utf-8')
    return priv_pem, pub_pem

def rsa_encrypt_with_pem(message: str, public_pem: str) -> str:
    pub_key = RSA.import_key(public_pem.encode('utf-8'))
    cipher = PKCS1_OAEP.new(pub_key, hashAlgo=SHA256)
    ciphertext = cipher.encrypt(message.encode('utf-8'))
    return base64.b64encode(ciphertext).decode('utf-8')

def rsa_decrypt_with_pem(b64_ciphertext: str, private_pem: str) -> str:
    priv_key = RSA.import_key(private_pem.encode('utf-8'))
    cipher = PKCS1_OAEP.new(priv_key, hashAlgo=SHA256)
    ciphertext = base64.b64decode(b64_ciphertext)
    plaintext = cipher.decrypt(ciphertext)
    return plaintext.decode('utf-8')

# AES-GCM helpers (AES-256 GCM)
def generate_aes_key_b64() -> str:
    key = get_random_bytes(32)  # 256-bit key
    return base64.b64encode(key).decode('utf-8')

def aes_gcm_encrypt_b64(plaintext: str, b64_key: str) -> str:
    key = base64.b64decode(b64_key)
    nonce = get_random_bytes(12)                 # 96-bit nonce recommended
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode('utf-8'))
    # store as nonce || tag || ciphertext
    payload = nonce + tag + ciphertext
    return base64.b64encode(payload).decode('utf-8')

def aes_gcm_decrypt_b64(b64_payload: str, b64_key: str) -> str:
    key = base64.b64decode(b64_key)
    payload = base64.b64decode(b64_payload)
    nonce = payload[:12]
    tag = payload[12:28]         # tag is 16 bytes
    ciphertext = payload[28:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext.decode('utf-8')

# ---------------- Routes (UI) ----------------
@app.route('/')
def home():
    if 'user' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        if not username or not password:
            return render_template('signup.html', error="Fill all fields")

        if User.query.filter_by(username=username).first():
            return render_template('signup.html', error="Username already exists")

        # create keys for this user
        rsa_priv, rsa_pub = generate_rsa_keypair(bits=2048)
        aes_key_b64 = generate_aes_key_b64()
        hashed = generate_password_hash(password)

        user = User(username=username, password=hashed,
                    rsa_private=rsa_priv, rsa_public=rsa_pub, aes_key=aes_key_b64)
        db.session.add(user)
        db.session.commit()
        return redirect(url_for('login'))

    return render_template('signup.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password, password):
            session['user'] = user.username
            return redirect(url_for('dashboard'))
        return render_template('login.html', error="Invalid credentials")
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect(url_for('login'))

@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect(url_for('login'))
    # pass current user's public key so frontend can show/share if needed
    user = User.query.filter_by(username=session['user']).first()
    return render_template('dashboard.html', username=user.username, public_key=user.rsa_public)

# ---------------- API: encrypt / decrypt ----------------
# Expected JSON: { "algo": "RSA"|"AES", "message": "...", "recipient": "<username (optional)>" }
@app.route('/api/encrypt', methods=['POST'])
def api_encrypt():
    if 'user' not in session:
        return jsonify({'success': False, 'error': 'not_authenticated'}), 401

    data = request.get_json(force=True)
    algo = (data.get('algo') or 'RSA').upper()
    message = data.get('message', '')
    recipient_name = data.get('recipient')  # optional

    if not message:
        return jsonify({'success': False, 'error': 'empty_message'})

    # choose target key:
    if recipient_name:
        recipient = User.query.filter_by(username=recipient_name).first()
        if not recipient:
            return jsonify({'success': False, 'error': 'recipient_not_found'})
    else:
        # default: encrypt for current user
        recipient = User.query.filter_by(username=session['user']).first()

    try:
        if algo == 'RSA':
            encrypted = rsa_encrypt_with_pem(message, recipient.rsa_public)
            return jsonify({'success': True, 'algo': 'RSA', 'encrypted': encrypted})
        elif algo == 'AES':
            encrypted = aes_gcm_encrypt_b64(message, recipient.aes_key)
            return jsonify({'success': True, 'algo': 'AES', 'encrypted': encrypted})
        else:
            return jsonify({'success': False, 'error': 'unsupported_algorithm'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# Expected JSON for decrypt:
# { "algo": "RSA"|"AES", "encrypted": "..." }
@app.route('/api/decrypt', methods=['POST'])
def api_decrypt():
    if 'user' not in session:
        return jsonify({'success': False, 'error': 'not_authenticated'}), 401

    data = request.get_json(force=True)
    algo = (data.get('algo') or 'RSA').upper()
    encrypted = data.get('encrypted', '')

    if not encrypted:
        return jsonify({'success': False, 'error': 'empty_encrypted'})

    user = User.query.filter_by(username=session['user']).first()
    try:
        if algo == 'RSA':
            plaintext = rsa_decrypt_with_pem(encrypted, user.rsa_private)
            return jsonify({'success': True, 'algo': 'RSA', 'decrypted': plaintext})
        elif algo == 'AES':
            plaintext = aes_gcm_decrypt_b64(encrypted, user.aes_key)
            return jsonify({'success': True, 'algo': 'AES', 'decrypted': plaintext})
        else:
            return jsonify({'success': False, 'error': 'unsupported_algorithm'})
    except Exception as e:
        # careful not to leak sensitive internals in production
        return jsonify({'success': False, 'error': 'decryption_failed', 'detail': str(e)}), 400

# Optional: endpoint to fetch a user's public keys (for UI listing / copy)
@app.route('/api/user/<username>/keys', methods=['GET'])
def user_keys(username):
    user = User.query.filter_by(username=username).first()
    if not user:
        return jsonify({'success': False, 'error': 'not_found'}), 404
    return jsonify({'success': True, 'username': user.username,
                    'rsa_public': user.rsa_public, 'aes_key_b64_sample': '*** (private) ***'})

# ---------------- Run ----------------
if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
