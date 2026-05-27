import os
import hashlib
import random
import uuid
import time
from flask import Flask, jsonify, request, send_from_directory
from dh import AEGISDH, SimpleEncryptor
from config import FLAG, HOST, PORT, MAX_EXCHANGES

app = Flask(__name__, static_folder="static", static_url_path="")

# Initialize DH
dh = AEGISDH(bits=512)

# Session management
sessions = {}

# Pre-compute encrypted flag for each possible shared secret
# We'll compute it on-the-fly per exchange


def get_session_id():
    """Get or create a session ID."""
    sid = request.headers.get("X-Session-ID")
    if not sid:
        sid = request.args.get("session_id")
    if not sid:
        sid = str(uuid.uuid4())
    if sid not in sessions:
        sessions[sid] = {"exchanges": 0, "created": time.time(), "encrypted_flags": {}}
    return sid


def check_exchange_limit(sid):
    """Check if the session has exceeded the exchange limit."""
    session = sessions.get(sid, {"exchanges": 0})
    if session["exchanges"] >= MAX_EXCHANGES:
        return False
    session["exchanges"] += 1
    sessions[sid] = session
    return True


@app.route("/")
def index():
    return send_from_directory("static", "index.html")


@app.route("/api/info")
def info():
    """Return challenge information."""
    return jsonify({
        "challenge": "AEGIS",
        "difficulty": "Medium",
        "description": "Custom Diffie-Hellman Key Exchange with carefully generated prime",
        "parameters": {
            "prime_bits": dh.bits,
            "note": "The prime p is 'safe' and generated using a custom algorithm for efficiency"
        },
        "flag_length": len(FLAG),
        "max_exchanges_per_session": MAX_EXCHANGES,
        "hint": "The server uses a custom prime generation algorithm. Analyze the structure of p-1 carefully."
    })


@app.route("/api/params")
def params():
    """Return DH parameters (p, g, server_public_key)."""
    return jsonify({
        "p": dh.p,
        "g": dh.g,
        "server_public_key": dh.public_key,
        "bits": dh.bits
    })


@app.route("/api/exchange", methods=["POST"])
def exchange():
    """
    Perform a Diffie-Hellman key exchange.
    
    Client sends their public key, server computes shared secret,
    encrypts the flag, and returns the ciphertext.
    
    Body: {"client_public_key": int}
    
    Each session can perform multiple exchanges (with the same server key).
    The flag is always the same, but encrypted with different IVs.
    """
    sid = get_session_id()

    if not check_exchange_limit(sid):
        return jsonify({
            "error": "Exchange limit exceeded",
            "hint": "Start a new session"
        }), 429

    data = request.get_json()
    if not data or "client_public_key" not in data:
        return jsonify({"error": "Provide 'client_public_key' as integer"}), 400

    try:
        client_pk = int(data["client_public_key"])
    except (ValueError, TypeError):
        return jsonify({"error": "client_public_key must be an integer"}), 400

    if not (1 < client_pk < dh.p):
        return jsonify({"error": f"client_public_key must be in (1, {dh.p})"}), 400

    # Compute shared secret
    try:
        shared_secret = dh.compute_shared_secret(client_pk)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    # Derive key
    key = dh.derive_key(shared_secret)
    iv = os.urandom(8)

    # Encrypt flag
    ciphertext = SimpleEncryptor.encrypt(key, FLAG, iv)

    # Store for this exchange
    exchange_id = str(len(sessions[sid].get("encrypted_flags", {})))
    if "encrypted_flags" not in sessions[sid]:
        sessions[sid]["encrypted_flags"] = {}
    sessions[sid]["encrypted_flags"][exchange_id] = {
        "iv": iv.hex(),
        "ciphertext": ciphertext.hex()
    }

    return jsonify({
        "iv": iv.hex(),
        "ciphertext": ciphertext.hex(),
        "exchange_id": exchange_id,
        "server_public_key": dh.public_key,
        "session_id": sid,
        "exchanges_remaining": MAX_EXCHANGES - sessions[sid]["exchanges"]
    })


@app.route("/api/verify", methods=["POST"])
def verify():
    """
    Verify a recovered flag.
    
    Body: {"flag": "QA{...}"}
    """
    data = request.get_json()
    if not data or "flag" not in data:
        return jsonify({"error": "Provide 'flag'"}), 400

    submitted = data["flag"]
    if submitted == FLAG:
        return jsonify({"correct": True, "message": "Flag accepted!"})
    else:
        return jsonify({"correct": False, "message": "Incorrect flag"})


if __name__ == "__main__":
    app.run(host=HOST, port=PORT, debug=False)
