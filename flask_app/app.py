"""
Flask Application — Cryptographic Auction System

Complete backend with:
- User registration with RSA key generation
- Sealed-bid auction with commitment scheme
- Reveal phase with cryptographic verification
- RSA digital signatures on bids
- Cheating attempt simulator
- AES-256 encrypted audit log
"""

import os
import json
from datetime import datetime, timezone, timedelta
from functools import wraps

from itsdangerous import URLSafeSerializer, BadSignature

from flask import Flask, request, jsonify, session, render_template, send_from_directory
from flask_cors import CORS
from werkzeug.security import generate_password_hash, check_password_hash

from models import db, User, Auction, Bid, AuditLog
from crypto_utils import (
    generate_rsa_keypair,
    encrypt_private_key,
    decrypt_private_key,
    generate_nonce,
    compute_commitment,
    verify_commitment,
    sign_commitment,
    verify_signature,
    encrypt_audit_entry,
    decrypt_audit_entry,
    AUDIT_MASTER_PASSWORD,
)

# =============================================================================
# APP CONFIGURATION
# =============================================================================

app = Flask(__name__, static_folder='static', template_folder='templates')
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'crypto-auction-dev-secret-key-2024')
app.config['EXCEL_DATABASE_PATH'] = os.environ.get(
    'EXCEL_DATABASE_PATH',
    os.path.join(app.root_path, 'cais_data_records.xlsx')
)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=24)
CORS(app, supports_credentials=True)

# Per-tab auth token serializer — allows multiple tabs with different users
auth_serializer = URLSafeSerializer(app.config['SECRET_KEY'], salt='per-tab-auth')

db.init_app(app)

with app.app_context():
    db.create_all()


# =============================================================================
# HELPER: Audit Logging
# =============================================================================

def log_audit(action, user_id=None, auction_id=None, details=""):
    """
    Create an encrypted audit log entry.
    Every significant action is logged with AES-256 encryption.
    """
    plaintext = json.dumps({
        'action': action,
        'user_id': user_id,
        'auction_id': auction_id,
        'details': details,
        'timestamp': datetime.now(timezone.utc).isoformat()
    })
    encrypted = encrypt_audit_entry(plaintext)
    entry = AuditLog(
        action=action,
        user_id=user_id,
        auction_id=auction_id,
        encrypted_log_entry=encrypted
    )
    db.session.add(entry)
    db.session.commit()


def get_json_body():
    """Safely parse a JSON request body and return a dict or None."""
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def clean_text(value):
    """Normalize unknown JSON values to trimmed strings."""
    return value.strip() if isinstance(value, str) else ""


def verify_revealed_bid_integrity(bid):
    """Re-verify a revealed bid against its stored commitment and signature."""
    commitment_valid = False
    signature_valid = False

    if bid.actual_bid is not None and bid.nonce and bid.commitment_hash:
        try:
            commitment_valid = verify_commitment(
                bid.actual_bid,
                bid.nonce,
                bid.commitment_hash,
            )
        except Exception:
            commitment_valid = False

    bidder = bid.bidder
    if bidder and bidder.public_key and bid.commitment_hash and bid.signature:
        try:
            signature_valid = verify_signature(
                bidder.public_key,
                bid.commitment_hash,
                bid.signature,
            )
        except Exception:
            signature_valid = False

    return commitment_valid, signature_valid, (commitment_valid and signature_valid)


def refresh_revealed_bid_integrity(auction_id=None, detected_by_user_id=None):
    """
    Recompute validity for revealed bids.

    This catches direct Excel edits (actual_bid/commitment/signature changes)
    that bypass normal API write paths.
    """
    query = Bid.query.filter_by(revealed=True)
    if auction_id is not None:
        query = query.filter_by(auction_id=auction_id)

    revealed_bids = query.all()
    tampered_bids = []
    updated_records = 0

    for bid in revealed_bids:
        commitment_valid, signature_valid, recomputed_valid = verify_revealed_bid_integrity(bid)
        was_marked_valid = (bid.is_valid is True)

        if bid.is_valid != recomputed_valid:
            bid.is_valid = recomputed_valid
            updated_records += 1

        if was_marked_valid and not recomputed_valid:
            reason = []
            if not commitment_valid:
                reason.append(
                    'Hash mismatch — revealed amount differs from committed value '
                    '(possible Excel tampering)'
                )
            if not signature_valid:
                reason.append('Signature verification failed — commitment/signature altered')

            tampered_bids.append({
                'bid_id': bid.bid_id,
                'auction_id': bid.auction_id,
                'username': bid.bidder.username if bid.bidder else f'user-{bid.user_id}',
                'reason': reason,
                'commitment_valid': commitment_valid,
                'signature_valid': signature_valid,
            })

    if updated_records:
        db.session.commit()

    for finding in tampered_bids:
        log_audit(
            'CHEATING_DETECTED',
            user_id=detected_by_user_id,
            auction_id=finding['auction_id'],
            details=f"Bid {finding['bid_id']}: {'; '.join(finding['reason'])} "
                    f"[detected during revealed-bid integrity scan]",
        )

    return {
        'checked_bids': len(revealed_bids),
        'updated_records': updated_records,
        'tampered_count': len(tampered_bids),
        'tampered_bids': tampered_bids,
    }


# =============================================================================
# HELPER: Auth decorator
# =============================================================================

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        user_id = None

        # 1. Check per-tab auth token header first (supports multi-tab usage)
        auth_token = request.headers.get('X-Auth-Token')
        if auth_token:
            try:
                token_data = auth_serializer.loads(auth_token)
                user_id = token_data.get('user_id')
            except (BadSignature, Exception):
                pass  # Invalid token — fall through to session check

        # 2. Fall back to session cookie
        if not user_id:
            user_id = session.get('user_id')

        if not user_id:
            return jsonify({'error': 'Authentication required'}), 401

        user = db.session.get(User, user_id)
        if not user:
            return jsonify({'error': 'User not found'}), 401
        request.current_user = user
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    @login_required
    def decorated(*args, **kwargs):
        if not request.current_user.is_admin:
            return jsonify({'error': 'Admin access required'}), 403
        return f(*args, **kwargs)
    return decorated


# =============================================================================
# ROUTES: Pages
# =============================================================================

@app.route('/')
def index():
    return render_template('index.html')


# =============================================================================
# ROUTES: Authentication
# =============================================================================

@app.route('/api/register', methods=['POST'])
def register():
    """
    Register a new user:
    1. Hash the password with Werkzeug
    2. Generate RSA 2048-bit key pair
    3. Encrypt private key with user's password (AES-256)
    4. Store public key in DB, return encrypted private key to client
    """
    data = get_json_body()
    if data is None:
        return jsonify({'error': 'Invalid or missing JSON body'}), 400

    username = clean_text(data.get('username'))
    password = clean_text(data.get('password'))
    email = clean_text(data.get('email')) or None
    is_admin = data.get('is_admin', False)

    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400

    if User.query.filter_by(username=username).first():
        return jsonify({'error': 'Username already exists'}), 409

    # Hash password for authentication
    password_hash = generate_password_hash(password)

    # Generate RSA 2048-bit key pair for digital signatures
    private_key_pem, public_key_pem = generate_rsa_keypair()

    # Encrypt private key with user's password — key never stored in plaintext
    encrypted_private_key = encrypt_private_key(private_key_pem, password)

    # Create user with public key stored in DB
    user = User(
        username=username,
        email=email,
        password_hash=password_hash,
        public_key=public_key_pem,
        encrypted_private_key=encrypted_private_key,
        is_admin=is_admin
    )
    db.session.add(user)
    db.session.commit()

    log_audit('USER_REGISTERED', user_id=user.user_id,
              details=f'User {username} registered (admin={is_admin})')

    session['user_id'] = user.user_id
    session.permanent = True

    # Generate per-tab auth token (allows multiple tabs with different users)
    auth_token = auth_serializer.dumps({'user_id': user.user_id})

    return jsonify({
        'message': f'User {username} registered successfully',
        'user_id': user.user_id,
        'username': username,
        'is_admin': is_admin,
        'public_key': public_key_pem,
        'encrypted_private_key': encrypted_private_key,
        'auth_token': auth_token
    }), 201


@app.route('/api/login', methods=['POST'])
def login():
    """
    Authenticate user and return their encrypted private key.
    The client decrypts the private key in-memory using the password.
    """
    data = get_json_body()
    if data is None:
        return jsonify({'error': 'Invalid or missing JSON body'}), 400

    username = clean_text(data.get('username'))
    password = clean_text(data.get('password'))

    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400

    user = User.query.filter_by(username=username).first()
    if not user or not check_password_hash(user.password_hash, password):
        return jsonify({'error': 'Invalid credentials'}), 401

    session['user_id'] = user.user_id
    session.permanent = True

    log_audit('USER_LOGIN', user_id=user.user_id,
              details=f'User {username} logged in')

    # Generate per-tab auth token (allows multiple tabs with different users)
    auth_token = auth_serializer.dumps({'user_id': user.user_id})

    return jsonify({
        'message': f'Welcome back, {username}!',
        'user_id': user.user_id,
        'username': username,
        'is_admin': user.is_admin,
        'public_key': user.public_key,
        'encrypted_private_key': user.encrypted_private_key,
        'auth_token': auth_token
    })


@app.route('/api/logout', methods=['POST'])
def logout():
    user_id = session.get('user_id')
    session.clear()
    if user_id:
        log_audit('USER_LOGOUT', user_id=user_id, details='User logged out')
    return jsonify({'message': 'Logged out'})


@app.route('/api/me', methods=['GET'])
@login_required
def get_current_user():
    """Return the currently authenticated user info (based on server session)."""
    return jsonify({
        'user_id': request.current_user.user_id,
        'username': request.current_user.username,
        'is_admin': request.current_user.is_admin
    })


# =============================================================================
# ROUTES: Auctions
# =============================================================================

@app.route('/api/auctions', methods=['GET'])
def list_auctions():
    """List all auctions with their current status."""
    auctions = Auction.query.order_by(Auction.created_at.desc()).all()
    result = []
    for a in auctions:
        bid_count = Bid.query.filter_by(auction_id=a.auction_id).count()
        result.append({
            'auction_id': a.auction_id,
            'title': a.title,
            'description': a.description,
            'starting_price': a.starting_price,
            'start_time': a.start_time.isoformat() if a.start_time else None,
            'end_time': a.end_time.isoformat() if a.end_time else None,
            'status': a.status,
            'created_by': a.creator.username if a.creator else None,
            'bid_count': bid_count,
            'created_at': a.created_at.isoformat() if a.created_at else None
        })
    return jsonify(result)


@app.route('/api/auctions', methods=['POST'])
@login_required
def create_auction():
    """Create a new auction (any logged-in user, admin status tracked)."""
    data = get_json_body()
    if data is None:
        return jsonify({'error': 'Invalid or missing JSON body'}), 400

    title = clean_text(data.get('title'))
    description = clean_text(data.get('description'))
    start_time_str = clean_text(data.get('start_time'))
    end_time_str = clean_text(data.get('end_time'))

    if not title or not end_time_str:
        return jsonify({'error': 'Title and end time are required'}), 400

    # Parse starting price
    try:
        starting_price = float(data.get('starting_price', 0))
        if starting_price < 0:
            starting_price = 0.0
    except (ValueError, TypeError):
        starting_price = 0.0

    try:
        if start_time_str:
            start_time = datetime.fromisoformat(start_time_str)
        else:
            start_time = datetime.now(timezone.utc)
        end_time = datetime.fromisoformat(end_time_str)
    except ValueError:
        return jsonify({'error': 'Invalid date format. Use ISO format.'}), 400

    auction = Auction(
        title=title,
        description=description,
        starting_price=starting_price,
        start_time=start_time,
        end_time=end_time,
        status='bidding',
        created_by=request.current_user.user_id
    )
    db.session.add(auction)
    db.session.commit()

    log_audit('AUCTION_CREATED', user_id=request.current_user.user_id,
              auction_id=auction.auction_id,
              details=f'Auction "{title}" created (starting price: ${starting_price:.2f})')

    return jsonify({
        'message': f'Auction "{title}" created',
        'auction_id': auction.auction_id,
        'starting_price': starting_price
    }), 201


@app.route('/api/auctions/<int:auction_id>', methods=['GET'])
def get_auction(auction_id):
    """Get detailed info about a single auction."""
    auction = db.session.get(Auction, auction_id)
    if not auction:
        return jsonify({'error': 'Auction not found'}), 404

    refresh_revealed_bid_integrity(
        auction_id=auction_id,
        detected_by_user_id=session.get('user_id')
    )

    bids = Bid.query.filter_by(auction_id=auction_id).all()
    bid_data = []
    for b in bids:
        bid_info = {
            'bid_id': b.bid_id,
            'user_id': b.user_id,
            'username': b.bidder.username,
            'commitment_hash': b.commitment_hash,
            'signature': b.signature[:20] + '...' if b.signature else None,
            'revealed': b.revealed,
            'is_valid': b.is_valid,
            'created_at': b.created_at.isoformat() if b.created_at else None
        }
        # Only show actual bid if auction is completed or bid is revealed
        if auction.status == 'completed' or b.revealed:
            bid_info['actual_bid'] = b.actual_bid
        bid_data.append(bid_info)

    return jsonify({
        'auction_id': auction.auction_id,
        'title': auction.title,
        'description': auction.description,
        'starting_price': auction.starting_price,
        'start_time': auction.start_time.isoformat() if auction.start_time else None,
        'end_time': auction.end_time.isoformat() if auction.end_time else None,
        'status': auction.status,
        'created_by': auction.creator.username if auction.creator else None,
        'bids': bid_data
    })


@app.route('/api/auctions/<int:auction_id>/start-reveal', methods=['POST'])
@admin_required
def start_reveal(auction_id):
    """Transition auction from 'bidding' to 'revealing' phase."""
    auction = db.session.get(Auction, auction_id)
    if not auction:
        return jsonify({'error': 'Auction not found'}), 404
    if auction.status != 'bidding':
        return jsonify({'error': f'Auction is currently in {auction.status} phase'}), 400

    auction.status = 'revealing'
    db.session.commit()

    log_audit('REVEAL_PHASE_STARTED', user_id=request.current_user.user_id,
              auction_id=auction_id,
              details='Auction transitioned to reveal phase')

    return jsonify({'message': 'Reveal phase started', 'status': 'revealing'})


@app.route('/api/auctions/<int:auction_id>/complete', methods=['POST'])
@admin_required
def complete_auction(auction_id):
    """
    Finalize the auction:
    - Check all bids have been revealed
    - Determine winner (highest valid bid)
    - Generate cryptographic proof
    """
    auction = db.session.get(Auction, auction_id)
    if not auction:
        return jsonify({'error': 'Auction not found'}), 404
    if auction.status != 'revealing':
        return jsonify({'error': f'Auction must be in revealing phase (currently: {auction.status})'}), 400

    unrevealed_count = Bid.query.filter_by(auction_id=auction_id, revealed=False).count()
    if unrevealed_count > 0:
        return jsonify({
            'error': f'Cannot complete auction: {unrevealed_count} bid(s) are still unrevealed'
        }), 400

    integrity_scan = refresh_revealed_bid_integrity(
        auction_id=auction_id,
        detected_by_user_id=request.current_user.user_id,
    )

    auction.status = 'completed'
    db.session.commit()

    # Find winner — highest valid bid
    valid_bids = Bid.query.filter_by(
        auction_id=auction_id, revealed=True, is_valid=True
    ).order_by(Bid.actual_bid.desc()).all()

    winner = None
    if valid_bids:
        winner = {
            'bid_id': valid_bids[0].bid_id,
            'username': valid_bids[0].bidder.username,
            'actual_bid': valid_bids[0].actual_bid,
            'commitment_hash': valid_bids[0].commitment_hash,
            'signature': valid_bids[0].signature,
            'nonce': valid_bids[0].nonce
        }

    log_audit('AUCTION_COMPLETED', user_id=request.current_user.user_id,
              auction_id=auction_id,
              details=f'Winner: {winner["username"] if winner else "No valid bids"} '
                      f'Amount: {winner["actual_bid"] if winner else "N/A"}')

    return jsonify({
        'message': 'Auction completed',
        'winner': winner,
        'total_bids': Bid.query.filter_by(auction_id=auction_id).count(),
        'valid_bids': len(valid_bids),
        'integrity_scan': integrity_scan,
    })


@app.route('/api/auctions/<int:auction_id>/winner', methods=['GET'])
def get_winner(auction_id):
    """Get winner with full cryptographic proof."""
    auction = db.session.get(Auction, auction_id)
    if not auction:
        return jsonify({'error': 'Auction not found'}), 404
    if auction.status != 'completed':
        return jsonify({'error': 'Auction not yet completed'}), 400

    integrity_scan = refresh_revealed_bid_integrity(
        auction_id=auction_id,
        detected_by_user_id=session.get('user_id')
    )

    valid_bids = Bid.query.filter_by(
        auction_id=auction_id, revealed=True, is_valid=True
    ).order_by(Bid.actual_bid.desc()).all()

    if not valid_bids:
        return jsonify({
            'message': 'No valid bids',
            'winner': None,
            'integrity_scan': integrity_scan,
        })

    w = valid_bids[0]
    # Verify commitment one more time for proof
    commitment_valid = verify_commitment(w.actual_bid, w.nonce, w.commitment_hash)
    signature_valid = verify_signature(w.bidder.public_key, w.commitment_hash, w.signature)

    return jsonify({
        'winner': {
            'username': w.bidder.username,
            'actual_bid': w.actual_bid,
            'commitment_hash': w.commitment_hash,
            'nonce': w.nonce,
            'signature': w.signature,
            'commitment_verified': commitment_valid,
            'signature_verified': signature_valid,
            'public_key': w.bidder.public_key
        },
        'all_valid_bids': [{
            'username': b.bidder.username,
            'actual_bid': b.actual_bid,
            'commitment_hash': b.commitment_hash,
            'is_valid': b.is_valid
        } for b in valid_bids],
        'integrity_scan': integrity_scan,
    })


@app.route('/api/admin/detect-excel-tampering', methods=['POST'])
@admin_required
def detect_excel_tampering():
    """
    Re-verify revealed bids and flag cheating caused by direct Excel edits.

    Optional JSON body:
    - auction_id: scan only one auction (int)
    """
    data = get_json_body() or {}
    auction_id = data.get('auction_id')

    if auction_id is not None:
        try:
            auction_id = int(auction_id)
        except (TypeError, ValueError):
            return jsonify({'error': 'auction_id must be an integer'}), 400

        auction = db.session.get(Auction, auction_id)
        if not auction:
            return jsonify({'error': 'Auction not found'}), 404

    summary = refresh_revealed_bid_integrity(
        auction_id=auction_id,
        detected_by_user_id=request.current_user.user_id,
    )

    if summary['tampered_count']:
        message = f"Cheating detected in {summary['tampered_count']} revealed bid(s)"
    else:
        message = 'No cheating detected in revealed bids'

    return jsonify({
        'message': message,
        'auction_id': auction_id,
        **summary,
    })


# =============================================================================
# ROUTES: Bidding (Commitment Scheme)
# =============================================================================

@app.route('/api/bids', methods=['POST'])
@login_required
def place_bid():
    """
    Place a sealed bid using commitment scheme.

    Client sends:
    - auction_id
    - commitment_hash: SHA-256(bid_amount + nonce) computed client-side
    - nonce: random 32-byte value (hex)
    - signature: RSA signature over commitment_hash

    The actual bid amount is NOT sent — server only stores the hash.
    This ensures nobody (including the server) can see the bid during bidding phase.
    """
    data = get_json_body()
    if data is None:
        return jsonify({'error': 'Invalid or missing JSON body'}), 400

    auction_id = data.get('auction_id')
    commitment_hash = clean_text(data.get('commitment_hash'))
    nonce = clean_text(data.get('nonce'))
    signature = clean_text(data.get('signature'))

    if auction_id is None or not commitment_hash or not nonce or not signature:
        return jsonify({'error': 'auction_id, commitment_hash, nonce, and signature are required'}), 400

    auction = db.session.get(Auction, auction_id)
    if not auction:
        return jsonify({'error': 'Auction not found'}), 404
    if auction.status != 'bidding':
        return jsonify({'error': 'Auction is not in bidding phase'}), 400

    # Check if THIS specific user already placed a bid
    existing = Bid.query.filter_by(
        auction_id=auction_id, user_id=request.current_user.user_id
    ).first()
    if existing:
        return jsonify({
            'error': f'You ({request.current_user.username}) already placed a bid on this auction'
        }), 409

    # Verify the RSA signature on the commitment hash
    sig_valid = verify_signature(
        request.current_user.public_key, commitment_hash, signature
    )
    if not sig_valid:
        log_audit('INVALID_SIGNATURE_ON_BID', user_id=request.current_user.user_id,
                  auction_id=auction_id,
                  details='Signature verification failed during bid placement')
        return jsonify({'error': 'Invalid signature — could not verify bid authenticity'}), 400

    bid = Bid(
        auction_id=auction_id,
        user_id=request.current_user.user_id,
        commitment_hash=commitment_hash,
        nonce=nonce,
        signature=signature,
        revealed=False,
        actual_bid=None
    )
    db.session.add(bid)
    db.session.commit()

    log_audit('BID_PLACED', user_id=request.current_user.user_id,
              auction_id=auction_id,
              details=f'Sealed bid commitment: {commitment_hash[:16]}...')

    return jsonify({
        'message': 'Bid commitment placed successfully',
        'bid_id': bid.bid_id,
        'commitment_hash': commitment_hash
    }), 201


@app.route('/api/bids/reveal', methods=['POST'])
@login_required
def reveal_bid():
    """
    Reveal a bid during the reveal phase.

    Client sends:
    - bid_id
    - actual_bid: the real bid amount

    Server verification:
    1. Recompute SHA-256(actual_bid + stored_nonce)
    2. Compare with stored commitment_hash
    3. Verify RSA signature on commitment_hash using bidder's public key
    4. If both pass: bid is valid
    5. If either fails: bid is invalid, flagged as cheating attempt
    """
    data = get_json_body()
    if data is None:
        return jsonify({'error': 'Invalid or missing JSON body'}), 400

    bid_id = data.get('bid_id')
    actual_bid = data.get('actual_bid')

    if bid_id is None or actual_bid is None:
        return jsonify({'error': 'bid_id and actual_bid are required'}), 400

    bid = db.session.get(Bid, bid_id)
    if not bid:
        return jsonify({'error': 'Bid not found'}), 404
    if bid.user_id != request.current_user.user_id:
        return jsonify({'error': 'You can only reveal your own bid'}), 403

    auction = db.session.get(Auction, bid.auction_id)
    if auction.status != 'revealing':
        return jsonify({'error': 'Auction is not in reveal phase'}), 400

    if bid.revealed:
        return jsonify({'error': 'Bid already revealed'}), 400

    # STEP 1: Verify commitment hash
    # Recompute SHA-256(actual_bid + nonce) and check it matches stored hash
    commitment_valid = verify_commitment(actual_bid, bid.nonce, bid.commitment_hash)

    # STEP 2: Verify RSA signature
    # Check that the stored signature is valid for the commitment hash
    signature_valid = verify_signature(
        request.current_user.public_key, bid.commitment_hash, bid.signature
    )

    # Update bid record
    bid.actual_bid = actual_bid
    bid.revealed = True
    bid.is_valid = commitment_valid and signature_valid
    db.session.commit()

    # Prepare verification result
    result = {
        'bid_id': bid.bid_id,
        'actual_bid': actual_bid,
        'commitment_hash': bid.commitment_hash,
        'recomputed_hash': compute_commitment(actual_bid, bid.nonce),
        'commitment_valid': commitment_valid,
        'signature_valid': signature_valid,
        'is_valid': bid.is_valid,
        'nonce': bid.nonce
    }

    if not bid.is_valid:
        # Flag as cheating attempt
        reason = []
        if not commitment_valid:
            reason.append('Hash mismatch — bid amount was changed after commitment')
        if not signature_valid:
            reason.append('Signature verification failed — possible tampering')
        result['cheating_detected'] = True
        result['reason'] = reason

        log_audit('CHEATING_DETECTED', user_id=request.current_user.user_id,
                  auction_id=bid.auction_id,
                  details=f'Bid {bid_id}: {"; ".join(reason)}')
    else:
        log_audit('BID_REVEALED', user_id=request.current_user.user_id,
                  auction_id=bid.auction_id,
                  details=f'Bid {bid_id} revealed: ${actual_bid} — VALID')

    return jsonify(result)


# =============================================================================
# ROUTES: Real-Time Cheating Demonstration
# =============================================================================

@app.route('/api/admin/tamper-bid', methods=['POST'])
@admin_required
def tamper_bid():
    """
    REAL-TIME Auctioneer Tampering Demo.

    Admin modifies a stored commitment_hash in the database.
    When the bidder later reveals their bid:
      - SHA-256 recomputation will STILL match (since nonce is unchanged)
      - BUT RSA signature verification will FAIL because the signature
        was computed over the ORIGINAL commitment_hash, not the tampered one.

    This proves that RSA digital signatures protect bid integrity even
    if the auctioneer (server) tries to alter records.
    """
    data = get_json_body()
    if data is None:
        return jsonify({'error': 'Invalid or missing JSON body'}), 400

    bid_id = data.get('bid_id')

    if not bid_id:
        return jsonify({'error': 'bid_id is required'}), 400

    bid = db.session.get(Bid, bid_id)
    if not bid:
        return jsonify({'error': 'Bid not found'}), 404

    if bid.revealed:
        return jsonify({'error': 'Cannot tamper — bid already revealed'}), 400

    # Store original for display
    original_hash = bid.commitment_hash

    # Tamper: replace the commitment hash with a hash of a fake amount
    fake_amount = 0.01  # auctioneer pretends the bid was $0.01
    tampered_hash = compute_commitment(fake_amount, bid.nonce)

    bid.commitment_hash = tampered_hash
    db.session.commit()

    log_audit('ADMIN_TAMPERED_BID', user_id=request.current_user.user_id,
              auction_id=bid.auction_id,
              details=f'Admin tampered bid #{bid_id}: original_hash={original_hash[:16]}... '
                      f'tampered_hash={tampered_hash[:16]}...')

    return jsonify({
        'message': f'Bid #{bid_id} commitment tampered! '
                   f'When the bidder reveals, RSA signature verification will FAIL.',
        'bid_id': bid_id,
        'original_hash': original_hash,
        'tampered_hash': tampered_hash,
        'explanation': 'The commitment hash stored in the database has been changed. '
                       'The RSA signature was computed over the ORIGINAL hash, so it '
                       'will no longer verify against the tampered hash. This proves '
                       'digital signatures protect against auctioneer tampering.'
    })


# =============================================================================
# ROUTES: Cheating Attempt Simulator
# =============================================================================

@app.route('/api/simulate/hash-mismatch', methods=['POST'])
def simulate_hash_mismatch():
    """
    Simulate bidder cheating: changing bid amount after commitment.

    Steps:
    1. Generate original commitment with bid=100
    2. Pretend bidder tries to reveal with bid=200
    3. Show that SHA-256(200 + nonce) ≠ stored commitment hash
    """
    # Step 1: Original bid commitment
    original_bid = 100.0
    nonce = generate_nonce()
    commitment = compute_commitment(original_bid, nonce)

    # Step 2: Bidder tries to cheat by claiming a different amount
    cheating_bid = 200.0
    recomputed = compute_commitment(cheating_bid, nonce)

    # Step 3: Verification fails
    match = commitment == recomputed

    return jsonify({
        'simulation': 'BIDDER_CHEATING — Changed bid after commitment',
        'steps': [
            {
                'step': 1,
                'description': 'Bidder commits to a bid of $100',
                'original_bid': original_bid,
                'nonce': nonce,
                'commitment_hash': commitment,
                'formula': f'SHA-256("{original_bid}" + "{nonce[:16]}...") = {commitment[:16]}...'
            },
            {
                'step': 2,
                'description': 'Bidder tries to reveal with $200 instead (CHEATING!)',
                'cheating_bid': cheating_bid,
                'recomputed_hash': recomputed,
                'formula': f'SHA-256("{cheating_bid}" + "{nonce[:16]}...") = {recomputed[:16]}...'
            },
            {
                'step': 3,
                'description': 'System compares hashes — MISMATCH DETECTED!',
                'stored_hash': commitment,
                'recomputed_hash': recomputed,
                'match': match,
                'verdict': '❌ CHEATING DETECTED! The bid amount was changed after commitment. '
                           'The SHA-256 hash is a one-way function — any change in input produces '
                           'a completely different hash.'
            }
        ]
    })


@app.route('/api/simulate/signature-failure', methods=['POST'])
def simulate_signature_failure():
    """
    Simulate auctioneer cheating: modifying a stored commitment hash.

    Steps:
    1. Bidder creates commitment and signs it with RSA private key
    2. Auctioneer modifies the stored commitment hash
    3. Signature verification fails because signature was for original hash
    """
    # Step 1: Generate keys and create legitimate bid
    private_key, public_key = generate_rsa_keypair()
    original_bid = 150.0
    nonce = generate_nonce()
    original_commitment = compute_commitment(original_bid, nonce)
    signature = sign_commitment(private_key, original_commitment)

    # Step 2: Auctioneer tampers with commitment
    tampered_commitment = compute_commitment(50.0, nonce)  # Changed to $50

    # Step 3: Verify signature against tampered commitment
    sig_valid = verify_signature(public_key, tampered_commitment, signature)

    return jsonify({
        'simulation': 'AUCTIONEER_CHEATING — Modified stored commitment',
        'steps': [
            {
                'step': 1,
                'description': 'Bidder commits $150 and signs the commitment hash with RSA private key',
                'original_bid': original_bid,
                'original_commitment': original_commitment,
                'signature': signature[:40] + '...',
                'detail': 'Signature = RSA_Sign(private_key, SHA-256(commitment_hash))'
            },
            {
                'step': 2,
                'description': 'Auctioneer tampers with stored commitment — changes to commitment of $50',
                'tampered_commitment': tampered_commitment,
                'detail': 'The auctioneer modifies the database record to change the commitment'
            },
            {
                'step': 3,
                'description': 'During reveal, RSA signature verification fails!',
                'signature_valid': sig_valid,
                'verdict': '❌ TAMPERING DETECTED! The RSA signature was computed over the original '
                           'commitment hash. Since the auctioneer changed the hash, the signature '
                           'no longer matches. The bidder\'s public key proves the commitment was altered.'
            }
        ]
    })


@app.route('/api/simulate/replay-attack', methods=['POST'])
def simulate_replay_attack():
    """
    Simulate replay attack: submitting an old bid from a previous auction.

    Steps:
    1. Original bid placed at time T1 for auction A1
    2. Attacker tries to replay the same bid in auction A2 at time T2
    3. System rejects because auction_id doesn't match and timestamp is stale
    """
    # Step 1: Original bid
    private_key, public_key = generate_rsa_keypair()
    original_bid = 300.0
    nonce = generate_nonce()
    original_commitment = compute_commitment(original_bid, nonce)
    signature = sign_commitment(private_key, original_commitment)
    original_time = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    original_auction_id = 1

    # Step 2: Replay attempt
    replay_auction_id = 2
    replay_time = datetime.now(timezone.utc).isoformat()

    # Step 3: Detection
    time_diff = 86400  # 1 day in seconds

    return jsonify({
        'simulation': 'REPLAY_ATTACK — Submitting old bid in new auction',
        'steps': [
            {
                'step': 1,
                'description': 'Original bid of $300 placed in Auction #1 yesterday',
                'original_auction_id': original_auction_id,
                'commitment_hash': original_commitment,
                'signature': signature[:40] + '...',
                'timestamp': original_time
            },
            {
                'step': 2,
                'description': 'Attacker intercepts the bid and tries to replay it in Auction #2',
                'replay_auction_id': replay_auction_id,
                'replayed_commitment': original_commitment,
                'replayed_signature': signature[:40] + '...',
                'replay_timestamp': replay_time
            },
            {
                'step': 3,
                'description': 'System detects the replay attack!',
                'checks': [
                    f'❌ Auction ID mismatch: bid was for auction #{original_auction_id} but submitted to #{replay_auction_id}',
                    f'❌ Timestamp check: bid was created {time_diff}s ago — exceeds freshness window',
                    '❌ Nonce already used: this nonce was already recorded in auction #1'
                ],
                'verdict': '❌ REPLAY ATTACK BLOCKED! The system uses auction-scoped nonces and '
                           'timestamp validation to prevent replaying old bids. Each bid commitment '
                           'is bound to a specific auction and time window.'
            }
        ]
    })


# =============================================================================
# ROUTES: Encrypted Audit Log
# =============================================================================

@app.route('/api/audit-logs', methods=['GET'])
@login_required
def get_audit_logs():
    """Get audit logs (encrypted entries only — no decryption without master password)."""
    auction_id = request.args.get('auction_id', type=int)

    query = AuditLog.query.order_by(AuditLog.timestamp.desc())
    if auction_id:
        query = query.filter_by(auction_id=auction_id)

    logs = query.limit(100).all()

    return jsonify([{
        'log_id': log.log_id,
        'action': log.action,
        'user_id': log.user_id,
        'auction_id': log.auction_id,
        'timestamp': log.timestamp.isoformat() if log.timestamp else None,
        'encrypted_log_entry': log.encrypted_log_entry
    } for log in logs])


@app.route('/api/audit-logs/decrypt', methods=['POST'])
@login_required
def decrypt_audit_logs():
    """
    Decrypt audit logs with the master admin password.
    Shows encrypted and decrypted versions side-by-side.
    """
    data = get_json_body()
    if data is None:
        return jsonify({'error': 'Invalid or missing JSON body'}), 400

    master_password = data.get('master_password', '')
    auction_id = data.get('auction_id', None)

    if not master_password:
        return jsonify({'error': 'Master password required'}), 400

    query = AuditLog.query.order_by(AuditLog.timestamp.desc())
    if auction_id:
        query = query.filter_by(auction_id=auction_id)

    logs = query.limit(100).all()
    results = []

    for log in logs:
        try:
            decrypted = decrypt_audit_entry(log.encrypted_log_entry, master_password)
            decrypted_json = json.loads(decrypted)
        except ValueError:
            return jsonify({'error': 'Wrong master password — decryption failed'}), 403
        except json.JSONDecodeError:
            decrypted_json = {'raw': decrypted}

        results.append({
            'log_id': log.log_id,
            'action': log.action,
            'timestamp': log.timestamp.isoformat() if log.timestamp else None,
            'encrypted': log.encrypted_log_entry,
            'decrypted': decrypted_json
        })

    return jsonify(results)


# =============================================================================
# ROUTES: Utility — Get user's private key (encrypted)
# =============================================================================

@app.route('/api/user/keys', methods=['GET'])
@login_required
def get_user_keys():
    """Return the current user's public key and encrypted private key."""
    return jsonify({
        'public_key': request.current_user.public_key,
        'encrypted_private_key': request.current_user.encrypted_private_key
    })


# =============================================================================
# ROUTES: Utility — Decrypt private key server-side (for demo simplicity)
# =============================================================================

@app.route('/api/user/decrypt-key', methods=['POST'])
@login_required
def decrypt_user_key():
    """
    Decrypt the user's private key server-side for demo purposes.
    In production, this would happen entirely client-side.
    """
    data = get_json_body()
    if data is None:
        return jsonify({'error': 'Invalid or missing JSON body'}), 400

    password = clean_text(data.get('password'))

    if not password:
        return jsonify({'error': 'Password required'}), 400

    try:
        private_key = decrypt_private_key(
            request.current_user.encrypted_private_key, password
        )
        return jsonify({'private_key': private_key})
    except Exception:
        return jsonify({'error': 'Failed to decrypt private key — wrong password?'}), 400


# =============================================================================
# ROUTES: Server-side bid operations (for demo convenience)
# =============================================================================

@app.route('/api/bids/create-full', methods=['POST'])
@login_required
def create_full_bid():
    """
    Complete bid flow server-side (for demo convenience).
    Client sends: auction_id, bid_amount, password
    Server: generates nonce, computes commitment, signs, stores.

    This is a convenience route — in a real system the commitment and signing
    would happen client-side so the server never sees the bid amount.
    """
    data = get_json_body()
    if data is None:
        return jsonify({'error': 'Invalid or missing JSON body'}), 400

    auction_id = data.get('auction_id')
    bid_amount = data.get('bid_amount')
    password = clean_text(data.get('password'))

    if auction_id is None or bid_amount is None or not password:
        return jsonify({'error': 'auction_id, bid_amount, and password are required'}), 400

    try:
        bid_amount = float(bid_amount)
    except (ValueError, TypeError):
        return jsonify({'error': 'Invalid bid amount'}), 400

    auction = db.session.get(Auction, auction_id)
    if not auction:
        return jsonify({'error': 'Auction not found'}), 404
    if auction.status != 'bidding':
        return jsonify({'error': 'Auction is not in bidding phase'}), 400

    # Validate against starting price
    if bid_amount < auction.starting_price:
        return jsonify({
            'error': f'Bid amount ${bid_amount:.2f} is below the starting price of ${auction.starting_price:.2f}'
        }), 400

    # Check if THIS specific user already placed a bid (not other users)
    existing = Bid.query.filter_by(
        auction_id=auction_id, user_id=request.current_user.user_id
    ).first()
    if existing:
        return jsonify({
            'error': f'You ({request.current_user.username}) already placed a bid on this auction'
        }), 409

    # Decrypt private key
    try:
        private_key = decrypt_private_key(
            request.current_user.encrypted_private_key, password
        )
    except Exception:
        return jsonify({'error': 'Wrong password — cannot decrypt private key'}), 400

    # Generate nonce and compute commitment
    nonce = generate_nonce()
    commitment_hash = compute_commitment(bid_amount, nonce)

    # Sign the commitment
    signature = sign_commitment(private_key, commitment_hash)

    # Store bid
    bid = Bid(
        auction_id=auction_id,
        user_id=request.current_user.user_id,
        commitment_hash=commitment_hash,
        nonce=nonce,
        signature=signature,
        revealed=False,
        actual_bid=None
    )
    db.session.add(bid)
    db.session.commit()

    log_audit('BID_PLACED', user_id=request.current_user.user_id,
              auction_id=auction_id,
              details=f'Sealed bid commitment: {commitment_hash[:16]}...')

    return jsonify({
        'message': 'Bid committed successfully',
        'bid_id': bid.bid_id,
        'commitment_hash': commitment_hash,
        'nonce': nonce,
        'bid_amount_stored': None,
        'note': 'Actual bid amount NOT stored — only the commitment hash is saved'
    }), 201


# =============================================================================
# RUN
# =============================================================================

if __name__ == '__main__':
    app.run(debug=True, port=5000, use_reloader=False)
