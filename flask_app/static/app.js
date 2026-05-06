/**
 * Cryptographic Auction System — Frontend Logic
 * 
 * Handles:
 * - Authentication and RSA key management
 * - Sealed bid placement with commitment scheme
 * - Reveal phase with animated verification
 * - Cheating simulator with step-by-step display
 * - Audit log encryption/decryption display
 * - Live countdown timers
 */

// =============================================================================
// STATE
// =============================================================================

let currentUser = null;         // { user_id, username, is_admin, public_key, encrypted_private_key }
let authToken = null;           // Per-tab auth token (avoids multi-tab session conflicts)
let countdownIntervals = {};    // auction_id -> setInterval handle

// =============================================================================
// API HELPERS
// =============================================================================

async function api(url, method = 'GET', body = null, _isRetry = false) {
    const opts = {
        method,
        headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin',
    };
    // Send per-tab auth token so server identifies the correct user for THIS tab
    if (authToken) {
        opts.headers['X-Auth-Token'] = authToken;
    }
    if (body) opts.body = JSON.stringify(body);
    const res = await fetch(url, opts);
    const data = await res.json();
    if (!res.ok) {
        // Auto-recover from expired/lost sessions by re-authenticating
        if (res.status === 401 && !_isRetry && currentUser && currentUser.password && currentUser.username) {
            try {
                const recovered = await reAuthenticate();
                if (recovered) {
                    addLog('Session restored automatically', 'info');
                    return api(url, method, body, true); // Retry once
                }
            } catch (reAuthErr) {
                // Re-auth failed — fall through to original error
            }
        }
        const errMsg = data.error || data.message || 'Request failed';
        throw new Error(errMsg);
    }
    return data;
}

/**
 * Silently re-authenticate using stored credentials when the session expires.
 * Returns true if successful, false otherwise.
 */
async function reAuthenticate() {
    if (!currentUser || !currentUser.username || !currentUser.password) return false;
    try {
        const res = await fetch('/api/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin',
            body: JSON.stringify({
                username: currentUser.username,
                password: currentUser.password
            })
        });
        if (!res.ok) return false;
        const data = await res.json();
        // Preserve the password in currentUser
        const savedPassword = currentUser.password;
        currentUser = data;
        currentUser.password = savedPassword;
        authToken = data.auth_token || authToken;
        return true;
    } catch (e) {
        return false;
    }
}

// =============================================================================
// TOAST NOTIFICATIONS
// =============================================================================

function showToast(message, type = 'info') {
    const container = document.getElementById('toastContainer');
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => toast.remove(), 4000);
}

// =============================================================================
// SYSTEM LOG
// =============================================================================

function addLog(msg, type = '') {
    const log = document.getElementById('systemLog');
    const entry = document.createElement('div');
    entry.className = `log-entry ${type ? 'log-' + type : ''}`;
    const time = new Date().toLocaleTimeString();
    entry.innerHTML = `<span class="log-time">[${time}]</span> <span class="log-msg">${msg}</span>`;
    log.appendChild(entry);
    log.scrollTop = log.scrollHeight;
}

function clearLog() {
    document.getElementById('systemLog').innerHTML = '';
}

// =============================================================================
// CHEATING LOG
// =============================================================================

function addCheatingEntry(type, detail) {
    const log = document.getElementById('cheatingLog');
    if (log.querySelector('.empty-state')) log.innerHTML = '';
    const entry = document.createElement('div');
    entry.className = 'cheat-entry';
    entry.innerHTML = `
        <div class="cheat-type">${type}</div>
        <div class="cheat-detail">${detail}</div>
    `;
    log.prepend(entry);
}

function logIntegrityScanResults(scan, contextLabel = '') {
    if (!scan) return;

    const prefix = contextLabel ? `${contextLabel}: ` : '';
    if (scan.tampered_count > 0) {
        addLog(`${prefix}Integrity scan flagged ${scan.tampered_count} tampered bid(s)`, 'error');
        if (Array.isArray(scan.tampered_bids)) {
            scan.tampered_bids.forEach((b) => {
                const reasonText = Array.isArray(b.reason) ? b.reason.join('; ') : 'Integrity verification failed';
                addLog(`   Bid #${b.bid_id} (${b.username}): ${reasonText}`, 'error');
                addCheatingEntry('Excel Tampering Detected', `Bid #${b.bid_id} (${b.username}): ${reasonText}`);
            });
        }
    } else if (scan.checked_bids > 0) {
        addLog(`${prefix}Integrity scan passed for ${scan.checked_bids} revealed bid(s)`, 'success');
    } else {
        addLog(`${prefix}No revealed bids to scan yet`, 'info');
    }
}

// =============================================================================
// TAB NAVIGATION
// =============================================================================

function switchTab(tabId, btn) {
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    document.getElementById(tabId).classList.add('active');
    if (btn) btn.classList.add('active');
}

// =============================================================================
// AUTH
// =============================================================================

async function doLogin() {
    const username = document.getElementById('authUsername').value.trim();
    const password = document.getElementById('authPassword').value.trim();
    if (!username || !password) { showToast('Enter username and password', 'warning'); return; }

    try {
        const data = await api('/api/login', 'POST', { username, password });
        currentUser = data;
        currentUser.password = password; // Keep in memory for signing
        authToken = data.auth_token;     // Per-tab token for multi-tab support
        showDashboard();
        addLog(`Logged in as ${username}`, 'success');
        showToast(`Welcome back, ${username}!`, 'success');
    } catch (e) {
        showToast(e.message, 'error');
        addLog(`Login failed: ${e.message}`, 'error');
    }
}

async function doRegister(isAdmin) {
    const username = document.getElementById('authUsername').value.trim();
    const password = document.getElementById('authPassword').value.trim();
    const email = document.getElementById('authEmail').value.trim();
    if (!username || !password) { showToast('Enter username and password', 'warning'); return; }

    try {
        const data = await api('/api/register', 'POST', { username, password, email, is_admin: isAdmin });
        currentUser = data;
        currentUser.password = password;
        authToken = data.auth_token;     // Per-tab token for multi-tab support
        showDashboard();
        addLog(`Registered ${username} with RSA-2048 key pair`, 'success');
        addLog(`Public key stored in database`, 'info');
        addLog(`Private key encrypted with AES-256 (password-based)`, 'info');
        showToast(`Account created! RSA-2048 key pair generated.`, 'success');
    } catch (e) {
        showToast(e.message, 'error');
    }
}

async function doLogout() {
    try { await api('/api/logout', 'POST'); } catch (e) { /* ignore */ }
    currentUser = null;
    authToken = null;
    // Clear all form fields to prevent stale data
    document.getElementById('authContainer').classList.remove('hidden');
    document.getElementById('dashContainer').classList.add('hidden');
    document.getElementById('navUser').classList.add('hidden');
    document.getElementById('authUsername').value = '';
    document.getElementById('authPassword').value = '';
    document.getElementById('authEmail').value = '';
    document.getElementById('bidAmount').value = '';
    document.getElementById('bidPassword').value = '';
    const cryptoInfo = document.getElementById('bidCryptoInfo');
    if (cryptoInfo) cryptoInfo.classList.add('hidden');
    showToast('Logged out', 'info');
}

function showDashboard() {
    document.getElementById('authContainer').classList.add('hidden');
    document.getElementById('dashContainer').classList.remove('hidden');
    document.getElementById('navUser').classList.remove('hidden');
    document.getElementById('navUsername').textContent = currentUser.username;
    const badge = document.getElementById('navBadge');
    badge.textContent = currentUser.is_admin ? 'Admin' : 'User';
    badge.className = `nav-badge ${currentUser.is_admin ? 'admin' : 'user'}`;
    if (currentUser.is_admin) {
        document.getElementById('adminTabBtn').classList.remove('hidden');
    } else {
        document.getElementById('adminTabBtn').classList.add('hidden');
    }
    loadAuctions();
}

// =============================================================================
// AUCTIONS
// =============================================================================

async function loadAuctions() {
    try {
        const auctions = await api('/api/auctions');
        renderAuctions(auctions);
        populateAuctionSelects(auctions);
        addLog(`Loaded ${auctions.length} auctions`, 'info');
    } catch (e) {
        showToast('Failed to load auctions: ' + e.message, 'error');
    }
}

function renderAuctions(auctions) {
    const container = document.getElementById('auctionsList');
    if (!auctions.length) {
        container.innerHTML = '<div class="empty-state">No auctions yet. Create one from the Admin tab.</div>';
        return;
    }
    container.innerHTML = auctions.map(a => `
        <div class="auction-card">
            <div class="auction-card-info">
                <h3>${escHtml(a.title)}</h3>
                <p>${a.description || 'No description'} · ${a.bid_count} bids · by ${escHtml(a.created_by || 'Unknown')}</p>
                <p style="color:var(--accent-amber);font-size:13px;font-weight:600;">Starting Price: $${(a.starting_price || 0).toFixed(2)}</p>
            </div>
            <div class="auction-card-meta">
                <span class="status-badge ${a.status}">${a.status.toUpperCase()}</span>
                <span class="countdown" id="countdown-${a.auction_id}"></span>
            </div>
        </div>
    `).join('');

    // Start countdown timers
    auctions.forEach(a => {
        if (a.status === 'bidding' || a.status === 'revealing') {
            startCountdown(a.auction_id, a.end_time);
        }
    });
}

function populateAuctionSelects(auctions) {
    const selects = ['bidAuctionSel', 'revealAuctionSel', 'manageAucSel', 'tamperAucSel'];
    selects.forEach(selId => {
        const sel = document.getElementById(selId);
        if (!sel) return;
        const currentVal = sel.value;
        sel.innerHTML = '<option value="">-- Choose an auction --</option>';
        auctions.forEach(a => {
            const opt = document.createElement('option');
            opt.value = a.auction_id;
            opt.textContent = `#${a.auction_id} — ${a.title} [${a.status.toUpperCase()}]`;
            sel.appendChild(opt);
        });
        if (currentVal) sel.value = currentVal;
    });
}

function startCountdown(auctionId, endTimeStr, targetElementId = null) {
    const timerKey = targetElementId || auctionId;
    if (countdownIntervals[timerKey]) clearInterval(countdownIntervals[timerKey]);
    const el = targetElementId
        ? document.getElementById(targetElementId)
        : document.getElementById(`countdown-${auctionId}`);
    if (!el) return;
    const endTime = new Date(endTimeStr).getTime();

    function update() {
        const now = Date.now();
        const diff = endTime - now;
        if (diff <= 0) {
            el.textContent = 'Time up!';
            clearInterval(countdownIntervals[timerKey]);
            return;
        }
        const h = Math.floor(diff / 3600000);
        const m = Math.floor((diff % 3600000) / 60000);
        const s = Math.floor((diff % 60000) / 1000);
        el.textContent = `${h}h ${m}m ${s}s`;
    }
    update();
    countdownIntervals[timerKey] = setInterval(update, 1000);
}

// =============================================================================
// BIDDING
// =============================================================================

function onBidAuctionChange() {
    const auctionId = document.getElementById('bidAuctionSel').value;
    if (auctionId) {
        loadAuctionBids();
        loadAuctionStatus(auctionId, 'bidAuctionStatus', 'bidStatusBadge', 'bidCountdown');
    }
}

async function loadAuctionStatus(auctionId, containerId, badgeId, countdownId) {
    try {
        const data = await api(`/api/auctions/${auctionId}`);
        const container = document.getElementById(containerId);
        container.classList.remove('hidden');
        document.getElementById(badgeId).textContent = data.status.toUpperCase();
        document.getElementById(badgeId).className = `status-badge ${data.status}`;
        if (data.end_time) {
            startCountdown(`status-${auctionId}`, data.end_time, countdownId);
        }
    } catch (e) { /* ignore */ }
}

async function placeBid() {
    const auctionId = document.getElementById('bidAuctionSel').value;
    const bidAmount = document.getElementById('bidAmount').value;
    const password = document.getElementById('bidPassword').value;

    if (!auctionId || !bidAmount || !password) {
        showToast('Fill in all fields', 'warning');
        return;
    }

    try {

        // Check starting price client-side for better UX
        const auctionData = await api(`/api/auctions/${auctionId}`);
        if (parseFloat(bidAmount) < (auctionData.starting_price || 0)) {
            showToast(`Bid must be at least $${auctionData.starting_price.toFixed(2)} (starting price)`, 'warning');
            return;
        }

        addLog(`Computing SHA-256 commitment for bid $${bidAmount}...`, 'info');
        addLog(`Decrypting RSA private key with your password...`, 'info');

        // Use server-side convenience route (in real system, this would be client-side)
        const data = await api('/api/bids/create-full', 'POST', {
            auction_id: parseInt(auctionId),
            bid_amount: parseFloat(bidAmount),
            password: password
        });

        // Show cryptographic details
        const infoPanel = document.getElementById('bidCryptoInfo');
        infoPanel.classList.remove('hidden');
        document.getElementById('bidCommitHash').textContent = data.commitment_hash;
        document.getElementById('bidNonce').textContent = data.nonce;

        addLog(`Bid committed. Hash: ${data.commitment_hash.substring(0, 20)}...`, 'success');
        addLog(`Actual bid amount NOT stored — only the commitment hash`, 'warn');
        showToast('Sealed bid placed! Only the commitment hash is stored.', 'success');

        loadAuctionBids();
    } catch (e) {
        showToast(e.message, 'error');
        addLog(`Bid failed: ${e.message}`, 'error');
    }
}

async function loadAuctionBids() {
    const auctionId = document.getElementById('bidAuctionSel').value;
    if (!auctionId) return;

    try {
        const data = await api(`/api/auctions/${auctionId}`);
        renderBids(data.bids, data.status);
    } catch (e) {
        showToast('Failed to load bids', 'error');
    }
}

function renderBids(bids, auctionStatus) {
    const container = document.getElementById('bidsDisplay');
    if (!bids || !bids.length) {
        container.innerHTML = '<div class="empty-state">No bids yet</div>';
        return;
    }
    container.innerHTML = bids.map(b => `
        <div class="bid-item">
            <span class="bid-item-user">${escHtml(b.username)}</span>
            <span class="bid-item-hash">${b.commitment_hash}</span>
            ${b.revealed
            ? `<span class="status-badge completed">$${b.actual_bid} ${b.is_valid ? 'VALID' : 'INVALID'}</span>`
            : '<span class="status-badge bidding">SEALED</span>'
        }
        </div>
    `).join('');
}

// =============================================================================
// REAL-TIME CHEATING DEMO FUNCTIONS
// =============================================================================

/**
 * Reveal a bid with a WRONG amount (Bidder Cheating Demo).
 * Prompts for a fake amount, then submits it.
 * The SHA-256 hash will NOT match the stored commitment → CHEATING DETECTED.
 */
async function revealBidIncorrectly(bidId) {
    const realInput = document.getElementById(`revealAmt-${bidId}`);
    const realAmount = parseFloat(realInput.value);

    // Ask for the fake amount
    let fakeAmount;
    if (!isNaN(realAmount) && realAmount > 0) {
        // Auto-pick a different amount (add $100)
        fakeAmount = realAmount + 100;
    } else {
        fakeAmount = 99999.99;
    }

    const confirmed = confirm(
        `BIDDER CHEATING DEMO\n\n` +
        `This will reveal bid #${bidId} with a WRONG amount of $${fakeAmount.toFixed(2)}.\n\n` +
        `The system will detect the mismatch because:\n` +
        `  SHA-256($${fakeAmount.toFixed(2)} + nonce) ≠ stored commitment hash\n\n` +
        `This proves a bidder cannot change their bid after committing.\n\n` +
        `Continue?`
    );
    if (!confirmed) return;

    try {
        addLog(`CHEATING DEMO: Revealing bid #${bidId} with WRONG amount $${fakeAmount}...`, 'warn');
        addLog(`Server will recompute SHA-256($${fakeAmount} + nonce) and compare...`, 'info');

        const data = await api('/api/bids/reveal', 'POST', {
            bid_id: bidId,
            actual_bid: fakeAmount
        });

        showVerificationResult(data);

        if (!data.is_valid) {
            addLog(`CHEATING CAUGHT! Bid #${bidId}: Hash mismatch detected`, 'error');
            addLog(`   Stored hash:     ${data.commitment_hash}`, 'error');
            addLog(`   Recomputed hash: ${data.recomputed_hash}`, 'error');
            showToast('Cheating detected! Hash mismatch — bid amount was changed!', 'error');
            if (data.reason) {
                data.reason.forEach(r => addCheatingEntry('REAL-TIME Bidder Cheating', r));
            }
        } else {
            addLog(`⚠️ Bid was somehow valid (this should not happen)`, 'warn');
        }

        const auctionId = document.getElementById('revealAuctionSel').value;
        if (auctionId) loadRevealBids(auctionId);
    } catch (e) {
        showToast(e.message, 'error');
        addLog(`Reveal failed: ${e.message}`, 'error');
    }
}

/**
 * Load bids for the tamper panel (Admin only).
 */
async function loadTamperBids() {
    const auctionId = document.getElementById('tamperAucSel').value;
    const container = document.getElementById('tamperBidsList');
    if (!auctionId) {
        container.innerHTML = '<div class="empty-state">Select an auction to view bids</div>';
        return;
    }

    try {
        const data = await api(`/api/auctions/${auctionId}`);
        if (!data.bids || !data.bids.length) {
            container.innerHTML = '<div class="empty-state">No bids in this auction yet</div>';
            return;
        }

        container.innerHTML = data.bids.map(b => `
            <div class="bid-item" style="flex-wrap:wrap;gap:8px;">
                <span class="bid-item-user">${escHtml(b.username)} (Bid #${b.bid_id})</span>
                <span class="bid-item-hash" style="font-size:11px;">${b.commitment_hash}</span>
                ${b.revealed
                ? `<span class="status-badge ${b.is_valid ? 'completed' : ''}" style="${!b.is_valid ? 'background:rgba(239,68,68,0.15);color:var(--accent-red);border:1px solid rgba(239,68,68,0.3)' : ''}">REVEALED $${b.actual_bid} ${b.is_valid ? 'VALID' : 'FLAGGED'}</span>`
                : `<button class="btn btn-danger btn-sm" onclick="tamperBid(${b.bid_id})">Tamper Commitment</button>`
            }
            </div>
        `).join('');
    } catch (e) {
        showToast('Failed to load bids: ' + e.message, 'error');
    }
}

/**
 * Call admin tamper endpoint to modify a bid's stored commitment hash.
 * After tampering, when the bidder reveals normally, RSA signature will FAIL.
 */
async function tamperBid(bidId) {
    const confirmed = confirm(
        `AUCTIONEER TAMPERING DEMO\n\n` +
        `This will modify the stored commitment hash for bid #${bidId}.\n\n` +
        `When the bidder later reveals their REAL amount:\n` +
        `  SHA-256 hash recomputation → may or may not match (tampered)\n` +
        `  RSA Signature check → will FAIL because the signature was\n` +
        `     computed over the ORIGINAL hash, not the tampered one.\n\n` +
        `This proves digital signatures protect against server-side tampering.\n\n` +
        `Continue?`
    );
    if (!confirmed) return;

    try {
        addLog(`TAMPER DEMO: Admin modifying commitment hash for bid #${bidId}...`, 'warn');

        const data = await api('/api/admin/tamper-bid', 'POST', { bid_id: bidId });

        addLog(`Bid #${bidId} TAMPERED!`, 'error');
        addLog(`   Original hash: ${data.original_hash}`, 'info');
        addLog(`   Tampered hash: ${data.tampered_hash}`, 'error');
        addLog(`   When bidder reveals normally, RSA signature will FAIL`, 'warn');

        showToast('Commitment tampered! Bidder\'s reveal will now fail signature check.', 'warning');
        addCheatingEntry('REAL-TIME Auctioneer Tampering',
            `Admin modified bid #${bidId} commitment hash. Original: ${data.original_hash.substring(0, 20)}... → Tampered: ${data.tampered_hash.substring(0, 20)}...`);

        // Refresh tamper list
        loadTamperBids();
    } catch (e) {
        showToast(e.message, 'error');
        addLog(`Tamper failed: ${e.message}`, 'error');
    }
}

async function detectExcelTampering() {
    const auctionId = document.getElementById('tamperAucSel').value;
    if (!auctionId) {
        showToast('Select an auction first', 'warning');
        return;
    }

    const confirmed = confirm(
        `EXCEL TAMPERING CHECK\n\n` +
        `This will re-verify all revealed bids in auction #${auctionId}:\n` +
        `  1) SHA-256(actual_bid + nonce) matches commitment hash\n` +
        `  2) RSA signature matches commitment hash\n\n` +
        `If someone edited bid values directly in Excel, cheating will be flagged.\n\n` +
        `Run scan now?`
    );
    if (!confirmed) return;

    try {
        addLog(`Running Excel integrity scan for auction #${auctionId}...`, 'warn');

        const data = await api('/api/admin/detect-excel-tampering', 'POST', {
            auction_id: parseInt(auctionId, 10)
        });

        logIntegrityScanResults(data, `Auction #${auctionId}`);

        if (data.tampered_count > 0) {
            showToast(`Cheating detected in ${data.tampered_count} bid(s)!`, 'error');
        } else {
            showToast('No cheating detected in revealed bids', 'success');
        }

        loadTamperBids();

        const revealAuctionId = document.getElementById('revealAuctionSel').value;
        if (revealAuctionId && revealAuctionId === String(auctionId)) {
            loadRevealBids(revealAuctionId);
        }
    } catch (e) {
        showToast(e.message, 'error');
        addLog(`Integrity scan failed: ${e.message}`, 'error');
    }
}

// =============================================================================
// REVEAL PHASE
// =============================================================================

function onRevealAuctionChange() {
    const auctionId = document.getElementById('revealAuctionSel').value;
    if (auctionId) loadRevealBids(auctionId);
}

async function loadRevealBids(auctionId) {
    try {
        const data = await api(`/api/auctions/${auctionId}`);
        const container = document.getElementById('revealBidsList');

        if (data.status !== 'revealing' && data.status !== 'completed') {
            container.innerHTML = `<div class="empty-state">Auction is in <strong>${data.status}</strong> phase. Wait for reveal phase.</div>`;
            return;
        }

        if (!data.bids || !data.bids.length) {
            container.innerHTML = '<div class="empty-state">No bids in this auction</div>';
            return;
        }

        const isAdmin = currentUser && currentUser.is_admin;
        const myBids = data.bids.filter(b => b.user_id === currentUser.user_id);

        let html = '';

        // If admin, show guidance and all bids overview
        if (isAdmin) {
            const revealedCount = data.bids.filter(b => b.revealed).length;
            html += `<div style="background:rgba(251,191,36,0.1);border:1px solid rgba(251,191,36,0.3);border-radius:12px;padding:12px 16px;margin-bottom:16px;font-size:13px;color:var(--accent-amber)">
                <strong>Admin View:</strong> ${revealedCount}/${data.bids.length} bids revealed. Each bidder must log in with their own account to reveal their bid. Status of all bids shown below.
            </div>`;

            html += data.bids.map(b => `
                <div class="reveal-bid-card">
                    <div class="reveal-bid-header">
                        <div>
                            <strong>Bid #${b.bid_id} — ${escHtml(b.username)}</strong>
                            <span class="status-badge ${b.revealed ? 'completed' : 'revealing'}">${b.revealed ? 'REVEALED' : 'PENDING'}</span>
                        </div>
                    </div>
                    <div class="crypto-detail">
                        <span class="crypto-label">Commitment Hash:</span>
                        <code class="crypto-value">${b.commitment_hash}</code>
                    </div>
                    ${b.revealed ? `
                        <div class="crypto-detail" style="margin-top:8px">
                            <span class="crypto-label">Revealed Amount:</span>
                            <code class="crypto-value highlight-green">$${b.actual_bid}</code>
                            <span class="status-badge ${b.is_valid ? 'completed' : ''}" style="${!b.is_valid ? 'background:rgba(239,68,68,0.15);color:var(--accent-red);border:1px solid rgba(239,68,68,0.3)' : ''}">${b.is_valid ? 'VALID' : 'INVALID'}</span>
                        </div>
                    ` : `
                        <div style="margin-top:8px;font-size:12px;color:var(--text-muted)">Waiting for ${escHtml(b.username)} to log in and reveal</div>
                    `}
                </div>
            `).join('');
        }

        // Show current user's own bids with reveal controls (for bidders AND admin if they also have bids)
        if (myBids.length > 0) {
            if (isAdmin) {
                html += `<div style="border-top:1px solid rgba(255,255,255,0.1);margin-top:16px;padding-top:16px"><strong style="color:var(--accent-green)">Your Own Bids:</strong></div>`;
            }
            html += myBids.map(b => `
                <div class="reveal-bid-card">
                    <div class="reveal-bid-header">
                        <div>
                            <strong>Bid #${b.bid_id}</strong>
                            <span class="status-badge ${b.revealed ? 'completed' : 'revealing'}">${b.revealed ? 'REVEALED' : 'PENDING'}</span>
                        </div>
                    </div>
                    <div class="crypto-detail">
                        <span class="crypto-label">Commitment Hash:</span>
                        <code class="crypto-value">${b.commitment_hash}</code>
                    </div>
                    ${!b.revealed ? `
                        <div class="reveal-bid-actions" style="margin-top:12px">
                            <input type="number" class="reveal-amount-input" id="revealAmt-${b.bid_id}" placeholder="Your bid amount" step="0.01">
                            <button class="btn btn-primary btn-sm" onclick="revealBid(${b.bid_id})">Reveal Bid</button>
                            <button class="btn btn-danger btn-sm" onclick="revealBidIncorrectly(${b.bid_id})" title="Purposely reveal with wrong amount to demonstrate cheating detection">Reveal Incorrectly</button>
                        </div>
                    ` : `
                        <div class="crypto-detail" style="margin-top:8px">
                            <span class="crypto-label">Revealed Amount:</span>
                            <code class="crypto-value highlight-green">$${b.actual_bid}</code>
                            <span class="status-badge ${b.is_valid ? 'completed' : ''}" style="${!b.is_valid ? 'background:rgba(239,68,68,0.15);color:var(--accent-red);border:1px solid rgba(239,68,68,0.3)' : ''}">${b.is_valid ? 'VALID' : 'INVALID'}</span>
                        </div>
                    `}
                </div>
            `).join('');
        } else if (!isAdmin) {
            html += '<div class="empty-state">You have no bids in this auction. Log in as the bidder who placed the bid to reveal it.</div>';
        }

        container.innerHTML = html;
    } catch (e) {
        showToast('Failed to load bids: ' + e.message, 'error');
    }
}

async function revealBid(bidId) {
    const amountInput = document.getElementById(`revealAmt-${bidId}`);
    const actualBid = parseFloat(amountInput.value);
    if (isNaN(actualBid)) { showToast('Enter your bid amount', 'warning'); return; }

    try {
        addLog(`Revealing bid #${bidId}...`, 'info');
        addLog(`Recomputing SHA-256(${actualBid} + nonce)...`, 'info');

        const data = await api('/api/bids/reveal', 'POST', {
            bid_id: bidId,
            actual_bid: actualBid
        });

        // Show verification animation
        showVerificationResult(data);

        if (data.is_valid) {
            addLog(`Bid #${bidId}: VALID — commitment and signature verified`, 'success');
            showToast('Bid verified successfully!', 'success');
        } else {
            addLog(`Bid #${bidId}: INVALID — ${data.reason ? data.reason.join('; ') : 'verification failed'}`, 'error');
            showToast('Bid verification FAILED!', 'error');
            if (data.reason) {
                data.reason.forEach(r => addCheatingEntry('Verification Failure', r));
            }
        }

        // Reload reveal bids
        const auctionId = document.getElementById('revealAuctionSel').value;
        if (auctionId) loadRevealBids(auctionId);
    } catch (e) {
        showToast(e.message, 'error');
        addLog(`Reveal failed: ${e.message}`, 'error');
    }
}

async function viewRevealWinner() {
    const auctionId = document.getElementById('revealAuctionSel').value;
    if (!auctionId) { showToast('Select an auction first', 'warning'); return; }

    try {
        const data = await api(`/api/auctions/${auctionId}/winner`);
        const panel = document.getElementById('winnerPanel');
        const display = document.getElementById('winnerDisplay');
        panel.classList.remove('hidden');

        if (data.integrity_scan) {
            logIntegrityScanResults(data.integrity_scan, `Auction #${auctionId}`);
        }

        if (!data.winner) {
            display.innerHTML = '<div class="empty-state">No valid bids — no winner. Make sure bids are revealed before completing the auction.</div>';
            display.className = 'winner-card';
            return;
        }

        const w = data.winner;
        display.className = 'winner-card has-winner';
        display.innerHTML = `
            <div class="winner-name">${escHtml(w.username)}</div>
            <div class="winner-amount">$${w.actual_bid.toFixed(2)}</div>
            <div class="winner-proof">
                <h4>Cryptographic Proof</h4>
                <div class="crypto-detail">
                    <span class="crypto-label">Commitment Hash:</span>
                    <code class="crypto-value">${w.commitment_hash}</code>
                </div>
                <div class="crypto-detail">
                    <span class="crypto-label">Nonce:</span>
                    <code class="crypto-value">${w.nonce}</code>
                </div>
                <div class="crypto-detail">
                    <span class="crypto-label">Commitment Verified:</span>
                    <code class="crypto-value highlight-green">${w.commitment_verified ? 'SHA-256 hash matches' : 'Mismatch'}</code>
                </div>
                <div class="crypto-detail">
                    <span class="crypto-label">Signature Verified:</span>
                    <code class="crypto-value highlight-green">${w.signature_verified ? 'RSA signature valid' : 'Invalid'}</code>
                </div>
                <div class="crypto-detail">
                    <span class="crypto-label">RSA Signature:</span>
                    <code class="crypto-value" style="font-size:10px">${w.signature.substring(0, 80)}...</code>
                </div>
                <div class="crypto-detail">
                    <span class="crypto-label">Public Key:</span>
                    <code class="crypto-value" style="font-size:10px">${w.public_key.substring(27, 100)}...</code>
                </div>
            </div>
        `;
        addLog(`Winner displayed with cryptographic proof`, 'success');
    } catch (e) {
        showToast(e.message, 'error');
    }
}

function showVerificationResult(data) {
    const panel = document.getElementById('verificationPanel');
    panel.classList.remove('hidden');
    const container = document.getElementById('verificationResults');

    const card = document.createElement('div');
    card.className = `verify-card ${data.is_valid ? 'valid' : 'invalid'}`;
    card.innerHTML = `
        <div class="verify-icon">${data.is_valid ? '✅' : '❌'}</div>
        <h4>Bid #${data.bid_id} — ${data.is_valid ? 'VALID' : 'INVALID'}</h4>
        <div class="verify-detail">Revealed Amount: <code>$${data.actual_bid}</code></div>
        <div class="verify-detail">Stored Commitment: <code>${data.commitment_hash}</code></div>
        <div class="verify-detail">Recomputed Hash: <code>${data.recomputed_hash}</code></div>
        <div class="verify-detail">Hash Match: <code class="${data.commitment_valid ? 'highlight-green' : 'highlight-red'}">${data.commitment_valid ? '✅ MATCH' : '❌ MISMATCH'}</code></div>
        <div class="verify-detail">Signature Valid: <code class="${data.signature_valid ? 'highlight-green' : 'highlight-red'}">${data.signature_valid ? '✅ VALID' : '❌ INVALID'}</code></div>
        ${data.reason ? `<div class="sim-verdict">${data.reason.join('<br>')}</div>` : ''}
    `;
    container.prepend(card);
}

// =============================================================================
// ADMIN FUNCTIONS
// =============================================================================

async function createAuction() {
    const title = document.getElementById('newAucTitle').value.trim();
    const description = document.getElementById('newAucDesc').value.trim();
    const startingPrice = parseFloat(document.getElementById('newAucStartPrice').value) || 0;
    const endTimeLocal = document.getElementById('newAucEnd').value;

    if (!title || !endTimeLocal) { showToast('Title and end time required', 'warning'); return; }

    if (startingPrice < 0) {
        showToast('Starting price cannot be negative', 'warning');
        return;
    }

    try {
        const data = await api('/api/auctions', 'POST', {
            title,
            description,
            starting_price: startingPrice,
            end_time: new Date(endTimeLocal).toISOString()
        });
        showToast(`Auction "${title}" created with starting price $${startingPrice.toFixed(2)}!`, 'success');
        addLog(`Auction "${title}" created (ID: ${data.auction_id}, Starting: $${startingPrice.toFixed(2)})`, 'success');
        loadAuctions();
        // Clear form
        document.getElementById('newAucTitle').value = '';
        document.getElementById('newAucDesc').value = '';
        document.getElementById('newAucStartPrice').value = '';
        document.getElementById('newAucEnd').value = '';
    } catch (e) {
        showToast(e.message, 'error');
    }
}

async function startRevealPhase() {
    const auctionId = document.getElementById('manageAucSel').value;
    if (!auctionId) { showToast('Select an auction', 'warning'); return; }

    try {
        await api(`/api/auctions/${auctionId}/start-reveal`, 'POST');
        showToast('Reveal phase started!', 'success');
        addLog(`Auction #${auctionId} transitioned to REVEAL phase`, 'success');
        loadAuctions();
    } catch (e) {
        showToast(e.message, 'error');
    }
}

async function completeAuction() {
    const auctionId = document.getElementById('manageAucSel').value;
    if (!auctionId) { showToast('Select an auction', 'warning'); return; }

    try {
        const data = await api(`/api/auctions/${auctionId}/complete`, 'POST');
        showToast('Auction completed!', 'success');
        addLog(`Auction #${auctionId} completed — ${data.valid_bids}/${data.total_bids} valid bids`, 'success');

        if (data.integrity_scan) {
            logIntegrityScanResults(data.integrity_scan, `Auction #${auctionId}`);
        }

        if (data.winner) {
            addLog(`Winner: ${data.winner.username} — $${data.winner.actual_bid}`, 'success');
        }
        loadAuctions();
    } catch (e) {
        showToast(e.message, 'error');
    }
}

async function viewWinner() {
    const auctionId = document.getElementById('manageAucSel').value;
    if (!auctionId) { showToast('Select an auction', 'warning'); return; }

    try {
        const data = await api(`/api/auctions/${auctionId}/winner`);
        const panel = document.getElementById('winnerPanel');
        const display = document.getElementById('winnerDisplay');
        panel.classList.remove('hidden');

        if (data.integrity_scan) {
            logIntegrityScanResults(data.integrity_scan, `Auction #${auctionId}`);
        }

        // Switch to reveal tab to show winner
        switchTab('revealTab', document.querySelector('[data-tab="revealTab"]'));

        if (!data.winner) {
            display.innerHTML = '<div class="empty-state">No valid bids — no winner</div>';
            display.className = 'winner-card';
            return;
        }

        const w = data.winner;
        display.className = 'winner-card has-winner';
        display.innerHTML = `
            <div class="winner-name">${escHtml(w.username)}</div>
            <div class="winner-amount">$${w.actual_bid.toFixed(2)}</div>
            <div class="winner-proof">
                <h4>Cryptographic Proof</h4>
                <div class="crypto-detail">
                    <span class="crypto-label">Commitment Hash:</span>
                    <code class="crypto-value">${w.commitment_hash}</code>
                </div>
                <div class="crypto-detail">
                    <span class="crypto-label">Nonce:</span>
                    <code class="crypto-value">${w.nonce}</code>
                </div>
                <div class="crypto-detail">
                    <span class="crypto-label">Commitment Verified:</span>
                    <code class="crypto-value highlight-green">${w.commitment_verified ? 'SHA-256 hash matches' : 'Mismatch'}</code>
                </div>
                <div class="crypto-detail">
                    <span class="crypto-label">Signature Verified:</span>
                    <code class="crypto-value highlight-green">${w.signature_verified ? 'RSA signature valid' : 'Invalid'}</code>
                </div>
                <div class="crypto-detail">
                    <span class="crypto-label">RSA Signature:</span>
                    <code class="crypto-value" style="font-size:10px">${w.signature.substring(0, 80)}...</code>
                </div>
                <div class="crypto-detail">
                    <span class="crypto-label">Public Key:</span>
                    <code class="crypto-value" style="font-size:10px">${w.public_key.substring(27, 100)}...</code>
                </div>
            </div>
        `;

        addLog(`Winner displayed with cryptographic proof`, 'success');
    } catch (e) {
        showToast(e.message, 'error');
    }
}

// =============================================================================
// CHEATING SIMULATOR
// =============================================================================

async function simulateHashMismatch() {
    addLog('Running hash mismatch simulation...', 'warn');
    try {
        const data = await api('/api/simulate/hash-mismatch', 'POST');
        renderSimResult(data);
        addCheatingEntry('Hash Mismatch (Simulated)', 'Bidder attempted to change bid from $100 to $200 after commitment');
        showToast('Simulation complete — hash mismatch detected!', 'warning');
    } catch (e) {
        showToast(e.message, 'error');
    }
}

async function simulateSignatureFailure() {
    addLog('Running signature failure simulation...', 'warn');
    try {
        const data = await api('/api/simulate/signature-failure', 'POST');
        renderSimResult(data);
        addCheatingEntry('Signature Failure (Simulated)', 'Auctioneer modified stored commitment — RSA signature no longer matches');
        showToast('Simulation complete — signature verification failed!', 'warning');
    } catch (e) {
        showToast(e.message, 'error');
    }
}

async function simulateReplayAttack() {
    addLog('Running replay attack simulation...', 'warn');
    try {
        const data = await api('/api/simulate/replay-attack', 'POST');
        renderSimResult(data);
        addCheatingEntry('Replay Attack (Simulated)', 'Old bid from Auction #1 replayed in Auction #2 — blocked by timestamp check');
        showToast('Simulation complete — replay attack blocked!', 'warning');
    } catch (e) {
        showToast(e.message, 'error');
    }
}

function renderSimResult(data) {
    const panel = document.getElementById('simResultPanel');
    const title = document.getElementById('simResultTitle');
    const content = document.getElementById('simResultContent');

    panel.classList.remove('hidden');
    title.textContent = data.simulation;

    content.innerHTML = data.steps.map((step, i) => {
        let detailHtml = `<h4>${escHtml(step.description)}</h4>`;

        // Render all key-value pairs except step, description
        Object.entries(step).forEach(([key, val]) => {
            if (['step', 'description'].includes(key)) return;
            if (key === 'verdict') {
                detailHtml += `<div class="sim-verdict">${escHtml(val)}</div>`;
            } else if (key === 'formula' || key === 'detail') {
                detailHtml += `<code>${escHtml(String(val))}</code>`;
            } else if (key === 'checks' && Array.isArray(val)) {
                detailHtml += val.map(c => `<p>${escHtml(c)}</p>`).join('');
            } else if (key === 'match' || key === 'signature_valid') {
                detailHtml += `<p><strong>${key}:</strong> <span class="${val ? 'highlight-green' : 'highlight-red'}">${val}</span></p>`;
            } else if (typeof val === 'string' && val.length > 50) {
                detailHtml += `<p><strong>${key}:</strong></p><code>${escHtml(val)}</code>`;
            } else {
                detailHtml += `<p><strong>${key}:</strong> ${escHtml(String(val))}</p>`;
            }
        });

        return `<div class="sim-step step-${i + 1}" style="animation-delay: ${i * 0.2}s">
            <div class="sim-step-num">Step ${step.step}</div>
            ${detailHtml}
        </div>`;
    }).join('');
}

// =============================================================================
// AUDIT LOG
// =============================================================================

async function loadAuditLogs() {
    try {
        const logs = await api('/api/audit-logs');
        renderAuditLogs(logs, false);
        addLog(`Loaded ${logs.length} encrypted audit log entries`, 'info');
    } catch (e) {
        showToast(e.message, 'error');
    }
}

async function decryptAuditLogs() {
    const masterPassword = document.getElementById('masterPassword').value;
    if (!masterPassword) { showToast('Enter master password', 'warning'); return; }

    try {
        const logs = await api('/api/audit-logs/decrypt', 'POST', { master_password: masterPassword });
        renderAuditLogs(logs, true);
        addLog(`Decrypted ${logs.length} audit log entries`, 'success');
        showToast('Audit logs decrypted!', 'success');
    } catch (e) {
        showToast(e.message, 'error');
    }
}

function renderAuditLogs(logs, showDecrypted) {
    const container = document.getElementById('auditLogDisplay');
    if (!logs.length) {
        container.innerHTML = '<div class="empty-state">No audit logs yet</div>';
        return;
    }

    container.innerHTML = logs.map(log => `
        <div class="audit-entry">
            <div class="audit-entry-header">
                <span class="audit-action">${escHtml(log.action)}</span>
                <span class="audit-time">${log.timestamp || ''}</span>
            </div>
            <div class="audit-label">Encrypted (AES-256-CBC)</div>
            <div class="audit-encrypted">${escHtml(log.encrypted || log.encrypted_log_entry || '')}</div>
            ${showDecrypted && log.decrypted ? `
                <div class="audit-decrypted">
                    <div class="audit-label">Decrypted</div>
                    <pre>${JSON.stringify(log.decrypted, null, 2)}</pre>
                </div>
            ` : ''}
        </div>
    `).join('');
}

// =============================================================================
// UTILITY
// =============================================================================

function escHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
}

// =============================================================================
// INITIALIZATION
// =============================================================================

document.addEventListener('DOMContentLoaded', () => {
    addLog('Cryptographic Auction System initialized', 'info');
    addLog('Using SHA-256 commitment scheme + RSA-2048 digital signatures', 'info');
    addLog('Audit logs encrypted with AES-256-CBC', 'info');

    // Enter key triggers login
    document.getElementById('authPassword').addEventListener('keydown', (e) => {
        if (e.key === 'Enter') doLogin();
    });
});
