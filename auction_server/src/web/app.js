let sid = null, userId = -1, username = '', isAdmin = false;
let itemsMap = {};

function setStatus(t) { document.getElementById('status').textContent = t; }
function addMsg(m) { const d = document.getElementById('messages'); const ts = new Date().toLocaleTimeString(); d.textContent += `[${ts}] ${m}\n`; d.scrollTop = d.scrollHeight; }

function decodeServerError(code) {
    switch (code) {
        case 'Inv': return 'Invalid command or missing fields.';
        case 'Admin': return 'Admin access required.';
        case 'Login': return 'Please log in first.';
        case 'No auction': return 'Auction not found.';
        case 'Auction closed': return 'Auction is already closed.';
        case 'Item not in auction': return 'Selected item is not assigned to this auction.';
        case 'Item closed': return 'Selected item is closed.';
        case 'Bid>=base': return 'Bid must be at least the base price.';
        case 'Bid>high': return 'Bid must be higher than the current highest bid.';
        case 'Not found': return 'Requested record was not found.';
        case 'Already closed': return 'Auction is already closed.';
        default: return code || 'Unknown server error';
    }
}

async function newSession() {
    try {
        setStatus('🟡 Connecting...');
        const r = await fetch('/api/new', { method: 'POST' });
        sid = (await r.text()).trim();
        if (!sid) { setStatus('🔴 Session error'); return; }
        setStatus('🟢 Connected. SID ' + sid.substring(0, 8));
        addMsg('🌐 Web client ready');
        poll();
        setInterval(poll, 1500); // Polling every 1.5 seconds
    } catch (e) {
        setStatus('🔴 Cannot connect to server.');
        addMsg('❌ Connection failed. Check if the server is running and the firewall is open.');
    }
}

async function send(cmd) {
    if (!sid) { setStatus('🔴 No session. Please refresh.'); return; }
    try {
        await fetch('/api/send?sid=' + encodeURIComponent(sid), {
            method: 'POST',
            headers: { 'Content-Type': 'text/plain' },
            body: cmd
        });
    } catch (e) {
        addMsg('❌ Command failed: ' + e.message);
        setStatus('🔴 Send error');
    }
}

async function poll() {
    if (!sid) return;
    try {
        const r = await fetch('/api/poll?sid=' + encodeURIComponent(sid) + '&t=' + Date.now());
        const t = await r.text();
        if (t) {
            t.split('\n').forEach(handleLine);
        }
    } catch (e) {
        // Ignore poll errors, will retry
    }
}

function handleLine(line) {
    if (!line || !line.trim()) return;
    addMsg('📩 ' + line);
    const i = line.indexOf('|');
    let cmd = line, data = '';
    if (i > 0) { cmd = line.substring(0, i); data = line.substring(i + 1); }
    switch (cmd) {
        case 'LOGIN_SUCCESS':
            const p = data.split('|');
            userId = +p[0]; username = p[1]; isAdmin = (p[2] === 'true');
            document.getElementById('loginSec').classList.add('hidden');
            document.getElementById('dashboardContainer').classList.remove('hidden');
            document.getElementById('bidSec').classList.remove('hidden');
            if (isAdmin) document.getElementById('adminSec').classList.remove('hidden');
            addMsg(`✅ Welcome, ${username}!`);
            setStatus(`🟢 Logged in as ${username}${isAdmin ? ' (Admin)' : ''}`);
            refreshAuctions();
            refreshItems();
            break;
        case 'AUCTIONS_LIST': updateAuctions(data); break;
        case 'ITEMS_LIST': updateItems(data); break;
        case 'NEW_AUCTION_ALERT': addMsg(`🔔 LIVE: New auction "${data}" is available!`); refreshAuctions(); break;
        case 'NEW_ITEM_ALERT': {
            const itemData = data.split('|');
            addMsg(`🔔 LIVE: New item "${itemData[0]}" for $${itemData[1]}!`);
            refreshItems();
            break;
        }
        case 'REGISTER_SUCCESS':
            addMsg('✅ Registration successful. Please log in.');
            setStatus('🟢 Registered. You can now log in.');
            break;
        case 'ITEM_IMAGE_UPDATED': {
            const itemData = data.split('|');
            addMsg(`🖼️ Image updated for item ${itemData[0]}`);
            refreshItems();
            break;
        }
        case 'CURRENT_BIDS': updateBidsTable(data); break;
        case 'WINNERS_LIST': updateWinnersTable(data); break;
        case 'BID_SUCCESS': setStatus('🟢 Bid placed!'); showBids(); break;
        case 'AUCTION_CREATED': refreshAuctions(); break;
        case 'AUCTION_CLOSED':
            addMsg('🔒 Auction closed successfully.');
            refreshAuctions();
            refreshItems();
            break;
        case 'NEW_BID':
            addMsg('🔔 New live bid received.');
            break;
        case 'ITEM_ADDED': refreshItems(); break;
        case 'ITEMS_ASSIGNED': addMsg('✅ Items assigned successfully.'); break;
        case 'E': {
            const message = decodeServerError(data);
            addMsg('❌ ' + message);
            setStatus('🔴 ' + message);
            break;
        }
        case 'ERROR': addMsg('❌ ' + data); alert('Server Error: ' + data); break;
    }
}

function updateAuctions(data) {
    const sel = document.getElementById('auctionSel');
    const selAdmin = document.getElementById('assignAucSel');
    sel.innerHTML = '<option value="">-- Select Auction --</option>';
    selAdmin.innerHTML = '<option value="">-- Select Auction --</option>';
    if (!data || !data.trim()) return;
    data.split(';;').forEach(a => {
        if (!a.trim()) return;
        const f = a.split('|');
        if (f.length >= 5) {
            const opt = document.createElement('option');
            opt.value = f[0];
            opt.text = `ID:${f[0]} - ${f[1]} (${f[4].toUpperCase()})`;
            sel.add(opt);
            selAdmin.add(opt.cloneNode(true));
        }
    });
}

function updateItems(data) {
    itemsMap = {};
    const sel = document.getElementById('itemSel');
    const selAdmin = document.getElementById('assignItemSel');
    sel.innerHTML = '<option value="">-- Select Item --</option>';
    selAdmin.innerHTML = '';
    if (!data || !data.trim()) { renderSelectedItemPreview(); return; }
    data.split(';;').forEach(it => {
        if (!it.trim()) return;
        const f = it.split('|');
        if (f.length >= 4) {
            const id = f[0], name = f[1], url = (f.length >= 5 ? f[4] : '');
            itemsMap[id] = { url };
            const opt = document.createElement('option');
            opt.value = id;
            opt.text = `ID:${id} - ${name} (Base: $${f[3]}) ${url ? '[img]' : ''}`;
            sel.add(opt);
            selAdmin.add(opt.cloneNode(true));
        }
    });
    renderSelectedItemPreview();
}

function updateBidsTable(data) {
    const tableBody = document.querySelector('#bidsTable tbody');
    tableBody.innerHTML = '';
    if (!data || !data.trim() || data.trim() === ' ') {
        tableBody.innerHTML = '<tr><td colspan="3" class="empty-message">No bids yet.</td></tr>';
    } else {
        data.split(';;').forEach(bid => {
            if (!bid.trim()) return;
            const p = bid.split('|');
            if (p.length >= 4) {
                const row = `<tr><td>${p[1]}</td><td>$${parseFloat(p[2]).toFixed(2)}</td><td>${p[3]}</td></tr>`;
                tableBody.innerHTML += row;
            }
        });
    }
    document.getElementById('bidsPanel').classList.remove('hidden');
}

function updateWinnersTable(data) {
    const tableBody = document.querySelector('#winnersTable tbody');
    tableBody.innerHTML = '';
    if (!data || !data.trim() || data.trim() === ' ') {
        tableBody.innerHTML = '<tr><td colspan="3" class="empty-message">No winners yet.</td></tr>';
    } else {
        data.split(';;').forEach(winner => {
            if (!winner.trim()) return;
            const p = winner.split('|');
            if (p.length >= 4) {
                const row = `<tr><td>${p[1]}</td><td>${p[2]}</td><td>$${parseFloat(p[3]).toFixed(2)}</td></tr>`;
                tableBody.innerHTML += row;
            }
        });
    }
    document.getElementById('winnersPanel').classList.remove('hidden');
}

function renderSelectedItemPreview() {
    const id = document.getElementById('itemSel').value;
    const img = document.getElementById('itemViewImg');
    const link = document.getElementById('itemViewLink');
    if (!id || !itemsMap[id] || !itemsMap[id].url) {
        img.style.display = 'none'; img.src = '';
        link.style.display = 'none'; link.href = '';
        return;
    }
    let url = itemsMap[id].url;
    if (url.startsWith('/')) url = window.location.origin + url;
    img.src = url; img.style.display = 'block';
    link.href = url; link.style.display = 'inline';
}

// --- Event Handlers ---
function login() { const u=document.getElementById('username').value.trim(); const p=document.getElementById('password').value.trim(); if(!u||!p){alert('Enter username and password');return;} send('LOGIN '+u+' '+p); }
function register(admin) { const u=document.getElementById('username').value.trim(); const p=document.getElementById('password').value.trim(); if(!u||!p){alert('Enter username and password');return;} send((admin?'REGISTER_ADMIN ':'REGISTER ')+u+' '+p); }
function refreshAuctions() { send('LIST_AUCTIONS'); }
function refreshItems() { send('LIST_ITEMS'); }
function placeBid() { const a=document.getElementById('auctionSel').value; const i=document.getElementById('itemSel').value; const amt=document.getElementById('bidAmt').value; if(!a||!i||!amt){alert('Select auction, item, and amount');return;} send('BID '+a+' '+i+' '+amt); }
function showBids() { const a=document.getElementById('auctionSel').value; if(!a){alert('Select an auction');return;} send('SHOW_BIDS '+a); }
function addItem() { const n=document.getElementById('itemName').value.trim(); const d=document.getElementById('itemDesc').value.trim(); const p=document.getElementById('itemPrice').value; if(!n||!d||!p){alert('Fill all item fields');return;} send('ADD_ITEM '+n+'|'+d+'|'+p); }
function createAuction() { const t=document.getElementById('aucTitle').value.trim(); const s=document.getElementById('aucStart').value.trim(); const e=document.getElementById('aucEnd').value.trim(); if(!t||!s||!e){alert('Fill all auction fields');return;} send('CREATE_AUCTION '+t+'|'+s+'|'+e); }
function assignItems() { const aucId=document.getElementById('assignAucSel').value; const itemOpts=document.getElementById('assignItemSel').selectedOptions; if(!aucId||itemOpts.length==0){alert('Select an auction and one or more items');return;} const itemIds=Array.from(itemOpts).map(o=>o.value).join(','); send('ASSIGN_ITEMS '+aucId+' '+itemIds); }
function closeAuction() { const a=document.getElementById('auctionSel').value; if(!a){alert('Select an auction to close');return;} if(confirm('Close this auction?')) send('CLOSE_AUCTION '+a); }
function viewWinners() { const a=document.getElementById('auctionSel').value; if(!a){alert('Select an auction to view winners');return;} send('VIEW_WINNERS '+a); }
function previewImage() { const f=document.getElementById('itemImage').files[0]; const img=document.getElementById('imgPrev'); if(!f){img.src='';img.style.display='none';return;} const rd=new FileReader(); rd.onload=()=>{img.src=rd.result;img.style.display='block';}; rd.readAsDataURL(f); }
async function uploadImage() { if(!sid){alert('No session');return;} const itemId=document.getElementById('itemSel').value; if(!itemId){alert('Select an item from the Bidding section first.');return;} const f=document.getElementById('itemImage').files[0]; if(!f){alert('Choose an image file to upload.');return;} const rd=new FileReader(); rd.onload=async()=>{const dataUrl=rd.result;const res=await fetch(`/api/upload-image?sid=${encodeURIComponent(sid)}&itemId=${encodeURIComponent(itemId)}`,{method:'POST',body:dataUrl});const txt=await res.text();if(res.ok){addMsg('📤 Image uploaded successfully.');}else{addMsg('❌ Upload failed: '+txt);}}; rd.readAsDataURL(f); }

document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('itemSel').addEventListener('change', renderSelectedItemPreview);
    document.getElementById('itemImage').addEventListener('change', previewImage);
    document.getElementById('loginBtn').addEventListener('click', login);
    document.getElementById('registerUserBtn').addEventListener('click', () => register(false));
    document.getElementById('registerAdminBtn').addEventListener('click', () => register(true));
    document.getElementById('refreshAuctionsBtn').addEventListener('click', refreshAuctions);
    document.getElementById('refreshItemsBtn').addEventListener('click', refreshItems);
    document.getElementById('placeBidBtn').addEventListener('click', placeBid);
    document.getElementById('showBidsBtn').addEventListener('click', showBids);
    document.getElementById('addItemBtn').addEventListener('click', addItem);
    document.getElementById('assignItemsBtn').addEventListener('click', assignItems);
    document.getElementById('createAuctionBtn').addEventListener('click', createAuction);
    document.getElementById('uploadImageBtn').addEventListener('click', uploadImage);
    document.getElementById('closeAuctionBtn').addEventListener('click', closeAuction);
    document.getElementById('viewWinnersBtn').addEventListener('click', viewWinners);
    newSession();
});