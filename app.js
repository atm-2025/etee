/**
 * SecureLink — Application Logic
 * =================================
 * Wires up the UI to the E2EE cryptographic engine and the WebSocket server.
 * Handles: key generation, encrypt, decrypt, attack simulation, and real-time chat.
 */

'use strict';

/* ── State ─────────────────────────────────────────────────── */
const state = {
  local: { publicKey: null, privateKey: null, publicPEM: '', privatePEM: '' },
  partner: { publicKey: null, publicPEM: '' }, // We never get their private key
  keysReady: false,
  lastEncrypted: null,
  socket: null,
  roomId: null,
  isConnected: false
};

/* ── DOM Helpers ───────────────────────────────────────────── */
const $ = id => document.getElementById(id);

function show(id)  { const el = $(id); if(el) el.style.display = ''; }
function hide(id)  { const el = $(id); if(el) el.style.display = 'none'; }

function setStatus(text, type = 'default') {
  const dot  = $('statusDot');
  const span = $('statusText');
  if(!span || !dot) return;
  span.textContent = text;
  dot.className = 'status-dot';
  if (type === 'ready')   dot.classList.add('ready');
  if (type === 'loading') dot.classList.add('loading');
  if (type === 'error')   dot.classList.add('error');
}

/* ── Toast Notification ────────────────────────────────────── */
let toastTimer = null;
function showToast(msg, type = 'info', duration = 3000) {
  const el = $('toast');
  if(!el) return;
  el.textContent = msg;
  el.className = `toast ${type} show`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.className = 'toast'; }, duration);
}

/* ── Button Loading State ──────────────────────────────────── */
function setBtnLoading(btn, loading) {
  if(!btn) return;
  if (loading) btn.classList.add('btn-loading');
  else         btn.classList.remove('btn-loading');
  btn.disabled = loading;
}

/* ── Copy to Clipboard ─────────────────────────────────────── */
async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    if (btn) {
      btn.classList.add('copied');
      btn.textContent = '✅';
      setTimeout(() => { btn.classList.remove('copied'); btn.textContent = '📋'; }, 1800);
    }
    showToast('Copied to clipboard!', 'success');
  } catch {
    showToast('Copy failed — please copy manually.', 'error');
  }
}

/* ── Socket.IO Initialization ──────────────────────────────── */
function initSocket() {
  if (typeof io === 'undefined') {
    showToast('Cannot connect to server. Did you start Node?', 'error', 10000);
    return;
  }
  
  state.socket = io();

  state.socket.on('connect', () => {
    state.isConnected = true;
    document.querySelector('.server-status .status-dot').classList.add('ready');
  });

  state.socket.on('disconnect', () => {
    state.isConnected = false;
    document.querySelector('.server-status .status-dot').classList.remove('ready');
    updateRoomStatus('Disconnected from server.', 'error');
  });

  // Partner Joined
  state.socket.on('user-joined', (userId) => {
    updateRoomStatus('Partner joined! Initiating Key Exchange...', 'info');
    // If we have keys, send our public key to them
    if (state.keysReady) {
      state.socket.emit('send-public-key', { roomId: state.roomId, publicKeyPEM: state.local.publicPEM });
    }
  });

  // Partner Left
  state.socket.on('user-left', (userId) => {
    updateRoomStatus('Partner left the room.', 'error');
    setPartnerState(false);
  });

  // Receive Partner's Public Key
  state.socket.on('receive-public-key', async ({ senderId, publicKeyPEM }) => {
    try {
      state.partner.publicPEM = publicKeyPEM;
      state.partner.publicKey = await E2EE.importPublicKeyFromPEM(publicKeyPEM);
      
      setPartnerState(true);
      updateRoomStatus('Secure Connection Established!', 'success');
      showToast('🔑 Received partner\'s public key. E2EE active!', 'success');

      // Send our key back if they just joined and we haven't sent ours
      if (state.keysReady) {
        state.socket.emit('send-public-key', { roomId: state.roomId, publicKeyPEM: state.local.publicPEM });
      }

    } catch(err) {
      console.error('Error importing partner key', err);
    }
  });

  // Receive Encrypted Message
  state.socket.on('receive-encrypted-message', async ({ senderId, payload }) => {
    try {
      if (!state.local.privateKey) throw new Error("No private key to decrypt");
      
      const decrypted = await E2EE.decrypt(payload, state.local.privateKey);
      
      renderChatMessage({
        sender: 'partner',
        plaintext: decrypted,
        encryptedPreview: payload.slice(0, 40) + '…',
        fullPayload: payload,
      });

    } catch(err) {
      console.error('Decryption failed on arrival', err);
      showToast('Failed to decrypt incoming message.', 'error');
    }
  });
}

/* ── Room Logic ────────────────────────────────────────────── */
function handleJoinRoom() {
  if (!state.isConnected) {
    showToast('Not connected to signaling server.', 'error'); return;
  }
  if (!state.keysReady) {
    showToast('Please generate your keys first (Step 1).', 'error'); return;
  }

  const input = $('roomInput');
  const roomId = input.value.trim();
  if(!roomId) {
    showToast('Enter a valid Room ID', 'error'); return;
  }

  state.roomId = roomId;
  state.socket.emit('join-room', roomId);
  
  updateRoomStatus(`Joined room: ${roomId}. Waiting for partner...`, 'info');
  $('btnJoinRoom').disabled = true;
  input.disabled = true;
  $('chatInput').disabled = false;
  $('chatInput').placeholder = 'Waiting for partner...';
}

function updateRoomStatus(msg, type) {
  const el = $('roomStatus');
  if(!el) return;
  el.textContent = msg;
  // quick color update based on type
  if(type === 'error') el.style.color = 'var(--clr-danger)';
  else if(type === 'success') el.style.color = 'var(--clr-success)';
  else el.style.color = 'var(--clr-text-2)';
}

function setPartnerState(isActive) {
  const headerName = $('chatPartnerName');
  const headerAvatar = $('chatPartnerAvatar');
  const statusEl = $('chatE2EStatus');
  const pSelect = document.querySelector('option[value="partner"]');
  
  if (isActive) {
    headerName.textContent = 'Partner';
    headerAvatar.className = 'chat-avatar chat-avatar--green';
    statusEl.innerHTML = '🔒 End-to-End Encrypted';
    statusEl.style.color = 'var(--clr-success)';
    $('chatInput').placeholder = 'Type a secure message...';
    $('btnSendChat').disabled = false;
    if(pSelect) pSelect.disabled = false;
  } else {
    headerName.textContent = 'Waiting for Partner...';
    headerAvatar.className = 'chat-avatar chat-avatar--purple';
    statusEl.innerHTML = '❌ Non-secure (No Key Exchange)';
    statusEl.style.color = 'var(--clr-danger)';
    $('chatInput').placeholder = 'Waiting for partner...';
    $('btnSendChat').disabled = true;
    state.partner.publicKey = null;
    if(pSelect) pSelect.disabled = true;
  }
}

/* ── Key Generation ────────────────────────────────────────── */
async function handleGenerateKeys() {
  const btn1 = $('btnGenerateKeys');
  const btn2 = $('btnGenerateKeys2');

  setStatus('Generating keys…', 'loading');
  setBtnLoading(btn1, true);
  setBtnLoading(btn2, true);

  try {
    const keyPair = await E2EE.generateKeyPair();
    
    state.local.publicKey  = keyPair.publicKey;
    state.local.privateKey = keyPair.privateKey;

    const [aPub, aPriv] = await Promise.all([
      E2EE.exportPublicKeyPEM(keyPair.publicKey),
      E2EE.exportPrivateKeyPEM(keyPair.privateKey),
    ]);

    state.local.publicPEM  = aPub;
    state.local.privatePEM = aPriv;
    state.keysReady        = true;

    if($('localPublicKey')) $('localPublicKey').value = aPub;
    if($('localPrivateKey')) $('localPrivateKey').value = aPriv;

    show('keysContainer');
    $('btnEncrypt').disabled = false;
    $('btnDecrypt').disabled = false;
    $('btnSimulateAttack').disabled = false;
    
    // Auto-fill self option in dummy panels
    if($('recipientSelect')) $('recipientSelect').value = 'local';
    
    setStatus('Keys ready', 'ready');
    showToast('✨ RSA-2048 key pair generated!', 'success');

    // If we're already in a room, send the new key
    if (state.roomId && state.isConnected) {
      state.socket.emit('send-public-key', { roomId: state.roomId, publicKeyPEM: aPub });
    }

  } catch (err) {
    console.error('Key generation failed:', err);
    setStatus('Key gen failed', 'error');
    showToast('Key generation failed: ' + err.message, 'error');
  } finally {
    setBtnLoading(btn1, false);
    setBtnLoading(btn2, false);
  }
}

/* ── Encrypted Chat ────────────────────────────────────────── */
let chatMessageCount = 0;

async function handleSendChat() {
  if (!state.keysReady || !state.partner.publicKey || !state.roomId) { 
    showToast('Secure connection not established!', 'error'); return; 
  }

  const msg = $('chatInput').value.trim();
  if (!msg) return;

  $('chatInput').value = '';

  try {
    // 1. Encrypt with Partner's public key
    const { payload } = await E2EE.encrypt(msg, state.partner.publicKey);

    // 2. Transmit via Signaling Server
    state.socket.emit('send-encrypted-message', { roomId: state.roomId, payload });

    // 3. Render local sent message
    renderChatMessage({
      sender: 'me',
      plaintext: msg,
      encryptedPreview: payload.slice(0, 40) + '…',
      fullPayload: payload,
    });

  } catch (err) {
    console.error('Chat encrypt error:', err);
    showToast('Send failed: ' + err.message, 'error');
  }
}

function renderChatMessage({ sender, plaintext, encryptedPreview, fullPayload }) {
  const messages = $('chatMessages');
  if(!messages) return;

  const welcome = messages.querySelector('.chat-welcome');
  if (welcome) welcome.remove();

  chatMessageCount++;
  const id = `msg-${chatMessageCount}`;

  const bubble = document.createElement('div');
  bubble.className = `message-bubble message-bubble--${sender === 'me' ? 'alice' : 'bob'}`;
  bubble.id = id;

  const senderLabel = sender === 'me' ? '👤 Me' : '👤 Partner';
  const timeStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

  bubble.innerHTML = `
    <div class="bubble-sender">${senderLabel}</div>
    <div class="bubble-content">${escapeHtml(plaintext)}</div>
    <div class="bubble-encrypted" title="${escapeHtml(fullPayload)}" aria-label="Encrypted payload preview">
      🔒 ${escapeHtml(encryptedPreview)}
    </div>
    <div class="bubble-meta">
      ${timeStr} · <span class="bubble-e2ee">🔐 E2E Encrypted</span>
    </div>
  `;

  messages.appendChild(bubble);
  messages.scrollTop = messages.scrollHeight;
}

function handleClearChat() {
  const messages = $('chatMessages');
  if(!messages) return;
  messages.innerHTML = `
    <div class="chat-welcome" role="status">
      <div class="welcome-icon" aria-hidden="true">🔐</div>
      <div class="welcome-text">Chat cleared. Ready for new messages.</div>
    </div>
  `;
  chatMessageCount = 0;
  showToast('Chat cleared.', 'info');
}

function escapeHtml(str) {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

/* ── Legacy Educational Panels (Step 2 & 3 & 4) ────────────── */

function updateCharCount() {
  if($('charCount') && $('plaintext')) $('charCount').textContent = $('plaintext').value.length;
}

async function handleEncrypt() {
  if (!state.keysReady) { showToast('Generate keys first!', 'error'); return; }
  
  const plaintext = $('plaintext').value.trim();
  if (!plaintext) { showToast('Please enter a message to encrypt.', 'error'); return; }

  const recipient  = $('recipientSelect').value; // 'partner' | 'local'
  let targetKey = state.local.publicKey;
  if(recipient === 'partner') {
    if(!state.partner.publicKey) {
      showToast('No partner connected in live chat!', 'error'); return;
    }
    targetKey = state.partner.publicKey;
  }

  const btn = $('btnEncrypt');
  setStatus('Encrypting…', 'loading');
  setBtnLoading(btn, true);

  hide('ciphertextContainer');

  try {
    const result = await E2EE.encrypt(plaintext, targetKey);
    state.lastEncrypted = { ...result, recipient };

    $('ciphertextDisplay').textContent = result.payload;
    $('ivDisplay').textContent = result.iv;
    $('encKeyDisplay').textContent = result.encryptedKey;
    $('cipherOnlyDisplay').textContent = result.ciphertext;

    show('ciphertextContainer');
    setStatus('Encrypted', 'ready');
    showToast('🔒 Message encrypted!', 'success');

    if($('ciphertextInput')) $('ciphertextInput').value = result.payload;
  } catch (err) {
    setStatus('Encryption failed', 'error');
    showToast('Encryption failed: ' + err.message, 'error');
  } finally {
    setBtnLoading(btn, false);
  }
}

async function handleDecrypt() {
  if (!state.keysReady) { showToast('Generate keys first!', 'error'); return; }

  const payloadB64 = $('ciphertextInput').value.trim();
  if (!payloadB64) { showToast('Paste an encrypted payload first.', 'error'); return; }

  const btn = $('btnDecrypt');
  setStatus('Decrypting…', 'loading');
  setBtnLoading(btn, true);

  hide('plaintextContainer');
  hide('decryptError');

  try {
    // Only decrypting as local now
    const plaintext = await E2EE.decrypt(payloadB64, state.local.privateKey);

    $('plaintextDisplay').textContent = plaintext;
    show('plaintextContainer');
    setStatus('Decrypted', 'ready');
    showToast('🔓 Message decrypted!', 'success');
  } catch (err) {
    if($('decryptErrorMsg')) $('decryptErrorMsg').textContent = translateCryptoError(err);
    show('decryptError');
    setStatus('Decryption failed', 'error');
  } finally {
    setBtnLoading(btn, false);
  }
}

function translateCryptoError(err) {
  const msg = err.message || String(err);
  if (msg.includes('operation failed') || msg.includes('OperationError')) {
    return 'The ciphertext could not be decrypted with your private key. Wrong recipient?';
  }
  return msg;
}

function handleAutoFill() {
  if (!state.lastEncrypted) { showToast('Encrypt a message first (Step 2).', 'error'); return; }
  $('ciphertextInput').value = state.lastEncrypted.payload;
  showToast('⚡ Auto-filled from last encrypted payload.', 'info');
}

async function handleSimulateAttack() {
  if (!state.keysReady || !state.lastEncrypted) {
    showToast('Encrypt a message first (Step 2).', 'error'); return;
  }

  const btn = $('btnSimulateAttack');
  setBtnLoading(btn, true);
  hide('attackResult');

  try {
    const attackerPair = await E2EE.generateKeyPair();
    try {
      await E2EE.decrypt(state.lastEncrypted.payload, attackerPair.privateKey);
      if($('attackErrorDetail')) $('attackErrorDetail').textContent = 'Unexpected success!';
    } catch (err) {
      if($('attackErrorDetail')) $('attackErrorDetail').textContent = 'OperationError: The decryption operation failed. The key does not match.';
      show('attackResult');
      showToast('🛡️ Attack blocked! Message remains secure.', 'success', 4000);
    }
  } catch (err) {
    console.error('Attack sim error:', err);
  } finally {
    setBtnLoading(btn, false);
  }
}

/* ── Event Wiring ──────────────────────────────────────────── */
function initTabs() {
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const tabGroup = btn.closest('.result-block');
      tabGroup.querySelectorAll('.tab-btn').forEach(b => {
        b.classList.remove('tab-btn--active');
        b.setAttribute('aria-selected', 'false');
      });
      tabGroup.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));

      btn.classList.add('tab-btn--active');
      btn.setAttribute('aria-selected', 'true');
      const panelId = btn.dataset.tab + '-content';
      document.getElementById(panelId)?.classList.add('active');
    });
  });
}

function initCopyButtons() {
  document.querySelectorAll('.copy-btn[data-target]').forEach(btn => {
    btn.addEventListener('click', () => {
      const target = document.getElementById(btn.dataset.target);
      if (target) copyText(target.value, btn);
    });
  });
  $('copyCipherBtn')?.addEventListener('click', () => { copyText($('ciphertextDisplay').textContent, $('copyCipherBtn')); });
  $('copyPlainBtn')?.addEventListener('click', () => { copyText($('plaintextDisplay').textContent, $('copyPlainBtn')); });
}

function initChatInput() {
  $('chatInput')?.addEventListener('keydown', e => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      handleSendChat();
    }
  });
}

function initAutoResize() {
  $('chatInput')?.addEventListener('input', function () {
    this.style.height = 'auto';
    this.style.height = Math.min(this.scrollHeight, 120) + 'px';
  });
  $('plaintext')?.addEventListener('input', updateCharCount);
}

function initSmoothScroll() {
  document.querySelectorAll('a[href^="#"]').forEach(link => {
    link.addEventListener('click', e => {
      const target = document.querySelector(link.getAttribute('href'));
      if (!target) return;
      e.preventDefault();
      const top = target.getBoundingClientRect().top - 80;
      window.scrollTo({ top, behavior: 'smooth' });
    });
  });
}

/* ── Main Initialization ───────────────────────────────────── */
function init() {
  // Key Gen
  $('btnGenerateKeys')?.addEventListener('click', handleGenerateKeys);
  $('btnGenerateKeys2')?.addEventListener('click', handleGenerateKeys);

  // Manual Crypto Panels
  $('btnEncrypt')?.addEventListener('click', handleEncrypt);
  $('btnDecrypt')?.addEventListener('click', handleDecrypt);
  $('btnAutoFill')?.addEventListener('click', handleAutoFill);
  $('btnSimulateAttack')?.addEventListener('click', handleSimulateAttack);

  // Real-time Room setup
  $('btnJoinRoom')?.addEventListener('click', handleJoinRoom);
  $('roomInput')?.addEventListener('keydown', e => {
    if (e.key === 'Enter') handleJoinRoom();
  });

  // Chat actions
  $('btnSendChat')?.addEventListener('click', handleSendChat);
  $('btnClearChat')?.addEventListener('click', handleClearChat);

  // UI Setup
  initTabs();
  initCopyButtons();
  initChatInput();
  initAutoResize();
  initSmoothScroll();
  
  if($('recipientSelect')) $('recipientSelect').disabled = true; // Enabled when partner connects or local generated

  // Browser check
  if (!window.crypto?.subtle) {
    setStatus('Web Crypto not available', 'error');
    showToast('⚠️ Your browser does not support the Web Crypto API. Please use a modern browser.', 'error', 8000);
  } else {
    setStatus('Ready', 'ready');
    initSocket();
  }
}

document.addEventListener('DOMContentLoaded', init);
