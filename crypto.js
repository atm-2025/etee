/**
 * SecureLink — Cryptographic Engine
 * ===================================
 * All operations use the native Web Crypto API (window.crypto.subtle).
 * Algorithm: Hybrid RSA-OAEP (2048-bit) + AES-256-GCM
 *
 * Encryption flow:
 *   1. Generate a random 256-bit AES-GCM key (per message)
 *   2. Encrypt the plaintext with AES-GCM → ciphertext + IV
 *   3. Wrap the AES key with RSA-OAEP using recipient's public key
 *   4. Bundle [encryptedAesKey | IV | ciphertext] → Base64 payload
 *
 * Decryption flow:
 *   1. Decode Base64 payload → split into components
 *   2. Unwrap AES key using RSA private key
 *   3. Decrypt ciphertext using AES-GCM + IV
 */

'use strict';

const E2EE = (() => {

  /* ── Constants ──────────────────────────────────────────── */
  const RSA_ALGORITHM = {
    name: 'RSA-OAEP',
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),   // 65537
    hash: 'SHA-256',
  };

  const AES_KEY_GEN = { name: 'AES-GCM', length: 256 };
  const AES_IV_LENGTH = 12;          // 96-bit IV for GCM
  const RSA_KEY_BYTE_LENGTH = 256;   // 2048 bits / 8

  // Prefix lengths packed at the start of each payload:
  //   [4 bytes: encKey length][12 bytes: IV][variable: encKey][variable: ciphertext]
  const ENC_KEY_LEN_BYTES = 4;

  /* ── Utility: ArrayBuffer ↔ Base64 ──────────────────────── */
  function bufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  function base64ToBuffer(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  /* ── Utility: Concatenate ArrayBuffers ──────────────────── */
  function concatBuffers(...buffers) {
    const total = buffers.reduce((sum, b) => sum + b.byteLength, 0);
    const result = new Uint8Array(total);
    let offset = 0;
    for (const buf of buffers) {
      result.set(new Uint8Array(buf), offset);
      offset += buf.byteLength;
    }
    return result.buffer;
  }

  /* ── Utility: Number → 4-byte Uint32 buffer ─────────────── */
  function uint32ToBuffer(n) {
    const buf = new ArrayBuffer(4);
    new DataView(buf).setUint32(0, n, false); // big-endian
    return buf;
  }

  function bufferToUint32(buf, offset = 0) {
    return new DataView(buf).getUint32(offset, false);
  }

  /* ── Key Generation ─────────────────────────────────────── */

  /**
   * Generate an RSA-OAEP key pair for a party.
   * @returns {{ publicKey: CryptoKey, privateKey: CryptoKey }}
   */
  async function generateKeyPair() {
    const keyPair = await window.crypto.subtle.generateKey(
      RSA_ALGORITHM,
      true,             // extractable — so we can export to PEM
      ['encrypt', 'decrypt']
    );
    return keyPair;
  }

  /* ── Key Export to PEM ──────────────────────────────────── */

  async function exportPublicKeyPEM(publicKey) {
    const spki = await window.crypto.subtle.exportKey('spki', publicKey);
    const b64 = bufferToBase64(spki);
    return `-----BEGIN PUBLIC KEY-----\n${formatPEM(b64)}\n-----END PUBLIC KEY-----`;
  }

  async function exportPrivateKeyPEM(privateKey) {
    const pkcs8 = await window.crypto.subtle.exportKey('pkcs8', privateKey);
    const b64 = bufferToBase64(pkcs8);
    return `-----BEGIN PRIVATE KEY-----\n${formatPEM(b64)}\n-----END PRIVATE KEY-----`;
  }

  function formatPEM(b64str) {
    return b64str.match(/.{1,64}/g).join('\n');
  }

  /* ── Key Import from PEM ────────────────────────────────── */

  function pemToBuffer(pem) {
    const stripped = pem
      .replace(/-----BEGIN [A-Z ]+-----/g, '')
      .replace(/-----END [A-Z ]+-----/g, '')
      .replace(/\s+/g, '');
    return base64ToBuffer(stripped);
  }

  async function importPublicKeyFromPEM(pem) {
    const buffer = pemToBuffer(pem);
    return window.crypto.subtle.importKey(
      'spki', buffer,
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      true,
      ['encrypt']
    );
  }

  async function importPrivateKeyFromPEM(pem) {
    const buffer = pemToBuffer(pem);
    return window.crypto.subtle.importKey(
      'pkcs8', buffer,
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      true,
      ['decrypt']
    );
  }

  /* ── Hybrid Encryption ──────────────────────────────────── */

  /**
   * Encrypt a plaintext string for a given RSA public key.
   *
   * Payload layout (all concatenated, then Base64-encoded):
   *   [4B  : encKeyLength (uint32)]
   *   [encKeyLength B : RSA-encrypted AES key]
   *   [12B : AES-GCM IV]
   *   [N B : AES-GCM ciphertext + 128-bit auth tag]
   *
   * @param {string} plaintext
   * @param {CryptoKey} recipientPublicKey
   * @returns {{ payload: string, iv: string, encryptedKey: string, ciphertext: string }}
   */
  async function encrypt(plaintext, recipientPublicKey) {
    // 1. Generate a random AES-256 key
    const aesKey = await window.crypto.subtle.generateKey(
      AES_KEY_GEN, true, ['encrypt', 'decrypt']
    );

    // 2. Generate a random 96-bit IV
    const iv = window.crypto.getRandomValues(new Uint8Array(AES_IV_LENGTH));

    // 3. Encrypt plaintext with AES-GCM
    const encoded = new TextEncoder().encode(plaintext);
    const ciphertextBuffer = await window.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      aesKey,
      encoded
    );

    // 4. Export the raw AES key bytes
    const rawAesKey = await window.crypto.subtle.exportKey('raw', aesKey);

    // 5. Encrypt (wrap) the raw AES key with RSA-OAEP
    const encryptedAesKey = await window.crypto.subtle.encrypt(
      { name: 'RSA-OAEP' },
      recipientPublicKey,
      rawAesKey
    );

    // 6. Build the packed payload
    const encKeyLenBuf = uint32ToBuffer(encryptedAesKey.byteLength);
    const packed = concatBuffers(encKeyLenBuf, encryptedAesKey, iv.buffer, ciphertextBuffer);
    const payload = bufferToBase64(packed);

    return {
      payload,
      iv: bufferToBase64(iv.buffer),
      encryptedKey: bufferToBase64(encryptedAesKey),
      ciphertext: bufferToBase64(ciphertextBuffer),
    };
  }

  /* ── Hybrid Decryption ──────────────────────────────────── */

  /**
   * Decrypt a Base64 payload using the recipient's RSA private key.
   *
   * @param {string} payloadB64  — the full Base64 payload from encrypt()
   * @param {CryptoKey} privateKey
   * @returns {string}  — decrypted plaintext
   */
  async function decrypt(payloadB64, privateKey) {
    const packed = base64ToBuffer(payloadB64);
    const view = new DataView(packed);

    // Parse the packed layout
    const encKeyLength = bufferToUint32(packed, 0);
    const offset = ENC_KEY_LEN_BYTES;

    const encryptedAesKey = packed.slice(offset, offset + encKeyLength);
    const iv = packed.slice(offset + encKeyLength, offset + encKeyLength + AES_IV_LENGTH);
    const ciphertext = packed.slice(offset + encKeyLength + AES_IV_LENGTH);

    // 1. Unwrap the AES key with RSA private key
    const rawAesKey = await window.crypto.subtle.decrypt(
      { name: 'RSA-OAEP' },
      privateKey,
      encryptedAesKey
    );

    // 2. Re-import the raw AES key
    const aesKey = await window.crypto.subtle.importKey(
      'raw', rawAesKey,
      { name: 'AES-GCM' },
      false,
      ['decrypt']
    );

    // 3. Decrypt the ciphertext
    const plaintextBuffer = await window.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: new Uint8Array(iv) },
      aesKey,
      ciphertext
    );

    return new TextDecoder().decode(plaintextBuffer);
  }

  /* ── Public API ─────────────────────────────────────────── */
  return {
    generateKeyPair,
    exportPublicKeyPEM,
    exportPrivateKeyPEM,
    importPublicKeyFromPEM,
    importPrivateKeyFromPEM,
    encrypt,
    decrypt,
    bufferToBase64,
    base64ToBuffer,
  };

})();
