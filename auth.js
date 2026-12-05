/* ==========================================================================
   ALS接駁 V3.5 — Scheme 1 Zero-Trust Single-Device Cryptographic Binding
   ECDSA P-256 Asymmetric Verification + Non-Extractable IndexedDB Device Key
   + Offline-Capable Verification + Remote Revocation List (./revoked.json)
   Zero innerHTML, Zero eval, Strict CSP Compliant
   ========================================================================== */

(() => {
  'use strict';

  // Public Key ONLY (Safe for public GitHub Pages; Private Key stays offline with Admin)
  const ADMIN_PUBLIC_JWK = Object.freeze({
    kty: 'EC',
    crv: 'P-256',
    x: 'Devb0rE9hVBtvMd5ew4NZE7GFBc2ZyCLFAdUgrKIOG0',
    y: 'woA5ndvFu5R5RTvZVeOumIuRLDRXQHHvP_Nvzm8n8LE'
  });

  const DB_NAME = 'als_shuttle_vault_v1';
  const DB_VERSION = 1;
  const STORE_VAULT = 'vault';
  const KEY_IDENTITY = 'device_identity_ecdsa';
  const KEY_LICENSE = 'device_license_token';
  const KEY_REVOKED = 'cached_revoked_ids';
  const KEY_RESET_MAP = 'cached_reset_before_map';

  const DEVICE_ID_RE = /^ALS-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/;
  const TRIAL_ID_RE = /^TRIAL-[0-9A-Z]{4,16}$/;
  const TOKEN_RE = /^ALS1\.([A-Za-z0-9_-]{16,512})\.([A-Za-z0-9_-]{64,128})$/;
  const isValidRevokeId = (id) => typeof id === 'string' && (DEVICE_ID_RE.test(id) || TRIAL_ID_RE.test(id));

  const authState = {
    deviceId: '',
    holder: '',
    exp: 0,
    iat: 0,
    isShared: false,
    tid: '',
    authorized: false,
    revokedSet: new Set(),
    resetBefore: Object.create(null)
  };

  // --------------------------------------------------------------------------
  // Base64URL & Sanitizers
  // --------------------------------------------------------------------------
  function b64urlToBytes(str) {
    const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToHexUpper(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  }

  function sanitizeHolder(raw) {
    if (typeof raw !== 'string') return '已授權人員';
    const clean = raw
      .replace(/[\u0000-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069<>'"`\\]/g, '')
      .trim()
      .slice(0, 36);
    return clean || '已授權人員';
  }

  function formatDateYMD(unixSec) {
    if (!unixSec || unixSec === 0) return '永久有效';
    const d = new Date(unixSec * 1000);
    const p2 = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}/${p2(d.getMonth() + 1)}/${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}`;
  }

  // --------------------------------------------------------------------------
  // IndexedDB Vault (Stores Non-Extractable Device CryptoKeyPair)
  // --------------------------------------------------------------------------
  function openVault() {
    return new Promise((resolve, reject) => {
      if (!('indexedDB' in window)) {
        reject(new Error('IDB_UNAVAILABLE'));
        return;
      }
      const req = indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE_VAULT)) {
          db.createObjectStore(STORE_VAULT);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error || new Error('IDB_OPEN_FAILED'));
    });
  }

  async function vaultGet(key) {
    const db = await openVault();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_VAULT, 'readonly');
      const req = tx.objectStore(STORE_VAULT).get(key);
      req.onsuccess = () => { db.close(); resolve(req.result); };
      req.onerror = () => { db.close(); reject(req.error); };
    });
  }

  async function vaultSet(key, val) {
    const db = await openVault();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_VAULT, 'readwrite');
      tx.objectStore(STORE_VAULT).put(val, key);
      tx.oncomplete = () => { db.close(); resolve(); };
      tx.onerror = () => { db.close(); reject(tx.error); };
    });
  }

  async function vaultDelete(key) {
    const db = await openVault();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_VAULT, 'readwrite');
      tx.objectStore(STORE_VAULT).delete(key);
      tx.oncomplete = () => { db.close(); resolve(); };
      tx.onerror = () => { db.close(); reject(tx.error); };
    });
  }

  // --------------------------------------------------------------------------
  // Device Identity (Non-Extractable ECDSA P-256 + Live Proof-of-Possession)
  // --------------------------------------------------------------------------
  async function getOrCreateDeviceIdentity() {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error('WEBCRYPTO_UNAVAILABLE');
    }

    let keyPair = await vaultGet(KEY_IDENTITY);
    if (!keyPair || !keyPair.publicKey || !keyPair.privateKey) {
      keyPair = await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        false, // Non-extractable private key bound strictly to this browser/device vault
        ['sign', 'verify']
      );
      await vaultSet(KEY_IDENTITY, keyPair);
    }

    // Live Proof-of-Possession: verify this device truly holds the non-extractable private key
    const challenge = new Uint8Array(16);
    crypto.getRandomValues(challenge);
    const popSig = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      keyPair.privateKey,
      challenge
    );
    const popOk = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      keyPair.publicKey,
      popSig,
      challenge
    );
    if (!popOk) throw new Error('POP_FAILED');

    const spki = await crypto.subtle.exportKey('spki', keyPair.publicKey);
    const hashBuf = await crypto.subtle.digest('SHA-256', spki);
    const hex12 = bytesToHexUpper(new Uint8Array(hashBuf)).slice(0, 12);
    const deviceId = `ALS-${hex12.slice(0, 4)}-${hex12.slice(4, 8)}-${hex12.slice(8, 12)}`;
    return deviceId;
  }

  // --------------------------------------------------------------------------
  // Revocation List (Online Refresh + Offline Cached Enforcement)
  // --------------------------------------------------------------------------
  function sanitizeResetMap(raw) {
    const out = Object.create(null);
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out;
    Object.keys(raw).forEach((k) => {
      if (DEVICE_ID_RE.test(k)) {
        const ts = Number(raw[k]);
        if (Number.isFinite(ts) && ts > 0) out[k] = Math.floor(ts);
      }
    });
    return out;
  }

  async function loadRevocationList() {
    const merged = new Set();
    let resetMap = Object.create(null);
    try {
      const cached = await vaultGet(KEY_REVOKED);
      if (Array.isArray(cached)) {
        cached.forEach((id) => {
          if (isValidRevokeId(id)) merged.add(id);
        });
      }
      const cachedReset = await vaultGet(KEY_RESET_MAP);
      resetMap = sanitizeResetMap(cachedReset);
    } catch (_) {}

    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3500);
      const res = await fetch('./revoked.json', {
        cache: 'no-store',
        credentials: 'omit',
        signal: controller.signal
      });
      clearTimeout(timer);
      if (res.ok) {
        const data = await res.json();
        if (data && Array.isArray(data.revoked)) {
          const fresh = [];
          data.revoked.forEach((id) => {
            if (isValidRevokeId(id)) {
              fresh.push(id);
              merged.add(id);
            }
          });
          const freshReset = sanitizeResetMap(data.resetBefore);
          const plainReset = {};
          Object.keys(freshReset).forEach((k) => { plainReset[k] = freshReset[k]; });
          await vaultSet(KEY_REVOKED, fresh);
          await vaultSet(KEY_RESET_MAP, plainReset);
          authState.revokedSet = new Set(fresh);
          authState.resetBefore = freshReset;
          return authState.revokedSet;
        }
      }
    } catch (_) {
      // Offline in mountain dead zone -> rely cleanly on cached revocation list & reset map
    }
    authState.revokedSet = merged;
    authState.resetBefore = resetMap;
    return merged;
  }

  // --------------------------------------------------------------------------
  // ECDSA P-256 Asymmetric License Verification
  // --------------------------------------------------------------------------
  let cachedAdminPubKey = null;

  async function getAdminPublicKey() {
    if (cachedAdminPubKey) return cachedAdminPubKey;
    cachedAdminPubKey = await crypto.subtle.importKey(
      'jwk',
      ADMIN_PUBLIC_JWK,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    return cachedAdminPubKey;
  }

  async function verifyLicenseToken(rawToken, expectedDeviceId) {
    if (typeof rawToken !== 'string') return { ok: false, reason: '請貼上管理員核發的完整授權碼。' };
    const token = rawToken.trim().replace(/\s+/g, '');
    const m = TOKEN_RE.exec(token);
    if (!m) {
      return { ok: false, reason: '授權碼格式不正確（應為 ALS1. 開頭之專屬授權碼）。' };
    }

    const payloadB64 = m[1];
    const sigB64 = m[2];
    let payloadBytes;
    let sigBytes;
    try {
      payloadBytes = b64urlToBytes(payloadB64);
      sigBytes = b64urlToBytes(sigB64);
    } catch (_) {
      return { ok: false, reason: '授權碼編碼損毀，請重新複製完整授權碼。' };
    }

    if (sigBytes.length !== 64) {
      return { ok: false, reason: '授權碼數位簽章長度異常，無法通過驗證。' };
    }

    let sigValid = false;
    try {
      const pubKey = await getAdminPublicKey();
      const signedInput = new TextEncoder().encode(`ALS1.${payloadB64}`);
      sigValid = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        pubKey,
        sigBytes,
        signedInput
      );
    } catch (_) {
      sigValid = false;
    }

    if (!sigValid) {
      return { ok: false, reason: '數位簽章驗證失敗！此授權碼非管理員核發或已被竄改。' };
    }

    let payload;
    try {
      payload = JSON.parse(new TextDecoder().decode(payloadBytes));
    } catch (_) {
      return { ok: false, reason: '授權憑證內容無法解析。' };
    }

    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      return { ok: false, reason: '授權憑證格式無效。' };
    }

    const isShared =
      payload.v === 1 &&
      payload.did === 'SHARED' &&
      typeof payload.tid === 'string' &&
      TRIAL_ID_RE.test(payload.tid);

    if (!isShared && (payload.v !== 1 || typeof payload.did !== 'string' || !DEVICE_ID_RE.test(payload.did))) {
      return { ok: false, reason: '授權憑證版本或裝置編號無效。' };
    }

    // Strict Single-Device Binding Check (skipped ONLY for admin-signed time-limited SHARED trial tokens)
    if (!isShared && payload.did !== expectedDeviceId) {
      return {
        ok: false,
        reason: `此授權碼僅限綁定裝置「${payload.did}」，與本機申請碼「${expectedDeviceId}」不符，無法轉移至他機使用。`
      };
    }

    // Revocation Check (enforces both per-device revocation and shared trial ID revocation)
    if (authState.revokedSet.has(expectedDeviceId)) {
      return {
        ok: false,
        reason: '此裝置授權已被管理員停用（吊銷），如需重新開通請聯繫管理員。'
      };
    }
    if (isShared && authState.revokedSet.has(payload.tid)) {
      return {
        ok: false,
        reason: `此限時共用試用金鑰（${payload.tid}）已被管理員提前停用。`
      };
    }

    // Expiry, Not-Before & One-Click Reset/Delete (re-apply) Checks
    const nowSec = Math.floor(Date.now() / 1000);
    const exp = typeof payload.exp === 'number' && Number.isFinite(payload.exp) ? payload.exp : 0;
    const nbf = typeof payload.nbf === 'number' && Number.isFinite(payload.nbf) ? payload.nbf : 0;
    const iat = typeof payload.iat === 'number' && Number.isFinite(payload.iat) ? payload.iat : 0;

    const resetTs = authState.resetBefore[expectedDeviceId] || 0;
    if (resetTs > 0 && iat <= resetTs) {
      return {
        ok: false,
        reason: '此裝置原授權已被管理員刪除重設，請將本機申請碼傳給管理員重新申請新授權碼。'
      };
    }

    if (isShared && exp <= 0) {
      return { ok: false, reason: '限時試用金鑰必須包含有效到期時間。' };
    }
    if (nbf > 0 && nowSec < nbf) {
      return { ok: false, reason: `此限時試用金鑰將於 ${formatDateYMD(nbf)} 起生效。` };
    }
    if (exp > 0 && nowSec > exp) {
      return {
        ok: false,
        reason: `此授權已於 ${formatDateYMD(exp)} 到期失效，請向管理員申請正式單機授權。`
      };
    }

    return {
      ok: true,
      token,
      did: isShared ? `${payload.tid}（本機 ${expectedDeviceId}）` : payload.did,
      holder: sanitizeHolder(payload.holder),
      iat,
      exp,
      isShared,
      tid: isShared ? payload.tid : ''
    };
  }

  // --------------------------------------------------------------------------
  // Lock Screen & Authorized State UI
  // --------------------------------------------------------------------------
  function setGateError(msg, isSuccess = false) {
    const elErr = document.getElementById('auth-error-msg');
    if (!elErr) return;
    elErr.textContent = msg || '';
    elErr.hidden = !msg;
    elErr.classList.toggle('is-success', Boolean(isSuccess));
  }

  function showLockGate(reasonMsg = '') {
    authState.authorized = false;
    const gate = document.getElementById('auth-gate');
    const shell = document.getElementById('app-shell');
    const dock = document.getElementById('app-dock');
    const loading = document.getElementById('auth-loading');
    const formWrap = document.getElementById('auth-form-wrap');
    const didEl = document.getElementById('auth-device-id');

    if (didEl) didEl.textContent = authState.deviceId || '無法產生裝置碼';
    if (loading) loading.hidden = true;
    if (formWrap) formWrap.hidden = false;
    if (gate) gate.hidden = false;
    if (shell) shell.hidden = true;
    if (dock) dock.hidden = true;
    if (reasonMsg) setGateError(reasonMsg, false);
  }

  function unlockApp(verified) {
    authState.authorized = true;
    authState.holder = verified.holder;
    authState.exp = verified.exp;
    authState.iat = verified.iat;
    authState.isShared = Boolean(verified.isShared);
    authState.tid = verified.tid || '';

    const gate = document.getElementById('auth-gate');
    const shell = document.getElementById('app-shell');
    const dock = document.getElementById('app-dock');
    if (gate) gate.hidden = true;
    if (shell) shell.hidden = false;
    if (dock) dock.hidden = false;

    const badge = document.getElementById('footer-auth-badge');
    if (badge) {
      badge.textContent = verified.isShared
        ? `限時體驗授權：${verified.holder}（至 ${formatDateYMD(verified.exp)}）`
        : `已授權裝置：${verified.holder}（${verified.did}）`;
      badge.hidden = false;
    }

    const modalHolder = document.getElementById('auth-info-holder');
    const modalDid = document.getElementById('auth-info-did');
    const modalExp = document.getElementById('auth-info-exp');
    if (modalHolder) modalHolder.textContent = verified.holder;
    if (modalDid) modalDid.textContent = verified.did;
    if (modalExp) modalExp.textContent = formatDateYMD(verified.exp);

    window.dispatchEvent(new CustomEvent('als-auth-unlocked', { detail: { did: verified.did, holder: verified.holder } }));
  }

  async function recheckRuntimeAuth() {
    if (!authState.authorized) return;
    const nowSec = Math.floor(Date.now() / 1000);
    if (authState.exp > 0 && nowSec > authState.exp) {
      try { await vaultDelete(KEY_LICENSE); } catch (_) {}
      showLockGate(`此授權已於 ${formatDateYMD(authState.exp)} 到期失效，請向管理員申請正式單機授權。`);
      return;
    }
    await loadRevocationList();
    if (authState.revokedSet.has(authState.deviceId) || (authState.tid && authState.revokedSet.has(authState.tid))) {
      try { await vaultDelete(KEY_LICENSE); } catch (_) {}
      showLockGate('此授權已被管理員停用（吊銷），如需重新開通請聯繫管理員。');
      return;
    }
    const resetTs = authState.resetBefore[authState.deviceId] || 0;
    if (resetTs > 0 && authState.iat <= resetTs) {
      try { await vaultDelete(KEY_LICENSE); } catch (_) {}
      showLockGate('此裝置原授權已被管理員刪除重設，請將本機申請碼傳給管理員重新申請新授權碼。');
    }
  }

  function bindAuthEvents() {
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible') {
        recheckRuntimeAuth().catch(() => {});
      }
    });
    const copyBtn = document.getElementById('btn-copy-device-id');
    copyBtn?.addEventListener('click', async () => {
      if (!authState.deviceId) return;
      const msg = `【ALS接駁 裝置授權申請】\n本機申請碼：${authState.deviceId}\n請管理員協助核發單機專屬授權碼，謝謝！`;
      try {
        await navigator.clipboard.writeText(msg);
        setGateError('已複製裝置申請碼！請直接貼上 LINE 傳給管理員審核。', true);
      } catch (_) {
        setGateError(`請手動複製申請碼：${authState.deviceId}`, true);
      }
    });

    const lineBtn = document.getElementById('btn-line-device-id');
    lineBtn?.addEventListener('click', () => {
      if (!authState.deviceId) return;
      const msg = `【ALS接駁 裝置授權申請】\n本機申請碼：${authState.deviceId}\n請管理員協助核發單機專屬授權碼，謝謝！`;
      const url = `https://line.me/R/share?text=${encodeURIComponent(msg)}`;
      window.open(url, '_blank', 'noopener,noreferrer');
    });

    const activateBtn = document.getElementById('btn-activate-license');
    const tokenInput = document.getElementById('auth-token-input');
    const doActivate = async () => {
      if (!authState.deviceId) {
        setGateError('本機尚未完成加密裝置碼初始化，請以標準 Safari / Chrome 開啟。');
        return;
      }
      setGateError('');
      await loadRevocationList();
      const raw = tokenInput ? tokenInput.value : '';
      const res = await verifyLicenseToken(raw, authState.deviceId);
      if (!res.ok) {
        setGateError(res.reason, false);
        return;
      }
      await vaultSet(KEY_LICENSE, res.token);
      if (tokenInput) tokenInput.value = '';
      unlockApp(res);
    };

    activateBtn?.addEventListener('click', doActivate);
    tokenInput?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) doActivate();
    });

    document.getElementById('btn-open-auth-info')?.addEventListener('click', () => {
      const m = document.getElementById('modal-auth-info');
      if (m) m.hidden = false;
    });

    document.getElementById('btn-deauth-device')?.addEventListener('click', async () => {
      if (!window.confirm('確定要解除此裝置的授權綁定嗎？解除後須重新輸入授權碼才能使用。')) return;
      await vaultDelete(KEY_LICENSE);
      const m = document.getElementById('modal-auth-info');
      if (m) m.hidden = true;
      showLockGate('已解除本機授權，請重新輸入管理員核發之授權碼。');
    });
  }

  async function bootAuth() {
    bindAuthEvents();
    try {
      authState.deviceId = await getOrCreateDeviceIdentity();
    } catch (_) {
      showLockGate('無法存取裝置安全金鑰庫（IndexedDB / WebCrypto）。請關閉「無痕／私密瀏覽」模式並使用標準 Safari 或 Chrome 開啟。');
      return;
    }

    await loadRevocationList();

    // Check saved license in IndexedDB
    let savedToken = null;
    try {
      savedToken = await vaultGet(KEY_LICENSE);
    } catch (_) {}

    if (typeof savedToken === 'string' && savedToken.length > 0) {
      const res = await verifyLicenseToken(savedToken, authState.deviceId);
      if (res.ok) {
        unlockApp(res);
        return;
      }
      // Invalid / expired / revoked -> wipe cached token and lock immediately
      try { await vaultDelete(KEY_LICENSE); } catch (_) {}
      showLockGate(res.reason);
      return;
    }

    showLockGate('');
  }

  window.ALS_AUTH = Object.freeze({
    isAuthorized: () => authState.authorized,
    getDeviceId: () => authState.deviceId
  });

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootAuth);
  } else {
    bootAuth();
  }
})();
