/**
 * LanDesk Web Viewer — повністю автономний браузерний клієнт.
 * E2E-шифрування: RFC 7748 X25519 (BigInt) + WebCrypto HKDF-SHA256 + AES-256-GCM.
 */
(function () {
    'use strict';

    // -----------------------------------------------------------------------
    // 1. RFC 7748 X25519 (pure BigInt, zero external dependencies)
    // -----------------------------------------------------------------------
    const P = (1n << 255n) - 19n;
    const A24 = 121665n;

    function mod(a) {
        const r = a % P;
        return r >= 0n ? r : r + P;
    }

    function powMod(base, exp) {
        let result = 1n;
        let b = mod(base);
        let e = exp;
        while (e > 0n) {
            if (e & 1n) result = (result * b) % P;
            e >>= 1n;
            b = (b * b) % P;
        }
        return result;
    }

    function inv(z) {
        return powMod(z, P - 2n);
    }

    function decodeLittleEndian(bytes) {
        let n = 0n;
        for (let i = 0; i < bytes.length; i++) {
            n += BigInt(bytes[i]) << (8n * BigInt(i));
        }
        return n;
    }

    function decodeScalar25519(kBytes) {
        const k = new Uint8Array(kBytes);
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;
        return decodeLittleEndian(k);
    }

    function decodeUCoordinate(uBytes) {
        const u = new Uint8Array(uBytes);
        u[31] &= 127;
        return decodeLittleEndian(u) % P;
    }

    function encodeUCoordinate(u) {
        let n = mod(u);
        const out = new Uint8Array(32);
        for (let i = 0; i < 32; i++) {
            out[i] = Number(n & 0xffn);
            n >>= 8n;
        }
        return out;
    }

    function x25519(kBytes, uBytes) {
        const k = decodeScalar25519(kBytes);
        const u = decodeUCoordinate(uBytes);
        let x1 = u;
        let x2 = 1n;
        let z2 = 0n;
        let x3 = u;
        let z3 = 1n;
        let swap = 0n;

        for (let t = 254; t >= 0; t--) {
            const kt = (k >> BigInt(t)) & 1n;
            swap ^= kt;
            if (swap) {
                let tmp = x2; x2 = x3; x3 = tmp;
                tmp = z2; z2 = z3; z3 = tmp;
            }
            swap = kt;

            const A = mod(x2 + z2);
            const AA = mod(A * A);
            const B = mod(x2 - z2);
            const BB = mod(B * B);
            const E = mod(AA - BB);
            const C = mod(x3 + z3);
            const D = mod(x3 - z3);
            const DA = mod(D * A);
            const CB = mod(C * B);
            const sum = mod(DA + CB);
            const diff = mod(DA - CB);
            x3 = mod(sum * sum);
            z3 = mod(x1 * mod(diff * diff));
            x2 = mod(AA * BB);
            z2 = mod(E * mod(AA + mod(A24 * E)));
        }

        if (swap) {
            let tmp = x2; x2 = x3; x3 = tmp;
            tmp = z2; z2 = z3; z3 = tmp;
        }

        return encodeUCoordinate(mod(x2 * inv(z2)));
    }

    function x25519PublicKey(privBytes) {
        const base = new Uint8Array(32);
        base[0] = 9;
        return x25519(privBytes, base);
    }

    // -----------------------------------------------------------------------
    // 2. Constants & Binary Helpers
    // -----------------------------------------------------------------------
    const PROTOCOL_MAGIC = new Uint8Array([0x4c, 0x44, 0x4b, 0x31]); // "LDK1"
    const MAX_FRAME_SIZE = 32 * 1024 * 1024;
    const MsgType = {
        AUTH_REQ: 0x01,
        AUTH_RESP: 0x02,
        FRAME_FULL: 0x03,
        FRAME_TILES: 0x04,
        FRAME_ACK: 0x05,
        MOUSE_EVENT: 0x06,
        KEY_EVENT: 0x07,
        STREAM_CONFIG: 0x08,
        CLIPBOARD_SET: 0x09,
        CLIPBOARD_GET: 0x0a,
        FILE_START: 0x0b,
        FILE_CHUNK: 0x0c,
        FILE_END: 0x0d,
        PING: 0x0e,
        PONG: 0x0f,
        DISCONNECT: 0x10,
    };

    const QUALITY_PRESETS = {
        fast: { quality: 45, scale: 0.75, fps: 10 },
        balanced: { quality: 65, scale: 1.0, fps: 12 },
        high: { quality: 85, scale: 1.0, fps: 15 },
    };

    const textEncoder = new TextEncoder();
    const textDecoder = new TextDecoder('utf-8');

    function concatBytes(arrays) {
        let total = 0;
        for (let i = 0; i < arrays.length; i++) total += arrays[i].length;
        const out = new Uint8Array(total);
        let offset = 0;
        for (let i = 0; i < arrays.length; i++) {
            out.set(arrays[i], offset);
            offset += arrays[i].length;
        }
        return out;
    }

    function frameRaw(data) {
        const out = new Uint8Array(4 + data.length);
        const dv = new DataView(out.buffer);
        dv.setUint32(0, data.length, false);
        out.set(data, 4);
        return out;
    }

    function seqToNonce(seqBig) {
        const nonce = new Uint8Array(12);
        const dv = new DataView(nonce.buffer);
        dv.setBigUint64(4, seqBig, false);
        return nonce;
    }

    function formatId(id) {
        const d = String(id || '').replace(/\D+/g, '');
        if (d.length === 9) return d.slice(0, 3) + ' ' + d.slice(3, 6) + ' ' + d.slice(6, 9);
        return String(id || '');
    }

    function normalizeRoom(raw) {
        const s = String(raw || '').trim().replace(/^relay:/i, '').replace(/[\s-]+/g, '');
        return /^\d{9}$/.test(s) ? s : '';
    }

    // -----------------------------------------------------------------------
    // 3. Keyboard event.code -> Win32 VK map (layout-independent)
    // -----------------------------------------------------------------------
    const CODE_TO_VK = {
        Backspace: 0x08, Tab: 0x09, Enter: 0x0d, NumpadEnter: 0x0d,
        ShiftLeft: 0xa0, ShiftRight: 0xa1, ControlLeft: 0xa2, ControlRight: 0xa3,
        AltLeft: 0xa4, AltRight: 0xa5, Pause: 0x13, CapsLock: 0x14, Escape: 0x1b,
        Space: 0x20, PageUp: 0x21, PageDown: 0x22, End: 0x23, Home: 0x24,
        ArrowLeft: 0x25, ArrowUp: 0x26, ArrowRight: 0x27, ArrowDown: 0x28,
        PrintScreen: 0x2c, Insert: 0x2d, Delete: 0x2e,
        MetaLeft: 0x5b, MetaRight: 0x5c, ContextMenu: 0x5d,
        Numpad0: 0x60, Numpad1: 0x61, Numpad2: 0x62, Numpad3: 0x63, Numpad4: 0x64,
        Numpad5: 0x65, Numpad6: 0x66, Numpad7: 0x67, Numpad8: 0x68, Numpad9: 0x69,
        NumpadMultiply: 0x6a, NumpadAdd: 0x6b, NumpadSubtract: 0x6d,
        NumpadDecimal: 0x6e, NumpadDivide: 0x6f, NumpadEqual: 0xbb,
        F1: 0x70, F2: 0x71, F3: 0x72, F4: 0x73, F5: 0x74, F6: 0x75,
        F7: 0x76, F8: 0x77, F9: 0x78, F10: 0x79, F11: 0x7a, F12: 0x7b,
        NumLock: 0x90, ScrollLock: 0x91,
        Semicolon: 0xba, Equal: 0xbb, Comma: 0xbc, Minus: 0xbd, Period: 0xbe,
        Slash: 0xbf, Backquote: 0xc0, BracketLeft: 0xdb, Backslash: 0xdc,
        BracketRight: 0xdd, Quote: 0xde, IntlBackslash: 0xe2,
    };

    function codeToVk(code) {
        if (!code) return 0;
        if (CODE_TO_VK[code]) return CODE_TO_VK[code];
        if (/^Key([A-Z])$/.test(code)) return code.charCodeAt(3);
        if (/^Digit([0-9])$/.test(code)) return 0x30 + Number(code.charAt(5));
        return 0;
    }

    // -----------------------------------------------------------------------
    // 4. WebRelay E2E Session Client
    // -----------------------------------------------------------------------
    const cfgEl = document.getElementById('viewerConfig');
    const CFG = cfgEl ? JSON.parse(cfgEl.textContent || '{}') : {};
    const T = CFG.i18n || {};

    const canvas = document.getElementById('remoteCanvas');
    const ctx = canvas.getContext('2d');
    const overlay = document.getElementById('connOverlay');
    const formRoom = document.getElementById('ovRoom');
    const formPw = document.getElementById('ovPassword');
    const formViewOnly = document.getElementById('ovViewOnly');
    const formErr = document.getElementById('ovError');
    const formStatus = document.getElementById('ovStatus');
    const btnConnect = document.getElementById('ovConnectBtn');

    const titleEl = document.getElementById('vwTitle');
    const statusPill = document.getElementById('vwStatus');
    const statsEl = document.getElementById('vwStats');
    const monitorSel = document.getElementById('vwMonitor');
    const qualitySel = document.getElementById('vwQuality');
    const btnViewOnly = document.getElementById('vwViewOnly');
    const btnKbMode = document.getElementById('vwKbMode');
    const btnKeys = document.getElementById('vwKeysBtn');
    const keysMenu = document.getElementById('vwKeysMenu');
    const btnClip = document.getElementById('vwClipBtn');
    const clipPop = document.getElementById('vwClipPop');
    const clipText = document.getElementById('vwClipText');
    const btnClipGet = document.getElementById('vwClipGet');
    const btnClipSet = document.getElementById('vwClipSet');
    const btnUpload = document.getElementById('vwUploadBtn');
    const fileInput = document.getElementById('vwFileInput');
    const btnFull = document.getElementById('vwFullBtn');
    const btnDisc = document.getElementById('vwDiscBtn');
    const toastEl = document.getElementById('vwToast');

    let viewOnly = Boolean(CFG.viewOnly);
    let kbMode = 'unicode'; // 'unicode' | 'vk'
    const pressedVks = new Set();
    let sid = '';
    let connected = false;
    let closed = true;
    let abortCtrl = null;
    let recvBuf = new Uint8Array(0);
    let sendKey = null;
    let recvKey = null;
    let sendSeq = 0n;
    let recvSeq = 0n;
    let sendChain = Promise.resolve();
    let pendingChunks = [];
    let flushing = false;
    let pingTimer = null;
    let waitConfirmTimer = null;
    let lastPingSent = 0;
    let rttMs = null;
    let frameTimes = [];
    let lastMoveSent = 0;
    let toastTimer = null;
    let renderChain = Promise.resolve();
    let currentRoom = normalizeRoom(CFG.room || '');
    let remoteHostName = CFG.name || '';

    function showToast(msg, isErr) {
        if (!toastEl) return;
        toastEl.textContent = msg;
        toastEl.className = 'vw-toast show' + (isErr ? ' err' : '');
        clearTimeout(toastTimer);
        toastTimer = setTimeout(() => { toastEl.className = 'vw-toast'; }, 3200);
    }

    function setStatus(kind, label) {
        if (!statusPill) return;
        statusPill.className = 'vw-pill ' + kind;
        statusPill.textContent = label;
    }

    function setOverlayError(msg) {
        if (!formErr) return;
        if (msg) {
            formErr.textContent = msg;
            formErr.style.display = 'block';
        } else {
            formErr.style.display = 'none';
        }
    }

    function setOverlayStatus(msg) {
        if (!formStatus) return;
        if (msg) {
            formStatus.textContent = msg;
            formStatus.style.display = 'block';
        } else {
            formStatus.style.display = 'none';
        }
    }

    function updateViewOnlyUi() {
        if (!btnViewOnly) return;
        if (viewOnly) {
            btnViewOnly.classList.add('active');
            btnViewOnly.textContent = '👁 ' + (T.view_only_on || 'View only');
            canvas.style.cursor = 'default';
        } else {
            btnViewOnly.classList.remove('active');
            btnViewOnly.textContent = '🖱 ' + (T.control_on || 'Control');
            canvas.style.cursor = 'crosshair';
        }
    }

    function updateStats() {
        if (!statsEl) return;
        const now = performance.now();
        frameTimes = frameTimes.filter((t) => now - t <= 2000);
        const fps = frameTimes.length > 0 ? Math.round(frameTimes.length / 2) : 0;
        const parts = [];
        if (connected) parts.push(fps + ' FPS');
        if (rttMs !== null) parts.push(rttMs + ' ms');
        statsEl.textContent = parts.join(' • ');
    }

    function appendRecv(chunk) {
        if (recvBuf.length === 0) {
            recvBuf = chunk;
        } else {
            recvBuf = concatBytes([recvBuf, chunk]);
        }
    }

    async function pullMore() {
        while (!closed) {
            const url = 'web_relay.php?action=pull&sid=' + encodeURIComponent(sid) + '&wait=1.5';
            const resp = await fetch(url, {
                method: 'GET',
                credentials: 'same-origin',
                cache: 'no-store',
                signal: abortCtrl ? abortCtrl.signal : undefined,
            });
            if (resp.status === 200) {
                const ab = await resp.arrayBuffer();
                if (ab.byteLength > 0) {
                    appendRecv(new Uint8Array(ab));
                    return;
                }
                continue;
            }
            if (resp.status === 204) {
                continue;
            }
            if (resp.status === 410) {
                throw new Error(T.err_closed || 'Session closed by remote host.');
            }
            throw new Error('Relay pull HTTP ' + resp.status);
        }
        throw new Error('Closed');
    }

    async function recvRawFrame() {
        while (recvBuf.length < 4) {
            if (closed) throw new Error('Closed');
            await pullMore();
        }
        const dv = new DataView(recvBuf.buffer, recvBuf.byteOffset, 4);
        const len = dv.getUint32(0, false);
        if (len > MAX_FRAME_SIZE) throw new Error('Invalid frame length: ' + len);
        const needed = 4 + len;
        while (recvBuf.length < needed) {
            if (closed) throw new Error('Closed');
            await pullMore();
        }
        const payload = recvBuf.slice(4, needed);
        recvBuf = recvBuf.slice(needed);
        return payload;
    }

    function enqueuePush(framedBytes) {
        pendingChunks.push(framedBytes);
        if (!flushing) {
            flushPushQueue();
        }
    }

    async function flushPushQueue() {
        flushing = true;
        try {
            while (pendingChunks.length > 0 && !closed && sid) {
                const batch = pendingChunks;
                pendingChunks = [];
                const payload = batch.length === 1 ? batch[0] : concatBytes(batch);
                const resp = await fetch('web_relay.php?action=push&sid=' + encodeURIComponent(sid), {
                    method: 'POST',
                    credentials: 'same-origin',
                    cache: 'no-store',
                    headers: {
                        'Content-Type': 'application/octet-stream',
                        'X-CSRF-Token': CFG.csrf || '',
                    },
                    body: payload,
                });
                if (resp.status === 410) {
                    disconnect(T.err_closed || 'Session closed by remote host.', true);
                    break;
                }
            }
        } catch (err) {
            if (!closed) {
                disconnect(T.err_net || 'Network connection lost.', true);
            }
        } finally {
            flushing = false;
            if (pendingChunks.length > 0 && !closed && sid) {
                flushPushQueue();
            }
        }
    }

    async function sendRawFrameNow(rawBytes) {
        const framed = frameRaw(rawBytes);
        const resp = await fetch('web_relay.php?action=push&sid=' + encodeURIComponent(sid), {
            method: 'POST',
            credentials: 'same-origin',
            cache: 'no-store',
            headers: {
                'Content-Type': 'application/octet-stream',
                'X-CSRF-Token': CFG.csrf || '',
            },
            body: framed,
        });
        if (!resp.ok && resp.status !== 204) {
            throw new Error('Relay push HTTP ' + resp.status);
        }
    }

    function sendMsg(msgType, payloadBytes) {
        if (closed || !sendKey) return Promise.resolve();
        const body = payloadBytes || new Uint8Array(0);
        // Строга серіалізація шифрування та черги відправлення (зберігає порядок sendSeq)
        sendChain = sendChain.then(async () => {
            if (closed || !sendKey) return;
            const plain = new Uint8Array(1 + body.length);
            plain[0] = msgType & 0xff;
            if (body.length > 0) plain.set(body, 1);
            const nonce = seqToNonce(sendSeq);
            sendSeq += 1n;
            const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, sendKey, plain);
            enqueuePush(frameRaw(new Uint8Array(ct)));
        }).catch(() => {});
        return sendChain;
    }

    function sendJson(msgType, obj) {
        return sendMsg(msgType, textEncoder.encode(JSON.stringify(obj)));
    }

    async function recvMsg() {
        const ct = await recvRawFrame();
        const nonce = seqToNonce(recvSeq);
        recvSeq += 1n;
        const ptBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce }, recvKey, ct);
        const pt = new Uint8Array(ptBuf);
        if (pt.length < 1) throw new Error('Empty decrypted packet');
        return { type: pt[0], payload: pt.slice(1) };
    }

    async function performHandshake() {
        const priv = new Uint8Array(32);
        crypto.getRandomValues(priv);
        const clientPub = x25519PublicKey(priv);

        const hello = concatBytes([PROTOCOL_MAGIC, clientPub]);
        await sendRawFrameNow(hello);

        const srvHello = await recvRawFrame();
        if (srvHello.length !== 52) throw new Error('Invalid server handshake length');
        for (let i = 0; i < 4; i++) {
            if (srvHello[i] !== PROTOCOL_MAGIC[i]) throw new Error('Invalid protocol magic');
        }
        const srvPub = srvHello.slice(4, 36);
        const salt = srvHello.slice(36, 52);

        const shared = x25519(priv, srvPub);
        const hkdfBase = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
        const bits = await crypto.subtle.deriveBits(
            {
                name: 'HKDF',
                hash: 'SHA-256',
                salt: salt,
                info: textEncoder.encode('LanDesk-E2E-v1'),
            },
            hkdfBase,
            512
        );
        const keyMaterial = new Uint8Array(bits);
        const c2sRaw = keyMaterial.slice(0, 32);
        const s2cRaw = keyMaterial.slice(32, 64);

        sendKey = await crypto.subtle.importKey('raw', c2sRaw, 'AES-GCM', false, ['encrypt']);
        recvKey = await crypto.subtle.importKey('raw', s2cRaw, 'AES-GCM', false, ['decrypt']);
        sendSeq = 0n;
        recvSeq = 0n;
    }

    async function decodeJpeg(bytes) {
        const blob = new Blob([bytes], { type: 'image/jpeg' });
        if (typeof createImageBitmap === 'function') {
            return await createImageBitmap(blob);
        }
        return await new Promise((resolve, reject) => {
            const url = URL.createObjectURL(blob);
            const img = new Image();
            img.onload = () => { URL.revokeObjectURL(url); resolve(img); };
            img.onerror = (e) => { URL.revokeObjectURL(url); reject(e); };
            img.src = url;
        });
    }

    function queueRenderFull(payload) {
        renderChain = renderChain.then(async () => {
            if (payload.length < 5) return;
            const dv = new DataView(payload.buffer, payload.byteOffset, 5);
            const w = dv.getUint16(1, false);
            const h = dv.getUint16(3, false);
            const jpeg = payload.slice(5);
            const bmp = await decodeJpeg(jpeg);
            if (canvas.width !== w || canvas.height !== h) {
                canvas.width = w;
                canvas.height = h;
            }
            ctx.drawImage(bmp, 0, 0, w, h);
            if (bmp.close) bmp.close();
            frameTimes.push(performance.now());
            updateStats();
            sendMsg(MsgType.FRAME_ACK);
        }).catch(() => {
            sendMsg(MsgType.FRAME_ACK);
        });
    }

    function queueRenderTiles(payload) {
        renderChain = renderChain.then(async () => {
            if (payload.length < 7) return;
            const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
            const w = dv.getUint16(1, false);
            const h = dv.getUint16(3, false);
            const count = dv.getUint16(5, false);
            if (canvas.width !== w || canvas.height !== h) {
                canvas.width = w;
                canvas.height = h;
            }
            let pos = 7;
            const tasks = [];
            for (let i = 0; i < count; i++) {
                if (pos + 8 > payload.length) break;
                const tx = dv.getUint16(pos, false);
                const ty = dv.getUint16(pos + 2, false);
                const len = dv.getUint32(pos + 4, false);
                pos += 8;
                if (pos + len > payload.length) break;
                const slice = payload.slice(pos, pos + len);
                pos += len;
                tasks.push(decodeJpeg(slice).then((bmp) => ({ tx, ty, bmp })));
            }
            const decoded = await Promise.all(tasks);
            for (let i = 0; i < decoded.length; i++) {
                const t = decoded[i];
                ctx.drawImage(t.bmp, t.tx, t.ty);
                if (t.bmp.close) t.bmp.close();
            }
            frameTimes.push(performance.now());
            updateStats();
            sendMsg(MsgType.FRAME_ACK);
        }).catch(() => {
            sendMsg(MsgType.FRAME_ACK);
        });
    }

    function sendStreamConfig() {
        const preset = QUALITY_PRESETS[qualitySel ? qualitySel.value : 'balanced'] || QUALITY_PRESETS.balanced;
        const monIdx = monitorSel ? parseInt(monitorSel.value || '0', 10) : 0;
        sendJson(MsgType.STREAM_CONFIG, {
            monitor: isNaN(monIdx) ? 0 : monIdx,
            quality: preset.quality,
            scale: preset.scale,
            fps: preset.fps,
        });
    }

    function beaconClose(sessionId) {
        if (!sessionId) return;
        const url = 'web_relay.php?action=close&sid=' + encodeURIComponent(sessionId) + '&csrf=' + encodeURIComponent(CFG.csrf || '');
        if (navigator.sendBeacon) {
            try { navigator.sendBeacon(url, ''); } catch (e) {}
        } else {
            try { fetch(url, { method: 'POST', keepalive: true, credentials: 'same-origin' }); } catch (e) {}
        }
    }

    function disconnect(reason, keepOverlay) {
        releaseAllKeys();
        const oldSid = sid;
        closed = true;
        connected = false;
        sid = '';
        sendKey = null;
        recvKey = null;
        pendingChunks = [];
        recvBuf = new Uint8Array(0);
        if (pingTimer) {
            clearInterval(pingTimer);
            pingTimer = null;
        }
        if (waitConfirmTimer) {
            clearInterval(waitConfirmTimer);
            waitConfirmTimer = null;
        }
        if (abortCtrl) {
            try { abortCtrl.abort(); } catch (e) {}
            abortCtrl = null;
        }
        if (oldSid) beaconClose(oldSid);
        rttMs = null;
        frameTimes = [];
        updateStats();
        setStatus('offline', T.status_offline || 'Disconnected');
        if (overlay && (keepOverlay !== false)) {
            overlay.style.display = 'flex';
            setOverlayStatus('');
            if (reason) setOverlayError(reason);
            if (btnConnect) btnConnect.disabled = false;
        }
    }

    async function recvLoop() {
        while (!closed) {
            const msg = await recvMsg();
            switch (msg.type) {
                case MsgType.FRAME_FULL:
                    queueRenderFull(msg.payload);
                    break;
                case MsgType.FRAME_TILES:
                    queueRenderTiles(msg.payload);
                    break;
                case MsgType.PONG:
                    if (lastPingSent > 0) {
                        rttMs = Math.max(1, Math.round(performance.now() - lastPingSent));
                        updateStats();
                    }
                    break;
                case MsgType.CLIPBOARD_SET: {
                    const txt = textDecoder.decode(msg.payload);
                    if (clipText) clipText.value = txt;
                    if (navigator.clipboard && navigator.clipboard.writeText) {
                        navigator.clipboard.writeText(txt).catch(() => {});
                    }
                    showToast(T.clip_received || 'Clipboard received', false);
                    break;
                }
                case MsgType.FILE_END: {
                    try {
                        const info = JSON.parse(textDecoder.decode(msg.payload));
                        if (info.ok) {
                            showToast((T.file_sent || 'File sent: ') + (info.name || ''), false);
                        } else {
                            showToast((T.file_err || 'File error: ') + (info.error || ''), true);
                        }
                    } catch (e) {}
                    break;
                }
                case MsgType.DISCONNECT: {
                    let reason = T.err_closed || 'Disconnected by remote host.';
                    try {
                        const info = JSON.parse(textDecoder.decode(msg.payload));
                        if (info && info.reason) reason = info.reason;
                    } catch (e) {}
                    disconnect(reason, true);
                    return;
                }
                default:
                    break;
            }
        }
    }

    async function startConnection(roomRaw, password, vo) {
        if (!window.crypto || !window.crypto.subtle) {
            setOverlayError(T.err_https || 'HTTPS is required for WebCrypto encryption.');
            return;
        }
        const room = normalizeRoom(roomRaw);
        if (!room) {
            setOverlayError(T.err_room || 'Enter a valid 9-digit ID.');
            return;
        }
        disconnect('', true);
        viewOnly = Boolean(vo);
        updateViewOnlyUi();
        currentRoom = room;
        setOverlayError('');
        setOverlayStatus(T.status_connecting || 'Connecting...');
        setStatus('connecting', T.status_connecting || 'Connecting...');
        if (btnConnect) btnConnect.disabled = true;

        try {
            const resp = await fetch('web_relay.php?action=connect', {
                method: 'POST',
                credentials: 'same-origin',
                cache: 'no-store',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': CFG.csrf || '',
                },
                body: JSON.stringify({ room: room }),
            });
            const data = await resp.json().catch(() => ({}));
            if (!resp.ok || !data.ok || !data.sid) {
                throw new Error(data.error || ('HTTP ' + resp.status));
            }
            sid = data.sid;
            closed = false;
            abortCtrl = new AbortController();
            recvBuf = new Uint8Array(0);
            sendChain = Promise.resolve();
            pendingChunks = [];

            setOverlayStatus(T.status_handshake || 'Securing connection (E2E)...');
            await performHandshake();

            setOverlayStatus(T.status_auth || 'Authorizing...');
            await sendJson(MsgType.AUTH_REQ, {
                password: password || '',
                client_name: 'Web:' + (CFG.username || 'user'),
            });

            let authResp = null;
            while (true) {
                const authMsg = await recvMsg();
                if (authMsg.type !== MsgType.AUTH_RESP) {
                    throw new Error(T.err_auth || 'Unexpected authorization response.');
                }
                authResp = JSON.parse(textDecoder.decode(authMsg.payload));
                if (authResp && authResp.pending === true) {
                    if (waitConfirmTimer) clearInterval(waitConfirmTimer);
                    let leftSec = Math.max(10, Math.min(120, Number(authResp.timeout) || 45));
                    const waitBase = T.status_waiting_confirm || '⏳ Waiting for user confirmation...';
                    const hostHint = authResp.host_name ? (' (' + authResp.host_name + ')') : '';
                    const renderWait = () => {
                        const txt = waitBase + hostHint + ' — ' + leftSec + 's';
                        setOverlayStatus(txt);
                        setStatus('connecting', txt);
                    };
                    renderWait();
                    waitConfirmTimer = setInterval(() => {
                        leftSec = Math.max(0, leftSec - 1);
                        renderWait();
                        if (leftSec <= 0 && waitConfirmTimer) {
                            clearInterval(waitConfirmTimer);
                            waitConfirmTimer = null;
                        }
                    }, 1000);
                    continue;
                }
                break;
            }
            if (waitConfirmTimer) {
                clearInterval(waitConfirmTimer);
                waitConfirmTimer = null;
            }
            if (!authResp.ok) {
                throw new Error(authResp.reason || (T.err_auth || 'Authorization failed.'));
            }

            connected = true;
            remoteHostName = CFG.name || authResp.host_name || formatId(room);
            if (titleEl) titleEl.textContent = remoteHostName + ' • ' + formatId(room);
            document.title = remoteHostName + ' — LanDesk Web';

            if (monitorSel) {
                monitorSel.innerHTML = '';
                const mons = Array.isArray(authResp.monitors) ? authResp.monitors : [];
                if (mons.length === 0) {
                    const opt = document.createElement('option');
                    opt.value = '0';
                    opt.textContent = (T.monitor || 'Monitor') + ' 1';
                    monitorSel.appendChild(opt);
                } else {
                    for (let i = 0; i < mons.length; i++) {
                        const opt = document.createElement('option');
                        opt.value = String(mons[i].index != null ? mons[i].index : i);
                        opt.textContent = mons[i].name || ((T.monitor || 'Monitor') + ' ' + (i + 1));
                        monitorSel.appendChild(opt);
                    }
                }
            }

            overlay.style.display = 'none';
            setStatus('online', '● ' + (T.status_online || 'Online'));
            canvas.focus();
            sendStreamConfig();

            pingTimer = setInterval(() => {
                if (closed || !connected) return;
                lastPingSent = performance.now();
                sendJson(MsgType.PING, { t: Date.now() });
            }, 5000);

            await recvLoop();
        } catch (err) {
            if (!closed) {
                disconnect(err && err.message ? err.message : String(err), true);
            } else if (err && err.name !== 'AbortError') {
                setOverlayError(err.message || String(err));
                if (btnConnect) btnConnect.disabled = false;
            }
        }
    }

    // -----------------------------------------------------------------------
    // 5. Input Handlers (Mouse, Touch, Keyboard, Combos, Clipboard, Upload)
    // -----------------------------------------------------------------------
    function normCoords(clientX, clientY) {
        const rect = canvas.getBoundingClientRect();
        if (rect.width <= 0 || rect.height <= 0) return null;
        const x = Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
        const y = Math.max(0, Math.min(1, (clientY - rect.top) / rect.height));
        return { x: Number(x.toFixed(4)), y: Number(y.toFixed(4)) };
    }

    function buttonName(btn) {
        if (btn === 2) return 'right';
        if (btn === 1) return 'middle';
        return 'left';
    }

    canvas.addEventListener('contextmenu', (e) => e.preventDefault());

    canvas.addEventListener('mousemove', (e) => {
        if (!connected || viewOnly) return;
        const now = performance.now();
        if (now - lastMoveSent < 45) return;
        lastMoveSent = now;
        const pt = normCoords(e.clientX, e.clientY);
        if (pt) sendJson(MsgType.MOUSE_EVENT, { action: 'move', x: pt.x, y: pt.y });
    });

    canvas.addEventListener('mousedown', (e) => {
        canvas.focus();
        if (!connected || viewOnly) return;
        e.preventDefault();
        const pt = normCoords(e.clientX, e.clientY);
        if (pt) sendJson(MsgType.MOUSE_EVENT, { action: 'down', button: buttonName(e.button), x: pt.x, y: pt.y });
    });

    canvas.addEventListener('mouseup', (e) => {
        if (!connected || viewOnly) return;
        e.preventDefault();
        const pt = normCoords(e.clientX, e.clientY);
        if (pt) sendJson(MsgType.MOUSE_EVENT, { action: 'up', button: buttonName(e.button), x: pt.x, y: pt.y });
    });

    canvas.addEventListener('wheel', (e) => {
        if (!connected || viewOnly) return;
        e.preventDefault();
        const pt = normCoords(e.clientX, e.clientY);
        if (!pt) return;
        const dir = e.deltaY < 0 ? 1 : -1;
        const delta = dir * Math.max(1, Math.min(3, Math.round(Math.abs(e.deltaY) / 100) || 1));
        sendJson(MsgType.MOUSE_EVENT, { action: 'wheel', x: pt.x, y: pt.y, delta: delta });
    }, { passive: false });

    canvas.addEventListener('touchstart', (e) => {
        if (!connected || viewOnly || e.touches.length !== 1) return;
        const t = e.touches[0];
        const pt = normCoords(t.clientX, t.clientY);
        if (pt) {
            e.preventDefault();
            sendJson(MsgType.MOUSE_EVENT, { action: 'down', button: 'left', x: pt.x, y: pt.y });
        }
    }, { passive: false });

    canvas.addEventListener('touchend', (e) => {
        if (!connected || viewOnly || e.changedTouches.length !== 1) return;
        const t = e.changedTouches[0];
        const pt = normCoords(t.clientX, t.clientY);
        if (pt) {
            e.preventDefault();
            sendJson(MsgType.MOUSE_EVENT, { action: 'up', button: 'left', x: pt.x, y: pt.y });
        }
    }, { passive: false });

    function isEditableTarget(el) {
        if (!el) return false;
        const tag = (el.tagName || '').toUpperCase();
        return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || el.isContentEditable;
    }

    function releaseAllKeys() {
        if (pressedVks.size === 0) return;
        const list = Array.from(pressedVks);
        pressedVks.clear();
        if (!connected || closed) return;
        for (let i = 0; i < list.length; i++) {
            sendJson(MsgType.KEY_EVENT, { action: 'up', vk: list[i] });
        }
    }

    function releaseVkList(vks) {
        for (let i = 0; i < vks.length; i++) {
            if (pressedVks.has(vks[i])) {
                pressedVks.delete(vks[i]);
                sendJson(MsgType.KEY_EVENT, { action: 'up', vk: vks[i] });
            }
        }
    }

    function sendVkCombo(vks) {
        if (!connected || viewOnly) return;
        releaseAllKeys();
        for (let i = 0; i < vks.length; i++) {
            sendJson(MsgType.KEY_EVENT, { action: 'down', vk: vks[i] });
        }
        for (let i = vks.length - 1; i >= 0; i--) {
            sendJson(MsgType.KEY_EVENT, { action: 'up', vk: vks[i] });
        }
    }

    function updateKbModeUi() {
        if (!btnKbMode) return;
        if (kbMode === 'vk') {
            btnKbMode.classList.add('active');
            btnKbMode.textContent = '⌨ ' + (T.kb_vk || 'PC Keys (VK)');
        } else {
            btnKbMode.classList.remove('active');
            btnKbMode.textContent = '⌨ ' + (T.kb_unicode || 'Auto (Unicode)');
        }
    }

    window.addEventListener('blur', releaseAllKeys);
    document.addEventListener('visibilitychange', () => {
        if (document.hidden) releaseAllKeys();
    });

    window.addEventListener('keydown', (e) => {
        if (!connected || viewOnly || isEditableTarget(document.activeElement)) return;
        e.preventDefault();
        const vk = codeToVk(e.code);

        if (kbMode === 'vk') {
            if (vk) {
                pressedVks.add(vk);
                sendJson(MsgType.KEY_EVENT, { action: 'down', vk: vk });
            }
            return;
        }

        // AltGr + printable character (e.g. Ukrainian/Russian ґ, €, etc.)
        const isAltGr = Boolean(e.getModifierState && e.getModifierState('AltGraph'));
        if (isAltGr && e.key && e.key.length === 1) {
            releaseVkList([0xa2, 0xa3, 0xa4, 0xa5, 0xa0, 0xa1]);
            sendJson(MsgType.KEY_EVENT, { action: 'unicode', text: e.key });
            return;
        }

        const isNumpad = /^Numpad/.test(e.code || '');
        if (!e.ctrlKey && !e.altKey && !e.metaKey && e.key && e.key.length === 1 && e.code !== 'Space' && !isNumpad) {
            // Release held Shift before KEYEVENTF_UNICODE so cmd/PowerShell/1C/browsers don't drop chars
            releaseVkList([0xa0, 0xa1]);
            sendJson(MsgType.KEY_EVENT, { action: 'unicode', text: e.key });
            return;
        }

        if (vk) {
            // Ensure Shift is held again for Shift+Arrow / Shift+Tab after typing uppercase unicode
            if (e.shiftKey && vk !== 0xa0 && vk !== 0xa1 && !pressedVks.has(0xa0) && !pressedVks.has(0xa1)) {
                pressedVks.add(0xa0);
                sendJson(MsgType.KEY_EVENT, { action: 'down', vk: 0xa0 });
            }
            pressedVks.add(vk);
            sendJson(MsgType.KEY_EVENT, { action: 'down', vk: vk });
        }
    });

    window.addEventListener('keyup', (e) => {
        if (!connected || viewOnly || isEditableTarget(document.activeElement)) return;
        e.preventDefault();
        const vk = codeToVk(e.code);
        if (vk && pressedVks.has(vk)) {
            pressedVks.delete(vk);
            sendJson(MsgType.KEY_EVENT, { action: 'up', vk: vk });
        }
    });

    // Toolbar controls
    if (monitorSel) monitorSel.addEventListener('change', () => {
        if (connected) sendStreamConfig();
        monitorSel.blur();
        canvas.focus();
    });
    if (qualitySel) qualitySel.addEventListener('change', () => {
        if (connected) sendStreamConfig();
        qualitySel.blur();
        canvas.focus();
    });

    if (btnViewOnly) {
        btnViewOnly.addEventListener('click', () => {
            viewOnly = !viewOnly;
            if (viewOnly) releaseAllKeys();
            updateViewOnlyUi();
            showToast(viewOnly ? (T.view_only_on || 'View only') : (T.control_on || 'Control enabled'), false);
            btnViewOnly.blur();
            canvas.focus();
        });
    }

    if (btnKbMode) {
        btnKbMode.addEventListener('click', () => {
            releaseAllKeys();
            kbMode = kbMode === 'unicode' ? 'vk' : 'unicode';
            updateKbModeUi();
            showToast(kbMode === 'vk' ? (T.kb_vk || 'PC Keys (VK)') : (T.kb_unicode || 'Auto (Unicode)'), false);
            btnKbMode.blur();
            canvas.focus();
        });
    }

    if (btnKeys && keysMenu) {
        btnKeys.addEventListener('click', (e) => {
            e.stopPropagation();
            keysMenu.classList.toggle('show');
            if (clipPop) clipPop.classList.remove('show');
        });
        keysMenu.querySelectorAll('[data-combo]').forEach((b) => {
            b.addEventListener('click', () => {
                keysMenu.classList.remove('show');
                if (!connected || viewOnly) return;
                const combo = b.getAttribute('data-combo');
                if (combo === 'switch_lang') {
                    sendVkCombo([0xa4, 0xa0]); // Alt + Shift
                } else {
                    sendJson(MsgType.KEY_EVENT, { action: 'combo', name: combo });
                }
                canvas.focus();
            });
        });
    }

    if (btnClip && clipPop) {
        btnClip.addEventListener('click', (e) => {
            e.stopPropagation();
            clipPop.classList.toggle('show');
            if (keysMenu) keysMenu.classList.remove('show');
        });
        clipPop.addEventListener('click', (e) => e.stopPropagation());
    }

    document.addEventListener('click', () => {
        if (keysMenu) keysMenu.classList.remove('show');
        if (clipPop) clipPop.classList.remove('show');
    });

    if (btnClipGet) {
        btnClipGet.addEventListener('click', () => {
            if (!connected) return;
            sendMsg(MsgType.CLIPBOARD_GET);
        });
    }
    if (btnClipSet) {
        btnClipSet.addEventListener('click', () => {
            if (!connected) return;
            sendMsg(MsgType.CLIPBOARD_SET, textEncoder.encode(clipText ? clipText.value : ''));
            showToast(T.clip_sent || 'Clipboard sent', false);
        });
    }

    if (btnUpload && fileInput) {
        btnUpload.addEventListener('click', () => {
            if (!connected) return;
            fileInput.value = '';
            fileInput.click();
        });
        fileInput.addEventListener('change', async () => {
            if (!connected || !fileInput.files || !fileInput.files.length) return;
            const file = fileInput.files[0];
            showToast((T.file_sending || 'Sending: ') + file.name, false);
            try {
                await sendJson(MsgType.FILE_START, { name: file.name, size: file.size });
                const chunkSize = 64 * 1024;
                let offset = 0;
                while (offset < file.size && !closed) {
                    const slice = await file.slice(offset, offset + chunkSize).arrayBuffer();
                    await sendMsg(MsgType.FILE_CHUNK, new Uint8Array(slice));
                    offset += slice.byteLength;
                }
                if (!closed) {
                    await sendMsg(MsgType.FILE_END);
                }
            } catch (err) {
                showToast((T.file_err || 'File error: ') + (err.message || err), true);
            }
        });
    }

    if (btnFull) {
        btnFull.addEventListener('click', () => {
            if (!document.fullscreenElement) {
                document.documentElement.requestFullscreen && document.documentElement.requestFullscreen().catch(() => {});
            } else {
                document.exitFullscreen && document.exitFullscreen().catch(() => {});
            }
            btnFull.blur();
            canvas.focus();
        });
    }

    if (btnDisc) {
        btnDisc.addEventListener('click', () => {
            if (connected) {
                sendMsg(MsgType.DISCONNECT).finally(() => disconnect('', true));
            } else {
                disconnect('', true);
            }
        });
    }

    const ovForm = document.getElementById('ovForm');
    if (ovForm) {
        ovForm.addEventListener('submit', (e) => {
            e.preventDefault();
            startConnection(formRoom.value, formPw.value, formViewOnly.checked);
        });
    }

    window.addEventListener('pagehide', () => { if (sid) beaconClose(sid); });
    window.addEventListener('beforeunload', () => { if (sid) beaconClose(sid); });

    // -----------------------------------------------------------------------
    // 6. Initialize UI & Auto-connect if room + saved password present
    // -----------------------------------------------------------------------
    updateViewOnlyUi();
    updateKbModeUi();
    if (formRoom && currentRoom) formRoom.value = formatId(currentRoom);
    if (formPw && CFG.password) formPw.value = CFG.password;
    if (formViewOnly) formViewOnly.checked = viewOnly;
    if (titleEl) {
        const label = remoteHostName || (currentRoom ? formatId(currentRoom) : 'LanDesk Web');
        titleEl.textContent = label;
    }
    if (CFG.autoConnect && currentRoom && CFG.password) {
        startConnection(currentRoom, CFG.password, viewOnly);
    }
})();
