/*
 * Relay Server — Node.js  (multi-PC, vrai temps réel)
 * =====================================================
 * Chaque PC s'identifie avec son hostname dans le header X-PC-ID.
 * Le panel se connecte via WebSocket avec ?pc=HOSTNAME.
 *
 * Endpoints :
 *   POST /frame          <- C++ envoie les frames JPEG (header X-PC-ID requis)
 *   POST /command        <- panel envoie une commande RC (JSON, header X-PC-ID)
 *   GET  /command/poll   <- C++ poll ses commandes (header X-PC-ID)
 *   POST /alert          <- panel envoie une alerte (JSON, header X-PC-ID)
 *   GET  /alert/poll     <- C++ poll ses alertes (header X-PC-ID)
 *   POST /meta           <- C++ envoie son JSON sysinfo/online/etc.
 *   GET  /meta           <- panel lit le JSON d'un PC (header X-PC-ID)
 *   GET  /pcs            <- panel liste tous les PCs connus
 *   GET  /snap           <- dernière frame JPEG d'un PC (header X-PC-ID)
 *   GET  /status         <- stats globales
 *   WS   /?pc=HOSTNAME   <- panel reçoit les frames en push
 */

const http      = require("http");
const { parse } = require("url");
const crypto    = require("crypto");

const PORT = process.env.PORT || 3000;

// ── State par PC ──────────────────────────────────────────────────────────────

// Map<pcId, { frame, frameTs, command, alert, meta, wsClients }>
const pcs = new Map();

function getPC(id) {
    if (!id) return null;
    if (!pcs.has(id)) {
        pcs.set(id, {
            frame:     null,
            frameTs:   0,
            command:   null,
            alert:     null,
            meta:      null,
            wsClients: new Set()
        });
    }
    return pcs.get(id);
}

// ── WebSocket helpers (RFC 6455, zero deps) ───────────────────────────────────

function wsHandshake(req, socket) {
    const key    = req.headers["sec-websocket-key"];
    const accept = crypto
        .createHash("sha1")
        .update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
        .digest("base64");
    socket.write(
        "HTTP/1.1 101 Switching Protocols\r\n" +
        "Upgrade: websocket\r\n" +
        "Connection: Upgrade\r\n" +
        "Access-Control-Allow-Origin: *\r\n" +
        "Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
    );
}

function wsBinaryFrame(buf) {
    const len = buf.length;
    let header;
    if (len < 126) {
        header = Buffer.alloc(2);
        header[0] = 0x82; header[1] = len;
    } else if (len < 65536) {
        header = Buffer.alloc(4);
        header[0] = 0x82; header[1] = 126;
        header.writeUInt16BE(len, 2);
    } else {
        header = Buffer.alloc(10);
        header[0] = 0x82; header[1] = 127;
        header.writeBigUInt64BE(BigInt(len), 2);
    }
    return Buffer.concat([header, buf]);
}

function wsTextFrame(str) {
    const buf = Buffer.from(str, "utf8");
    const len = buf.length;
    let header;
    if (len < 126) {
        header = Buffer.alloc(2);
        header[0] = 0x81; header[1] = len;
    } else {
        header = Buffer.alloc(4);
        header[0] = 0x81; header[1] = 126;
        header.writeUInt16BE(len, 2);
    }
    return Buffer.concat([header, buf]);
}

function wsDecodeFrame(buf) {
    if (buf.length < 2) return null;
    const opcode     = buf[0] & 0x0f;
    const masked     = (buf[1] & 0x80) !== 0;
    let payloadLen   = buf[1] & 0x7f;
    let offset       = 2;
    if (payloadLen === 126) { payloadLen = buf.readUInt16BE(2); offset = 4; }
    else if (payloadLen === 127) { payloadLen = Number(buf.readBigUInt64BE(2)); offset = 10; }
    if (buf.length < offset + (masked ? 4 : 0) + payloadLen) return null;
    let payload;
    if (masked) {
        const mask = buf.slice(offset, offset + 4); offset += 4;
        payload = Buffer.alloc(payloadLen);
        for (let i = 0; i < payloadLen; i++) payload[i] = buf[offset + i] ^ mask[i % 4];
    } else {
        payload = buf.slice(offset, offset + payloadLen);
    }
    return { opcode, payload };
}

function broadcastFrame(pc, jpegBuf) {
    if (!pc || pc.wsClients.size === 0) return;
    const frame = wsBinaryFrame(jpegBuf);
    for (const sock of pc.wsClients) {
        try { sock.write(frame); }
        catch (_) { pc.wsClients.delete(sock); }
    }
}

// ── HTTP server ───────────────────────────────────────────────────────────────

const server = http.createServer((req, res) => {
    const { pathname, query } = parse(req.url, true);

    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type,X-PC-ID,X-Auth-Token");

    if (req.method === "OPTIONS") { res.writeHead(204); res.end(); return; }

    const pcId = req.headers["x-pc-id"] || query.pc || null;

    // ── POST /frame ──────────────────────────────────────────────────────────
    if (req.method === "POST" && pathname === "/frame") {
        const pc = getPC(pcId);
        if (!pc) { res.writeHead(400); res.end("missing X-PC-ID"); return; }
        const chunks = [];
        req.on("data", c => chunks.push(c));
        req.on("end", () => {
            pc.frame   = Buffer.concat(chunks);
            pc.frameTs = Date.now();
            broadcastFrame(pc, pc.frame);
            res.writeHead(200); res.end("ok");
        });
        return;
    }

    // ── POST /command ────────────────────────────────────────────────────────
    if (req.method === "POST" && pathname === "/command") {
        const pc = getPC(pcId);
        if (!pc) { res.writeHead(400); res.end("missing X-PC-ID"); return; }
        const chunks = [];
        req.on("data", c => chunks.push(c));
        req.on("end", () => {
            try { pc.command = JSON.parse(Buffer.concat(chunks).toString()); }
            catch (_) {}
            res.writeHead(200); res.end("ok");
        });
        return;
    }

    // ── GET /command/poll ────────────────────────────────────────────────────
    if (req.method === "GET" && pathname === "/command/poll") {
        const pc = getPC(pcId);
        if (!pc) { res.writeHead(204); res.end(); return; }
        if (pc.command) {
            const cmd  = pc.command;
            pc.command = null;
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify(cmd));
        } else {
            res.writeHead(204); res.end();
        }
        return;
    }

    // ── POST /alert ──────────────────────────────────────────────────────────
    if (req.method === "POST" && pathname === "/alert") {
        const pc = getPC(pcId);
        if (!pc) { res.writeHead(400); res.end("missing X-PC-ID"); return; }
        const chunks = [];
        req.on("data", c => chunks.push(c));
        req.on("end", () => {
            try { pc.alert = JSON.parse(Buffer.concat(chunks).toString()); }
            catch (_) {}
            res.writeHead(200); res.end("ok");
        });
        return;
    }

    // ── GET /alert/poll ──────────────────────────────────────────────────────
    if (req.method === "GET" && pathname === "/alert/poll") {
        const pc = getPC(pcId);
        if (!pc) { res.writeHead(204); res.end(); return; }
        if (pc.alert) {
            const a  = pc.alert;
            pc.alert = null;
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify(a));
        } else {
            res.writeHead(204); res.end();
        }
        return;
    }

    // ── POST /meta  (C++ envoie online/sysinfo/monitors/etc.) ───────────────
    if (req.method === "POST" && pathname === "/meta") {
        const pc = getPC(pcId);
        if (!pc) { res.writeHead(400); res.end("missing X-PC-ID"); return; }
        const chunks = [];
        req.on("data", c => chunks.push(c));
        req.on("end", () => {
            try {
                const data = JSON.parse(Buffer.concat(chunks).toString());
                pc.meta = { ...(pc.meta || {}), ...data, lastSeen: new Date().toISOString() };
            } catch (_) {}
            res.writeHead(200); res.end("ok");
        });
        return;
    }

    // ── GET /meta ────────────────────────────────────────────────────────────
    if (req.method === "GET" && pathname === "/meta") {
        const pc = pcs.get(pcId);
        if (!pc || !pc.meta) { res.writeHead(404); res.end("{}"); return; }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(pc.meta));
        return;
    }

    // ── GET /pcs  (liste tous les PCs avec leur statut) ──────────────────────
    if (req.method === "GET" && pathname === "/pcs") {
        const list = [];
        for (const [id, pc] of pcs) {
            const aliveMs = pc.frameTs ? Date.now() - pc.frameTs : null;
            list.push({
                id,
                online:      aliveMs !== null && aliveMs < 5000,
                lastFrameMs: aliveMs,
                viewers:     pc.wsClients.size,
                meta:        pc.meta || null
            });
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(list));
        return;
    }

    // ── GET /snap  (dernière frame JPEG) ─────────────────────────────────────
    if (req.method === "GET" && pathname === "/snap") {
        const pc = pcs.get(pcId);
        if (pc && pc.frame) {
            res.writeHead(200, { "Content-Type": "image/jpeg", "Cache-Control": "no-cache" });
            res.end(pc.frame);
        } else {
            res.writeHead(503); res.end("no frame");
        }
        return;
    }

    // ── GET /status ───────────────────────────────────────────────────────────
    if (req.method === "GET" && pathname === "/status") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({
            pcs:     pcs.size,
            viewers: [...pcs.values()].reduce((n, p) => n + p.wsClients.size, 0)
        }));
        return;
    }

    res.writeHead(404); res.end("not found");
});

// ── WebSocket upgrade — ?pc=HOSTNAME ─────────────────────────────────────────

server.on("upgrade", (req, socket) => {
    const { query } = parse(req.url, true);
    const pcId = query.pc || null;

    wsHandshake(req, socket);

    const pc = getPC(pcId); // crée l'entrée si elle n'existe pas
    if (pcId) pc.wsClients.add(socket);

    console.log(`[WS] connected pc=${pcId} (viewers: ${pcId ? pc.wsClients.size : "?"})`);

    // Envoyer la dernière frame immédiatement
    if (pcId && pc.frame) {
        try { socket.write(wsBinaryFrame(pc.frame)); } catch (_) {}
    }

    let buf = Buffer.alloc(0);
    socket.on("data", chunk => {
        buf = Buffer.concat([buf, chunk]);
        const frame = wsDecodeFrame(buf);
        if (!frame) return;
        buf = Buffer.alloc(0);
        // Pong si ping
        if (frame.opcode === 0x9) {
            const pong = Buffer.alloc(2); pong[0] = 0x8a; pong[1] = 0;
            try { socket.write(pong); } catch (_) {}
        }
        // Commande RC envoyée via WebSocket (optionnel)
        if (frame.opcode === 0x1 && pcId) {
            try {
                const msg = JSON.parse(frame.payload.toString());
                if (msg.type === "command" && pc) pc.command = msg.data;
            } catch (_) {}
        }
    });

    socket.on("close", () => { if (pcId) pc.wsClients.delete(socket); });
    socket.on("error", () => { if (pcId) pc.wsClients.delete(socket); });

    // Keepalive ping
    const ping = setInterval(() => {
        const p = Buffer.alloc(2); p[0] = 0x89; p[1] = 0;
        try { socket.write(p); }
        catch (_) {
            clearInterval(ping);
            if (pcId) pc.wsClients.delete(socket);
        }
    }, 20000);
});

// ── Nettoyer les PCs inactifs depuis plus de 5 min ───────────────────────────
setInterval(() => {
    const limit = Date.now() - 5 * 60 * 1000;
    for (const [id, pc] of pcs) {
        if (pc.frameTs > 0 && pc.frameTs < limit && pc.wsClients.size === 0) {
            pcs.delete(id);
            console.log(`[GC] removed inactive PC: ${id}`);
        }
    }
}, 60000);

server.listen(PORT, () => {
    console.log(`Relay server running on port ${PORT}`);
    console.log(`  POST /frame     <- C++ frames (header X-PC-ID)`);
    console.log(`  WS   /?pc=ID    <- panel viewer`);
    console.log(`  GET  /pcs       <- liste des PCs`);
});
