/*
 * ShadDNS v1.1.2 — Shadowrocket DDNS 模块脚本
 * ---------------------------------------------------------------------------
 * 入口一（定时）：[Script] type=cron   → 自动检测公网 IP 并同步到解析记录
 * 入口二（手动/配置）：[Script] type=http-request，匹配 ^http://shaddns\.set/
 *   http://shaddns.set/set?data=<base64url(JSON)>   保存配置
 *   http://shaddns.set/refresh                       立即手动刷新
 *   http://shaddns.set/status                        查看最近状态
 *   http://shaddns.set/config                        查看当前配置（脱敏）
 *   http://shaddns.set/clear                         清除配置与状态
 *
 * 支持厂商：Cloudflare / 阿里云 DNS / 腾讯云 DNSPod
 * 仅使用 Shadowrocket 提供的 $persistentStore / $httpClient / $notification / $done，
 * 不依赖任何第三方库、不向第三方服务器上报数据（所有请求只发往 IP 检测源与所选
 * 厂商的官方 API）。
 */
(function () {
  "use strict";

  var VERSION = "1.1.2";
  var KEY_CONFIG = "shaddns.config";
  var KEY_STATE = "shaddns.state";

  var DEFAULT_IP_URLS_V4 = ["https://4.ipw.cn", "https://myip.ipip.net", "https://api-ipv4.ip.sb/ip",
    "https://api.ipify.org", "https://checkip.amazonaws.com"];
  var DEFAULT_IP_URLS_V6 = ["https://6.ipw.cn", "https://api-ipv6.ip.sb/ip"];

  // =========================================================================
  // 1. 基础工具：存储 / 日志 / 通知 / 错误
  // =========================================================================

  function log() {
    try {
      var args = Array.prototype.slice.call(arguments);
      args.unshift("[ShadDNS]");
      console.log.apply(console, args);
    } catch (e) { /* ignore */ }
  }

  function readStore(key) {
    try { return $persistentStore.read(key) || ""; } catch (e) { return ""; }
  }

  function writeStore(key, value) {
    try { return $persistentStore.write(value, key); } catch (e) { return false; }
  }

  function notify(title, subtitle, body) {
    try {
      if (typeof $notification !== "undefined" && $notification && typeof $notification.post === "function") {
        $notification.post(title, subtitle, body);
        return;
      }
    } catch (e) { /* fallthrough */ }
    try {
      if (typeof $notify === "function") { $notify(title, subtitle, body); }
    } catch (e) { /* ignore */ }
  }

  function makeErr(message, category, extra) {
    var e = new Error(message);
    e.category = category || "invalid";
    if (extra) { for (var k in extra) { if (Object.prototype.hasOwnProperty.call(extra, k)) e[k] = extra[k]; } }
    return e;
  }

  function sleep(ms) {
    return new Promise(function (resolve) { setTimeout(resolve, ms); });
  }

  function nowSec() { return Math.floor(Date.now() / 1000); }

  function pad2(n) { return (n < 10 ? "0" : "") + n; }

  function formatTime(sec) {
    var d = new Date(sec * 1000);
    return (d.getMonth() + 1) + "-" + pad2(d.getDate()) + " " + pad2(d.getHours()) + ":" + pad2(d.getMinutes()) + ":" + pad2(d.getSeconds());
  }

  function hostOf(url) {
    var m = String(url).match(/^https?:\/\/([^\/?#:]+)/i);
    return m ? m[1] : String(url);
  }

  // =========================================================================
  // 2. 纯 JS 编码与摘要（JSC 环境下没有 crypto 模块，全部手写）
  // =========================================================================

  function utf8Bytes(str) {
    var out = [];
    var s = String(str);
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c >= 0xD800 && c <= 0xDBFF && i + 1 < s.length) {
        var c2 = s.charCodeAt(i + 1);
        if (c2 >= 0xDC00 && c2 <= 0xDFFF) {
          c = 0x10000 + ((c - 0xD800) << 10) + (c2 - 0xDC00);
          i++;
        }
      }
      if (c < 0x80) {
        out.push(c);
      } else if (c < 0x800) {
        out.push(0xC0 | (c >> 6), 0x80 | (c & 0x3F));
      } else if (c < 0x10000) {
        out.push(0xE0 | (c >> 12), 0x80 | ((c >> 6) & 0x3F), 0x80 | (c & 0x3F));
      } else {
        out.push(0xF0 | (c >> 18), 0x80 | ((c >> 12) & 0x3F), 0x80 | ((c >> 6) & 0x3F), 0x80 | (c & 0x3F));
      }
    }
    return out;
  }

  function utf8Decode(bytes) {
    var out = "";
    var i = 0;
    while (i < bytes.length) {
      var b = bytes[i];
      var cp;
      if (b < 0x80) {
        cp = b; i += 1;
      } else if (b >= 0xC0 && b < 0xE0 && i + 1 < bytes.length) {
        cp = ((b & 0x1F) << 6) | (bytes[i + 1] & 0x3F); i += 2;
      } else if (b >= 0xE0 && b < 0xF0 && i + 2 < bytes.length) {
        cp = ((b & 0x0F) << 12) | ((bytes[i + 1] & 0x3F) << 6) | (bytes[i + 2] & 0x3F); i += 3;
      } else if (b >= 0xF0 && b < 0xF8 && i + 3 < bytes.length) {
        cp = ((b & 0x07) << 18) | ((bytes[i + 1] & 0x3F) << 12) | ((bytes[i + 2] & 0x3F) << 6) | (bytes[i + 3] & 0x3F); i += 4;
      } else {
        cp = 0xFFFD; i += 1;
      }
      if (cp > 0xFFFF) {
        cp -= 0x10000;
        out += String.fromCharCode(0xD800 | (cp >> 10), 0xDC00 | (cp & 0x3FF));
      } else {
        out += String.fromCharCode(cp);
      }
    }
    return out;
  }

  var B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

  function base64Encode(bytes, urlSafe) {
    var out = "";
    var i;
    for (i = 0; i + 2 < bytes.length; i += 3) {
      var n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
      out += B64_CHARS.charAt((n >> 18) & 63) + B64_CHARS.charAt((n >> 12) & 63) + B64_CHARS.charAt((n >> 6) & 63) + B64_CHARS.charAt(n & 63);
    }
    var rem = bytes.length - i;
    if (rem === 1) {
      var n1 = bytes[i] << 16;
      out += B64_CHARS.charAt((n1 >> 18) & 63) + B64_CHARS.charAt((n1 >> 12) & 63) + "==";
    } else if (rem === 2) {
      var n2 = (bytes[i] << 16) | (bytes[i + 1] << 8);
      out += B64_CHARS.charAt((n2 >> 18) & 63) + B64_CHARS.charAt((n2 >> 12) & 63) + B64_CHARS.charAt((n2 >> 6) & 63) + "=";
    }
    if (urlSafe) {
      out = out.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    }
    return out;
  }

  function base64Decode(input) {
    var s = String(input || "").replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/g, "");
    var out = [];
    var buffer = 0;
    var bits = 0;
    for (var i = 0; i < s.length; i++) {
      var idx = B64_CHARS.indexOf(s.charAt(i));
      if (idx < 0) { throw makeErr("无效的 base64 数据", "config"); }
      buffer = (buffer << 6) | idx;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out.push((buffer >> bits) & 0xFF);
      }
    }
    return out;
  }

  function bytesToHex(bytes) {
    var hex = "";
    for (var i = 0; i < bytes.length; i++) {
      var h = (bytes[i] & 0xFF).toString(16);
      hex += h.length === 1 ? "0" + h : h;
    }
    return hex;
  }

  function rotr32(x, n) {
    return ((x >>> n) | (x << (32 - n))) >>> 0;
  }

  var K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  function sha256Bytes(msg) {
    var H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    var padded = msg.slice();
    var bitLen = msg.length * 8;
    padded.push(0x80);
    while (padded.length % 64 !== 56) { padded.push(0); }
    var hi = Math.floor(bitLen / 4294967296);
    var lo = bitLen >>> 0;
    padded.push((hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255);
    padded.push((lo >>> 24) & 255, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255);

    var w = new Array(64);
    for (var i = 0; i < padded.length; i += 64) {
      for (var t = 0; t < 16; t++) {
        w[t] = ((padded[i + t * 4] << 24) | (padded[i + t * 4 + 1] << 16) | (padded[i + t * 4 + 2] << 8) | padded[i + t * 4 + 3]) >>> 0;
      }
      for (t = 16; t < 64; t++) {
        var s0 = (rotr32(w[t - 15], 7) ^ rotr32(w[t - 15], 18) ^ (w[t - 15] >>> 3)) >>> 0;
        var s1 = (rotr32(w[t - 2], 17) ^ rotr32(w[t - 2], 19) ^ (w[t - 2] >>> 10)) >>> 0;
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (t = 0; t < 64; t++) {
        var S1 = (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) >>> 0;
        var ch = ((e & f) ^ ((~e) & g)) >>> 0;
        var temp1 = (h + S1 + ch + K256[t] + w[t]) >>> 0;
        var S0 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) >>> 0;
        var maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
        var temp2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    var out = [];
    for (var j = 0; j < 8; j++) {
      out.push((H[j] >>> 24) & 255, (H[j] >>> 16) & 255, (H[j] >>> 8) & 255, H[j] & 255);
    }
    return out;
  }

  function rotl32(x, n) {
    return ((x << n) | (x >>> (32 - n))) >>> 0;
  }

  function sha1Bytes(msg) {
    var H = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    var padded = msg.slice();
    var bitLen = msg.length * 8;
    padded.push(0x80);
    while (padded.length % 64 !== 56) { padded.push(0); }
    var hi = Math.floor(bitLen / 4294967296);
    var lo = bitLen >>> 0;
    padded.push((hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255);
    padded.push((lo >>> 24) & 255, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255);

    var w = new Array(80);
    for (var i = 0; i < padded.length; i += 64) {
      for (var t = 0; t < 16; t++) {
        w[t] = ((padded[i + t * 4] << 24) | (padded[i + t * 4 + 1] << 16) | (padded[i + t * 4 + 2] << 8) | padded[i + t * 4 + 3]) >>> 0;
      }
      for (t = 16; t < 80; t++) {
        w[t] = rotl32((w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]) >>> 0, 1);
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4];
      for (t = 0; t < 80; t++) {
        var f, k;
        if (t < 20) { f = ((b & c) | ((~b) & d)) >>> 0; k = 0x5A827999; }
        else if (t < 40) { f = (b ^ c ^ d) >>> 0; k = 0x6ED9EBA1; }
        else if (t < 60) { f = ((b & c) | (b & d) | (c & d)) >>> 0; k = 0x8F1BBCDC; }
        else { f = (b ^ c ^ d) >>> 0; k = 0xCA62C1D6; }
        var temp = (rotl32(a, 5) + f + e + k + w[t]) >>> 0;
        e = d; d = c; c = rotl32(b, 30); b = a; a = temp;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0; H[4] = (H[4] + e) >>> 0;
    }
    var out = [];
    for (var j = 0; j < 5; j++) {
      out.push((H[j] >>> 24) & 255, (H[j] >>> 16) & 255, (H[j] >>> 8) & 255, H[j] & 255);
    }
    return out;
  }

  function hmacBytes(hashFn, blockSize, keyBytes, msgBytes) {
    var key = keyBytes.slice();
    if (key.length > blockSize) { key = hashFn(key); }
    while (key.length < blockSize) { key.push(0); }
    var outer = [], inner = [];
    for (var i = 0; i < blockSize; i++) {
      outer.push(key[i] ^ 0x5c);
      inner.push(key[i] ^ 0x36);
    }
    return hashFn(outer.concat(hashFn(inner.concat(msgBytes))));
  }

  function sha256Hex(str) { return bytesToHex(sha256Bytes(utf8Bytes(str))); }
  function sha256HexBytes(bytes) { return bytesToHex(sha256Bytes(bytes)); }
  function hmacSha256Bytes(keyBytes, msgBytes) { return hmacBytes(sha256Bytes, 64, keyBytes, msgBytes); }
  function hmacSha1Bytes(keyBytes, msgBytes) { return hmacBytes(sha1Bytes, 64, keyBytes, msgBytes); }

  function shortHash(str) { return sha256Hex(str).slice(0, 16); }

  // =========================================================================
  // 3. IP 校验 / 归一化 / 提取
  // =========================================================================

  function isPublicIPv4(ip) {
    var p = String(ip).split(".");
    if (p.length !== 4) { return false; }
    var n = [];
    for (var i = 0; i < 4; i++) {
      if (!/^\d{1,3}$/.test(p[i])) { return false; }
      if (p[i].length > 1 && p[i].charAt(0) === "0") { return false; }
      var v = parseInt(p[i], 10);
      if (v > 255) { return false; }
      n.push(v);
    }
    var a = n[0], b = n[1];
    if (a === 0 || a === 10 || a === 127 || a >= 224) { return false; }
    if (a === 100 && b >= 64 && b <= 127) { return false; }   // CGNAT 100.64/10
    if (a === 169 && b === 254) { return false; }              // link-local
    if (a === 172 && b >= 16 && b <= 31) { return false; }     // private
    if (a === 192 && b === 168) { return false; }              // private
    if (a === 192 && b === 0 && (n[2] === 0 || n[2] === 2)) { return false; } // 192.0.0/24, TEST-NET-1
    if (a === 198 && (b === 18 || b === 19)) { return false; } // benchmarking
    if (a === 198 && b === 51 && n[2] === 100) { return false; } // TEST-NET-2
    if (a === 203 && b === 0 && n[2] === 113) { return false; }  // TEST-NET-3
    if (a === 192 && b === 88 && n[2] === 99) { return false; }  // 6to4 relay anycast
    return true;
  }

  function parseIPv6(ip) {
    if (ip.indexOf(".") !== -1) { return null; }
    if (!/^[0-9a-fA-F:]+$/.test(ip)) { return null; }
    var dbl = ip.indexOf("::");
    if (dbl !== -1 && ip.indexOf("::", dbl + 2) !== -1) { return null; }
    var parts;
    if (dbl !== -1) {
      var head = ip.slice(0, dbl);
      var tail = ip.slice(dbl + 2);
      var h = head ? head.split(":") : [];
      var t = tail ? tail.split(":") : [];
      if (h.length + t.length > 7) { return null; }
      var zeros = 8 - h.length - t.length;
      parts = h.slice();
      for (var z = 0; z < zeros; z++) { parts.push("0"); }
      parts = parts.concat(t);
    } else {
      parts = ip.split(":");
      if (parts.length !== 8) { return null; }
    }
    var groups = [];
    for (var i = 0; i < 8; i++) {
      var g = parts[i];
      if (!g || g.length > 4 || !/^[0-9a-fA-F]+$/.test(g)) { return null; }
      groups.push(parseInt(g, 16));
    }
    return groups;
  }

  function isPublicIPv6(ip) {
    var g = parseIPv6(ip);
    if (!g) { return false; }
    // ::  / ::1
    if ((g[0] | g[1] | g[2] | g[3] | g[4] | g[5] | g[6] | g[7]) === 0) { return false; }
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0 && g[7] === 1) { return false; }
    // IPv4-mapped ::ffff:0:0/96
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) { return false; }
    // NAT64 64:ff9b::/96
    if (g[0] === 0x0064 && g[1] === 0xff9b) { return false; }
    // link-local fe80::/10
    if ((g[0] & 0xffc0) === 0xfe80) { return false; }
    // site-local fec0::/10
    if ((g[0] & 0xffc0) === 0xfec0) { return false; }
    // ULA fc00::/7
    if ((g[0] & 0xfe00) === 0xfc00) { return false; }
    // multicast ff00::/8
    if ((g[0] & 0xff00) === 0xff00) { return false; }
    // 文档用途 2001:db8::/32
    if (g[0] === 0x2001 && g[1] === 0x0db8) { return false; }
    // 链路本地范围外，2001:0000::/32 (Teredo) 允许（可能为真实出口），放行
    return true;
  }

  function normalizeIp(ip) {
    if (ip === undefined || ip === null) { return ""; }
    var s = String(ip).trim();
    if (s === "") { return ""; }
    if (s.indexOf(":") !== -1) {
      var g = parseIPv6(s);
      if (!g) { return s.toLowerCase(); }
      // 压缩为 RFC5952 风格：最长的一段连续 0（>=2 组）用 :: 替代
      var bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
      for (var k = 0; k < 8; k++) {
        if (g[k] === 0) {
          if (curStart === -1) { curStart = k; curLen = 1; } else { curLen++; }
          if (curLen > bestLen) { bestStart = curStart; bestLen = curLen; }
        } else {
          curStart = -1; curLen = 0;
        }
      }
      if (bestLen < 2) { bestStart = -1; }
      var head = [], tail = [];
      if (bestStart === -1) {
        for (var a = 0; a < 8; a++) { head.push(g[a].toString(16)); }
        return head.join(":");
      }
      for (var b = 0; b < bestStart; b++) { head.push(g[b].toString(16)); }
      for (var c = bestStart + bestLen; c < 8; c++) { tail.push(g[c].toString(16)); }
      return head.join(":") + "::" + tail.join(":");
    }
    var p = s.split(".");
    if (p.length === 4) {
      var out = [];
      for (var j = 0; j < 4; j++) {
        if (!/^\d{1,3}$/.test(p[j])) { return s.toLowerCase(); }
        var v = parseInt(p[j], 10);
        if (v > 255) { return s.toLowerCase(); }
        out.push(String(v));
      }
      return out.join(".");
    }
    return s.toLowerCase();
  }

  function extractIp(body, family) {
    if (!body) { return null; }
    var text = String(body);
    if (family === "AAAA") {
      var m6 = text.match(/(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}/g) || [];
      for (var i = 0; i < m6.length; i++) {
        var cand = m6[i];
        if (cand.indexOf("::") === -1 && cand.split(":").length !== 8) { continue; }
        if (cand.charAt(0) === ":" && cand.charAt(1) !== ":") { continue; }
        if (cand.charAt(cand.length - 1) === ":" && cand.charAt(cand.length - 2) !== ":") { continue; }
        if (isPublicIPv6(cand)) { return normalizeIp(cand); }
      }
      return null;
    }
    var m4 = text.match(/(?:\d{1,3}\.){3}\d{1,3}/g) || [];
    for (var j = 0; j < m4.length; j++) {
      if (isPublicIPv4(m4[j])) { return normalizeIp(m4[j]); }
    }
    return null;
  }

  // =========================================================================
  // 4. HTTP 封装（$httpClient → Promise）
  // =========================================================================

  function httpRequest(method, url, opts) {
    opts = opts || {};
    return new Promise(function (resolve, reject) {
      if (typeof $httpClient === "undefined" || !$httpClient || typeof $httpClient[method] !== "function") {
        reject(makeErr("当前运行环境缺少 $httpClient." + method, "env"));
        return;
      }
      var options = {
        url: url,
        headers: opts.headers || {},
        timeout: opts.timeout || 12
      };
      if (opts.body !== undefined && opts.body !== null) { options.body = opts.body; }
      if (opts.policy) { options.policy = opts.policy; }
      var finished = false;
      var timer = setTimeout(function () {
        if (!finished) {
          finished = true;
          reject(makeErr("请求超时: " + hostOf(url), "network"));
        }
      }, (options.timeout + 4) * 1000);
      try {
        $httpClient[method](options, function (err, resp, data) {
          if (finished) { return; }
          finished = true;
          clearTimeout(timer);
          if (err) {
            reject(makeErr("网络错误: " + String((err && err.message) || err) + " (" + hostOf(url) + ")", "network"));
            return;
          }
          var status = resp ? (resp.status || resp.statusCode || 0) : 0;
          var body = data !== undefined && data !== null ? data : (resp && resp.body !== undefined ? resp.body : "");
          if (typeof body !== "string") {
            try { body = JSON.stringify(body); } catch (e2) { body = String(body); }
          }
          resolve({ status: status, headers: (resp && resp.headers) || {}, body: body });
        });
      } catch (e) {
        if (!finished) {
          finished = true;
          clearTimeout(timer);
          reject(makeErr("请求异常: " + String((e && e.message) || e), "network"));
        }
      }
    });
  }

  function isRetriable(err) {
    return !!err && (err.category === "network" || err.category === "rate_limit");
  }

  async function withRetry(fn, tries) {
    var attempts = tries || 2;
    var lastErr = null;
    for (var i = 0; i < attempts; i++) {
      try {
        return await fn(i);
      } catch (e) {
        lastErr = e;
        if (!isRetriable(e) || i === attempts - 1) { throw e; }
        log("第 " + (i + 1) + " 次请求失败，准备重试:", (e && e.message) || e);
        await sleep(800 * (i + 1));
      }
    }
    throw lastErr;
  }

  // =========================================================================
  // 5. 配置模型
  // =========================================================================

  function providerLabel(p) {
    if (p === "cloudflare") { return "Cloudflare"; }
    if (p === "aliyun") { return "阿里云"; }
    if (p === "tencent") { return "腾讯云"; }
    return String(p);
  }

  function normalizeProvider(p) {
    var s = String(p || "").toLowerCase().trim();
    if (s === "cf" || s === "cloudflare") { return "cloudflare"; }
    if (s === "ali" || s === "aliyun" || s === "alidns") { return "aliyun"; }
    if (s === "tencent" || s === "tencentcloud" || s === "dnspod" || s === "tx") { return "tencent"; }
    return "";
  }

  function subLabel(rec) {
    if (!rec.subdomain || rec.subdomain === "@") { return "@"; }
    return rec.subdomain;
  }

  function fqdn(rec) {
    var sub = subLabel(rec);
    return sub === "@" ? rec.domain : sub + "." + rec.domain;
  }

  function credsFingerprint(rec) {
    var c = rec.credentials || {};
    var keys = Object.keys(c).sort();
    var parts = [];
    for (var i = 0; i < keys.length; i++) { parts.push(keys[i] + "=" + String(c[keys[i]])); }
    return shortHash(parts.join("&"));
  }

  function recordCfgHash(rec) {
    var payload = [rec.provider, fqdn(rec), rec.type, rec.ttl === null || rec.ttl === undefined ? "" : rec.ttl,
      rec.proxied ? 1 : 0, rec.line || "", rec.zone_id || "", rec.create ? 1 : 0, credsFingerprint(rec)].join("|");
    return shortHash(payload);
  }

  function recordKey(rec) {
    return rec.provider + ":" + rec.domain + ":" + subLabel(rec) + ":" + rec.type;
  }

  var DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
  var SUB_RE = /^(\*|([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?))(\.([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?))*$/;

  function validateConfig(raw) {
    if (!raw || typeof raw !== "object" || Object.prototype.toString.call(raw) === "[object Array]") {
      throw makeErr("配置必须是 JSON 对象", "config");
    }
    if (!Object.prototype.hasOwnProperty.call(raw, "records") || Object.prototype.toString.call(raw.records) !== "[object Array]" || raw.records.length === 0) {
      throw makeErr("配置中 records 必须是非空数组", "config");
    }
    var out = { version: 1, records: [] };
    out.notify = (raw.notify === "always" || raw.notify === "error" || raw.notify === "none") ? raw.notify : "change";
    out.min_interval = Math.max(0, parseInt(raw.min_interval, 10) || 0);
    if (Object.prototype.toString.call(raw.ip_urls) === "[object Array]" && raw.ip_urls.length) {
      out.ip_urls = [];
      for (var u = 0; u < raw.ip_urls.length; u++) {
        if (typeof raw.ip_urls[u] === "string" && /^https?:\/\//i.test(raw.ip_urls[u])) { out.ip_urls.push(raw.ip_urls[u]); }
      }
      if (!out.ip_urls.length) { delete out.ip_urls; }
    }
    if (Object.prototype.toString.call(raw.ip_urls_v6) === "[object Array]" && raw.ip_urls_v6.length) {
      out.ip_urls_v6 = [];
      for (var v = 0; v < raw.ip_urls_v6.length; v++) {
        if (typeof raw.ip_urls_v6[v] === "string" && /^https?:\/\//i.test(raw.ip_urls_v6[v])) { out.ip_urls_v6.push(raw.ip_urls_v6[v]); }
      }
      if (!out.ip_urls_v6.length) { delete out.ip_urls_v6; }
    }
    if (typeof raw.ip_policy === "string" && raw.ip_policy.trim()) { out.ip_policy = raw.ip_policy.trim(); }
    if (raw.ip_consensus === true) { out.ip_consensus = true; }

    var seen = {};
    for (var i = 0; i < raw.records.length; i++) {
      var r = raw.records[i];
      if (!r || typeof r !== "object") { throw makeErr("records[" + i + "] 必须是对象", "config"); }
      var provider = normalizeProvider(r.provider);
      if (!provider) { throw makeErr("records[" + i + "].provider 不支持: " + r.provider + "（可选 cloudflare / aliyun / tencent）", "config"); }
      var domain = String(r.domain || "").trim().toLowerCase().replace(/\.$/, "");
      if (!DOMAIN_RE.test(domain)) { throw makeErr("records[" + i + "].domain 无效: " + r.domain, "config"); }
      var sub = (r.subdomain === undefined || r.subdomain === null || String(r.subdomain).trim() === "") ? "@" : String(r.subdomain).trim().toLowerCase();
      if (sub !== "@" && !SUB_RE.test(sub)) { throw makeErr("records[" + i + "].subdomain 无效: " + r.subdomain, "config"); }
      var type = String(r.type || "A").trim().toUpperCase();
      if (type !== "A" && type !== "AAAA") { throw makeErr("records[" + i + "].type 只支持 A 或 AAAA", "config"); }
      var ttl = null;
      if (r.ttl !== undefined && r.ttl !== null && r.ttl !== "") {
        ttl = Number(r.ttl);
        if (!isFinite(ttl) || Math.floor(ttl) !== ttl || ttl < 1 || ttl > 86400) {
          throw makeErr("records[" + i + "].ttl 必须是 1-86400 的整数", "config");
        }
      }
      var cred = r.credentials;
      if (!cred || typeof cred !== "object" || Object.prototype.toString.call(cred) === "[object Array]") {
        throw makeErr("records[" + i + "].credentials 必须是对象", "config");
      }
      if (provider === "cloudflare") {
        if (!cred.api_token && !(cred.email && cred.api_key)) {
          throw makeErr("records[" + i + "] Cloudflare 凭证缺失：需要 api_token，或 email + api_key", "config");
        }
      } else if (provider === "aliyun") {
        if (!cred.access_key_id || !cred.access_key_secret) {
          throw makeErr("records[" + i + "] 阿里云凭证缺失：需要 access_key_id 与 access_key_secret", "config");
        }
      } else if (provider === "tencent") {
        if (!cred.secret_id || !cred.secret_key) {
          throw makeErr("records[" + i + "] 腾讯云凭证缺失：需要 secret_id 与 secret_key", "config");
        }
      }

      var rec = {
        provider: provider,
        domain: domain,
        subdomain: sub,
        type: type,
        ttl: ttl,
        create: !!r.create,
        enabled: r.enabled !== false,
        credentials: cred
      };
      if (r.name) { rec.name = String(r.name); }
      if (provider === "cloudflare") {
        rec.proxied = !!r.proxied;
        if (rec.proxied) { rec.ttl = 1; }
        if (r.zone_id) { rec.zone_id = String(r.zone_id); }
      } else if (provider === "aliyun") {
        if (r.line) { rec.line = String(r.line); }
      } else if (provider === "tencent") {
        rec.line = r.line ? String(r.line) : "";
      }

      var key = recordKey(rec);
      if (seen[key]) { throw makeErr("配置中存在重复记录: " + fqdn(rec) + " (" + type + ")", "config"); }
      seen[key] = true;
      out.records.push(rec);
    }
    return out;
  }

  function loadConfig() {
    var raw = readStore(KEY_CONFIG);
    if (!raw) { return null; }
    try { return validateConfig(JSON.parse(raw)); } catch (e) { log("配置解析失败:", (e && e.message) || e); return null; }
  }

  function saveConfig(cfg) {
    return writeStore(KEY_CONFIG, JSON.stringify(cfg));
  }

  function maskSecret(s) {
    s = String(s || "");
    if (s.length <= 8) { return "****"; }
    return s.slice(0, 4) + "…" + s.slice(-4);
  }

  function formatConfig(cfg) {
    if (!cfg) { return "尚未配置。请先打开配置链接：http://shaddns.set/set?data=<base64url(JSON)>"; }
    var lines = ["ShadDNS 当前配置（敏感字段已脱敏）", "通知策略: " + cfg.notify + "   记录数: " + cfg.records.length];
    for (var i = 0; i < cfg.records.length; i++) {
      var r = cfg.records[i];
      var c = r.credentials || {};
      var credText = "";
      if (r.provider === "cloudflare") { credText = c.api_token ? ("token " + maskSecret(c.api_token)) : (c.email + " / " + maskSecret(c.api_key)); }
      else if (r.provider === "aliyun") { credText = c.access_key_id + " / " + maskSecret(c.access_key_secret); }
      else { credText = maskSecret(c.secret_id) + " / " + maskSecret(c.secret_key); }
      lines.push("- " + fqdn(r) + " [" + r.type + "] " + providerLabel(r.provider) +
        (r.enabled ? "" : "（已禁用）") + " TTL=" + (r.ttl === null ? "默认" : r.ttl) +
        (r.proxied ? " 代理=开" : "") + (r.create ? " 可自动创建" : "") + "  凭证: " + credText);
    }
    if (cfg.ip_urls && cfg.ip_urls.length) { lines.push("IPv4 检测源: " + cfg.ip_urls.join(" , ")); }
    return lines.join("\n");
  }

  // =========================================================================
  // 6. 状态
  // =========================================================================

  function loadState() {
    var raw = readStore(KEY_STATE);
    if (!raw) { return { version: 1, records: {} }; }
    try {
      var s = JSON.parse(raw);
      if (!s || typeof s !== "object") { return { version: 1, records: {} }; }
      if (!s.records || typeof s.records !== "object") { s.records = {}; }
      return s;
    } catch (e) {
      return { version: 1, records: {} };
    }
  }

  function saveState(state) {
    try {
      state.updated_at = nowSec();
      writeStore(KEY_STATE, JSON.stringify(state));
    } catch (e) { log("状态写入失败:", (e && e.message) || e); }
  }

  // =========================================================================
  // 7. 公网 IP 检测
  // =========================================================================

  async function detectPublicIp(type, cfg) {
    var urls;
    if (type === "AAAA") {
      urls = (cfg.ip_urls_v6 && cfg.ip_urls_v6.length) ? cfg.ip_urls_v6 : DEFAULT_IP_URLS_V6;
    } else {
      urls = (cfg.ip_urls && cfg.ip_urls.length) ? cfg.ip_urls : DEFAULT_IP_URLS_V4;
    }
    var errors = [];
    var found = []; // 共识模式收集全部结果；默认模式首个成功即返回
    for (var i = 0; i < urls.length; i++) {
      var u = urls[i];
      try {
        var headers = {};
        if (cfg.ip_policy) { headers["X-Surge-Proxy"] = cfg.ip_policy; }
        var resp = await httpRequest("get", u, { headers: headers, timeout: 8 });
        if (resp.status !== 200) { errors.push(hostOf(u) + " HTTP " + resp.status); continue; }
        var ip = extractIp(resp.body, type);
        if (!ip) { errors.push(hostOf(u) + " 无有效公网 IP"); continue; }
        if (!cfg.ip_consensus) { return { ip: ip, source: hostOf(u) }; }
        found.push({ ip: ip, source: hostOf(u) });
      } catch (e) {
        errors.push(hostOf(u) + " " + ((e && e.message) || e));
      }
    }
    if (cfg.ip_consensus && found.length) {
      // 多源共识（可选）：至少两个源一致才采信；只有一个源成功时采信该源；
      // 多个源互相矛盾则本轮放弃，避免把错误 IP 写进解析/白名单。
      // 注意蜂窝 CGNAT 地址池可能每次连接出口不同，此模式默认关闭。
      var count = {};
      found.forEach(function (f) { count[f.ip] = (count[f.ip] || 0) + 1; });
      var best = found[0];
      found.forEach(function (f) { if (count[f.ip] > count[best.ip]) { best = f; } });
      if (count[best.ip] >= 2 || found.length === 1) {
        return { ip: best.ip, source: best.source + "（共识 " + count[best.ip] + "/" + found.length + "）" };
      }
      throw makeErr("公网 IP 检测多源不一致：" + found.map(function (f) { return f.source + "=" + f.ip; }).join("，") + "，本轮放弃更新", "ip_detect");
    }
    throw makeErr("公网 IPv" + (type === "AAAA" ? "6" : "4") + " 检测失败：" + errors.join("；"), "ip_detect");
  }

  // =========================================================================
  // 8. Cloudflare
  // =========================================================================

  var CF_BASE = "https://api.cloudflare.com/client/v4";
  var cfZoneCache = {};

  async function cfRequest(method, path, headers, bodyObj) {
    var opts = { headers: headers, timeout: 15 };
    if (bodyObj !== undefined) { opts.body = JSON.stringify(bodyObj); }
    var resp = await httpRequest(method, CF_BASE + path, opts);
    var data = null;
    try { data = JSON.parse(resp.body); } catch (e) { data = null; }
    var status = resp.status;
    if (status >= 200 && status < 300 && data && data.success !== false) { return data; }
    var errs = (data && data.errors) || [];
    var code = errs.length ? Number(errs[0].code) : 0;
    var msg = errs.length ? String(errs[0].message) : ("HTTP " + status);
    var category = "invalid";
    if (status === 401 || code === 10000) { category = "auth"; }
    else if (status === 403 || code === 9109 || code === 9103 || code === 10001) { category = "permission"; }
    else if (status === 429 || code === 1015) { category = "rate_limit"; }
    else if (status === 404 || code === 81044 || code === 7003 || code === 7000) { category = "not_found"; }
    else if (code === 81057) { category = "conflict"; }
    else if (status >= 500) { category = "network"; }
    else if (status === 400) { category = "invalid"; }
    if (category === "auth") {
      throw makeErr("Cloudflare 凭证无效（" + code + " " + msg + "），请检查 API Token 是否正确", "auth");
    }
    if (category === "permission") {
      throw makeErr("Cloudflare 权限不足（" + code + " " + msg + "）：API Token 需要 Zone:Read + DNS:Edit 权限（" + hostOf(CF_BASE + path) + "）", "permission");
    }
    throw makeErr("Cloudflare 请求失败（HTTP " + status + " / " + code + " " + msg + "）", category);
  }

  function cfHeaders(cred) {
    var headers = { "Content-Type": "application/json" };
    if (cred.api_token) { headers["Authorization"] = "Bearer " + cred.api_token; }
    else if (cred.email && cred.api_key) { headers["X-Auth-Email"] = cred.email; headers["X-Auth-Key"] = cred.api_key; }
    else { throw makeErr("Cloudflare 凭证缺失：需要 api_token，或 email + api_key", "config"); }
    return headers;
  }

  async function cfZoneId(domain, headers) {
    var cacheKey = String(domain).toLowerCase() + "|" + shortHash(JSON.stringify(headers));
    if (cfZoneCache[cacheKey]) { return cfZoneCache[cacheKey]; }
    var data = await cfRequest("get", "/zones?name=" + encodeURIComponent(domain) + "&per_page=20", headers);
    var zones = data.result || [];
    for (var i = 0; i < zones.length; i++) {
      if (String(zones[i].name).toLowerCase() === String(domain).toLowerCase()) {
        cfZoneCache[cacheKey] = zones[i].id;
        return zones[i].id;
      }
    }
    throw makeErr("Cloudflare 中找不到域名 " + domain + " 对应的 Zone（请检查域名拼写，或 Token 需要 Zone:Read 权限）", "not_found");
  }

  function cfWantedTtl(rec, existing) {
    if (rec.proxied) { return 1; }
    if (rec.ttl) { return rec.ttl; }
    if (existing && existing.ttl) { return existing.ttl; }
    return 60; // 新建默认 60 而非自动(1)，让服务器白名单更快跟随
  }

  async function cfFind(zoneId, name, type, headers) {
    var data = await cfRequest("get", "/zones/" + encodeURIComponent(zoneId) + "/dns_records?type=" + encodeURIComponent(type) + "&name=" + encodeURIComponent(name) + "&per_page=100", headers);
    var items = data.result || [];
    var out = [];
    for (var i = 0; i < items.length; i++) {
      if (items[i] && String(items[i].type).toUpperCase() === type && String(items[i].name).toLowerCase() === name.toLowerCase()) { out.push(items[i]); }
    }
    return out;
  }

  async function syncCloudflare(rec, type, ip) {
    var headers = cfHeaders(rec.credentials || {});
    var name = fqdn(rec);
    var zoneId = rec.zone_id || await cfZoneId(rec.domain, headers);
    var items = await cfFind(zoneId, name, type, headers);
    if (items.length > 1) {
      throw makeErr("Cloudflare 中 " + name + " (" + type + ") 有 " + items.length + " 条记录，DDNS 无法判断更新哪条，请先在控制台清理到一条", "invalid");
    }
    if (items.length) {
      var existing = items[0];
      var wantTtl = cfWantedTtl(rec, existing);
      var sameValue = normalizeIp(existing.content) === normalizeIp(ip);
      var sameProxied = (existing.proxied ? true : false) === (rec.proxied ? true : false);
      var sameTtl = Number(existing.ttl) === Number(wantTtl);
      if (sameValue && sameProxied && sameTtl) {
        return { action: "unchanged", record_id: existing.id, old: existing.content };
      }
      var body = { type: type, name: name, content: ip, ttl: wantTtl, proxied: !!rec.proxied };
      await cfRequest("put", "/zones/" + encodeURIComponent(zoneId) + "/dns_records/" + encodeURIComponent(existing.id), headers, body);
      return { action: "updated", record_id: existing.id, old: existing.content };
    }
    if (!rec.create) {
      throw makeErr("Cloudflare 中不存在解析记录 " + name + " (" + type + ")，如需自动创建请把配置里的 \"create\" 设为 true", "not_found");
    }
    var createBody = { type: type, name: name, content: ip, ttl: cfWantedTtl(rec, null), proxied: !!rec.proxied };
    try {
      var created = await cfRequest("post", "/zones/" + encodeURIComponent(zoneId) + "/dns_records", headers, createBody);
      return { action: "created", record_id: (created.result && created.result.id) || "", old: null };
    } catch (e) {
      if (e.category === "conflict") {
        // 并发或上一次创建成功后状态未落盘：重新查询，按“存在则更新/未变”处理
        var again = await cfFind(zoneId, name, type, headers);
        if (again.length) {
          var cur = again[0];
          if (normalizeIp(cur.content) === normalizeIp(ip)) {
            return { action: "unchanged", record_id: cur.id, old: cur.content };
          }
          await cfRequest("put", "/zones/" + encodeURIComponent(zoneId) + "/dns_records/" + encodeURIComponent(cur.id), headers, createBody);
          return { action: "updated", record_id: cur.id, old: cur.content };
        }
      }
      throw e;
    }
  }

  // =========================================================================
  // 9. 阿里云 DNS（RPC 签名 HMAC-SHA1）
  // =========================================================================

  var ALI_ENDPOINT = "https://alidns.aliyuncs.com/";

  function aliPercentEncode(s) {
    return encodeURIComponent(String(s)).replace(/[!'()*]/g, function (c) {
      return "%" + c.charCodeAt(0).toString(16).toUpperCase();
    });
  }

  function aliErrorCategory(code, status) {
    if (status === 429 || /^Throttling/i.test(code)) { return "rate_limit"; }
    if (status === 401 || /^(InvalidAccessKeyId|SignatureDoesNotMatch|SignatureNonceUsed|InvalidTimeStamp|IncompleteSignature)/i.test(code)) { return "auth"; }
    if (status === 403 || /^Forbidden/i.test(code) || /^(UnauthorizedOperation|NoPermission)/i.test(code)) { return "permission"; }
    if (status === 404 || /NotExist|NotFound|NotBelongToUser|NoExist/i.test(code)) { return "not_found"; }
    if (status >= 500 || /^(InternalError|ServiceUnavailable)/i.test(code)) { return "network"; }
    return "invalid";
  }

  async function aliRequest(action, params, cred) {
    if (!cred.access_key_id || !cred.access_key_secret) {
      throw makeErr("阿里云凭证缺失：需要 access_key_id 与 access_key_secret", "config");
    }
    var now = new Date();
    var timestamp = now.toISOString().replace(/\.\d{3}Z$/, "Z");
    var nonce = "shaddns-" + now.getTime().toString(16) + "-" + Math.floor(Math.random() * 1e9).toString(16);
    var all = {
      Format: "JSON",
      Version: "2015-01-09",
      AccessKeyId: cred.access_key_id,
      SignatureMethod: "HMAC-SHA1",
      SignatureVersion: "1.0",
      SignatureNonce: nonce,
      Timestamp: timestamp,
      Action: action
    };
    for (var k in params) {
      if (Object.prototype.hasOwnProperty.call(params, k) && params[k] !== undefined && params[k] !== null && params[k] !== "") {
        all[k] = params[k];
      }
    }
    var keys = Object.keys(all).sort();
    var pairs = [];
    for (var i = 0; i < keys.length; i++) {
      pairs.push(aliPercentEncode(keys[i]) + "=" + aliPercentEncode(all[keys[i]]));
    }
    var canonical = pairs.join("&");
    var stringToSign = "POST&" + aliPercentEncode("/") + "&" + aliPercentEncode(canonical);
    var sig = base64Encode(hmacSha1Bytes(utf8Bytes(cred.access_key_secret + "&"), utf8Bytes(stringToSign)));
    var body = canonical + "&Signature=" + aliPercentEncode(sig);
    var resp = await httpRequest("post", ALI_ENDPOINT, {
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: body,
      timeout: 15
    });
    var data = null;
    try { data = JSON.parse(resp.body); } catch (e) { data = null; }
    if (resp.status >= 200 && resp.status < 300 && data && !data.Code) { return data; }
    var code = (data && data.Code) || "";
    var msg = (data && data.Message) || ("HTTP " + resp.status);
    var category = aliErrorCategory(code, resp.status);
    if (category === "auth") {
      throw makeErr("阿里云凭证无效（" + code + " " + msg + "），请检查 AccessKey ID/Secret", "auth");
    }
    if (category === "permission") {
      throw makeErr("阿里云权限不足（" + code + " " + msg + "）：RAM 用户需要 AliyunDNSFullAccess 或 DNS 解析读写权限", "permission");
    }
    throw makeErr("阿里云 " + action + " 失败（" + (code || ("HTTP " + resp.status)) + " " + msg + "）", category);
  }

  function aliTtlWanted(rec, existing) {
    if (rec.ttl) { return rec.ttl; }
    if (existing && existing.TTL) { return Number(existing.TTL); }
    return 600;
  }

  async function aliFind(rec, type, cred) {
    var label = subLabel(rec);
    var matches = [];
    for (var page = 1; page <= 5; page++) {
      var data = await aliRequest("DescribeDomainRecords", { DomainName: rec.domain, PageNumber: page, PageSize: 100 }, cred);
      var list = (data.DomainRecords && data.DomainRecords.Record) || [];
      if (!list.length) { break; }
      for (var i = 0; i < list.length; i++) {
        var r = list[i];
        var wantLine = rec.line || "default";
        if (String(r.RR).toLowerCase() === label.toLowerCase() && String(r.Type).toUpperCase() === type &&
            String(r.Line || "default") === wantLine) { matches.push(r); }
      }
      var total = parseInt(data.TotalCount, 10) || 0;
      if (page * 100 >= total) { break; }
    }
    return matches;
  }

  async function syncAliyun(rec, type, ip) {
    var cred = rec.credentials || {};
    var label = subLabel(rec);
    var matches = await aliFind(rec, type, cred);
    if (matches.length > 1) {
      throw makeErr("阿里云 DNS 中 " + fqdn(rec) + " (" + type + ") 同线路有 " + matches.length + " 条记录，DDNS 无法判断更新哪条，请先清理到一条", "invalid");
    }
    if (matches.length) {
      var ex = matches[0];
      var sameValue = normalizeIp(ex.Value) === normalizeIp(ip);
      var sameTtl = !rec.ttl || Number(ex.TTL) === Number(rec.ttl);
      if (sameValue && sameTtl) {
        return { action: "unchanged", record_id: ex.RecordId, old: ex.Value };
      }
      var params = { RecordId: ex.RecordId, RR: label, Type: type, Value: ip, TTL: aliTtlWanted(rec, ex) };
      if (rec.line) { params.Line = rec.line; }
      await aliRequest("UpdateDomainRecord", params, cred);
      return { action: "updated", record_id: ex.RecordId, old: ex.Value };
    }
    if (!rec.create) {
      throw makeErr("阿里云 DNS 中不存在解析记录 " + fqdn(rec) + " (" + type + ")，如需自动创建请把配置里的 \"create\" 设为 true", "not_found");
    }
    var addParams = { DomainName: rec.domain, RR: label, Type: type, Value: ip, TTL: aliTtlWanted(rec, null) };
    if (rec.line) { addParams.Line = rec.line; }
    try {
      var created = await aliRequest("AddDomainRecord", addParams, cred);
      return { action: "created", record_id: created.RecordId, old: null };
    } catch (e) {
      if (e.category === "invalid" && /DomainRecordDuplicate|RecordAlreadyExist|The DNS record already exists/i.test(String(e.message))) {
        var again = await aliFind(rec, type, cred);
        if (again.length) {
          var cur = again[0];
          if (normalizeIp(cur.Value) === normalizeIp(ip)) {
            return { action: "unchanged", record_id: cur.RecordId, old: cur.Value };
          }
          var upd = { RecordId: cur.RecordId, RR: label, Type: type, Value: ip, TTL: aliTtlWanted(rec, cur) };
          if (rec.line) { upd.Line = rec.line; }
          await aliRequest("UpdateDomainRecord", upd, cred);
          return { action: "updated", record_id: cur.RecordId, old: cur.Value };
        }
      }
      throw e;
    }
  }

  // =========================================================================
  // 10. 腾讯云 DNSPod（TC3-HMAC-SHA256）
  // =========================================================================

  var TC_HOST = "dnspod.tencentcloudapi.com";
  var TC_SERVICE = "dnspod";
  var TC_VERSION = "2021-03-23";

  function tcErrorCategory(code, status) {
    if (status === 429 || /^(RequestLimitExceeded|LimitExceeded)/i.test(code)) { return "rate_limit"; }
    if (status === 401 || /^AuthFailure/i.test(code)) { return "auth"; }
    if (status === 403 || /^UnauthorizedOperation/i.test(code)) { return "permission"; }
    if (/^ResourceNotFound/i.test(code) || /NotExist|NotFound/i.test(code)) { return "not_found"; }
    if (status >= 500 || /^InternalError/i.test(code)) { return "network"; }
    return "invalid";
  }

  async function tcRequest(action, payload, cred) {
    if (!cred.secret_id || !cred.secret_key) {
      throw makeErr("腾讯云凭证缺失：需要 secret_id 与 secret_key", "config");
    }
    var ts = nowSec();
    var date = new Date(ts * 1000).toISOString().slice(0, 10);
    var payloadStr = JSON.stringify(payload || {});
    var contentType = "application/json; charset=utf-8";
    var canonicalHeaders = "content-type:" + contentType + "\nhost:" + TC_HOST + "\nx-tc-action:" + action.toLowerCase() + "\n";
    var signedHeaders = "content-type;host;x-tc-action";
    var hashedPayload = sha256Hex(payloadStr);
    var canonicalRequest = "POST\n/\n\n" + canonicalHeaders + "\n" + signedHeaders + "\n" + hashedPayload;
    var scope = date + "/" + TC_SERVICE + "/tc3_request";
    var stringToSign = "TC3-HMAC-SHA256\n" + ts + "\n" + scope + "\n" + sha256Hex(canonicalRequest);
    var secretDate = hmacSha256Bytes(utf8Bytes("TC3" + cred.secret_key), utf8Bytes(date));
    var secretService = hmacSha256Bytes(secretDate, utf8Bytes(TC_SERVICE));
    var secretSigning = hmacSha256Bytes(secretService, utf8Bytes("tc3_request"));
    var signature = bytesToHex(hmacSha256Bytes(secretSigning, utf8Bytes(stringToSign)));
    var authorization = "TC3-HMAC-SHA256 Credential=" + cred.secret_id + "/" + scope + ", SignedHeaders=" + signedHeaders + ", Signature=" + signature;
    var resp = await httpRequest("post", "https://" + TC_HOST, {
      headers: {
        "Authorization": authorization,
        "Content-Type": contentType,
        "Host": TC_HOST,
        "X-TC-Action": action,
        "X-TC-Timestamp": String(ts),
        "X-TC-Version": TC_VERSION
      },
      body: payloadStr,
      timeout: 15
    });
    var data = null;
    try { data = JSON.parse(resp.body); } catch (e) { data = null; }
    var r = data && data.Response;
    if (resp.status >= 200 && resp.status < 300 && r && !r.Error) { return r; }
    var code = (r && r.Error && r.Error.Code) || "";
    var msg = (r && r.Error && r.Error.Message) || ("HTTP " + resp.status);
    var category = tcErrorCategory(code, resp.status);
    if (category === "auth") {
      throw makeErr("腾讯云凭证无效（" + code + " " + msg + "），请检查 SecretId / SecretKey", "auth");
    }
    if (category === "permission") {
      throw makeErr("腾讯云权限不足（" + code + " " + msg + "）：CAM 需要 DNSPod 完整读写权限（QcloudDNSPodFullAccess）", "permission");
    }
    throw makeErr("腾讯云 " + action + " 失败（" + (code || ("HTTP " + resp.status)) + " " + msg + "）", category);
  }

  async function tcFind(rec, type, cred) {
    var label = subLabel(rec);
    var payload = { Domain: rec.domain, RecordType: type, Offset: 0, Limit: 100 };
    if (label !== "@") { payload.Subdomain = label; }
    var r = await tcRequest("DescribeRecordList", payload, cred);
    var list = r.RecordList || [];
    var matches = [];
    for (var i = 0; i < list.length; i++) {
      var item = list[i];
      var name = String(item.Name === undefined ? item.SubDomain : item.Name).toLowerCase();
      if (name === label.toLowerCase() && String(item.Type).toUpperCase() === type &&
          (!rec.line || String(item.Line || "默认") === rec.line)) { matches.push(item); }
    }
    return matches;
  }

  function tcLine(rec, existing) {
    if (rec.line) { return rec.line; }
    if (existing && existing.Line) { return existing.Line; }
    return "默认";
  }

  function tcTtlWanted(rec, existing) {
    if (rec.ttl) { return rec.ttl; }
    if (existing && existing.TTL) { return Number(existing.TTL); }
    return 600;
  }

  async function syncTencent(rec, type, ip) {
    var cred = rec.credentials || {};
    var label = subLabel(rec);
    var matches = await tcFind(rec, type, cred);
    if (matches.length > 1) {
      throw makeErr("腾讯云 DNSPod 中 " + fqdn(rec) + " (" + type + ") 有 " + matches.length + " 条记录（多线路时请在配置里指定 line），DDNS 无法判断更新哪条", "invalid");
    }
    if (matches.length) {
      var ex = matches[0];
      var sameValue = normalizeIp(ex.Value) === normalizeIp(ip);
      var sameTtl = !rec.ttl || Number(ex.TTL) === Number(rec.ttl);
      if (sameValue && sameTtl) {
        return { action: "unchanged", record_id: ex.RecordId, old: ex.Value };
      }
      await tcRequest("ModifyRecord", {
        Domain: rec.domain,
        RecordId: Number(ex.RecordId),
        SubDomain: label,
        RecordType: type,
        RecordLine: tcLine(rec, ex),
        Value: ip,
        TTL: tcTtlWanted(rec, ex)
      }, cred);
      return { action: "updated", record_id: ex.RecordId, old: ex.Value };
    }
    if (!rec.create) {
      throw makeErr("腾讯云 DNSPod 中不存在解析记录 " + fqdn(rec) + " (" + type + ")，如需自动创建请把配置里的 \"create\" 设为 true", "not_found");
    }
    try {
      var created = await tcRequest("CreateRecord", {
        Domain: rec.domain,
        SubDomain: label,
        RecordType: type,
        RecordLine: tcLine(rec, null),
        Value: ip,
        TTL: tcTtlWanted(rec, null)
      }, cred);
      return { action: "created", record_id: created.RecordId, old: null };
    } catch (e) {
      if (e.category === "invalid" && /RecordExist|already exists|记录已存在/i.test(String(e.message))) {
        var again = await tcFind(rec, type, cred);
        if (again.length) {
          var cur = again[0];
          if (normalizeIp(cur.Value) === normalizeIp(ip)) {
            return { action: "unchanged", record_id: cur.RecordId, old: cur.Value };
          }
          await tcRequest("ModifyRecord", {
            Domain: rec.domain, RecordId: Number(cur.RecordId), SubDomain: label, RecordType: type,
            RecordLine: tcLine(rec, cur), Value: ip, TTL: tcTtlWanted(rec, cur)
          }, cred);
          return { action: "updated", record_id: cur.RecordId, old: cur.Value };
        }
      }
      throw e;
    }
  }

  // =========================================================================
  // 11. 同步单条记录（list → 相同则跳过 / 不同则更新 / 不存在则按需创建）
  // =========================================================================

  async function syncRecord(rec, type, ip) {
    var provider = rec.provider;
    if (provider === "cloudflare") { return withRetry(function () { return syncCloudflare(rec, type, ip); }, 2); }
    if (provider === "aliyun") { return withRetry(function () { return syncAliyun(rec, type, ip); }, 2); }
    if (provider === "tencent") { return withRetry(function () { return syncTencent(rec, type, ip); }, 2); }
    throw makeErr("不支持的 provider: " + provider, "config");
  }

  // =========================================================================
  // 12. 刷新主流程
  // =========================================================================

  async function runRefresh(trigger) {
    var cfg = loadConfig();
    if (!cfg) {
      if (trigger === "manual") { return { ok: false, error: "not_configured", text: "尚未配置。请先打开配置链接：http://shaddns.set/set?data=<base64url(JSON)>" }; }
      log("尚未配置，跳过本次定时刷新");
      return { ok: false, error: "not_configured" };
    }
    var state = loadState();
    var now = nowSec();
    var minInterval = cfg.min_interval || 0;

    // 并发锁：两次触发间隔太近（脚本单次最长约 50s）时，后者直接跳过，避免重复更新
    if (state.running_since && (now - state.running_since) < 50 && (now - state.running_since) >= 0) {
      log("上一次刷新尚未结束，跳过本次触发");
      if (trigger === "manual") { return { ok: true, skipped: "busy", text: "上一次刷新仍在进行中，请稍后再试" }; }
      return { ok: true, skipped: "busy" };
    }
    // 手动刷新去抖：min_interval > 0 时，距上次刷新不足该秒数的重复点击直接跳过
    if (trigger === "manual" && minInterval > 0 && state.last_check_at && (now - state.last_check_at) < minInterval) {
      return { ok: true, skipped: "debounce", text: "距上次刷新不足 " + minInterval + " 秒，已跳过（可稍后再试）" };
    }
    state.running_since = now;
    saveState(state);

    var report = { ok: true, trigger: trigger, at: now, ipv4: null, ipv6: null, source_v4: "", source_v6: "", results: [] };
    var detected = {};

    try {
      var records = cfg.records;
      for (var i = 0; i < records.length; i++) {
        var rec = records[i];
        if (rec.enabled === false) { continue; }
        var type = rec.type;
        var key = recordKey(rec);
        var name = fqdn(rec);
        var prev = state.records[key];

        if (!detected[type]) {
          try {
            var info = await detectPublicIp(type, cfg);
            detected[type] = { ip: info.ip, source: info.source };
          } catch (de) {
            detected[type] = { error: (de && de.message) || String(de) };
          }
        }
        var det = detected[type];
        if (det.error) {
          report.ok = false;
          report.results.push({ key: key, fqdn: name, type: type, provider: rec.provider, action: "error", category: "ip_detect", error: det.error });
          continue;
        }
        var ip = det.ip;
        if (type === "AAAA") { report.ipv6 = ip; report.source_v6 = det.source; }
        else { report.ipv4 = ip; report.source_v4 = det.source; }

        var hash = recordCfgHash(rec);

        // 快速路径：定时触发 + 本地状态显示“上次成功 + IP 未变 + 配置未变” → 不发任何 API 请求
        if (trigger !== "manual" && prev && prev.status === "ok" && prev.ip === ip && prev.cfg_hash === hash) {
          report.results.push({ key: key, fqdn: name, type: type, provider: rec.provider, action: "unchanged", ip: ip, old: ip, fast: true });
          continue;
        }

        // 凭证/权限类永久错误退避：cron 跳过未到重试时间的记录，避免每轮刷厂商 API
        // 触发风控；手动刷新与配置变更（cfg_hash 不同）不受退避限制
        if (trigger !== "manual" && prev && prev.retry_after && prev.retry_after > now && prev.cfg_hash === hash) {
          report.results.push({
            key: key, fqdn: name, type: type, provider: rec.provider, action: "skipped",
            ip: ip, error: prev.error, category: prev.category, retry_after: prev.retry_after
          });
          continue;
        }

        try {
          var r = await syncRecord(rec, type, ip);
          state.records[key] = {
            ip: ip, record_id: r.record_id || "", status: "ok", synced_at: now,
            cfg_hash: hash, error: null, category: null, fails: 0, retry_after: 0
          };
          report.results.push({
            key: key, fqdn: name, type: type, provider: rec.provider,
            action: r.action, ip: ip, old: r.old === null || r.old === undefined ? null : r.old, record_id: r.record_id || ""
          });
        } catch (e) {
          report.ok = false;
          var emsg = (e && e.message) || String(e);
          var ecat = (e && e.category) || "error";
          var fails = ((prev && prev.fails) || 0) + 1;
          var retryAfter = 0;
          if (ecat === "auth" || ecat === "permission") {
            var delays = [1800, 3600, 10800, 21600]; // 30m / 1h / 3h / 6h
            retryAfter = now + delays[Math.min(fails - 1, delays.length - 1)];
          } else if (ecat === "rate_limit") {
            retryAfter = now + 900;
          }
          state.records[key] = {
            ip: prev && prev.ip ? prev.ip : null,
            record_id: prev && prev.record_id ? prev.record_id : "",
            status: "error", synced_at: prev && prev.synced_at ? prev.synced_at : 0,
            cfg_hash: hash, error: emsg, category: ecat, fails: fails,
            checked_at: now, retry_after: retryAfter
          };
          report.results.push({ key: key, fqdn: name, type: type, provider: rec.provider, action: "error", category: ecat, error: emsg, ip: ip });
        }
      }
    } finally {
      state.running_since = 0;
      state.last_check_at = report.at;
      state.last_trigger = trigger;
      state.last_ipv4 = report.ipv4;
      state.last_ipv6 = report.ipv6;
      state.last_ok = report.ok;
      state.last_summary = buildSummary(report);
      saveState(state);
    }

    report.text = formatReport(report);
    sendNotifications(cfg, report, state);
    return report;
  }

  function buildSummary(report) {
    var changed = 0, failed = 0;
    for (var i = 0; i < report.results.length; i++) {
      var a = report.results[i].action;
      if (a === "updated" || a === "created") { changed++; }
      if (a === "error") { failed++; }
    }
    return (report.ok ? "ok" : "error") + " changed=" + changed + " failed=" + failed + " ip=" + (report.ipv4 || report.ipv6 || "-");
  }

  function formatReport(report) {
    var lines = [];
    lines.push("ShadDNS 刷新（" + (report.trigger === "manual" ? "手动" : "定时") + "） " + formatTime(report.at) + " v" + VERSION);
    if (report.ipv4) { lines.push("公网 IPv4: " + report.ipv4 + "（来源 " + report.source_v4 + "）"); }
    if (report.ipv6) { lines.push("公网 IPv6: " + report.ipv6 + "（来源 " + report.source_v6 + "）"); }
    if (!report.results.length) { lines.push("（没有启用的解析记录）"); }
    for (var i = 0; i < report.results.length; i++) {
      var r = report.results[i];
      var label = r.fqdn + " [" + r.type + "] " + providerLabel(r.provider);
      if (r.action === "updated") {
        lines.push("✅ 已更新 " + label + "：" + (r.old || "?") + " → " + r.ip);
      } else if (r.action === "created") {
        lines.push("✅ 已创建 " + label + " → " + r.ip);
      } else if (r.action === "skipped") {
        lines.push("⏳ 退避中 " + label + "：" + (r.error || "") + "（" + formatTime(r.retry_after || 0) + " 后重试，手动刷新可立即重试）");
      } else if (r.action === "unchanged") {
        lines.push("• 未变化 " + label + " = " + r.ip + (r.fast ? "（本地状态命中，未调用 API）" : ""));
      } else {
        lines.push("❌ 失败 " + label + "：" + (r.error || "未知错误"));
      }
    }
    return lines.join("\n");
  }

  function formatStatus(cfg, state) {
    var lines = ["ShadDNS 状态 v" + VERSION];
    if (!cfg) {
      lines.push("尚未配置。请打开配置链接：http://shaddns.set/set?data=<base64url(JSON)>");
      return lines.join("\n");
    }
    lines.push("配置: " + cfg.records.length + " 条记录（启用 " + cfg.records.filter(function (r) { return r.enabled !== false; }).length + " 条），通知策略 " + cfg.notify);
    if (state.last_check_at) {
      lines.push("最近刷新: " + formatTime(state.last_check_at) + "（" + (state.last_trigger === "manual" ? "手动" : "定时") + "，结果 " + (state.last_ok ? "成功" : "有失败") + "）");
    } else {
      lines.push("最近刷新: 尚未执行");
    }
    if (state.last_ipv4) { lines.push("最近公网 IPv4: " + state.last_ipv4); }
    if (state.last_ipv6) { lines.push("最近公网 IPv6: " + state.last_ipv6); }
    lines.push("记录状态:");
    for (var i = 0; i < cfg.records.length; i++) {
      var rec = cfg.records[i];
      var st = state.records[recordKey(rec)];
      var name = fqdn(rec) + " [" + rec.type + "] " + providerLabel(rec.provider);
      if (!st) { lines.push(" - " + name + "：尚未同步"); continue; }
      if (st.status === "ok") {
        lines.push(" - " + name + "：✅ " + st.ip + " @ " + formatTime(st.synced_at || 0));
      } else {
        lines.push(" - " + name + "：❌ " + (st.error || "失败") + "（连续失败 " + (st.fails || 1) + " 次" + (st.ip ? "，上次成功 IP " + st.ip : "") +
          (st.retry_after && st.retry_after > nowSec() ? "，退避至 " + formatTime(st.retry_after) : "") + "）");
      }
    }
    if (state.last_summary) { lines.push("最近摘要: " + state.last_summary); }
    return lines.join("\n");
  }

  function sendNotifications(cfg, report, state) {
    var errors = [];
    var changed = [];
    for (var i = 0; i < report.results.length; i++) {
      var r = report.results[i];
      if (r.action === "error") { errors.push(r); }
      if (r.action === "updated" || r.action === "created") { changed.push(r); }
    }
    if (cfg.notify === "none") { return; }
    if (errors.length) {
      var sig = errors.map(function (x) { return x.key + "|" + (x.error || ""); }).join("||");
      var now = report.at;
      // 同样的错误 30 分钟内不重复通知，避免 cron 每 10 分钟刷屏
      if (state.last_error_sig === sig && state.last_error_notified_at && (now - state.last_error_notified_at) < 1800) {
        return;
      }
      state.last_error_sig = sig;
      state.last_error_notified_at = now;
      saveState(state);
      var first = errors[0];
      var body = first.fqdn + " (" + first.type + "): " + (first.error || "");
      if (errors.length > 1) { body += "；另有 " + (errors.length - 1) + " 条记录失败"; }
      notify("ShadDNS 更新失败", first.fqdn + " [" + first.type + "]", body);
      return;
    }
    if (changed.length) {
      var c = changed[0];
      var extra = changed.length > 1 ? "；共 " + changed.length + " 条记录已同步" : "";
      var desc = c.action === "created" ? ("已创建解析记录 → " + c.ip) : ("原 " + (c.old || "?") + " → " + c.ip + "，已更新");
      notify("ShadDNS 已同步", c.fqdn + " [" + c.type + "] " + providerLabel(c.provider), desc + extra);
      return;
    }
    if (cfg.notify === "always") {
      notify("ShadDNS", "IP 未变化", (report.ipv4 || report.ipv6 || "-") + "，所有记录已是最新");
    }
  }

  // =========================================================================
  // 13. http://shaddns.set/* 手动入口
  // =========================================================================

  function textResp(status, text) {
    // 用 text/html + <pre> 包一层，避免 Chrome 把 text/plain 当下载文件
    var esc = String(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    var html = "<!doctype html><html><head><meta charset=\"utf-8\">" +
      "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">" +
      "<title>ShadDNS</title></head><body>" +
      "<pre style=\"font:14px/1.6 -apple-system,monospace;white-space:pre-wrap;word-break:break-all\">" +
      esc + "</pre></body></html>";
    return {
      status: status,
      headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
      body: html
    };
  }

  function parseQuery(qs) {
    var out = {};
    if (!qs) { return out; }
    var parts = String(qs).split("&");
    for (var i = 0; i < parts.length; i++) {
      if (!parts[i]) { continue; }
      var idx = parts[i].indexOf("=");
      var k = idx === -1 ? parts[i] : parts[i].slice(0, idx);
      var v = idx === -1 ? "" : parts[i].slice(idx + 1);
      try { out[decodeURIComponent(k.replace(/\+/g, " "))] = decodeURIComponent(v.replace(/\+/g, " ")); } catch (e) { /* ignore */ }
    }
    return out;
  }

  var HELP_TEXT = [
    "ShadDNS v" + VERSION + " — Shadowrocket DDNS 模块",
    "",
    "可用入口（在 Safari 打开，需保持 Shadowrocket 已连接）：",
    "  http://shaddns.set/set?data=<base64url(JSON)>   保存配置（配置可用仓库里的 config-helper.html 生成）",
    "  http://shaddns.set/refresh                       立即手动刷新一次",
    "  http://shaddns.set/status                        查看最近状态与各记录结果",
    "  http://shaddns.set/config                        查看当前配置（凭证脱敏）",
    "  http://shaddns.set/clear                         清除配置与本地状态",
    "",
    "定时刷新由模块内的 cron 脚本完成（默认每 5 分钟，IP 未变化时不调用厂商 API）。"
  ].join("\n");

  async function handleRequest(req) {
    var url = String((req && req.url) || "");
    var m = url.match(/^http:\/\/shaddns\.set(\/[^?#]*)?(?:\?([^#]*))?/i);
    var path = ((m && m[1]) || "/").toLowerCase();
    var params = parseQuery((m && m[2]) || "");

    if (path === "/set" || path === "/config/set") {
      if (!params.data) {
        return textResp(400, "缺少 data 参数。\n用法：http://shaddns.set/set?data=<base64url(JSON)>\n请用 config-helper.html 生成完整链接。");
      }
      try {
        var jsonStr = utf8Decode(base64Decode(params.data));
        var parsed = JSON.parse(jsonStr);
        var cfg = validateConfig(parsed);
        if (!saveConfig(cfg)) { throw makeErr("写入本地存储失败", "env"); }
        var lines = ["ShadDNS 配置已保存 ✅", "共 " + cfg.records.length + " 条解析记录："];
        for (var i = 0; i < cfg.records.length; i++) {
          var r = cfg.records[i];
          lines.push("  - " + fqdn(r) + " [" + r.type + "] " + providerLabel(r.provider) +
            (r.create ? "（可自动创建）" : "") + (r.enabled === false ? "（已禁用）" : ""));
        }
        lines.push("");
        lines.push("手动刷新：http://shaddns.set/refresh");
        lines.push("查看状态：http://shaddns.set/status");
        notify("ShadDNS 配置已保存", "共 " + cfg.records.length + " 条解析记录", cfg.records.map(function (x) { return fqdn(x) + " [" + x.type + "]"; }).join("、"));
        return textResp(200, lines.join("\n"));
      } catch (e) {
        return textResp(400, "配置保存失败：" + ((e && e.message) || e));
      }
    }

    if (path === "/refresh") {
      var rep = await runRefresh("manual");
      var text = rep.text || formatReport(rep);
      return textResp(rep.ok ? 200 : 500, text);
    }

    if (path === "/status") {
      return textResp(200, formatStatus(loadConfig(), loadState()));
    }

    if (path === "/config") {
      return textResp(200, formatConfig(loadConfig()));
    }

    if (path === "/clear") {
      writeStore(KEY_CONFIG, "");
      writeStore(KEY_STATE, "");
      return textResp(200, "已清除 ShadDNS 配置与本地状态。");
    }

    return textResp(200, HELP_TEXT);
  }

  // =========================================================================
  // 14. 入口调度
  // =========================================================================

  var isHttpTrigger = (typeof $request !== "undefined" && $request && $request.url);

  function finish(payload) {
    try {
      if (isHttpTrigger) {
        // http-request 脚本返回本地响应必须包一层 response，
        // 否则 status/headers/body 会被当成“修改请求”放行到不存在的域名
        $done({ response: payload || { status: 200, headers: {}, body: "" } });
      } else { $done(); }
    } catch (e) { /* ignore */ }
  }

  async function entry() {
    if (isHttpTrigger) {
      var resp = await handleRequest($request);
      return resp;
    }
    await runRefresh("cron");
    return {};
  }

  entry().then(function (payload) {
    finish(payload);
  }).catch(function (e) {
    log("运行异常:", (e && e.stack) || e);
    var msg = (e && e.message) || String(e);
    try { notify("ShadDNS 运行异常", isHttpTrigger ? "手动入口" : "定时刷新", msg); } catch (e2) { /* ignore */ }
    if (isHttpTrigger) {
      finish(textResp(500, "ShadDNS 运行异常：" + msg));
    } else {
      finish({});
    }
  });

})();
