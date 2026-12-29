/*
 * ShadDNS 本地测试（Node.js，无第三方依赖）
 * 用法：node tests/run-tests.js
 *
 * 通过在 vm 中提供 $persistentStore / $httpClient / $notification / $done 等
 * Shadowrocket 脚本运行环境的模拟对象来执行 shaddns.js，覆盖：
 *   - 三家厂商的请求签名（用 Node crypto 独立重算比对）
 *   - IP 检测回退、非法 IP 过滤
 *   - 幂等（远端已是最新 → 不写）、重复更新防护、漂移纠正
 *   - 凭证/权限/限流/记录不存在等异常
 *   - 配置校验、http 手动入口、通知节流
 */
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");
const crypto = require("crypto");

const SCRIPT_SRC = fs.readFileSync(path.join(__dirname, "..", "shaddns.js"), "utf8");

// ---------------------------------------------------------------------------
// 测试框架
// ---------------------------------------------------------------------------
let passed = 0;
const failures = [];

async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log("  ok  " + name);
  } catch (e) {
    failures.push(name);
    console.error("FAIL  " + name + "\n      " + ((e && e.stack) || e));
  }
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg || "assertion failed");
}
function assertEq(actual, expected, msg) {
  if (actual !== expected) {
    throw new Error((msg || "assertEq") + ": expected " + JSON.stringify(expected) + ", got " + JSON.stringify(actual));
  }
}
function assertContains(haystack, needle, msg) {
  if (String(haystack).indexOf(needle) === -1) {
    throw new Error((msg || "assertContains") + ": " + JSON.stringify(String(haystack).slice(0, 400)) + " does not contain " + JSON.stringify(needle));
  }
}

// ---------------------------------------------------------------------------
// Shadowrocket 运行环境模拟
// ---------------------------------------------------------------------------
class MockEnv {
  constructor(options) {
    options = options || {};
    this.store = {};
    this.routes = [];
    this.calls = [];
    this.notifications = [];
    this.logs = [];
    this.fastTimers = options.fastTimers !== false;
  }

  route(method, matcher, handler) {
    this.routes.push({ method, match: matcher, handler });
    return this;
  }

  // 以 handler 返回对象 {status, body, headers} 或字符串 "ERROR"（网络错误）
  findRoute(method, url) {
    for (const r of this.routes) {
      if (r.method !== method) continue;
      if (typeof r.match === "string" ? url.indexOf(r.match) !== -1 : r.match.test(url)) return r;
    }
    return null;
  }

  sandbox(request) {
    const env = this;
    const sb = {
      console: { log: function () { env.logs.push(Array.prototype.slice.call(arguments).join(" ")); } },
      setTimeout: function (fn, ms) {
        let t = ms;
        if (env.fastTimers && ms < 2000) t = Math.max(1, Math.round(ms / 100));
        return setTimeout(fn, t);
      },
      clearTimeout: clearTimeout,
      $persistentStore: {
        read: function (k) { return Object.prototype.hasOwnProperty.call(env.store, k) ? env.store[k] : ""; },
        write: function (v, k) { env.store[k] = String(v); return true; }
      },
      $notification: { post: function (t, s, b) { env.notifications.push({ title: t, subtitle: s, body: b }); } },
      $notify: function (t, s, b) { env.notifications.push({ title: t, subtitle: s, body: b }); },
      $httpClient: {}
    };
    for (const method of ["get", "post", "put", "delete", "patch"]) {
      sb.$httpClient[method] = function (options, cb) {
        const call = { method, url: options.url, headers: options.headers || {}, body: options.body, timeout: options.timeout };
        env.calls.push(call);
        const route = env.findRoute(method, options.url);
        setImmediate(function () {
          if (!route) { cb("mock: no route for " + method + " " + options.url); return; }
          let out;
          try {
            out = typeof route.handler === "function" ? route.handler(call, env.calls) : route.handler;
          } catch (e) { cb("mock handler error: " + (e && e.message)); return; }
          if (out === "ERROR") { cb("mock network failure"); return; }
          const status = out.status || 200;
          const body = typeof out.body === "string" ? out.body : JSON.stringify(out.body === undefined ? {} : out.body);
          cb(null, { status: status, statusCode: status, headers: out.headers || {} }, body);
        });
      };
    }
    if (request) sb.$request = request;
    return sb;
  }

  run(options) {
    options = options || {};
    const env = this;
    return new Promise(function (resolve, reject) {
      let finished = false;
      const timer = setTimeout(function () {
        if (!finished) reject(new Error("shaddns.js did not call $done() in time\nlogs:\n" + env.logs.join("\n")));
      }, 8000);
      const sb = env.sandbox(options.request);
      sb.$done = function (payload) {
        if (finished) return;
        finished = true;
        clearTimeout(timer);
        // http-request 本地响应格式为 {response:{status,headers,body}}，测试里解包
        if (payload && payload.response) {
          env.lastDonePayload = payload;
          resolve(payload.response);
        } else {
          resolve(payload);
        }
      };
      vm.createContext(sb);
      try {
        vm.runInContext(SCRIPT_SRC, sb, { filename: "shaddns.js" });
      } catch (e) {
        finished = true;
        clearTimeout(timer);
        reject(e);
      }
    });
  }

  // 直接读取按 key 保存的 JSON
  config() { return JSON.parse(this.store["shaddns.config"] || "null"); }
  state() { return JSON.parse(this.store["shaddns.state"] || "null"); }
  callsTo(method, hostSubstr) {
    return this.calls.filter(c => c.method === method && c.url.indexOf(hostSubstr) !== -1);
  }
}

// ---------------------------------------------------------------------------
// 固定数据
// ---------------------------------------------------------------------------
const IP_OLD = "45.128.210.121";
const IP_NEW = "45.128.210.122";
const CF_TOKEN = "cf_token_1234567890abcdef";
const ALI_ID = "TEST-ALI-KEY-ID-NOT-REAL-0001";
const ALI_SECRET = "test-ali-secret-not-real-0001";
const TX_ID = "TEST-TX-SECRET-ID-NOT-REAL-0001";
const TX_SECRET = "test-tx-secret-not-real-0001";

function cfConfig(extra) {
  return Object.assign({
    provider: "cloudflare", domain: "example.com", subdomain: "home", type: "A",
    ttl: 120, create: false, credentials: { api_token: CF_TOKEN }
  }, extra || {});
}
function aliConfig(extra) {
  return Object.assign({
    provider: "aliyun", domain: "example.com", subdomain: "home", type: "A", ttl: 600,
    create: false, credentials: { access_key_id: ALI_ID, access_key_secret: ALI_SECRET }
  }, extra || {});
}
function txConfig(extra) {
  return Object.assign({
    provider: "tencent", domain: "example.com", subdomain: "home", type: "A", ttl: 600,
    create: false, credentials: { secret_id: TX_ID, secret_key: TX_SECRET }
  }, extra || {});
}
function baseConfig(records, extra) {
  return Object.assign({ records }, extra || {});
}

// 公网 IP 检测源
function ipRoute(ip) {
  return { status: 200, body: ip + "\n" };
}

// Cloudflare 通用 mock：zone + 当条记录
function setupCloudflare(env, existingRecords, hooks) {
  hooks = hooks || {};
  env.route("get", "api.cloudflare.com/client/v4/zones?name=", function (call) {
    if (hooks.zone) return hooks.zone(call);
    return { status: 200, body: { success: true, result: [{ id: "zone-1", name: "example.com" }] } };
  });
  env.route("get", "api.cloudflare.com/client/v4/zones/zone-1/dns_records", function (call) {
    if (hooks.list) return hooks.list(call, existingRecords());
    return { status: 200, body: { success: true, result: existingRecords() } };
  });
  env.route("put", "api.cloudflare.com/client/v4/zones/zone-1/dns_records/", function (call) {
    if (hooks.update) return hooks.update(call);
    return { status: 200, body: { success: true, result: { id: "rec-1" } } };
  });
  env.route("post", "api.cloudflare.com/client/v4/zones/zone-1/dns_records", function (call) {
    if (hooks.create) return hooks.create(call);
    return { status: 200, body: { success: true, result: { id: "rec-new" } } };
  });
}

// 阿里云独立签名校验：返回解析后的表单对象
function verifyAliyunRequest(call, secret) {
  const params = {};
  for (const pair of String(call.body).split("&")) {
    const idx = pair.indexOf("=");
    const k = decodeURIComponent(pair.slice(0, idx));
    const v = decodeURIComponent(pair.slice(idx + 1));
    params[k] = v;
  }
  assert(params.Signature, "缺少 Signature");
  const sign = params.Signature;
  delete params.Signature;
  const pct = s => encodeURIComponent(String(s)).replace(/[!'()*]/g, c => "%" + c.charCodeAt(0).toString(16).toUpperCase());
  const canonical = Object.keys(params).sort().map(k => pct(k) + "=" + pct(params[k])).join("&");
  const stringToSign = "POST&%2F&" + pct(canonical);
  const expect = crypto.createHmac("sha1", secret + "&").update(stringToSign).digest("base64");
  assertEq(sign, expect, "阿里云 RPC 签名");
  // 同时校验时间戳格式
  assert(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(params.Timestamp), "Timestamp 格式应为 ISO8601 UTC: " + params.Timestamp);
  return params;
}

// 腾讯云独立签名校验：返回解析后的 JSON body
function verifyTencentRequest(call, secretKey) {
  const h = {};
  for (const k of Object.keys(call.headers)) h[k.toLowerCase()] = call.headers[k];
  const auth = h["authorization"] || "";
  const m = auth.match(/^TC3-HMAC-SHA256 Credential=([^\/]+)\/(\d{4}-\d{2}-\d{2})\/dnspod\/tc3_request, SignedHeaders=([^,]+), Signature=([0-9a-f]{64})$/);
  assert(m, "Authorization 头格式不正确: " + auth);
  const [, secretId, date, signedHeaders, signature] = m;
  assertEq(secretId, call.expectedSecretId || secretId, "secretId");
  const contentType = h["content-type"];
  const host = h["host"];
  const action = h["x-tc-action"];
  const ts = h["x-tc-timestamp"];
  const bodyStr = call.body;
  const canonicalHeaders = "content-type:" + contentType + "\nhost:" + host + "\nx-tc-action:" + action.toLowerCase() + "\n";
  const hashedPayload = crypto.createHash("sha256").update(bodyStr, "utf8").digest("hex");
  const canonicalRequest = "POST\n/\n\n" + canonicalHeaders + "\n" + signedHeaders + "\n" + hashedPayload;
  const scope = date + "/dnspod/tc3_request";
  const stringToSign = "TC3-HMAC-SHA256\n" + ts + "\n" + scope + "\n" + crypto.createHash("sha256").update(canonicalRequest, "utf8").digest("hex");
  const kDate = crypto.createHmac("sha256", "TC3" + secretKey).update(date).digest();
  const kService = crypto.createHmac("sha256", kDate).update("dnspod").digest();
  const kSigning = crypto.createHmac("sha256", kService).update("tc3_request").digest();
  const expect = crypto.createHmac("sha256", kSigning).update(stringToSign).digest("hex");
  assertEq(signature, expect, "腾讯云 TC3 签名");
  assertEq(h["x-tc-version"], "2021-03-23", "X-TC-Version");
  assertEq(signedHeaders, "content-type;host;x-tc-action", "SignedHeaders");
  return JSON.parse(bodyStr);
}

// ===========================================================================
// 测试用例
// ===========================================================================
(async function main() {
  console.log("ShadDNS 单元测试");

  // -------------------------------------------------------------------------
  await test("Cloudflare：发现旧值 → PUT 更新，签名/头/体正确", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig()]));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    setupCloudflare(env, () => [{ id: "rec-1", type: "A", name: "home.example.com", content: IP_OLD, ttl: 120, proxied: false }]);
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out.status, 200, "响应状态");
    assertContains(out.body, "已更新 home.example.com", "响应文本");
    assertContains(out.body, IP_OLD + " → " + IP_NEW, "旧值→新值");
    const puts = env.callsTo("put", "api.cloudflare.com");
    assertEq(puts.length, 1, "PUT 次数");
    assertEq(puts[0].headers["Authorization"], "Bearer " + CF_TOKEN, "Bearer 凭证");
    const body = JSON.parse(puts[0].body);
    assertEq(body.content, IP_NEW, "content");
    assertEq(body.ttl, 120, "ttl");
    assertEq(body.proxied, false, "proxied");
    const st = env.state();
    assertEq(st.records["cloudflare:example.com:home:A"].ip, IP_NEW, "状态记录 IP");
    assertEq(st.records["cloudflare:example.com:home:A"].status, "ok", "状态");
    assertEq(env.notifications.length, 1, "成功通知次数");
    assertEq(env.notifications[0].title, "ShadDNS 已同步", "通知标题");
  });

  // -------------------------------------------------------------------------
  await test("腾讯云 TC3 签名：DescribeRecordList → ModifyRecord", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([txConfig()]));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    const seen = [];
    env.route("post", "dnspod.tencentcloudapi.com", function (call) {
      call.expectedSecretId = TX_ID;
      const action = call.headers["X-TC-Action"];
      const body = verifyTencentRequest(call, TX_SECRET);
      seen.push({ action, body });
      if (action === "DescribeRecordList") {
        return { body: { Response: { RecordList: [{ RecordId: 123456, Name: "home", Type: "A", Value: IP_OLD, TTL: 600, Line: "默认" }], RecordCountInfo: { TotalCount: 1 } } } };
      }
      if (action === "ModifyRecord") return { body: { Response: { RecordId: 123456 } } };
      throw new Error("unexpected action " + action);
    });
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out.status, 200);
    assertContains(out.body, "已更新 home.example.com");
    assertEq(seen.length, 2, "两次调用");
    assertEq(seen[0].action, "DescribeRecordList");
    assertEq(seen[0].body.Domain, "example.com");
    assertEq(seen[0].body.Subdomain, "home");
    assertEq(seen[1].action, "ModifyRecord");
    assertEq(seen[1].body.RecordId, 123456, "RecordId 为数字");
    assertEq(seen[1].body.Value, IP_NEW);
    assertEq(seen[1].body.RecordLine, "默认");
    assertEq(seen[1].body.SubDomain, "home");
  });

  // -------------------------------------------------------------------------
  await test("腾讯云：记录不存在且 create=false → 报错并提示 create", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([txConfig()]));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    env.route("post", "dnspod.tencentcloudapi.com", function (call) {
      return { body: { Response: { RecordList: [], RecordCountInfo: { TotalCount: 0 } } } };
    });
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out.status, 500);
    assertContains(out.body, "不存在解析记录 home.example.com");
    assertContains(out.body, "create");
    assertEq(env.calls.filter(c => c.method === "post" && c.url.indexOf("dnspod") !== -1).length, 1, "不应调用 CreateRecord");
    assertContains(env.notifications[0].title, "更新失败");
  });

  // -------------------------------------------------------------------------
  await test("腾讯云：create=true 且无记录 → CreateRecord", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([txConfig({ create: true, subdomain: "@" })]));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    const seen = [];
    env.route("post", "dnspod.tencentcloudapi.com", function (call) {
      const action = call.headers["X-TC-Action"];
      const body = verifyTencentRequest(call, TX_SECRET);
      seen.push({ action, body });
      if (action === "DescribeRecordList") return { body: { Response: { RecordList: [], RecordCountInfo: { TotalCount: 0 } } } };
      if (action === "CreateRecord") return { body: { Response: { RecordId: 999 } } };
      throw new Error("unexpected " + action);
    });
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out.status, 200);
    assertContains(out.body, "已创建 example.com [A]");
    assertEq(seen[1].action, "CreateRecord");
    assertEq(seen[1].body.SubDomain, "@");
    assertEq(seen[1].body.Value, IP_NEW);
  });

  // -------------------------------------------------------------------------
  await test("阿里云 RPC 签名：DescribeDomainRecords → UpdateDomainRecord", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([aliConfig()]));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    const seen = [];
    env.route("post", "alidns.aliyuncs.com", function (call) {
      const params = verifyAliyunRequest(call, ALI_SECRET);
      seen.push(params);
      if (params.Action === "DescribeDomainRecords") {
        return { body: { TotalCount: 1, DomainRecords: { Record: [{ RecordId: "777", RR: "home", Type: "A", Value: IP_OLD, TTL: 600, Line: "default" }] } } };
      }
      if (params.Action === "UpdateDomainRecord") return { body: { RecordId: "777" } };
      throw new Error("unexpected action " + params.Action);
    });
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out.status, 200);
    assertContains(out.body, "已更新 home.example.com");
    assertEq(seen.length, 2);
    assertEq(seen[0].Action, "DescribeDomainRecords");
    assertEq(seen[0].Version, "2015-01-09");
    assertEq(seen[1].Action, "UpdateDomainRecord");
    assertEq(seen[1].RecordId, "777");
    assertEq(seen[1].Value, IP_NEW);
    assertEq(seen[1].RR, "home");
    assertEq(seen[1].Type, "A");
  });

  // -------------------------------------------------------------------------
  await test("阿里云：限流 429 → 自动重试一次后成功", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([aliConfig()]));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    let listCount = 0;
    env.route("post", "alidns.aliyuncs.com", function (call) {
      const params = verifyAliyunRequest(call, ALI_SECRET);
      if (params.Action === "DescribeDomainRecords") {
        listCount++;
        if (listCount === 1) return { status: 429, body: { Code: "Throttling.User", Message: "Request was denied due to request throttling." } };
        return { body: { TotalCount: 1, DomainRecords: { Record: [{ RecordId: "777", RR: "home", Type: "A", Value: IP_OLD, TTL: 600 }] } } };
      }
      if (params.Action === "UpdateDomainRecord") return { body: { RecordId: "777" } };
      throw new Error("unexpected");
    });
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out.status, 200);
    assertContains(out.body, "已更新");
    assert(listCount >= 2, "应触发重试");
  });

  // -------------------------------------------------------------------------
  await test("阿里云：Forbidden.RAM → 权限不足提示", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([aliConfig()]));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    env.route("post", "alidns.aliyuncs.com", function () {
      return { status: 403, body: { Code: "Forbidden.RAM", Message: "User not authorized to operate on the specified resource." } };
    });
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out.status, 500);
    assertContains(out.body, "阿里云权限不足");
    assertContains(out.body, "AliyunDNSFullAccess");
    const st = env.state();
    assertEq(st.records["aliyun:example.com:home:A"].status, "error", "状态为 error");
    assertEq(st.records["aliyun:example.com:home:A"].category, "permission", "错误分类");
    assertEq(st.records["aliyun:example.com:home:A"].ip, null, "失败时不得推进 ip");
  });

  // -------------------------------------------------------------------------
  await test("Cloudflare：401/10000 → 凭证无效", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig()]));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    setupCloudflare(env, () => [], {
      zone: () => ({ status: 401, body: { success: false, errors: [{ code: 10000, message: "Authentication error" }] } })
    });
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out.status, 500);
    assertContains(out.body, "Cloudflare 凭证无效");
    // 通知节流：同一错误 30 分钟内第二次 cron 不再通知
    assertEq(env.notifications.length, 1, "首次失败通知一次");
    const before = env.calls.length;
    await env.run(); // cron 触发，无 $request
    assert(env.calls.length > before, "失败后下次仍会重试 API");
    assertEq(env.notifications.length, 1, "重复错误 30 分钟内不重复通知");
  });

  // -------------------------------------------------------------------------
  await test("Cloudflare：403/9109 → 权限不足", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig()]));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    setupCloudflare(env, () => [], {
      zone: () => ({ status: 403, body: { success: false, errors: [{ code: 9109, message: "Unauthorized to access requested resource" }] } })
    });
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out.status, 500);
    assertContains(out.body, "Cloudflare 权限不足");
    assertContains(out.body, "Zone:Read + DNS:Edit");
  });

  // -------------------------------------------------------------------------
  await test("Cloudflare：create + 81057 冲突 → 重查后更新（并发/重复创建兜底）", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig({ create: true })]));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    let listCount = 0;
    let postCount = 0;
    setupCloudflare(env, () => {
      listCount++;
      return listCount === 1 ? [] : [{ id: "rec-race", type: "A", name: "home.example.com", content: IP_OLD, ttl: 120, proxied: false }];
    }, {
      create: () => { postCount++; return { status: 400, body: { success: false, errors: [{ code: 81057, message: "Record already exists." }] } }; }
    });
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out.status, 200);
    assertContains(out.body, "已更新 home.example.com", "应回退为更新");
    assertContains(out.body, IP_OLD + " → " + IP_NEW);
    assertEq(postCount, 1, "POST 一次后不再重试 POST");
    const puts = env.callsTo("put", "api.cloudflare.com");
    assertEq(puts.length, 1, "冲突后改走 PUT");
    assertEq(JSON.parse(puts[0].body).content, IP_NEW);
  });

  // -------------------------------------------------------------------------
  await test("幂等：同一 IP 再次 cron → 不调用任何厂商 API，也不重复通知", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig()]));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    const recs = [{ id: "rec-1", type: "A", name: "home.example.com", content: IP_OLD, ttl: 120, proxied: false }];
    setupCloudflare(env, () => recs);
    await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(env.callsTo("put", "api.cloudflare.com").length, 1);
    const notifAfterFirst = env.notifications.length;
    const callsAfterFirst = env.calls.length;
    // 第二次 cron：IP 未变 + 配置未变 → 只查 IP，不碰厂商 API
    const out2 = await env.run();
    assertEq(out2 && out2.status, undefined, "cron 模式 $done() 无 payload");
    const newCalls = env.calls.slice(callsAfterFirst);
    assert(newCalls.some(c => c.url.indexOf("4.ipw.cn") !== -1), "仍会检测公网 IP");
    assertEq(newCalls.filter(c => c.url.indexOf("api.cloudflare.com") !== -1).length, 0, "不得调用 Cloudflare API");
    assertEq(env.notifications.length, notifAfterFirst, "无变化不发通知");
  });

  // -------------------------------------------------------------------------
  await test("幂等：手动刷新时远端已是目标 IP → unchanged，不写 PUT", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig()]));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    setupCloudflare(env, () => [{ id: "rec-1", type: "A", name: "home.example.com", content: IP_NEW, ttl: 120, proxied: false }]);
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out.status, 200);
    assertContains(out.body, "未变化 home.example.com");
    assertEq(env.callsTo("put", "api.cloudflare.com").length, 0, "不得 PUT");
    assertEq(env.callsTo("post", "api.cloudflare.com").length, 0, "不得 POST");
    assertEq(env.notifications.length, 0, "notify=change 时未变化不通知");
  });

  // -------------------------------------------------------------------------
  await test("漂移纠正：本地状态为已同步，远端被改回旧值 → 手动刷新发现并更新", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig()]));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    env.store["shaddns.state"] = JSON.stringify({
      version: 1, records: { "cloudflare:example.com:home:A": { ip: IP_NEW, status: "ok", cfg_hash: "whatever", synced_at: 1 } }
    });
    setupCloudflare(env, () => [{ id: "rec-1", type: "A", name: "home.example.com", content: IP_OLD, ttl: 120, proxied: false }]);
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertContains(out.body, "已更新 home.example.com");
    assertEq(env.callsTo("put", "api.cloudflare.com").length, 1, "漂移被纠正");
  });

  // -------------------------------------------------------------------------
  await test("配置变更检测：TTL/凭证变化 → 定时刷新也会重新同步", async () => {
    const env = new MockEnv();
    const cfg = baseConfig([cfConfig()]);
    env.store["shaddns.config"] = JSON.stringify(cfg);
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    const recs = [{ id: "rec-1", type: "A", name: "home.example.com", content: IP_NEW, ttl: 120, proxied: false }];
    setupCloudflare(env, () => recs);
    await env.run(); // 首次：state 记录 cfg_hash
    const st1 = env.state();
    assertEq(st1.records["cloudflare:example.com:home:A"].status, "ok");
    // 修改 TTL 后再次 cron：hash 变化 → 触发 API 检查 → PUT 更新 TTL
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig({ ttl: 300 })]));
    await env.run();
    const puts = env.callsTo("put", "api.cloudflare.com");
    assertEq(puts.length, 1, "TTL 变更触发 PUT");
    assertEq(JSON.parse(puts[0].body).ttl, 300);
  });

  // -------------------------------------------------------------------------
  await test("IP 检测回退：首个源 500 → 第二个源返回文本中提取 IP", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig()]));
    env.route("get", "4.ipw.cn", { status: 500, body: "oops" });
    env.route("get", "myip.ipip.net", { status: 200, body: "当前 IP：" + IP_NEW + "  来自于：中国 广东 深圳  电信\n" });
    setupCloudflare(env, () => [{ id: "rec-1", type: "A", name: "home.example.com", content: IP_OLD, ttl: 120, proxied: false }]);
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertContains(out.body, "公网 IPv4: " + IP_NEW + "（来源 myip.ipip.net）");
  });

  // -------------------------------------------------------------------------
  await test("IP 检测：拒绝内网/保留地址，全部失败则报 ip_detect 且不碰厂商 API", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig()]));
    env.route("get", "4.ipw.cn", { status: 200, body: "192.168.1.5\n" });
    env.route("get", "myip.ipip.net", { status: 200, body: "100.64.3.4\n" });
    env.route("get", "api-ipv4.ip.sb", { status: 200, body: "not-an-ip\n" });
    setupCloudflare(env, () => []);
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out.status, 500);
    assertContains(out.body, "公网 IPv4 检测失败");
    assertEq(env.callsTo("get", "api.cloudflare.com").length + env.callsTo("put", "api.cloudflare.com").length + env.callsTo("post", "api.cloudflare.com").length, 0, "不得调用厂商 API");
    const st = env.state();
    assertEq(st.last_ok, false, "last_ok=false");
    assertContains(env.notifications[0].title, "更新失败");
  });

  // -------------------------------------------------------------------------
  await test("配置校验：缺凭证 / 非法 TTL / 重复记录 / 不支持厂商 → 报错且保留旧配置", async () => {
    const env = new MockEnv();
    const good = baseConfig([cfConfig()]);
    env.store["shaddns.config"] = JSON.stringify(good);

    const badCfgs = [
      baseConfig([cfConfig({ credentials: {} })]),
      baseConfig([cfConfig({ ttl: 0 })]),
      baseConfig([cfConfig({ type: "CNAME" })]),
      baseConfig([cfConfig(), cfConfig()]),
      baseConfig([cfConfig({ provider: "namecheap" })]),
      baseConfig([cfConfig({ domain: "bad_domain" })])
    ];
    for (const bad of badCfgs) {
      const data = Buffer.from(JSON.stringify(bad), "utf8").toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      const out = await env.run({ request: { url: "http://shaddns.set/set?data=" + data } });
      assertEq(out.status, 400, "非法配置应返回 400: " + JSON.stringify(bad).slice(0, 80));
      assertContains(out.body, "失败");
    }
    // 旧配置未被破坏
    assertEq(env.config().records.length, 1, "旧配置应保留");
    // 合法配置（含中文来源说明等）写入成功
    const okCfg = baseConfig([cfConfig({ subdomain: "home" }), aliConfig({ subdomain: "@", name: "根域名" })]);
    const okData = Buffer.from(JSON.stringify(okCfg), "utf8").toString("base64").replace(/=+$/, "");
    const okOut = await env.run({ request: { url: "http://shaddns.set/set?data=" + okData } });
    assertEq(okOut.status, 200);
    assertContains(okOut.body, "配置已保存");
    assertEq(env.config().records.length, 2);
    assertEq(env.config().records[1].subdomain, "@");
  });

  // -------------------------------------------------------------------------
  await test("AAAA 归一化比较：远端 2400:cb00:0:0:0:0:0:1 与 2400:cb00::1 等价 → unchanged", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig({ type: "AAAA" })]));
    env.route("get", "6.ipw.cn", { status: 200, body: "2400:cb00::1\n" });
    setupCloudflare(env, () => [{ id: "rec-6", type: "AAAA", name: "home.example.com", content: "2400:cb00:0:0:0:0:0:1", ttl: 120, proxied: false }]);
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out.status, 200);
    assertContains(out.body, "未变化 home.example.com [AAAA]");
    assertEq(env.callsTo("put", "api.cloudflare.com").length, 0);
  });

  // -------------------------------------------------------------------------
  await test("http 入口：/status、/config 脱敏、/clear", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig()]));
    env.store["shaddns.state"] = JSON.stringify({ version: 1, records: {}, last_check_at: 1798550000, last_trigger: "cron", last_ok: true, last_ipv4: IP_NEW });
    const st = await env.run({ request: { url: "http://shaddns.set/status" } });
    assertContains(st.body, "ShadDNS 状态");
    assertContains(st.body, "最近公网 IPv4: " + IP_NEW);
    const cfgOut = await env.run({ request: { url: "http://shaddns.set/config" } });
    assertContains(cfgOut.body, "home.example.com [A] Cloudflare");
    assert(cfgOut.body.indexOf(CF_TOKEN) === -1, "配置页不得显示明文 Token");
    assertContains(cfgOut.body, "cf_t");
    const cleared = await env.run({ request: { url: "http://shaddns.set/clear" } });
    assertContains(cleared.body, "已清除");
    assertEq(env.store["shaddns.config"], "", "配置已清空");
    const help = await env.run({ request: { url: "http://shaddns.set/" } });
    assertContains(help.body, "http://shaddns.set/refresh");
  });

  // -------------------------------------------------------------------------
  await test("并发保护：上次刷新未结束（running_since 很近）→ 本次跳过", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig()]));
    env.store["shaddns.state"] = JSON.stringify({ version: 1, records: {}, running_since: Math.floor(Date.now() / 1000) - 3 });
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    setupCloudflare(env, () => []);
    const out = await env.run();
    assertEq(env.calls.length, 0, "不得发起任何请求");
    assertEq(out && out.status, undefined);
  });

  // -------------------------------------------------------------------------
  await test("手动刷新去抖：min_interval 内重复手动刷新被跳过", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig()], { min_interval: 60 }));
    env.store["shaddns.state"] = JSON.stringify({ version: 1, records: {}, last_check_at: Math.floor(Date.now() / 1000) - 5, last_trigger: "manual" });
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertContains(out.body, "已跳过");
    assertEq(env.calls.length, 0, "去抖跳过时不发请求");
  });

  // -------------------------------------------------------------------------
  await test("notify=always：未变化也会通知", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig()], { notify: "always" }));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    setupCloudflare(env, () => [{ id: "rec-1", type: "A", name: "home.example.com", content: IP_NEW, ttl: 120, proxied: false }]);
    await env.run();
    assertEq(env.notifications.length, 1);
    assertContains(env.notifications[0].subtitle, "IP 未变化");
  });

  // -------------------------------------------------------------------------
  await test("v4 + v6 混合记录：分别检测对应地址族", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([
      cfConfig({ subdomain: "home", type: "A" }),
      cfConfig({ subdomain: "home6", type: "AAAA" })
    ]));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    env.route("get", "6.ipw.cn", { status: 200, body: "2400:cb00::8\n" });
    setupCloudflare(env, () => [
      { id: "r4", type: "A", name: "home.example.com", content: IP_OLD, ttl: 120, proxied: false },
      { id: "r6", type: "AAAA", name: "home6.example.com", content: "2400:cb00::1", ttl: 120, proxied: false }
    ]);
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out.status, 200);
    assertContains(out.body, "公网 IPv4: " + IP_NEW);
    assertContains(out.body, "公网 IPv6: 2400:cb00::8");
    assertContains(out.body, "已更新 home.example.com [A]");
    assertContains(out.body, "已更新 home6.example.com [AAAA]");
    assertEq(env.callsTo("put", "api.cloudflare.com").length, 2, "两条记录各更新一次");
  });

  // -------------------------------------------------------------------------
  await test("网络异常：$httpClient 回调错误 → 判为 network 并重试一次后报错", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig()]));
    env.route("get", "4.ipw.cn", function () { return "ERROR"; });
    env.route("get", "myip.ipip.net", function () { return "ERROR"; });
    env.route("get", "api-ipv4.ip.sb", function () { return "ERROR"; });
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out.status, 500);
    assertContains(out.body, "网络错误");
  });

  // -------------------------------------------------------------------------
  await test("v1.1 共识模式：两源一致采信，矛盾放弃", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig()], { ip_consensus: true }));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    env.route("get", "myip.ipip.net", ipRoute(IP_NEW));
    env.route("get", "api-ipv4.ip.sb", ipRoute(IP_OLD));
    env.route("get", "api.ipify.org", function () { return "ERROR"; });
    env.route("get", "checkip.amazonaws.com", function () { return "ERROR"; });
    setupCloudflare(env, () => [{ id: "rec-1", type: "A", name: "home.example.com", content: IP_OLD, ttl: 120, proxied: false }]);
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out.status, 200);
    assertContains(out.body, "共识 2/3");
    assertEq(env.callsTo("put", "api.cloudflare.com").length, 1, "共识 IP 应写入");

    const env2 = new MockEnv();
    env2.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig()], { ip_consensus: true }));
    env2.route("get", "4.ipw.cn", ipRoute("45.128.210.131"));
    env2.route("get", "myip.ipip.net", ipRoute("45.128.210.132"));
    env2.route("get", "api-ipv4.ip.sb", ipRoute("45.128.210.133"));
    env2.route("get", "api.ipify.org", function () { return "ERROR"; });
    env2.route("get", "checkip.amazonaws.com", function () { return "ERROR"; });
    setupCloudflare(env2, () => [{ id: "rec-1", type: "A", name: "home.example.com", content: IP_OLD, ttl: 120, proxied: false }]);
    const out2 = await env2.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out2.status, 500);
    assertContains(out2.body, "多源不一致");
    assertEq(env2.callsTo("put", "api.cloudflare.com").length, 0, "矛盾时不应写入");
  });

  // -------------------------------------------------------------------------
  await test("v1.1 凭证错误退避：cron 跳过、手动可立即重试", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig()]));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    setupCloudflare(env, () => [], {
      zone: () => ({ status: 401, body: { success: false, errors: [{ code: 10000, message: "Authentication error" }] } })
    });
    await env.run(); // cron 触发，凭证错误
    const st = env.state();
    const rec = st.records["cloudflare:example.com:home:A"];
    assert(rec.retry_after > Math.floor(Date.now() / 1000), "应写入 retry_after");
    const cfCalls = env.callsTo("get", "api.cloudflare.com").length;
    await env.run(); // cron 再次触发，应退避跳过
    assertEq(env.callsTo("get", "api.cloudflare.com").length, cfCalls, "退避期不应再调 CF API");
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } }); // 手动绕过退避
    assert(env.callsTo("get", "api.cloudflare.com").length > cfCalls, "手动刷新应绕过退避");
    assertEq(out.status, 500);
  });

  // -------------------------------------------------------------------------
  await test("v1.1 多条同名记录：报错不猜", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig()]));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    setupCloudflare(env, () => [
      { id: "rec-1", type: "A", name: "home.example.com", content: IP_OLD, ttl: 120, proxied: false },
      { id: "rec-2", type: "A", name: "home.example.com", content: "45.128.210.140", ttl: 120, proxied: false }
    ]);
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out.status, 500);
    assertContains(out.body, "清理到一条");
    assertEq(env.callsTo("put", "api.cloudflare.com").length, 0, "多条时不应写入");
  });

  // -------------------------------------------------------------------------
  await test("v1.1 Cloudflare 新建默认 TTL=60", async () => {
    const env = new MockEnv();
    env.store["shaddns.config"] = JSON.stringify(baseConfig([cfConfig({ ttl: null, create: true })]));
    env.route("get", "4.ipw.cn", ipRoute(IP_NEW));
    setupCloudflare(env, () => []);
    const out = await env.run({ request: { url: "http://shaddns.set/refresh" } });
    assertEq(out.status, 200);
    const posts = env.callsTo("post", "api.cloudflare.com");
    assertEq(posts.length, 1);
    assertEq(JSON.parse(posts[0].body).ttl, 60, "新建 TTL 默认 60");
  });

  // -------------------------------------------------------------------------
  await test("v1.1.1 http 入口返回 {response:{...}} 本地响应格式", async () => {
    const env = new MockEnv();
    const out = await env.run({ request: { url: "http://shaddns.set/status" } });
    assert(env.lastDonePayload && env.lastDonePayload.response, "$done 必须包 response 层");
    assertEq(out.status, 200);
    assertContains(out.body, "ShadDNS 状态");
  });

  // -------------------------------------------------------------------------
  console.log("");
  if (failures.length) {
    console.error(failures.length + " failed, " + passed + " passed");
    process.exit(1);
  } else {
    console.log("全部通过：" + passed + " 项");
  }
})();
