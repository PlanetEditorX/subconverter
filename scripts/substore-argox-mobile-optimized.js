/**
 * Sub-Store ArgoX 优选节点生成脚本
 *
 * 功能：
 * 1. 为 ArgoX 节点生成固定优选域名节点
 * 2. 动态获取 WeTest、CFYes 标注为中国移动的优选 IP
 * 3. 多来源并行获取，去重并限制节点数量
 * 4. 动态来源不可用时仍生成固定域名节点
 *
 * 适用于 VLESS / VMess / Trojan / Shadowsocks / v2ray-plugin WebSocket
 */

// ==================== 配置区域 ====================

// 是否保留原始节点
const KEEP_ORIGINAL = false;

// true：只处理路径中包含 /argox- 的节点
const ONLY_ARGOX_NODE = true;

// 固定优选域名
const FIXED_ENTRY_POINTS = [
  { server: "youxuan.cf.090227.xyz", port: 443, label: "域名-01" },
  { server: "www.shopify.com", port: 443, label: "域名-02" },
  { server: "store.ubi.com", port: 443, label: "域名-03" },
  { server: "staticdelivery.nexusmods.com", port: 443, label: "域名-04" },
  { server: "cf.877774.xyz", port: 443, label: "域名-05" },
  { server: "saas.sin.fan", port: 443, label: "域名-06" },
  { server: "bestcf.030101.xyz", port: 443, label: "域名-07" },
  { server: "cf.cloudflare.182682.xyz", port: 443, label: "域名-08" }
];

// 动态移动优选 IP 来源。仅接受元数据明确标注为移动/CMCC 的行。
const MOBILE_IP_SOURCES = [
  {
    name: "WeTest",
    url: "https://bestcf.pages.dev/wetest/ipv4.txt"
  },
  {
    name: "CFYes",
    url: "https://bestcf.pages.dev/cfyes/ipv4.txt"
  }
];

// 每个来源最多采用多少个 IP，以及所有来源合计最多采用多少个
const MAX_MOBILE_IPS_PER_SOURCE = 5;
const MAX_MOBILE_IPS_TOTAL = 10;

// 单个数据源最长等待时间
const FETCH_TIMEOUT_MS = 8000;

// ==================== 工具函数 ====================

function deepClone(value) {
  return JSON.parse(JSON.stringify(value));
}

function getNodePath(node) {
  if (!node || typeof node !== "object") return "";

  const candidates = [
    node["ws-opts"] && node["ws-opts"].path,
    node["xhttp-opts"] && node["xhttp-opts"].path,
    node["http-opts"] && node["http-opts"].path,
    node["grpc-opts"] && node["grpc-opts"]["grpc-service-name"],
    node["plugin-opts"] && node["plugin-opts"].path,
    node.path
  ];

  return candidates.find(value => typeof value === "string" && value) || "";
}

function isTargetNode(node) {
  if (!ONLY_ARGOX_NODE) return true;
  return getNodePath(node).toLowerCase().includes("/argox-");
}

function cleanLabel(value) {
  return String(value || "")
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 32);
}

function isValidPort(port) {
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

function isValidServer(server) {
  if (typeof server !== "string" || !server || server.length > 253) return false;

  // 允许 IPv6 字面地址。方括号在解析后已移除。
  if (server.includes(":")) {
    return /^[0-9a-fA-F:.]+$/.test(server);
  }

  // IPv4 地址或普通域名。
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(server)) {
    return server.split(".").every(part => Number(part) >= 0 && Number(part) <= 255);
  }

  return server.split(".").every(label =>
    label.length >= 1 &&
    label.length <= 63 &&
    /^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(label)
  );
}

function parseEndpointLine(line, sourceName) {
  if (typeof line !== "string") return null;

  const rawLine = line.trim();
  if (!rawLine || rawLine.startsWith("#")) return null;

  const hashIndex = rawLine.indexOf("#");
  const addressPart = (hashIndex >= 0 ? rawLine.slice(0, hashIndex) : rawLine).trim();
  const meta = hashIndex >= 0 ? rawLine.slice(hashIndex + 1).trim() : "";

  // 必须有明确的移动线路标记，避免误收其它运营商的 IP。
  if (!/(移动|中国移动|CMCC|China\s*Mobile)/i.test(meta)) return null;

  let server = "";
  let port = 443;

  // IPv6: [2400::1]:443；方括号内的冒号不作为端口分隔符。
  const ipv6Match = addressPart.match(/^\[([^\]]+)\](?::(\d+))?$/);
  if (ipv6Match) {
    server = ipv6Match[1];
    if (ipv6Match[2]) port = Number(ipv6Match[2]);
  } else {
    const separatorIndex = addressPart.lastIndexOf(":");
    if (separatorIndex > 0) {
      server = addressPart.slice(0, separatorIndex).trim();
      const portText = addressPart.slice(separatorIndex + 1).trim();
      if (!/^\d+$/.test(portText)) return null;
      port = Number(portText);
    } else {
      server = addressPart;
    }
  }

  if (!isValidServer(server) || !isValidPort(port)) return null;

  const detail = cleanLabel(meta.replace(/移动|中国移动|CMCC|China\s*Mobile/ig, ""));
  const label = detail ? `移动-${sourceName}-${detail}` : `移动-${sourceName}`;

  return { server, port, label };
}

function uniqueEndpoints(endpoints) {
  const result = [];
  const seen = new Set();

  for (const endpoint of endpoints) {
    if (!endpoint || !endpoint.server || !isValidPort(endpoint.port)) continue;

    const key = `${endpoint.server.toLowerCase()}:${endpoint.port}`;
    if (seen.has(key)) continue;

    seen.add(key);
    result.push(endpoint);
  }

  return result;
}

async function fetchText(url) {
  if (typeof fetch !== "function") return "";

  const controller = typeof AbortController === "function"
    ? new AbortController()
    : null;
  let timer;

  try {
    const options = {
      headers: { "User-Agent": "Sub-Store-ArgoX-Operator" }
    };
    if (controller) options.signal = controller.signal;

    const request = fetch(url, options);
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => {
        if (controller) controller.abort();
        reject(new Error("Request timed out"));
      }, FETCH_TIMEOUT_MS);
    });

    const response = await Promise.race([request, timeout]);
    if (!response || !response.ok) return "";

    const text = await response.text();
    // 防止异常大的响应文本被解析。
    return text.length <= 2_000_000 ? text : "";
  } catch (_) {
    return "";
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function getMobileEndpoints() {
  const texts = await Promise.all(
    MOBILE_IP_SOURCES.map(source => fetchText(source.url))
  );

  const combined = [];

  for (let i = 0; i < MOBILE_IP_SOURCES.length; i++) {
    const source = MOBILE_IP_SOURCES[i];
    const sourceEndpoints = (texts[i] || "")
      .split(/\r?\n/)
      .map(line => parseEndpointLine(line, source.name))
      .filter(Boolean);

    combined.push(
      ...uniqueEndpoints(sourceEndpoints).slice(0, MAX_MOBILE_IPS_PER_SOURCE)
    );
  }

  return uniqueEndpoints(combined).slice(0, MAX_MOBILE_IPS_TOTAL);
}

function cloneWithEndpoint(node, endpoint) {
  const cloned = deepClone(node);
  const originalName = cloned.name || cloned.remark || "ArgoX节点";
  const newName = `${originalName} | ${endpoint.label} | ${endpoint.server}`.slice(0, 120);

  cloned.server = endpoint.server;
  cloned.port = endpoint.port || cloned.port || 443;
  cloned.name = newName;

  if (cloned.remark) cloned.remark = newName;
  return cloned;
}

// ==================== Sub-Store 主入口 ====================

async function operator(proxies = [], targetPlatform, context) {
  const dynamicEndpoints = await getMobileEndpoints();
  const endpoints = uniqueEndpoints([
    ...FIXED_ENTRY_POINTS,
    ...dynamicEndpoints
  ]);

  const result = [];

  for (const node of proxies) {
    if (!node || typeof node !== "object") continue;

    if (!isTargetNode(node)) {
      if (KEEP_ORIGINAL) result.push(node);
      continue;
    }

    if (KEEP_ORIGINAL) result.push(node);

    for (const endpoint of endpoints) {
      result.push(cloneWithEndpoint(node, endpoint));
    }
  }

  return result;
}
