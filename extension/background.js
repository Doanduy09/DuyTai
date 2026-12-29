const API_BASE = 'http://127.0.0.1:17890';
const API_INTERCEPT = `${API_BASE}/api/intercept`;
const API_JOBS = `${API_BASE}/api/jobs`;
const API_HANDSHAKE = `${API_BASE}/api/auth/handshake`;
const EXT_RE = /\.(3gp|7z|aac|ace|aif|aiff|apk|apks|xapk|aab|ipa|arj|asf|avi|bin|bz2|tbz2|cab|crx|xpi|csv|dat|db|sqlite|deb|dmg|doc|docx|dwg|dxf|epub|mobi|azw3|esd|wim|swm|exe|f4v|ffu|flac|flv|fw|gz|gzip|tgz|hex|uf2|img|ipsw|iso|jar|war|jpg|jpeg|png|gif|webp|svg|avif|ico|bmp|json|xml|yaml|yml|lzh|lha|lz|lzma|tlz|m2ts|mts|m3u8|mpd|m4a|m4b|m4p|m4r|m4v|mkv|mov|mp2|mp3|mp4|mpa|mpe|mpeg|mpg|msi|msix|msu|nupkg|whl|odt|ods|odp|oga|ogg|ogv|opus|ota|ova|ovf|pak|par2|pdf|pkg|plj|pps|ppt|pptx|psd|ai|qcow2|qt|r\d{2,3}|ra|ram|rar|rm|rmvb|rom|rpm|appimage|rtf|s7z|sea|sit|sitx|sql|srt|ass|vtt|stl|tar|tif|tiff|torrent|ts|tsv|txt|vhd|vhdx|vmdk|vdi|vob|wav|webm|wma|wmv|xls|xlsx|xps|xz|txz|z|zip|zst|\d{3})(?:$|[?#])/i;
const LOOPBACK_RE = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/i;
const MENU_ID = 'duytai-download';
const MENU_GRABBER_ID = 'duytai-grabber';
const MENU_REFRESH_ID = 'duytai-refresh-expired';
const POLL_ALARM_NAME = 'duytai-poll-jobs';
const ACTIVE_STATUSES = new Set(['downloading', 'resolving', 'probing', 'muxing']);
const safeErr = () => { const _ = chrome.runtime.lastError; };

let cachedApiToken = '';
let checkJobsInFlight = false;
let fastPollTimer = null;

function isValidExternalHttpUrl(url) {
  if (!url || typeof url !== 'string') return false;
  if (!/^https?:\/\//i.test(url)) return false;
  if (LOOPBACK_RE.test(url)) return false;
  try {
    const u = new URL(url);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch (_) {
    return false;
  }
}

function authHeaders(token, extra = {}) {
  const headers = { 'X-Duytai-Extension': '1', ...extra };
  if (token) headers['X-Duytai-Token'] = token;
  return headers;
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 3000) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: ac.signal });
  } finally {
    clearTimeout(timer);
  }
}

function queryNativeHost(payload) {
  return new Promise((resolve, reject) => {
    if (!chrome.runtime || typeof chrome.runtime.sendNativeMessage !== 'function') {
      return reject(new Error('NativeMessaging unavailable'));
    }
    try {
      chrome.runtime.sendNativeMessage('com.duytai.idm', payload, resp => {
        if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message));
        if (resp && resp.ok) return resolve(resp);
        reject(new Error((resp && resp.error) || 'Native host failed'));
      });
    } catch (err) {
      reject(err);
    }
  });
}

async function getApiToken(forceRefresh = false, { allowWake = false } = {}) {
  if (cachedApiToken && !forceRefresh) return cachedApiToken;
  try {
    const res = await fetchWithTimeout(API_HANDSHAKE, {
      method: 'POST',
      headers: { 'X-Duytai-Extension': '1' }
    }, 1200);
    if (res.ok) {
      const data = await res.json();
      if (data && data.token) {
        cachedApiToken = String(data.token).trim();
        return cachedApiToken;
      }
    }
  } catch (_) {}
  try {
    const resp = await queryNativeHost({ action: 'get-token', allowWake: Boolean(allowWake) });
    if (resp && resp.token) {
      cachedApiToken = String(resp.token).trim();
      return cachedApiToken;
    }
  } catch (_) {}
  return '';
}
getApiToken(false, { allowWake: false }).catch(() => {});

async function enabled() {
  const { autoCapture = true } = await chrome.storage.local.get('autoCapture');
  return autoCapture;
}

async function buildHeaders(url, referrer, cookieStoreId) {
  const headers = {
    'User-Agent': navigator.userAgent,
    'Accept': '*/*',
    'Accept-Language': navigator.language || 'vi,en-US;q=0.9,en;q=0.8'
  };
  let targetParsed = null;
  try { targetParsed = new URL(url); } catch (_) {}
  let refParsed = null;
  if (referrer) {
    try { refParsed = new URL(referrer); } catch (_) {}
  }
  const refOrigin = refParsed ? refParsed.origin : '';
  const crossOriginNav = Boolean(targetParsed && refOrigin && refOrigin !== targetParsed.origin);
  if (refParsed && /^https?:$/i.test(refParsed.protocol)) {
    const isDowngrade = Boolean(targetParsed && refParsed.protocol === 'https:' && targetParsed.protocol === 'http:');
    if (!isDowngrade) {
      headers.Referer = crossOriginNav ? `${refOrigin}/` : referrer;
      headers.Origin = refOrigin;
    }
  }
  try {
    const query = { url };
    if (cookieStoreId) query.storeId = cookieStoreId;
    const cookies = await chrome.cookies.getAll(query);
    if (cookies && cookies.length) {
      const isHttps = targetParsed && targetParsed.protocol === 'https:';
      const scoped = cookies.filter(c => {
        if (c.secure && !isHttps) return false;
        if (crossOriginNav && String(c.sameSite || '').toLowerCase() === 'strict') return false;
        return true;
      });
      if (scoped.length) headers.Cookie = scoped.map(c => `${c.name}=${c.value}`).join('; ');
    }
  } catch (_) {}
  return headers;
}

function isGenericName(name) {
  if (!name || typeof name !== 'string') return true;
  return /^(?:(?:download|downloading|download_file|uc|export|file|attachment|index|videoplayback)(?:\.(?:bin|php|html?|aspx?|jsp|cgi|tmp))?|latest|release|releases|stable|beta|nightly|canary|insiders?|current|installer|setup|update|updates|get|fetch|redirect|asset|artifact|raw|blob|default)$/i.test(name.trim());
}

async function sendToDuytai(url, { referrer, fileName, source = 'Browser Extension', direct = false, cookieStoreId, videoQuality = '' } = {}) {
  const headers = await buildHeaders(url, referrer, cookieStoreId);
  const endpoint = direct ? API_JOBS : API_INTERCEPT;
  let headersOrigin = '';
  try { headersOrigin = new URL(url).origin; } catch (_) {}
  const body = { url, connectionMode: 'auto', headers, headersOrigin, source };
  if (fileName && !isGenericName(fileName)) body.fileName = fileName;
  if (videoQuality) body.videoQuality = videoQuality;

  for (let attempt = 0; attempt < 2; attempt++) {
    const token = await getApiToken(attempt > 0, { allowWake: attempt > 0 });
    const reqHeaders = authHeaders(token, { 'Content-Type': 'application/json' });
    try {
      const res = await fetchWithTimeout(endpoint, {
        method: 'POST',
        headers: reqHeaders,
        body: JSON.stringify(body)
      }, 3500);
      if (res.ok) return res.json();
      if (res.status === 401 && attempt === 0) {
        cachedApiToken = '';
        continue;
      }
      if (res.status === 400 || res.status === 403) {
        const errBody = await res.json().catch(() => ({}));
        const err = new Error(errBody.error || `HTTP ${res.status}`);
        err.fatal = true;
        throw err;
      }
    } catch (err) {
      if (err && err.fatal) throw err;
    }
  }

  // Fallback qua Native Messaging Host (kể cả khi Duytai đang đóng -> tự đánh thức Duytai!)
  if (!direct) {
    return queryNativeHost(body);
  }
  throw new Error('Duytai daemon unreachable');
}

function notify(title, message) {
  try {
    chrome.notifications.create({
      type: 'basic',
      iconUrl: chrome.runtime.getURL('icons/icon48.png'),
      title, message
    }, safeErr);
  } catch (_) {}
}

const notifiedJobIds = new Set();

async function loadNotifiedJobIds() {
  try {
    if (chrome.storage && chrome.storage.session) {
      const data = await chrome.storage.session.get('notifiedJobIds');
      if (data && Array.isArray(data.notifiedJobIds)) {
        for (const id of data.notifiedJobIds) notifiedJobIds.add(id);
      }
    }
  } catch (_) {}
}

async function saveNotifiedJobIds() {
  try {
    if (chrome.storage && chrome.storage.session) {
      const arr = Array.from(notifiedJobIds).slice(-300);
      await chrome.storage.session.set({ notifiedJobIds: arr });
    }
  } catch (_) {}
}

chrome.notifications.onClicked.addListener(async (notifId) => {
  if (typeof notifId === 'string' && notifId.startsWith('duytai-done-')) {
    const jobId = notifId.slice('duytai-done-'.length);
    if (jobId) {
      try {
        const token = await getApiToken(false, { allowWake: false }).catch(() => '');
        await fetchWithTimeout(`${API_BASE}/api/jobs/${encodeURIComponent(jobId)}/open-folder`, {
          method: 'POST',
          headers: authHeaders(token)
        }, 2500);
      } catch (_) {}
      try { chrome.notifications.clear(notifId, safeErr); } catch (_) {}
    }
  }
});

function scheduleFastPoll(delayMs = 3000) {
  if (fastPollTimer) clearTimeout(fastPollTimer);
  fastPollTimer = setTimeout(() => {
    fastPollTimer = null;
    checkCompletedJobs(false);
  }, delayMs);
}

async function checkCompletedJobs(initialOnly = false) {
  if (checkJobsInFlight) return;
  checkJobsInFlight = true;
  try {
    await loadNotifiedJobIds();
    const token = await getApiToken(false, { allowWake: false }).catch(() => '');
    const res = await fetchWithTimeout(API_JOBS, {
      headers: authHeaders(token)
    }, 2000);
    if (res.status === 401) {
      cachedApiToken = '';
      return;
    }
    if (!res.ok) return;
    const data = await res.json();
    if (!data || !Array.isArray(data.jobs)) return;

    let hasActive = false;
    let changed = false;
    for (const job of data.jobs) {
      if (ACTIVE_STATUSES.has(job.status)) hasActive = true;
      if (job.status === 'completed' && !notifiedJobIds.has(job.id)) {
        notifiedJobIds.add(job.id);
        changed = true;
        if (!initialOnly && job.endTime && (Date.now() - job.endTime < 45000)) {
          const notifId = `duytai-done-${job.id}`;
          chrome.notifications.create(notifId, {
            type: 'basic',
            iconUrl: chrome.runtime.getURL('icons/icon48.png'),
            title: '⚡ Tải xong bằng Duytai (64-Bit)',
            message: `${job.fileName || 'Tệp'}\n👉 Bấm vào đây để mở thư mục chứa tệp`,
            requireInteraction: true
          }, safeErr);
        }
      }
    }
    if (changed) await saveNotifiedJobIds();
    if (hasActive) scheduleFastPoll(3000);
  } catch (_) {
  } finally {
    checkJobsInFlight = false;
  }
}

function ensurePollAlarm() {
  try {
    if (chrome.alarms) {
      chrome.alarms.create(POLL_ALARM_NAME, { periodInMinutes: 1 });
    }
  } catch (_) {}
}

if (chrome.alarms && chrome.alarms.onAlarm) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === POLL_ALARM_NAME) {
      checkCompletedJobs(false);
    }
  });
}

checkCompletedJobs(true);
ensurePollAlarm();

async function handoff(url, opts) {
  try {
    await sendToDuytai(url, opts);
    scheduleFastPoll(2500);
    return { ok: true };
  } catch (e) {
    notify('Duytai 64-Bit', 'Không kết nối được Duytai (127.0.0.1:17890). Hãy mở ứng dụng Duytai.');
    return { ok: false, error: e.message };
  }
}

chrome.runtime.onInstalled.addListener(() => {
  ensurePollAlarm();
  chrome.contextMenus.removeAll(() => {
    safeErr();
    chrome.contextMenus.create({
      id: MENU_ID,
      title: 'Tải xuống bằng Duytai (Auto Max)',
      contexts: ['link', 'video', 'audio', 'image', 'page']
    }, safeErr);
    chrome.contextMenus.create({
      id: MENU_GRABBER_ID,
      title: '🕷️ Tải tất cả liên kết trên trang với Duytai',
      contexts: ['page']
    }, safeErr);
    chrome.contextMenus.create({
      id: MENU_REFRESH_ID,
      title: 'Dùng link này để tải tiếp trong Duytai',
      contexts: ['link']
    }, safeErr);
  });
});

async function refreshExpiredFromBrowser(url, tab) {
  const token = await getApiToken(false, { allowWake: false });
  const listing = await fetchWithTimeout(API_JOBS, { headers: authHeaders(token) });
  if (!listing.ok) throw new Error('Không đọc được lượt tải đang chờ link');
  const { jobs } = await listing.json();
  const fresh = new URL(url);
  const matches = (jobs || []).filter((job) => {
    if (!job.idm?.linkExpired || !['paused', 'error'].includes(job.status)) return false;
    try {
      const previous = new URL(job.finalUrl || job.url);
      return previous.origin === fresh.origin && previous.pathname === fresh.pathname;
    } catch { return false; }
  });
  if (matches.length !== 1) throw new Error('Mở ứng dụng và chọn đúng lượt tải cần cập nhật link');
  const headers = await buildHeaders(url, tab?.url, tab?.cookieStoreId);
  const endpoint = `${API_JOBS}/${encodeURIComponent(matches[0].id)}/refresh-url`;
  const res = await fetchWithTimeout(endpoint, {
    method: 'POST',
    headers: authHeaders(token, { 'Content-Type': 'application/json' }),
    body: JSON.stringify({ url, headers, headersOrigin: fresh.origin })
  }, 15000);
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || 'Không thể xác minh link mới');
  scheduleFastPoll(2500);
  notify('Duytai', 'Đã xác minh link mới và tiếp tục tải');
}

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const cookieStoreId = tab && tab.cookieStoreId;
  if (info.menuItemId === MENU_ID) {
    const url = info.linkUrl || info.srcUrl || info.pageUrl;
    if (url && isValidExternalHttpUrl(url)) {
      handoff(url, { referrer: tab && tab.url, cookieStoreId, source: 'Menu chuột phải Trình duyệt' });
    }
  } else if (info.menuItemId === MENU_REFRESH_ID && isValidExternalHttpUrl(info.linkUrl || '')) {
    await refreshExpiredFromBrowser(info.linkUrl, tab).catch((err) => notify('Duytai', err.message));
  } else if (info.menuItemId === MENU_GRABBER_ID && tab && tab.url) {
    await getApiToken(false, { allowWake: true }).catch(() => '');
    chrome.tabs.create({ url: `${API_BASE}/?grab=${encodeURIComponent(tab.url)}` }, safeErr);
  }
});

const recentHandoffs = new Map();
const bypassFallbackUrls = new Map();
const inFlightNonGetRequests = new Map(); // requestId -> { url, tabId, ts }
const recentNonGetRequests = new Map(); // P1-13: protect POST/PUT/non-GET downloads from destructive cancel
const NON_GET_GRACE_MS = 120000;
const tabMediaRegistry = new Map(); // P0-08: cross-frame webRequest media candidates by tabId
const MAX_MEDIA_PER_TAB = 20;
const MEDIA_SEGMENT_EXCLUDE_RE = /(?:\.(?:ts|m4s|cmfv|cmfa)(?:$|[?#])|[?&](?:bytestart|sq)=)/i;
const STREAM_MANIFEST_URL_RE = /\.(?:m3u8|mpd)(?:$|[?#])/i;
const STREAM_MANIFEST_MIME_RE = /^(?:application\/(?:vnd\.apple\.mpegurl|x-mpegurl|dash\+xml)|audio\/(?:x-)?mpegurl)/i;
const DIRECT_MEDIA_MIME_RE = /^(?:video|audio)\//i;
const MIN_DIRECT_MEDIA_BYTES = 1024 * 1024;

function persistNonGetUrls() {
  try {
    if (chrome.storage && chrome.storage.session) {
      const entries = Array.from(recentNonGetRequests.entries()).slice(-100);
      chrome.storage.session.set({ nonGetProtected: entries }, safeErr);
    }
  } catch (_) {}
}

async function hydrateNonGetUrls() {
  try {
    if (chrome.storage && chrome.storage.session) {
      const data = await chrome.storage.session.get('nonGetProtected');
      if (data && Array.isArray(data.nonGetProtected)) {
        const now = Date.now();
        for (const [k, ts] of data.nonGetProtected) {
          if (now - ts <= NON_GET_GRACE_MS && !recentNonGetRequests.has(k)) {
            recentNonGetRequests.set(k, ts);
          }
        }
      }
    }
  } catch (_) {}
}
hydrateNonGetUrls().catch(() => {});

function touchNonGetKey(key, ts = Date.now()) {
  if (recentNonGetRequests.has(key)) recentNonGetRequests.delete(key);
  recentNonGetRequests.set(key, ts);
  while (recentNonGetRequests.size > 500) {
    const firstKey = recentNonGetRequests.keys().next().value;
    if (!firstKey) break;
    recentNonGetRequests.delete(firstKey);
  }
}

function recordTabMedia(tabId, entry) {
  if (!Number.isInteger(tabId) || tabId < 0 || !entry || !entry.url) return;
  let list = tabMediaRegistry.get(tabId);
  if (!list) {
    list = [];
    tabMediaRegistry.set(tabId, list);
  }
  const existing = list.find(it => it.url === entry.url);
  if (existing) {
    if (entry.sizeBytes > (existing.sizeBytes || 0)) existing.sizeBytes = entry.sizeBytes;
    if (entry.label && !existing.label) existing.label = entry.label;
    return;
  }
  list.unshift(entry);
  if (list.length > MAX_MEDIA_PER_TAB) list.length = MAX_MEDIA_PER_TAB;
  try {
    if (chrome.action && chrome.action.setBadgeText) {
      chrome.action.setBadgeText({ tabId, text: String(list.length) }, safeErr);
      chrome.action.setBadgeBackgroundColor({ tabId, color: '#0284c7' }, safeErr);
    }
  } catch (_) {}
}

function clearTabMedia(tabId) {
  if (!tabMediaRegistry.has(tabId)) return;
  tabMediaRegistry.delete(tabId);
  try {
    if (chrome.action && chrome.action.setBadgeText) {
      chrome.action.setBadgeText({ tabId, text: '' }, safeErr);
    }
  } catch (_) {}
}

if (chrome.tabs && chrome.tabs.onRemoved) {
  chrome.tabs.onRemoved.addListener(tabId => clearTabMedia(tabId));
}
if (chrome.tabs && chrome.tabs.onUpdated) {
  chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
    if (changeInfo.status === 'loading' && changeInfo.url) clearTabMedia(tabId);
  });
}

if (chrome.webRequest) {
  chrome.webRequest.onBeforeRequest.addListener(details => {
    if (!details || !details.url) return;
    if (details.method && details.method.toUpperCase() !== 'GET' && details.method.toUpperCase() !== 'HEAD') {
      const now = pruneMap(recentNonGetRequests, NON_GET_GRACE_MS);
      if (details.requestId) {
        inFlightNonGetRequests.set(details.requestId, { url: details.url, tabId: details.tabId, ts: now });
      }
      touchNonGetKey(`${details.tabId}|${details.url}`, now);
      touchNonGetKey(details.url, now);
      persistNonGetUrls();
    }
  }, { urls: ['<all_urls>'], types: ['main_frame', 'sub_frame', 'xmlhttprequest', 'other'] });

  const finalizeNonGet = details => {
    if (!details || !details.requestId) return;
    const rec = inFlightNonGetRequests.get(details.requestId);
    if (!rec) return;
    inFlightNonGetRequests.delete(details.requestId);
    const now = Date.now();
    touchNonGetKey(`${rec.tabId}|${rec.url}`, now);
    touchNonGetKey(rec.url, now);
    persistNonGetUrls();
  };
  if (chrome.webRequest.onCompleted) chrome.webRequest.onCompleted.addListener(finalizeNonGet, { urls: ['<all_urls>'] });
  if (chrome.webRequest.onErrorOccurred) chrome.webRequest.onErrorOccurred.addListener(finalizeNonGet, { urls: ['<all_urls>'] });

  chrome.webRequest.onHeadersReceived.addListener(details => {
    if (!details || !isValidExternalHttpUrl(details.url) || details.tabId < 0) return;
    if (details.method && details.method.toUpperCase() !== 'GET') return; // #22: never offer non-GET bodies as replayable GET streams
    if (details.statusCode < 200 || details.statusCode >= 300) return;
    const url = details.url;
    if (MEDIA_SEGMENT_EXCLUDE_RE.test(url)) return;
    const hdrs = details.responseHeaders || [];
    let mime = '';
    let contentLen = 0;
    for (const h of hdrs) {
      const n = String(h.name || '').toLowerCase();
      if (n === 'content-type') mime = String(h.value || '').split(';')[0].trim().toLowerCase();
      else if (n === 'content-length') contentLen = parseInt(h.value, 10) || 0;
    }
    const isManifestMime = STREAM_MANIFEST_MIME_RE.test(mime);
    const isManifestUrl = STREAM_MANIFEST_URL_RE.test(url);
    const isDirectMedia = DIRECT_MEDIA_MIME_RE.test(mime) && contentLen >= MIN_DIRECT_MEDIA_BYTES;
    if (!isManifestMime && !isManifestUrl && !isDirectMedia) return;

    const kind = (mime.includes('dash') || /\.mpd(?:$|[?#])/i.test(url))
      ? 'dash'
      : ((isManifestMime || /\.m3u8(?:$|[?#])/i.test(url)) ? 'hls' : 'direct');
    let label = kind.toUpperCase();
    try {
      const base = new URL(url).pathname.split('/').pop() || '';
      const resM = /(\d{3,4}p|\d+k)/i.exec(base);
      if (resM) label = `${kind.toUpperCase()} ${resM[1]}`;
      else if (base && base.length <= 42) label = base;
    } catch (_) {}
    recordTabMedia(details.tabId, {
      url,
      type: kind,
      mime: mime || (kind === 'hls' ? 'application/vnd.apple.mpegurl' : kind === 'dash' ? 'application/dash+xml' : 'video/mp4'),
      sizeBytes: contentLen,
      frameId: details.frameId || 0,
      label,
      detectedAt: Date.now()
    });
  }, { urls: ['<all_urls>'] }, ['responseHeaders']);
}

function isNonGetDownload(item) {
  pruneMap(recentNonGetRequests, NON_GET_GRACE_MS);
  const urls = [item.url, item.finalUrl].filter(Boolean);
  for (const rec of inFlightNonGetRequests.values()) {
    if (urls.includes(rec.url)) return true;
  }
  for (const u of urls) {
    if (recentNonGetRequests.has(u)) return true;
    for (const key of recentNonGetRequests.keys()) {
      if (key.endsWith(`|${u}`)) return true;
    }
  }
  return false;
}

function pruneMap(map, ttlMs) {
  const now = Date.now();
  for (const [k, ts] of map) {
    if (now - ts > ttlMs) map.delete(k);
  }
  return now;
}

function markRecentlyHandled(url) {
  const now = pruneMap(recentHandoffs, 4000);
  recentHandoffs.set(url, now);
}

function isRecentlyHandled(url) {
  pruneMap(recentHandoffs, 4000);
  return recentHandoffs.has(url);
}

function markBypassFallback(url) {
  const now = pruneMap(bypassFallbackUrls, 8000);
  bypassFallbackUrls.set(url, now);
}

function consumeBypassFallback(url) {
  pruneMap(bypassFallbackUrls, 8000);
  if (!bypassFallbackUrls.has(url)) return false;
  bypassFallbackUrls.delete(url);
  return true;
}

async function resolveDownloadCookieStoreId(item) {
  if (!item || !item.incognito) return undefined;
  try {
    const stores = await chrome.cookies.getAllCookieStores();
    const inc = stores.find(s => s.id && s.id !== '0');
    return inc ? inc.id : undefined;
  } catch (_) {
    return undefined;
  }
}

// Tier-2 Bắt link động / Meta-refresh: Pause ngay lập tức, chuyển sang Duytai rồi Cancel + Erase sạch khỏi lịch sử Chrome.
chrome.downloads.onCreated.addListener(async item => {
  if (!item || item.byExtensionId || (item.state && item.state !== 'in_progress')) return;
  if (item.startTime) {
    const startedMs = Date.parse(item.startTime);
    if (Number.isFinite(startedMs) && Math.abs(Date.now() - startedMs) > 12000) return;
  }
  if (item.totalBytes > 0 && item.bytesReceived >= item.totalBytes) return;
  if (!(await enabled())) return;
  const origUrl = item.url || '';
  const url = item.finalUrl || origUrl;
  if (!isValidExternalHttpUrl(url)) return;
  if (consumeBypassFallback(url) || (origUrl && origUrl !== url && consumeBypassFallback(origUrl))) return;
  const isHtmlOnly = item.mime && /^(text\/html|application\/xhtml\+xml)$/i.test(item.mime) && !EXT_RE.test(url) && !EXT_RE.test(item.filename || '');
  if (isHtmlOnly) return;
  // P1-13: Never cancel non-replayable POST/PUT downloads (hydrate persisted list after SW wake)
  await hydrateNonGetUrls();
  if (isNonGetDownload(item)) return;

  // Pause socket Chrome ngay lập tức để không tải song song tốn băng thông
  try { chrome.downloads.pause(item.id, safeErr); } catch (_) {}

  if (isRecentlyHandled(url) || (origUrl && origUrl !== url && isRecentlyHandled(origUrl))) {
    chrome.downloads.cancel(item.id, () => {
      safeErr();
      chrome.downloads.erase({ id: item.id }, safeErr);
    });
    return;
  }

  let effectiveReferrer = item.referrer || '';
  try {
    if (origUrl && item.finalUrl) {
      const origParsed = new URL(origUrl);
      const finalParsed = new URL(item.finalUrl);
      if (origParsed.origin !== finalParsed.origin) {
        const isDowngrade = origParsed.protocol === 'https:' && finalParsed.protocol === 'http:';
        effectiveReferrer = isDowngrade ? '' : `${origParsed.origin}/`;
      }
    }
  } catch (_) {}

  const fname = item.filename ? item.filename.split(/[\\/]/).pop() : '';
  const cleanFname = isGenericName(fname) ? '' : fname;
  const cookieStoreId = await resolveDownloadCookieStoreId(item);
  const r = await handoff(url, { referrer: effectiveReferrer, fileName: cleanFname, cookieStoreId, source: 'Tự động bắt link Trình duyệt' });
  if (r.ok) {
    markRecentlyHandled(url);
    if (origUrl && origUrl !== url) markRecentlyHandled(origUrl);
    chrome.downloads.cancel(item.id, () => {
      safeErr();
      chrome.downloads.erase({ id: item.id }, safeErr);
    });
  } else {
    try { chrome.downloads.resume(item.id, safeErr); } catch (_) {}
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg && msg.type === 'get-tab-media') {
    const resolveTabId = async () => {
      if (Number.isInteger(msg.tabId) && msg.tabId >= 0) return msg.tabId;
      if (sender && sender.tab && Number.isInteger(sender.tab.id)) return sender.tab.id;
      const tabs = await chrome.tabs.query({ active: true, currentWindow: true }).catch(() => []);
      return tabs && tabs[0] ? tabs[0].id : -1;
    };
    resolveTabId().then(tid => {
      const items = tid >= 0 ? (tabMediaRegistry.get(tid) || []) : [];
      sendResponse({ ok: true, tabId: tid, items });
    }).catch(() => sendResponse({ ok: false, items: [] }));
    return true;
  }
  if (msg && msg.type === 'get-token') {
    const extPrefix = chrome.runtime.getURL('');
    const isExtensionPage = Boolean(
      sender &&
      sender.id === chrome.runtime.id &&
      !sender.tab &&
      String(sender.url || '').startsWith(extPrefix)
    );
    if (!isExtensionPage) {
      sendResponse({ token: '' });
      return false;
    }
    getApiToken(!!msg.refresh, { allowWake: false }).then(token => sendResponse({ token })).catch(() => sendResponse({ token: '' }));
    return true;
  }
  if (msg && msg.type === 'download' && msg.url) {
    if (!isValidExternalHttpUrl(msg.url)) {
      sendResponse({ ok: false, error: 'URL không hợp lệ' });
      return false;
    }
    handoff(msg.url, {
      referrer: msg.referrer || (sender.tab && sender.tab.url),
      fileName: isGenericName(msg.fileName) ? '' : msg.fileName,
      cookieStoreId: sender.tab && sender.tab.cookieStoreId,
      videoQuality: msg.videoQuality || '',
      source: msg.source || 'Thanh nổi Bắt Video/Link Duytai'
    }).then(r => {
      if (r.ok) {
        markRecentlyHandled(msg.url);
      } else if (msg.preClick) {
        markBypassFallback(msg.url);
      }
      sendResponse(r);
    });
    return true;
  }
});
