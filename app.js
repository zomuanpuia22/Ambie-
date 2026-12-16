(() => {
  "use strict";

  // =========================================================
  // KNOWLEDGE BASES & HEURISTIC TABLES
  // =========================================================
  const TARGETED_BRANDS = [
    { name: "PayPal", domain: "paypal.com", tokens: ["paypal"] },
    { name: "Google", domain: "google.com", tokens: ["google", "gmail", "youtube"] },
    { name: "Microsoft", domain: "microsoft.com", tokens: ["microsoft", "office365", "outlook", "onedrive"] },
    { name: "Apple", domain: "apple.com", tokens: ["apple", "icloud"] },
    { name: "Amazon", domain: "amazon.com", tokens: ["amazon", "aws"] },
    { name: "Netflix", domain: "netflix.com", tokens: ["netflix"] },
    { name: "GitHub", domain: "github.com", tokens: ["github"] },
    { name: "Instagram", domain: "instagram.com", tokens: ["instagram"] },
    { name: "Facebook", domain: "facebook.com", tokens: ["facebook", "meta"] },
    { name: "Chase", domain: "chase.com", tokens: ["chase"] },
    { name: "Binance", domain: "binance.com", tokens: ["binance", "coinbase", "metamask"] },
    { name: "SBI", domain: "onlinesbi.sbi", tokens: ["onlinesbi", "sbionline", "sbi"] },
    { name: "HDFC", domain: "hdfcbank.com", tokens: ["hdfcbank", "hdfc"] },
    { name: "IndiaPost", domain: "indiapost.gov.in", tokens: ["indiapost"] },
    { name: "Paytm", domain: "paytm.com", tokens: ["paytm"] },
    { name: "DHL", domain: "dhl.com", tokens: ["dhl"] }
  ];

  const TRUSTED_EXACT_DOMAINS = new Set([
    "paypal.com", "google.com", "gmail.com", "youtube.com",
    "microsoft.com", "live.com", "outlook.com", "apple.com",
    "icloud.com", "amazon.com", "amazon.in", "netflix.com",
    "github.com", "instagram.com", "facebook.com", "chase.com",
    "binance.com", "coinbase.com", "onlinesbi.sbi", "hdfcbank.com",
    "indiapost.gov.in", "paytm.com", "dhl.com", "wikipedia.org",
    "mozilla.org", "cloudflare.com"
  ]);

  const HIGH_RISK_TLDS = new Set([
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "mov",
    "click", "work", "loan", "win", "bid", "buzz", "rest", "cam"
  ]);

  const URL_SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "rb.gy"
  ]);

  const PHISHING_KEYWORDS = [
    "verify", "verification", "urgent", "suspend", "suspended", "locked",
    "unlock", "security-alert", "signin", "login", "auth", "oauth",
    "kyc", "wallet", "claim", "prize", "bonus", "giveaway", "refund",
    "confirm", "update-billing", "redelivery", "recover", "reset", "netbanking"
  ];

  const MESSAGE_PANIC_PHRASES = [
    "disconnected tonight", "will be cut", "temporarily blocked", "permanent freeze",
    "within 2 hours", "immediately", "urgent", "last warning", "legal action",
    "pending pan kyc", "update kyc", "incomplete address", "redelivery fee",
    "account suspended", "unusual activity", "claim your prize", "expire today",
    "penalty", "power cut", "electricity power"
  ];

  const REDIRECT_PARAM_KEYS = ["redirect", "next", "url", "target", "dest", "goto", "continue", "return_to"];

  const MULTI_PART_SUFFIXES = new Set([
    "co.uk", "org.uk", "ac.uk", "co.in", "org.in", "net.in",
    "gov.in", "com.au", "co.jp", "com.br", "co.za"
  ]);

  const LAB_FLAGS = {
    1: {
      badge: "RED FLAG #1",
      title: "Subdomain Spoofing & Risky TLD",
      desc: "Even though secure.novapay.com appears at the start of the address bar, the actual registered domain is account-verification-portal.xyz—the label pair right before the first single slash (/).",
      tip: "Read domains from right to left starting at the first single /. Everything before the main domain is a subdomain controlled entirely by whoever owns the .xyz domain."
    },
    2: {
      badge: "RED FLAG #2",
      title: "Artificial Urgency & Countdown Pressure",
      desc: "A ticking timer threatening immediate permanent suspension is a psychological trigger engineered to induce panic and stop you from inspecting the URL.",
      tip: "Legitimate banks and payment platforms rarely lock accounts behind a 5-minute countdown link sent via unsolicited messages."
    },
    3: {
      badge: "RED FLAG #3",
      title: "Sensitive Credential Over-Collection & Awkward Phrasing",
      desc: "Asking for both your account password AND your 4-digit ATM PIN on a web login page—combined with stiff phrasing like 'Kindly Re-Confirm'—is a classic credential-harvesting telltale.",
      tip: "No legitimate online login asks for your ATM PIN, CVV, or crypto seed phrase just to verify an email alert."
    },
    4: {
      badge: "RED FLAG #4",
      title: "Fake 'Verified Secure' Trust Badges",
      desc: "Scam pages paste static green checkmarks and '256-Bit Verified Secure' stickers directly inside the page HTML. Anyone can draw a badge or padlock image on a fake page.",
      tip: "Ignore security seals inside the webpage body; trust only the verified domain identity in your browser's address bar."
    },
    5: {
      badge: "RED FLAG #5",
      title: "Harvesting Submit Trap",
      desc: "Clicking 'Verify Identity Immediately' submits your password and PIN directly to an attacker-controlled server—often redirecting to the real site afterward so you never notice.",
      tip: "If a form behaves oddly or asks for unusual details, close the tab and open the official website via your own bookmark."
    },
    6: {
      badge: "RED FLAG #6",
      title: "Dead or Decoy Footer Links",
      desc: "Many phishing kits clone the header and login box while leaving footer links like 'Help Center' or 'Privacy Policy' pointing to '#' or broken paths.",
      tip: "Hovering over secondary links on a suspicious page often reveals placeholder '#' anchors or mismatched external domains."
    }
  };

  const QUIZ_QUESTIONS = [
    {
      scenario: "An SMS warns that your DHL parcel could not be delivered and asks for a small redelivery fee via:",
      url: "https://dhl-express.parcel-redelivery-fee.top/track?id=8821",
      answer: "fake",
      explanation: "Fake! 'dhl-express' is only a subdomain. The real owner is 'parcel-redelivery-fee.top', using a high-abuse .top domain and parcel urgency."
    },
    {
      scenario: "You clicked the sign-in button from your saved developer bookmark:",
      url: "https://github.com/login?return_to=%2Fsettings%2Fsecurity",
      answer: "legit",
      explanation: "Legitimate! The registered domain right before the first '/' is exactly github.com over HTTPS with standard GitHub login routing."
    },
    {
      scenario: "An email claims someone logged into your Microsoft account from abroad:",
      url: "https://micros0ft-security-alert.com/verify-session",
      answer: "fake",
      explanation: "Fake! Look closely at 'micros0ft'—it replaces the letter 'o' with a zero ('0'), a classic typosquatting trick."
    },
    {
      scenario: "A tech support chat sends you a direct link to authorize your Google Drive:",
      url: "https://accounts.google.com@198.51.100.42:8443/oauth",
      answer: "fake",
      explanation: "Fake! Because of the '@' symbol, 'accounts.google.com' is treated as a dummy username—your browser actually connects to the raw IP 198.51.100.42."
    },
    {
      scenario: "You want to check your Apple cloud storage via your browser:",
      url: "https://www.icloud.com/storage",
      answer: "legit",
      explanation: "Legitimate! The registered domain is icloud.com over HTTPS, with no spoofing characters, unusual ports, or deceptive subdomains."
    },
    {
      scenario: "A social media ad offers an urgent crypto bonus if you connect your wallet:",
      url: "https://xn--pple-43d.com/airdrop-claim?urgent=1",
      answer: "fake",
      explanation: "Fake! The 'xn--' prefix indicates a Punycode IDN homograph domain mimicking 'apple.com' with non-ASCII lookalike characters, paired with 'airdrop-claim' urgency."
    }
  ];

  // =========================================================
  // DOM REFERENCES
  // =========================================================
  const els = {
    navPills: document.querySelectorAll(".nav-pill"),
    tabPanels: document.querySelectorAll(".tab-panel"),
    modeTabs: document.querySelectorAll(".mode-tab"),
    modePanels: document.querySelectorAll(".mode-panel"),

    // Mode 1: URL
    scanForm: document.getElementById("scanForm"),
    urlInput: document.getElementById("urlInput"),
    protocolPreview: document.getElementById("protocolPreview"),
    clearUrlBtn: document.getElementById("clearUrlBtn"),
    presetChips: document.querySelectorAll(".preset-chip:not(.sms-preset)"),
    scanProgress: document.getElementById("scanProgress"),
    scanStepLabel: document.getElementById("scanStepLabel"),
    totalScansCount: document.getElementById("totalScansCount"),

    // Mode 2: SMS / WhatsApp
    smsInput: document.getElementById("smsInput"),
    smsPresets: document.querySelectorAll(".sms-preset"),
    analyzeSmsBtn: document.getElementById("analyzeSmsBtn"),
    smsPanicBadge: document.getElementById("smsPanicBadge"),
    smsHighlightedText: document.getElementById("smsHighlightedText"),
    extractedLinksWrap: document.getElementById("extractedLinksWrap"),

    // Mode 3: OCR
    ocrDropzone: document.getElementById("ocrDropzone"),
    ocrFileInput: document.getElementById("ocrFileInput"),
    ocrBrowseBtn: document.getElementById("ocrBrowseBtn"),
    ocrDemoBtn: document.getElementById("ocrDemoBtn"),
    ocrStatusPill: document.getElementById("ocrStatusPill"),
    ocrProgressBar: document.getElementById("ocrProgressBar"),
    ocrProgressFill: document.getElementById("ocrProgressFill"),
    ocrThumbFrame: document.getElementById("ocrThumbFrame"),
    ocrTextLog: document.getElementById("ocrTextLog"),
    ocrLinksWrap: document.getElementById("ocrLinksWrap"),

    // Mode 4: QR Quishing
    qrDropzone: document.getElementById("qrDropzone"),
    qrFileInput: document.getElementById("qrFileInput"),
    qrBrowseBtn: document.getElementById("qrBrowseBtn"),
    qrCameraBtn: document.getElementById("qrCameraBtn"),
    qrDemoBtn: document.getElementById("qrDemoBtn"),
    qrStatusPill: document.getElementById("qrStatusPill"),
    qrThumbFrame: document.getElementById("qrThumbFrame"),
    qrVideo: document.getElementById("qrVideo"),
    qrEmptyLabel: document.getElementById("qrEmptyLabel"),
    qrPayloadBox: document.getElementById("qrPayloadBox"),
    qrTypeNote: document.getElementById("qrTypeNote"),

    // 4 Pillars
    pillarLookalike: document.getElementById("pillar-lookalike"),
    pillarSsl: document.getElementById("pillar-ssl"),
    pillarTraps: document.getElementById("pillar-traps"),
    pillarUrgency: document.getElementById("pillar-urgency"),
    p1Badge: document.getElementById("p1Badge"),
    p2Badge: document.getElementById("p2Badge"),
    p3Badge: document.getElementById("p3Badge"),
    p4Badge: document.getElementById("p4Badge"),
    p1Text: document.getElementById("p1Text"),
    p2Text: document.getElementById("p2Text"),
    p3Text: document.getElementById("p3Text"),
    p4Text: document.getElementById("p4Text"),

    // Results
    verdictCard: document.getElementById("verdictCard"),
    verdictPill: document.getElementById("verdictPill"),
    gaugeArc: document.getElementById("gaugeArc"),
    riskScoreValue: document.getElementById("riskScoreValue"),
    verdictTitle: document.getElementById("verdictTitle"),
    verdictDesc: document.getElementById("verdictDesc"),
    trueHostValue: document.getElementById("trueHostValue"),
    whoisLookupLink: document.getElementById("whoisLookupLink"),
    crtLookupLink: document.getElementById("crtLookupLink"),
    adviceList: document.getElementById("adviceList"),

    xrayRibbon: document.getElementById("xrayRibbon"),
    xrayInspector: document.getElementById("xrayInspector"),
    matrixSummary: document.getElementById("matrixSummary"),
    checksGrid: document.getElementById("checksGrid"),
    historyList: document.getElementById("historyList"),
    clearHistoryBtn: document.getElementById("clearHistoryBtn"),

    // Backend Telemetry & Status
    backendStatusLed: document.getElementById("backendStatusLed"),
    backendStatusText: document.getElementById("backendStatusText"),
    deepScanToggle: document.getElementById("deepScanToggle"),
    telemetryModeBadge: document.getElementById("telemetryModeBadge"),
    telDnsVal: document.getElementById("telDnsVal"),
    telSslVal: document.getElementById("telSslVal"),
    telRdapVal: document.getElementById("telRdapVal"),
    telDomVal: document.getElementById("telDomVal"),

    // Lab
    mockBrowser: document.getElementById("mockBrowser"),
    toggleLabXrayBtn: document.getElementById("toggleLabXrayBtn"),
    labFoundCount: document.getElementById("labFoundCount"),
    labFlagBadge: document.getElementById("labFlagBadge"),
    labFlagTitle: document.getElementById("labFlagTitle"),
    labFlagDesc: document.getElementById("labFlagDesc"),
    labFlagTip: document.getElementById("labFlagTip"),
    labFlagList: document.getElementById("labFlagList"),
    hotspotPins: document.querySelectorAll(".hotspot-pin"),
    mockCountdown: document.getElementById("mockCountdown"),

    // Quiz
    quizNavBadge: document.getElementById("quizNavBadge"),
    quizRoundText: document.getElementById("quizRoundText"),
    quizScoreText: document.getElementById("quizScoreText"),
    quizStreakText: document.getElementById("quizStreakText"),
    quizProgressFill: document.getElementById("quizProgressFill"),
    quizQuestionStage: document.getElementById("quizQuestionStage"),
    quizSummaryStage: document.getElementById("quizSummaryStage"),
    quizScenario: document.getElementById("quizScenario"),
    quizUrlBox: document.getElementById("quizUrlBox"),
    quizActions: document.getElementById("quizActions"),
    quizFeedback: document.getElementById("quizFeedback"),
    feedbackBadge: document.getElementById("feedbackBadge"),
    feedbackText: document.getElementById("feedbackText"),
    nextQuestionBtn: document.getElementById("nextQuestionBtn"),
    quizRankBadge: document.getElementById("quizRankBadge"),
    quizFinalTitle: document.getElementById("quizFinalTitle"),
    quizFinalDesc: document.getElementById("quizFinalDesc"),
    restartQuizBtn: document.getElementById("restartQuizBtn")
  };

  let activeInputMode = "url";
  const API_BASE = window.location.protocol.startsWith("http") ? "" : "http://127.0.0.1:8000";
  let backendOnline = false;

  async function apiFetch(path, options = {}, timeoutMs = 9000) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetch(`${API_BASE}${path}`, {
        ...options,
        signal: controller.signal
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      return await resp.json();
    } finally {
      clearTimeout(timer);
    }
  }

  function setBackendStatus(online, totalLogged = null) {
    backendOnline = online;
    if (!els.backendStatusText || !els.backendStatusLed) return;
    if (online) {
      els.backendStatusLed.classList.remove("offline");
      els.backendStatusText.textContent = "API: LIVE DEEP PROBE";
      if (typeof totalLogged === "number") {
        els.totalScansCount.textContent = String(totalLogged);
      }
    } else {
      els.backendStatusLed.classList.add("offline");
      els.backendStatusText.textContent = "CLIENT FALLBACK MODE";
    }
  }

  // =========================================================
  // UTILITIES & TEXT / URL EXTRACTION
  // =========================================================
  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function levenshtein(a, b) {
    const m = a.length;
    const n = b.length;
    const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
    for (let i = 0; i <= m; i++) dp[i][0] = i;
    for (let j = 0; j <= n; j++) dp[0][j] = j;
    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      }
    }
    return dp[m][n];
  }

  function normalizeLeet(str) {
    return str
      .toLowerCase()
      .replace(/0/g, "o")
      .replace(/1/g, "l")
      .replace(/3/g, "e")
      .replace(/4/g, "a")
      .replace(/5/g, "s")
      .replace(/7/g, "t")
      .replace(/rn/g, "m")
      .replace(/vv/g, "w");
  }

  function shannonEntropy(str) {
    if (!str) return 0;
    const counts = {};
    for (const ch of str) counts[ch] = (counts[ch] || 0) + 1;
    let ent = 0;
    const len = str.length;
    for (const k in counts) {
      const p = counts[k] / len;
      ent -= p * Math.log2(p);
    }
    return ent;
  }

  function isIpAddress(host) {
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) return true;
    if (/^\[?[0-9a-fA-F:]+\]?$/.test(host) && host.includes(":")) return true;
    if (/^0x[0-9a-fA-F]+$/i.test(host) || /^\d{8,12}$/.test(host)) return true;
    return false;
  }

  function splitDomainParts(hostname) {
    if (isIpAddress(hostname)) {
      return { subdomain: "", registrableDomain: hostname, sld: hostname, tld: "" };
    }
    const clean = hostname.replace(/\.+$/, "").toLowerCase();
    const parts = clean.split(".").filter(Boolean);
    if (parts.length <= 1) {
      return { subdomain: "", registrableDomain: clean, sld: clean, tld: "" };
    }
    const lastTwo = parts.slice(-2).join(".");
    if (parts.length >= 3 && MULTI_PART_SUFFIXES.has(lastTwo)) {
      return {
        subdomain: parts.slice(0, -3).join("."),
        registrableDomain: parts.slice(-3).join("."),
        sld: parts[parts.length - 3],
        tld: lastTwo
      };
    }
    return {
      subdomain: parts.slice(0, -2).join("."),
      registrableDomain: parts.slice(-2).join("."),
      sld: parts[parts.length - 2],
      tld: parts[parts.length - 1]
    };
  }

  function parseTargetUrl(rawInput) {
    const trimmed = rawInput.trim();
    if (!trimmed) return null;

    const hadExplicitScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
    const candidate = hadExplicitScheme ? trimmed : `https://${trimmed}`;

    try {
      const parsed = new URL(candidate);
      if (!parsed.hostname || !parsed.hostname.includes(".")) {
        if (!isIpAddress(parsed.hostname)) return null;
      }
      return {
        raw: trimmed,
        hadExplicitScheme,
        parsed,
        protocol: parsed.protocol.replace(":", ""),
        username: parsed.username,
        password: parsed.password,
        hostname: parsed.hostname.toLowerCase(),
        port: parsed.port,
        pathname: parsed.pathname,
        search: parsed.search,
        hash: parsed.hash
      };
    } catch {
      return null;
    }
  }

  function extractUrlsFromText(text) {
    const matches = new Set();
    // 1. Explicit http(s)://...
    const explicitRegex = /https?:\/\/[^\s"'<>()]+/gi;
    for (const m of text.match(explicitRegex) || []) {
      matches.add(m.replace(/[.,;!?)]+$/, ""));
    }
    // 2. Bare domains with TLD or path (e.g. bit.ly/3xPower or sbi-kyc.xyz)
    const bareRegex = /\b(?:[a-z0-9-]+\.)+(?:com|org|net|in|xyz|top|tk|ml|ga|cf|gq|ly|co|io|info|biz|ru|gov|edu|sbi|zip|mov)(?:\/[^\s"'<>()]*)?/gi;
    for (const m of text.match(bareRegex) || []) {
      const clean = m.replace(/[.,;!?)]+$/, "");
      const alreadyIncluded = [...matches].some((full) => full.toLowerCase().includes(clean.toLowerCase()));
      if (!alreadyIncluded) matches.add(clean);
    }
    return [...matches];
  }

  function detectPanicPhrases(text) {
    const lower = text.toLowerCase();
    return MESSAGE_PANIC_PHRASES.filter((phrase) => lower.includes(phrase));
  }

  function highlightTextSignals(text, urls, panicPhrases) {
    let html = escapeHtml(text);
    for (const url of urls) {
      const escapedUrl = escapeHtml(url);
      html = html.split(escapedUrl).join(`<span class="hl-url">${escapedUrl}</span>`);
    }
    for (const phrase of panicPhrases) {
      const escapedPhrase = escapeHtml(phrase);
      const regex = new RegExp(`(${escapedPhrase.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})`, "gi");
      html = html.replace(regex, `<span class="hl-panic">$1</span>`);
    }
    return html;
  }

  // =========================================================
  // CORE 4-PILLAR & 8-POINT HEURISTIC ENGINE
  // =========================================================
  function evaluateUrl(info, context = {}) {
    const {
      raw,
      hadExplicitScheme,
      parsed,
      protocol,
      username,
      password,
      hostname,
      port,
      pathname,
      search
    } = info;

    const domainParts = splitDomainParts(hostname);
    const { subdomain, registrableDomain, sld, tld } = domainParts;
    const isExactTrusted = TRUSTED_EXACT_DOMAINS.has(registrableDomain);
    const isIp = isIpAddress(hostname);
    const externalPanic = Array.isArray(context.panicPhrases) ? context.panicPhrases : [];
    const sourceLabel = context.sourceLabel || "Direct URL";

    let risk = 0;
    const checks = [];
    const advice = [];

    // Pillar trackers
    const p1 = { state: "pass", badge: "CLEAR", text: "No lookalike domain or homograph spoofing detected." };
    const p2 = { state: "pass", badge: "VERIFIED", text: "Encrypted HTTPS over a standard domain extension." };
    const p3 = { state: "pass", badge: "CLEAN", text: "No '@', raw IP, shortener, or open-redirect traps found." };
    const p4 = { state: "pass", badge: "CALM", text: "No high-pressure urgency or panic lure detected." };

    // 1. Transport Protocol, SSL & Port (Pillar 2 + Pillar 3)
    if (protocol !== "https") {
      risk += 18;
      p2.state = "fail";
      p2.badge = "NO SSL";
      p2.text = `Plain ${protocol.toUpperCase()} lacks SSL encryption. Verify WHOIS age before trusting.`;
      checks.push({
        name: "HTTPS & SSL Integrity",
        status: "fail",
        label: "UNENCRYPTED",
        detail: `Uses ${protocol.toUpperCase()} without SSL/TLS encryption. Never enter passwords or card details.`
      });
      advice.push("Do not submit credentials on plain HTTP sites; traffic can be intercepted or altered.");
    } else if (!hadExplicitScheme) {
      risk += 4;
      p2.state = "warn";
      p2.badge = "CHECK SSL";
      p2.text = "Protocol omitted; verify valid HTTPS & check domain registration age.";
      checks.push({
        name: "HTTPS & SSL Integrity",
        status: "warn",
        label: "SCHEME OMITTED",
        detail: "Input omitted http:// or https://. Always confirm the browser loads HTTPS with a trusted domain."
      });
    } else if (port && port !== "443" && port !== "80") {
      risk += 14;
      p3.state = "warn";
      p3.badge = `PORT :${port}`;
      p3.text = `Non-standard port :${port} detected—common in rogue login servers.`;
      checks.push({
        name: "HTTPS & SSL Integrity",
        status: "warn",
        label: `PORT :${port}`,
        detail: `Uses non-standard port :${port}, often seen on ad-hoc phishing servers.`
      });
    } else {
      checks.push({
        name: "HTTPS & SSL Integrity",
        status: "pass",
        label: "ENCRYPTED",
        detail: "HTTPS scheme detected. Remember: SSL encrypts transit, not domain authenticity—check WHOIS age."
      });
    }

    // 2. Host Masking (@), Raw IP & Open Redirect Params (Pillar 3)
    const redirectKeysFound = [];
    for (const key of REDIRECT_PARAM_KEYS) {
      if (parsed.searchParams.has(key)) redirectKeysFound.push(key);
    }
    const slashPos = raw.indexOf("/", 8);
    const hasAtMask = Boolean(username || password || (raw.includes("@") && raw.indexOf("@") < (slashPos === -1 ? raw.length : slashPos)));

    if (hasAtMask) {
      risk += 34;
      p3.state = "fail";
      p3.badge = "@ TRAP";
      p3.text = `Deceptive '@' credential mask hides true host (${hostname}).`;
      checks.push({
        name: "Host Masking & Redirect Traps",
        status: "fail",
        label: "@ USERINFO TRAP",
        detail: `Contains '@' before the real host (${hostname}). Browsers ignore text before '@'.`
      });
      advice.push("Treat any URL with '@' in the domain section as deceptive—everything before '@' is ignored.");
    } else if (isIp) {
      risk += 32;
      p3.state = "fail";
      p3.badge = "RAW IP";
      p3.text = `Connects to raw IP (${hostname}) instead of a registered domain.`;
      checks.push({
        name: "Host Masking & Redirect Traps",
        status: "fail",
        label: "RAW IP HOST",
        detail: `Connects directly to IP (${hostname}) instead of a verifiable domain name.`
      });
      advice.push("Legitimate consumer banks and services never ask you to log in on a bare IP address.");
    } else if (!isExactTrusted && redirectKeysFound.length > 0) {
      risk += 14;
      p3.state = "warn";
      p3.badge = "REDIRECT PARAM";
      p3.text = `Query parameter (?${redirectKeysFound[0]}=) may bounce users to another site.`;
      checks.push({
        name: "Host Masking & Redirect Traps",
        status: "warn",
        label: "REDIRECT TRAP",
        detail: `Uses redirect parameter (${redirectKeysFound.join(", ")}) on an unverified domain.`
      });
    } else {
      checks.push({
        name: "Host Masking & Redirect Traps",
        status: "pass",
        label: "CLEAN HOST",
        detail: "No '@' credential masking, raw IP literals, or suspicious open-redirect parameters."
      });
    }

    // 3. Brand Typosquatting & Lookalike Impersonation (Pillar 1)
    let spoofMatch = null;
    if (!isIp && !isExactTrusted) {
      const normalizedSld = normalizeLeet(sld);
      const compactHost = normalizeLeet(hostname.replace(/\./g, ""));

      for (const brand of TARGETED_BRANDS) {
        for (const token of brand.tokens) {
          if (registrableDomain !== brand.domain && (sld.includes(token) || normalizedSld.includes(token))) {
            spoofMatch = {
              brand: brand.name,
              official: brand.domain,
              reason: `Domain embeds "${token}" (or leet-speak variant) while owned by ${registrableDomain} instead of ${brand.domain}.`
            };
            break;
          }
          const dist = levenshtein(normalizedSld, token);
          if (token.length >= 5 && dist > 0 && dist <= 2) {
            spoofMatch = {
              brand: brand.name,
              official: brand.domain,
              reason: `Domain "${sld}" closely mimics "${token}" (edit distance ${dist}) — classic typosquatting.`
            };
            break;
          }
          if (subdomain && (subdomain.includes(token) || compactHost.includes(token))) {
            spoofMatch = {
              brand: brand.name,
              official: brand.domain,
              reason: `Subdomain references "${brand.name}" while true registered domain is ${registrableDomain}.`
            };
            break;
          }
        }
        if (spoofMatch) break;
      }
    }

    if (spoofMatch) {
      risk += 36;
      p1.state = "fail";
      p1.badge = `SPOOF: ${spoofMatch.brand.toUpperCase()}`;
      p1.text = `Impersonates ${spoofMatch.brand} (${spoofMatch.official}) via ${registrableDomain}.`;
      checks.push({
        name: "Brand Spoof & Typosquat",
        status: "fail",
        label: `MIMICS ${spoofMatch.brand.toUpperCase()}`,
        detail: spoofMatch.reason
      });
      advice.push(`If you intended to visit ${spoofMatch.brand}, navigate directly to ${spoofMatch.official} via bookmark.`);
    } else {
      if (isExactTrusted) {
        p1.badge = "OFFICIAL";
        p1.text = `Exact match for known official domain ${registrableDomain}.`;
      }
      checks.push({
        name: "Brand Spoof & Typosquat",
        status: "pass",
        label: isExactTrusted ? "VERIFIED BRAND" : "NO SPOOF MATCH",
        detail: isExactTrusted
          ? `Matches known official domain (${registrableDomain}).`
          : "No obvious similarity or leet-speak impersonation of major targeted brands."
      });
    }

    // 4. IDN Homograph / Punycode / Non-ASCII Check (Pillar 1)
    const hasPunycode = hostname.split(".").some((lbl) => lbl.startsWith("xn--"));
    const hasNonAscii = /[^\x00-\x7F]/.test(raw);
    if (hasPunycode || hasNonAscii) {
      risk += hasPunycode ? 48 : 38;
      p1.state = "fail";
      p1.badge = "HOMOGRAPH";
      p1.text = "Punycode ('xn--') or non-ASCII lookalike glyphs detected in domain.";
      checks.push({
        name: "IDN / Homograph Defense",
        status: "fail",
        label: hasPunycode ? "PUNYCODE (xn--)" : "NON-ASCII CHARS",
        detail: "Contains internationalized Punycode or non-ASCII glyphs used to visually imitate Latin letters."
      });
      advice.push("Inspect Punycode ('xn--') domains carefully—lookalike Unicode glyphs can disguise fake brand names.");
    } else {
      checks.push({
        name: "IDN / Homograph Defense",
        status: "pass",
        label: "PURE ASCII",
        detail: "Hostname uses standard ASCII characters with no Punycode ('xn--') encoding."
      });
    }

    // 5. Subdomain Depth & Deceptive Nesting (Pillar 1 / 3)
    const subLabels = subdomain ? subdomain.split(".").filter(Boolean) : [];
    const domainLooksLikeUrl = subdomain.includes(".com") || subdomain.includes(".org") || subdomain.includes(".net");
    if (domainLooksLikeUrl || subLabels.length >= 3) {
      risk += domainLooksLikeUrl ? 26 : 14;
      if (p1.state === "pass") {
        p1.state = domainLooksLikeUrl ? "fail" : "warn";
        p1.badge = "SUBDOMAIN TRICK";
        p1.text = `Subdomain "${subdomain}" obscures real owner ${registrableDomain}.`;
      }
      checks.push({
        name: "Subdomain Architecture",
        status: domainLooksLikeUrl ? "fail" : "warn",
        label: domainLooksLikeUrl ? "DECEPTIVE SUBDOMAIN" : `${subLabels.length} SUBDOMAINS`,
        detail: domainLooksLikeUrl
          ? `Subdomain "${subdomain}" impersonates a full domain name before the real owner (${registrableDomain}).`
          : `Deeply nested subdomain chain (${subLabels.length} levels) can push the real domain out of view.`
      });
    } else {
      checks.push({
        name: "Subdomain Architecture",
        status: "pass",
        label: "STANDARD DEPTH",
        detail: subLabels.length
          ? `Clean subdomain (${subdomain}) attached to ${registrableDomain}.`
          : `Direct root domain (${registrableDomain}).`
      });
    }

    // 6. TLD Age/Abuse Risk & URL Shorteners (Pillar 2 + Pillar 3)
    if (URL_SHORTENERS.has(registrableDomain)) {
      risk += 26;
      p3.state = p3.state === "fail" ? "fail" : "warn";
      p3.badge = "SHORTENER MASK";
      p3.text = `Shortener (${registrableDomain}) hides final redirect target.`;
      checks.push({
        name: "TLD Age & Link Transparency",
        status: "warn",
        label: "SHORTENED LINK",
        detail: `${registrableDomain} hides the real destination via server redirect. Expand before opening.`
      });
      advice.push("Never trust shortened links in unsolicited SMS/WhatsApp alerts without expanding the final destination first.");
    } else if (HIGH_RISK_TLDS.has(tld)) {
      risk += 18;
      if (p2.state === "pass") {
        p2.state = "warn";
        p2.badge = `RISKY .${tld.toUpperCase()}`;
        p2.text = `Disposable .${tld} TLD—frequently newly registered for short-lived scams.`;
      }
      checks.push({
        name: "TLD Age & Link Transparency",
        status: "warn",
        label: `HIGH-ABUSE .${tld.toUpperCase()}`,
        detail: `The .${tld} extension is low-cost and heavily abused in newly registered phishing campaigns. Check WHOIS age.`
      });
      advice.push(`Check the WHOIS registration age of ${registrableDomain}—scam domains are often under 30 days old.`);
    } else {
      checks.push({
        name: "TLD Age & Link Transparency",
        status: "pass",
        label: tld ? `.${tld.toUpperCase()} STANDARD` : "N/A",
        detail: tld ? `Uses standard .${tld} extension without URL-shortener masking.` : "No TLD present."
      });
    }

    // 7. Urgency & Panic Signals (URL + SMS/OCR Text Context -> Pillar 4)
    const lowerFull = `${hostname}${pathname}${search}`.toLowerCase();
    const matchedKeywords = PHISHING_KEYWORDS.filter((kw) => lowerFull.includes(kw));
    const totalUrgencySignals = (isExactTrusted ? 0 : matchedKeywords.length) + externalPanic.length;

    if (totalUrgencySignals >= 2) {
      risk += externalPanic.length ? 24 : 18;
      p4.state = "fail";
      p4.badge = `${totalUrgencySignals} PANIC CUES`;
      p4.text = externalPanic.length
        ? `Message & link use panic triggers (${externalPanic.slice(0, 2).join(", ")}).`
        : `Multiple lure terms (${matchedKeywords.slice(0, 3).join(", ")}) on unverified domain.`;
      checks.push({
        name: "Text & Page Urgency Signals",
        status: "fail",
        label: `${totalUrgencySignals} TRIGGER TERMS`,
        detail: `High-pressure lure terms detected across ${sourceLabel} (${[...externalPanic, ...matchedKeywords].slice(0, 4).join(", ")}).`
      });
    } else if (totalUrgencySignals === 1) {
      risk += 10;
      p4.state = "warn";
      p4.badge = "1 LURE TERM";
      p4.text = `Detected urgency/auth cue ("${externalPanic[0] || matchedKeywords[0]}").`;
      checks.push({
        name: "Text & Page Urgency Signals",
        status: "warn",
        label: "1 LURE TERM",
        detail: `Contains sensitive trigger "${externalPanic[0] || matchedKeywords[0]}". Verify ownership independently.`
      });
    } else {
      checks.push({
        name: "Text & Page Urgency Signals",
        status: "pass",
        label: "LOW LURE SIGNAL",
        detail: isExactTrusted
          ? "Auth keywords appear on an officially recognized domain."
          : "No suspicious urgency, cutoff threat, or KYC lure keywords detected."
      });
    }

    // 8. Length, Hyphens & Domain Entropy (Structural Complexity)
    const hyphenCount = (registrableDomain.match(/-/g) || []).length;
    const entropy = shannonEntropy(sld);
    if (raw.length > 110 || hyphenCount >= 3 || (entropy > 4.0 && sld.length > 14)) {
      risk += 12;
      checks.push({
        name: "Structural Complexity",
        status: "warn",
        label: hyphenCount >= 3 ? `${hyphenCount} HYPHENS` : "HIGH COMPLEXITY",
        detail: `Unusual domain hyphenation (${hyphenCount}) or length (${raw.length} chars) often indicates generated phishing links.`
      });
    } else {
      checks.push({
        name: "Structural Complexity",
        status: "pass",
        label: "NORMAL PROFILE",
        detail: `Clean structural length (${raw.length} chars) and normal character entropy (${entropy.toFixed(2)}).`
      });
    }

    const clampedRisk = Math.min(100, Math.max(2, Math.round(risk)));

    let level = "safe";
    let pill = "LOW RISK";
    let title = "No Major Spoofing Signals Found";
    let desc = "Structure appears normal. Still confirm the domain matches the brand you expect before entering sensitive data.";

    if (clampedRisk >= 55) {
      level = "danger";
      pill = "HIGH RISK • LIKELY FAKE";
      title = "Multiple Phishing & Spoofing Indicators";
      desc = `Detected via ${sourceLabel}: strong signs of deception. Do not enter passwords, OTPs, PINs, or payment details.`;
    } else if (clampedRisk >= 24) {
      level = "warn";
      pill = "SUSPICIOUS • CAUTION";
      title = "Unusual Signals Require Verification";
      desc = `Detected via ${sourceLabel}: one or more red flags were found. Independently verify this site before trusting it.`;
    }

    if (advice.length === 0) {
      advice.push("Verify the true destination host box above matches the exact organization you expect.");
      advice.push("Enable multi-factor authentication (MFA) so a leaked password alone cannot compromise your account.");
    }

    return {
      risk: clampedRisk,
      level,
      pill,
      title,
      desc,
      domainParts,
      checks,
      advice,
      isIp,
      pillars: { p1, p2, p3, p4 }
    };
  }

  // =========================================================
  // RENDERING: 4-PILLAR BAR, RESULTS, GAUGE, X-RAY & HISTORY
  // =========================================================
  function renderPillars(pillars) {
    const map = [
      [els.pillarLookalike, els.p1Badge, els.p1Text, pillars.p1],
      [els.pillarSsl, els.p2Badge, els.p2Text, pillars.p2],
      [els.pillarTraps, els.p3Badge, els.p3Text, pillars.p3],
      [els.pillarUrgency, els.p4Badge, els.p4Text, pillars.p4]
    ];
    for (const [card, badge, text, data] of map) {
      card.classList.remove("pass", "warn", "fail");
      card.classList.add(data.state);
      badge.textContent = data.badge;
      text.textContent = data.text;
    }
  }

  function renderResults(info, result) {
    renderPillars(result.pillars);

    els.verdictCard.classList.remove("status-safe", "status-warn", "status-danger");
    els.verdictCard.classList.add(`status-${result.level}`);
    els.verdictPill.textContent = result.pill;
    els.riskScoreValue.textContent = String(result.risk);
    els.verdictTitle.textContent = result.title;
    els.verdictDesc.textContent = result.desc;
    els.trueHostValue.textContent = result.domainParts.registrableDomain;

    // Update live external WHOIS / SSL cert verification links
    const encodedHost = encodeURIComponent(result.domainParts.registrableDomain);
    els.whoisLookupLink.href = `https://who.is/whois/${encodedHost}`;
    els.crtLookupLink.href = `https://crt.sh/?q=${encodedHost}`;

    const arcLen = 270.18;
    const offset = arcLen - (arcLen * result.risk) / 100;
    els.gaugeArc.style.strokeDashoffset = offset.toFixed(2);

    els.adviceList.innerHTML = result.advice.map((item) => `<li>${escapeHtml(item)}</li>`).join("");

    const flagCount = result.checks.filter((c) => c.status !== "pass").length;
    els.matrixSummary.textContent = `${flagCount} FLAG${flagCount === 1 ? "" : "S"} DETECTED`;
    els.checksGrid.innerHTML = result.checks
      .map(
        (c) => `
      <div class="check-tile ${c.status}">
        <div class="check-top">
          <span class="check-name">${escapeHtml(c.name)}</span>
          <span class="check-status">${escapeHtml(c.label)}</span>
        </div>
        <p class="check-detail">${escapeHtml(c.detail)}</p>
      </div>`
      )
      .join("");

    renderXraySegments(info, result);
    renderLiveTelemetry(result.telemetry);
  }

  function renderLiveTelemetry(telemetry) {
    if (!els.telemetryModeBadge) return;
    const setTile = (el, text, cls) => {
      if (!el) return;
      el.textContent = text;
      const tile = el.closest(".telemetry-tile");
      if (tile) {
        tile.classList.remove("ok", "warn", "blocked", "danger");
        if (cls) tile.classList.add(cls);
      }
    };

    if (!telemetry || telemetry.mode === "heuristic_only") {
      els.telemetryModeBadge.textContent = telemetry ? `HEURISTIC • ${telemetry.duration_ms || 0}ms` : "CLIENT LOCAL";
      setTile(els.telDnsVal, "Local mode (enable Live Deep Probe for DNS resolution)", "");
      setTile(els.telSslVal, "Local mode (TLS X.509 handshake skipped)", "");
      setTile(els.telRdapVal, "Local mode (RDAP domain age skipped)", "");
      setTile(els.telDomVal, "Local mode (HTML form audit skipped)", "");
      return;
    }

    const modeTag = telemetry.mode === "cached_live" ? "CACHED LIVE" : "LIVE DEEP PROBE";
    els.telemetryModeBadge.textContent = `${modeTag} • ${telemetry.duration_ms || 0}ms`;

    const dns = telemetry.dns || {};
    setTile(
      els.telDnsVal,
      dns.status === "ok"
        ? `OK • ${(dns.resolved_ips || []).join(", ")}`
        : `${(dns.status || "info").toUpperCase()} • ${dns.note || "No records"}`,
      dns.status === "ok" ? "ok" : dns.status === "blocked" ? "blocked" : "warn"
    );

    const ssl = telemetry.ssl || {};
    setTile(
      els.telSslVal,
      ssl.status === "ok"
        ? `${ssl.self_signed ? "SELF-SIGNED" : ssl.issuer || "CA Valid"} • ${ssl.days_remaining}d left`
        : `${(ssl.status || "info").toUpperCase()} • ${ssl.note || "Unavailable"}`,
      ssl.status === "ok" ? (ssl.self_signed ? "danger" : "ok") : ssl.status === "blocked" ? "blocked" : "warn"
    );

    const rdap = telemetry.rdap || {};
    setTile(
      els.telRdapVal,
      rdap.status === "ok" && rdap.domain_age_days !== null && rdap.domain_age_days !== undefined
        ? `${rdap.domain_age_days} days old (${rdap.created_at || "unknown"}) • ${rdap.registrar || "RDAP"}`
        : `${(rdap.status || "info").toUpperCase()} • ${rdap.note || "Unavailable"}`,
      rdap.status === "ok" && rdap.domain_age_days < 30 ? "danger" : rdap.status === "ok" ? "ok" : "warn"
    );

    const redir = telemetry.redirects || {};
    const dom = telemetry.dom || {};
    const domSummary =
      dom.status === "ok"
        ? `${(redir.hops || []).length} hop(s) • ${dom.form_count} form(s), ${dom.password_inputs} pwd${
            dom.external_form_actions && dom.external_form_actions.length
              ? ` • EXT ACTION: ${dom.external_form_actions[0]}`
              : ""
          }`
        : `${(dom.status || redir.status || "info").toUpperCase()} • ${dom.note || redir.note || "Skipped"}`;
    setTile(
      els.telDomVal,
      domSummary,
      dom.external_form_actions && dom.external_form_actions.length ? "danger" : dom.status === "ok" ? "ok" : "warn"
    );
  }

  function renderXraySegments(info, result) {
    const segments = [];
    const { protocol, username, port, pathname, search } = info;
    const { subdomain, registrableDomain } = result.domainParts;

    segments.push({
      key: "Protocol",
      val: `${protocol}://`,
      cls: protocol === "https" ? "" : "is-suspect",
      title: protocol === "https" ? "Encrypted Transport (HTTPS)" : "Unencrypted Protocol (HTTP)",
      body:
        protocol === "https"
          ? "Traffic is encrypted in transit, but scammers also obtain free HTTPS certificates. Always inspect the True Owner segment."
          : "Plain HTTP sends data without encryption. Never enter credentials or payment info here."
    });

    if (username) {
      segments.push({
        key: "Userinfo Trap (@)",
        val: `${username}@`,
        cls: "is-suspect",
        title: "Deceptive '@' Userinfo Prefix",
        body: `Attackers put a trusted brand name before '@' to fool your eyes. Your browser ignores "${username}" and connects to "${registrableDomain}".`
      });
    }

    if (subdomain) {
      segments.push({
        key: "Subdomain",
        val: `${subdomain}.`,
        cls: subdomain.includes(".") || result.risk >= 50 ? "is-suspect" : "",
        title: "Subdomain (Controlled by True Owner)",
        body: `Attackers often write trusted names here (like "login.paypal.com") to trick users. Only the True Owner segment determines who operates this server.`
      });
    }

    segments.push({
      key: result.isIp ? "Raw IP Host" : "True Owner",
      val: registrableDomain,
      cls: result.isIp ? "is-suspect" : "is-owner",
      title: result.isIp ? "Unverified IP Address Host" : "True Registrable Domain (The Anchor)",
      body: result.isIp
        ? "This link points directly to a numeric server address rather than a registered organization domain."
        : `This is the single most important part of any URL: "${registrableDomain}" is the legal entity that owns the server receiving your data.`
    });

    if (port) {
      segments.push({
        key: "Port",
        val: `:${port}`,
        cls: port !== "443" && port !== "80" ? "is-suspect" : "",
        title: `Network Port :${port}`,
        body: "Standard websites omit the port (443 for HTTPS). Unusual ports like :8443 on public links often indicate rogue servers."
      });
    }

    if (pathname && pathname !== "/") {
      segments.push({
        key: "Path",
        val: pathname,
        cls: "",
        title: "Resource Path",
        body: "Folders and page names after the first '/'. Attackers can name paths '/netbanking/login' on any fake domain they own."
      });
    }

    if (search) {
      segments.push({
        key: "Query",
        val: search,
        cls: "",
        title: "Query Parameters",
        body: "Key-value parameters passed to the page (sometimes hiding '?redirect=' bounces or victim tracking IDs)."
      });
    }

    els.xrayRibbon.innerHTML = segments
      .map(
        (seg, idx) => `
      <button type="button" class="xray-seg ${seg.cls}" data-seg-idx="${idx}">
        <span class="xray-seg-k">${escapeHtml(seg.key)}</span>
        <span class="xray-seg-v">${escapeHtml(seg.val)}</span>
      </button>`
      )
      .join("");

    const buttons = els.xrayRibbon.querySelectorAll(".xray-seg");
    const selectSegment = (index) => {
      buttons.forEach((b) => b.classList.remove("active"));
      if (buttons[index]) buttons[index].classList.add("active");
      const seg = segments[index];
      els.xrayInspector.innerHTML = `
        <div class="inspector-title">${escapeHtml(seg.title)}</div>
        <p class="inspector-body">${escapeHtml(seg.body)}</p>
      `;
    };

    buttons.forEach((btn, idx) => btn.addEventListener("click", () => selectSegment(idx)));
    const ownerIdx = segments.findIndex((s) => s.cls === "is-owner" || s.key === "Raw IP Host");
    selectSegment(ownerIdx >= 0 ? ownerIdx : 0);
  }

  // =========================================================
  // SCAN EXECUTION & LOCAL HISTORY
  // =========================================================
  const HISTORY_KEY = "aegis_sentinel_scan_history_v1";
  let scanHistory = [];
  try {
    scanHistory = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
  } catch {
    scanHistory = [];
  }

  function saveHistory(rawUrl, registrableDomain, risk, level) {
    scanHistory = [
      { url: rawUrl, host: registrableDomain, risk, level },
      ...scanHistory.filter((item) => item.url !== rawUrl)
    ].slice(0, 6);
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(scanHistory));
    } catch {
      // Ignore quota
    }
    renderHistory();
  }

  function renderHistory() {
    els.totalScansCount.textContent = String(scanHistory.length);
    if (!scanHistory.length) {
      els.historyList.innerHTML = `<div class="history-empty">No scans recorded in this session yet.</div>`;
      return;
    }
    els.historyList.innerHTML = scanHistory
      .map(
        (item, idx) => `
      <button type="button" class="history-item" data-hist-idx="${idx}" title="${escapeHtml(item.url)}">
        <span class="history-host">${escapeHtml(item.host)} — ${escapeHtml(item.url)}</span>
        <span class="history-score ${item.level}">${item.risk}/100</span>
      </button>`
      )
      .join("");

    els.historyList.querySelectorAll(".history-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.dataset.histIdx);
        const entry = scanHistory[idx];
        if (entry) {
          els.urlInput.value = entry.url;
          updateProtocolPreview();
          runScan(entry.url, false, { sourceLabel: "Scan History" });
        }
      });
    });
  }

  async function syncHistoryFromBackend() {
    try {
      const rows = await apiFetch("/api/history?limit=6", {}, 4000);
      if (Array.isArray(rows)) {
        scanHistory = rows.map((r) => ({
          url: r.url,
          host: r.host,
          risk: r.risk,
          level: r.level
        }));
        renderHistory();
      }
      const stats = await apiFetch("/api/stats", {}, 4000);
      if (stats && typeof stats.total_scans === "number") {
        els.totalScansCount.textContent = String(stats.total_scans);
      }
    } catch {
      // Keep localStorage history when offline
    }
  }

  let scanTimer = null;
  let activeScanSeq = 0;
  function runScan(rawUrl, animate = true, context = {}) {
    const info = parseTargetUrl(rawUrl);
    if (!info) {
      els.verdictCard.classList.remove("status-safe", "status-danger");
      els.verdictCard.classList.add("status-warn");
      els.verdictPill.textContent = "INVALID INPUT";
      els.verdictTitle.textContent = "Could Not Parse URL";
      els.verdictDesc.textContent = "Enter a valid website address (e.g. https://example.com or sbi-kyc.xyz).";
      els.trueHostValue.textContent = "—";
      return;
    }

    if (scanTimer) clearTimeout(scanTimer);
    const seq = ++activeScanSeq;

    if (!animate) {
      const result = evaluateUrl(info, context);
      renderResults(info, result);
      return;
    }

    const useDeepScan = els.deepScanToggle ? els.deepScanToggle.checked : true;
    const stages = useDeepScan
      ? [
          "Pillar 1 & 2: Checking lookalike domains, DNS & TLS X.509...",
          "Pillar 2 & 3: Querying RDAP domain age & unrolling redirects...",
          "Pillar 4: Auditing HTML DOM forms, urgency & threat index..."
        ]
      : [
          "Pillar 1 & 2: Checking lookalike domains, Punycode & SSL...",
          "Pillar 3: Inspecting '@' masks, shorteners & redirect traps...",
          "Pillar 4: Scoring urgency triggers & computing threat index..."
        ];
    let step = 0;
    els.scanProgress.hidden = false;
    els.scanStepLabel.textContent = stages[0];

    const backendPromise = apiFetch(
      "/api/scan/url",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: info.raw,
          source_label: context.sourceLabel || "Direct URL",
          panic_phrases: Array.isArray(context.panicPhrases) ? context.panicPhrases : [],
          deep_scan: useDeepScan
        })
      },
      12000
    )
      .then((data) => {
        setBackendStatus(true);
        return data;
      })
      .catch(() => {
        setBackendStatus(false);
        return null;
      });

    const advance = async () => {
      if (seq !== activeScanSeq) return;
      step += 1;
      if (step < stages.length) {
        els.scanStepLabel.textContent = stages[step];
        scanTimer = setTimeout(advance, 175);
      } else {
        const apiResult = await backendPromise;
        if (seq !== activeScanSeq) return;
        els.scanProgress.hidden = true;
        if (apiResult) {
          renderResults(info, apiResult);
          saveHistory(info.raw, apiResult.domainParts.registrableDomain, apiResult.risk, apiResult.level);
          syncHistoryFromBackend();
        } else {
          const result = evaluateUrl(info, context);
          renderResults(info, result);
          saveHistory(info.raw, result.domainParts.registrableDomain, result.risk, result.level);
        }
      }
    };
    scanTimer = setTimeout(advance, 175);
  }

  // =========================================================
  // MODE 1: DIRECT URL INPUT HANDLERS
  // =========================================================
  function updateProtocolPreview() {
    const val = els.urlInput.value.trim().toLowerCase();
    if (val.startsWith("http://")) {
      els.protocolPreview.textContent = "HTTP://";
      els.protocolPreview.style.color = "var(--danger)";
    } else if (val.startsWith("https://")) {
      els.protocolPreview.textContent = "HTTPS://";
      els.protocolPreview.style.color = "var(--cyan-bright)";
    } else {
      els.protocolPreview.textContent = "URL://";
      els.protocolPreview.style.color = "var(--cyan)";
    }
  }

  els.urlInput.addEventListener("input", updateProtocolPreview);
  els.clearUrlBtn.addEventListener("click", () => {
    els.urlInput.value = "";
    updateProtocolPreview();
    els.urlInput.focus();
  });

  els.scanForm.addEventListener("submit", (e) => {
    e.preventDefault();
    runScan(els.urlInput.value, true, { sourceLabel: "Direct URL" });
  });

  els.presetChips.forEach((chip) => {
    chip.addEventListener("click", () => {
      const url = chip.dataset.url;
      els.urlInput.value = url;
      updateProtocolPreview();
      runScan(url, true, { sourceLabel: "Direct URL" });
    });
  });

  // =========================================================
  // MODE 2: WHATSAPP / SMS MESSAGE EXTRACTOR
  // =========================================================
  function renderExtractedLinkButtons(container, urls, panicPhrases, sourceLabel) {
    if (!urls.length) {
      container.innerHTML = `<span class="thumb-empty">No URLs detected in text.</span>`;
      return;
    }
    container.innerHTML = urls
      .map(
        (u, idx) =>
          `<button type="button" class="extracted-link-btn ${idx === 0 ? "active" : ""}" data-ext-url="${escapeHtml(u)}">Scan Link #${idx + 1}: ${escapeHtml(u)}</button>`
      )
      .join("");

    const btns = container.querySelectorAll(".extracted-link-btn");
    btns.forEach((btn) => {
      btn.addEventListener("click", () => {
        btns.forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        const targetUrl = btn.dataset.extUrl;
        els.urlInput.value = targetUrl;
        updateProtocolPreview();
        runScan(targetUrl, true, { panicPhrases, sourceLabel });
      });
    });

    // Auto-scan the first extracted link
    els.urlInput.value = urls[0];
    updateProtocolPreview();
    runScan(urls[0], true, { panicPhrases, sourceLabel });
  }

  function analyzeMessageText() {
    const text = els.smsInput.value.trim();
    if (!text) return;

    const urls = extractUrlsFromText(text);
    const panic = detectPanicPhrases(text);

    els.smsHighlightedText.innerHTML = highlightTextSignals(text, urls, panic);
    if (panic.length >= 2) {
      els.smsPanicBadge.textContent = `${panic.length} PANIC TRIGGERS`;
      els.smsPanicBadge.className = "mini-pill danger";
    } else if (panic.length === 1 || urls.length > 0) {
      els.smsPanicBadge.textContent = `${urls.length} LINK • ${panic.length} PANIC`;
      els.smsPanicBadge.className = "mini-pill warn";
    } else {
      els.smsPanicBadge.textContent = "LOW URGENCY";
      els.smsPanicBadge.className = "mini-pill safe";
    }

    renderExtractedLinkButtons(els.extractedLinksWrap, urls, panic, "WhatsApp/SMS Message");
  }

  els.analyzeSmsBtn.addEventListener("click", analyzeMessageText);
  els.smsPresets.forEach((chip) => {
    chip.addEventListener("click", () => {
      els.smsInput.value = chip.dataset.sms;
      analyzeMessageText();
    });
  });

  // =========================================================
  // MODE 3: SCREENSHOT / PHOTO OCR (Tesseract.js)
  // =========================================================
  async function processOcrImage(imgSource, previewSrc) {
    els.ocrThumbFrame.innerHTML = `<img src="${previewSrc}" alt="Uploaded screenshot preview" />`;
    els.ocrStatusPill.textContent = "RUNNING OCR...";
    els.ocrStatusPill.className = "mini-pill warn";
    els.ocrProgressBar.hidden = false;
    els.ocrProgressFill.style.width = "10%";
    els.ocrTextLog.textContent = "Initializing client-side Tesseract OCR engine...";
    els.ocrLinksWrap.innerHTML = "";

    if (typeof window.Tesseract === "undefined") {
      els.ocrProgressBar.hidden = true;
      els.ocrStatusPill.textContent = "OCR OFFLINE";
      els.ocrStatusPill.className = "mini-pill danger";
      els.ocrTextLog.textContent =
        "Tesseract.js library could not be loaded (check internet access to jsdelivr CDN). Once online, screenshot OCR extracts text and URLs completely client-side.";
      return;
    }

    try {
      const result = await window.Tesseract.recognize(imgSource, "eng", {
        logger: (m) => {
          if (m.status === "recognizing text" && typeof m.progress === "number") {
            const pct = Math.max(12, Math.round(m.progress * 100));
            els.ocrProgressFill.style.width = `${pct}%`;
            els.ocrStatusPill.textContent = `OCR ${pct}%`;
          }
        }
      });

      els.ocrProgressFill.style.width = "100%";
      const extractedText = (result && result.data && result.data.text ? result.data.text : "").trim();

      if (!extractedText) {
        els.ocrStatusPill.textContent = "NO TEXT FOUND";
        els.ocrStatusPill.className = "mini-pill warn";
        els.ocrTextLog.textContent = "No readable text detected in this image. Try a sharper crop of the notice or SMS.";
        return;
      }

      const urls = extractUrlsFromText(extractedText);
      const panic = detectPanicPhrases(extractedText);
      els.ocrStatusPill.textContent = `${urls.length} URL • ${panic.length} PANIC`;
      els.ocrStatusPill.className = `mini-pill ${panic.length || urls.length ? "danger" : "safe"}`;
      els.ocrTextLog.innerHTML = highlightTextSignals(extractedText, urls, panic);

      renderExtractedLinkButtons(els.ocrLinksWrap, urls, panic, "Screenshot OCR");
    } catch (err) {
      els.ocrStatusPill.textContent = "OCR ERROR";
      els.ocrStatusPill.className = "mini-pill danger";
      els.ocrTextLog.textContent = `OCR failed: ${err && err.message ? err.message : "Unable to read image."}`;
    } finally {
      setTimeout(() => {
        els.ocrProgressBar.hidden = true;
      }, 450);
    }
  }

  function handleOcrFile(file) {
    if (!file || !file.type.startsWith("image/")) return;
    const reader = new FileReader();
    reader.onload = () => processOcrImage(reader.result, reader.result);
    reader.readAsDataURL(file);
  }

  function generateSampleScamScreenshot() {
    const canvas = document.createElement("canvas");
    canvas.width = 760;
    canvas.height = 360;
    const ctx = canvas.getContext("2d");

    // Dark phone-notice UI rendered cleanly for high OCR accuracy
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    ctx.fillStyle = "#b91c1c";
    ctx.fillRect(0, 0, canvas.width, 64);

    ctx.fillStyle = "#ffffff";
    ctx.font = "bold 26px Arial, sans-serif";
    ctx.fillText("URGENT BANK KYC ALERT", 28, 42);

    ctx.fillStyle = "#111827";
    ctx.font = "22px Arial, sans-serif";
    ctx.fillText("Dear Customer, your SBI account will be temporarily blocked", 28, 122);
    ctx.fillText("tonight due to pending PAN KYC verification.", 28, 158);
    ctx.fillText("Update immediately to avoid permanent freeze:", 28, 212);

    ctx.fillStyle = "#1d4ed8";
    ctx.font = "bold 24px monospace";
    ctx.fillText("http://sbi-kyc-update.xyz/verify", 28, 266);

    ctx.fillStyle = "#4b5563";
    ctx.font = "18px Arial, sans-serif";
    ctx.fillText("Note: Valid only within 2 hours.", 28, 320);

    const dataUrl = canvas.toDataURL("image/png");
    processOcrImage(dataUrl, dataUrl);
  }

  els.ocrBrowseBtn.addEventListener("click", () => els.ocrFileInput.click());
  els.ocrFileInput.addEventListener("change", (e) => handleOcrFile(e.target.files[0]));
  els.ocrDemoBtn.addEventListener("click", generateSampleScamScreenshot);

  // =========================================================
  // MODE 4: QR CODE QUISHING DECODER (BarcodeDetector + jsQR)
  // =========================================================
  let qrStream = null;
  let qrScanRaf = null;

  function stopQrCamera() {
    if (qrScanRaf) {
      cancelAnimationFrame(qrScanRaf);
      qrScanRaf = null;
    }
    if (qrStream) {
      qrStream.getTracks().forEach((t) => t.stop());
      qrStream = null;
    }
    els.qrVideo.hidden = true;
    els.qrVideo.srcObject = null;
    els.qrCameraBtn.textContent = "START CAMERA SCAN";
  }

  function handleDecodedQrPayload(payload) {
    els.qrPayloadBox.textContent = payload;
    const lower = payload.toLowerCase();

    if (lower.startsWith("upi://")) {
      els.qrStatusPill.textContent = "UPI PAYMENT QR";
      els.qrStatusPill.className = "mini-pill warn";
      els.qrTypeNote.textContent =
        "Caution: This QR triggers a UPI payment request. Verify the payee name and amount carefully—receiving money NEVER requires scanning a QR or entering your UPI PIN.";
      return;
    }

    const extracted = extractUrlsFromText(payload);
    const targetUrl = extracted[0] || (/^[a-z0-9.-]+\.[a-z]{2,}/i.test(payload) ? payload : null);

    if (targetUrl) {
      els.qrStatusPill.textContent = "URL DECODED";
      els.qrStatusPill.className = "mini-pill danger";
      els.qrTypeNote.textContent = "Hidden URL extracted safely without opening it. Running 4-pillar phishing inspection below.";
      els.urlInput.value = targetUrl;
      updateProtocolPreview();
      runScan(targetUrl, true, { sourceLabel: "QR Quishing Scan" });
    } else {
      els.qrStatusPill.textContent = "RAW TEXT QR";
      els.qrStatusPill.className = "mini-pill safe";
      els.qrTypeNote.textContent = "QR contains plain text rather than a web URL.";
    }
  }

  async function decodeQrFromImageElement(img) {
    const canvas = document.createElement("canvas");
    canvas.width = img.naturalWidth || img.width;
    canvas.height = img.naturalHeight || img.height;
    const ctx = canvas.getContext("2d");
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);

    // 1. Try native BarcodeDetector first if supported
    if ("BarcodeDetector" in window) {
      try {
        const detector = new window.BarcodeDetector({ formats: ["qr_code"] });
        const codes = await detector.detect(canvas);
        if (codes && codes.length && codes[0].rawValue) {
          handleDecodedQrPayload(codes[0].rawValue);
          return;
        }
      } catch {
        // Fall back to jsQR
      }
    }

    // 2. Fall back to jsQR
    if (typeof window.jsQR === "function") {
      const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = window.jsQR(imageData.data, imageData.width, imageData.height);
      if (code && code.data) {
        handleDecodedQrPayload(code.data);
        return;
      }
      els.qrStatusPill.textContent = "NO QR FOUND";
      els.qrStatusPill.className = "mini-pill warn";
      els.qrPayloadBox.textContent = "Unable to detect a readable QR code in this image.";
      return;
    }

    els.qrStatusPill.textContent = "DECODER OFFLINE";
    els.qrStatusPill.className = "mini-pill danger";
    els.qrPayloadBox.textContent = "Neither native BarcodeDetector nor jsQR CDN is available.";
  }

  async function decodeQrViaBackend(file) {
    if (!file) return false;
    try {
      const form = new FormData();
      form.append("file", file);
      form.append("deep_scan", String(els.deepScanToggle ? els.deepScanToggle.checked : true));
      const data = await apiFetch("/api/scan/qr", { method: "POST", body: form }, 12000);
      setBackendStatus(true);
      if (data && data.decoded_payload) {
        handleDecodedQrPayload(data.decoded_payload);
        return true;
      }
    } catch {
      // Ignore backend fallback error
    }
    return false;
  }

  function handleQrFile(file) {
    if (!file || !file.type.startsWith("image/")) return;
    stopQrCamera();
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = async () => {
        els.qrThumbFrame.querySelectorAll("img").forEach((n) => n.remove());
        els.qrEmptyLabel.hidden = true;
        const preview = img.cloneNode();
        els.qrThumbFrame.appendChild(preview);
        await decodeQrFromImageElement(img);
        if (els.qrStatusPill.textContent === "NO QR FOUND" || els.qrStatusPill.textContent === "DECODER OFFLINE") {
          await decodeQrViaBackend(file);
        }
      };
      img.src = reader.result;
    };
    reader.readAsDataURL(file);
  }

  async function toggleQrCamera() {
    if (qrStream) {
      stopQrCamera();
      els.qrEmptyLabel.hidden = false;
      els.qrStatusPill.textContent = "STOPPED";
      return;
    }

    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      els.qrStatusPill.textContent = "NO CAMERA API";
      els.qrStatusPill.className = "mini-pill warn";
      els.qrTypeNote.textContent = "Camera access requires HTTPS or localhost in a supported browser. You can still upload any QR image.";
      return;
    }

    try {
      qrStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
      els.qrThumbFrame.querySelectorAll("img").forEach((n) => n.remove());
      els.qrEmptyLabel.hidden = true;
      els.qrVideo.hidden = false;
      els.qrVideo.srcObject = qrStream;
      els.qrCameraBtn.textContent = "STOP CAMERA";
      els.qrStatusPill.textContent = "SCANNING FEED...";
      els.qrStatusPill.className = "mini-pill warn";

      const scanCanvas = document.createElement("canvas");
      const scanCtx = scanCanvas.getContext("2d");

      const tick = async () => {
        if (!qrStream) return;
        if (els.qrVideo.readyState >= 2) {
          scanCanvas.width = els.qrVideo.videoWidth;
          scanCanvas.height = els.qrVideo.videoHeight;
          scanCtx.drawImage(els.qrVideo, 0, 0, scanCanvas.width, scanCanvas.height);

          if (typeof window.jsQR === "function") {
            const imgData = scanCtx.getImageData(0, 0, scanCanvas.width, scanCanvas.height);
            const code = window.jsQR(imgData.data, imgData.width, imgData.height);
            if (code && code.data) {
              stopQrCamera();
              els.qrEmptyLabel.hidden = false;
              els.qrEmptyLabel.textContent = "QR Captured";
              handleDecodedQrPayload(code.data);
              return;
            }
          }
        }
        qrScanRaf = requestAnimationFrame(tick);
      };
      qrScanRaf = requestAnimationFrame(tick);
    } catch {
      els.qrStatusPill.textContent = "PERMISSION DENIED";
      els.qrStatusPill.className = "mini-pill danger";
      els.qrTypeNote.textContent = "Camera permission was denied or unavailable. Upload a QR sticker photo instead.";
    }
  }

  function generateSampleQuishingQr() {
    stopQrCamera();
    const quishingUrl = "http://parking-pay.paytm-verify-sticker.xyz/fine?zone=B4";

    if (typeof window.qrcode !== "function") {
      els.qrStatusPill.textContent = "QR LIB OFFLINE";
      els.qrStatusPill.className = "mini-pill warn";
      els.qrTypeNote.textContent = "Demo QR generator requires jsdelivr CDN; scanning decoded sample payload directly.";
      handleDecodedQrPayload(quishingUrl);
      return;
    }

    const qr = window.qrcode(0, "M");
    qr.addData(quishingUrl);
    qr.make();

    const count = qr.getModuleCount();
    const scale = 6;
    const margin = 18;
    const size = count * scale + margin * 2;
    const canvas = document.createElement("canvas");
    canvas.width = size;
    canvas.height = size;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, size, size);
    ctx.fillStyle = "#000000";
    for (let r = 0; r < count; r++) {
      for (let c = 0; c < count; c++) {
        if (qr.isDark(r, c)) {
          ctx.fillRect(margin + c * scale, margin + r * scale, scale, scale);
        }
      }
    }

    const dataUrl = canvas.toDataURL("image/png");
    const img = new Image();
    img.onload = () => {
      els.qrThumbFrame.querySelectorAll("img").forEach((n) => n.remove());
      els.qrEmptyLabel.hidden = true;
      els.qrThumbFrame.appendChild(img);
      decodeQrFromImageElement(img);
    };
    img.src = dataUrl;
  }

  els.qrBrowseBtn.addEventListener("click", () => els.qrFileInput.click());
  els.qrFileInput.addEventListener("change", (e) => handleQrFile(e.target.files[0]));
  els.qrCameraBtn.addEventListener("click", toggleQrCamera);
  els.qrDemoBtn.addEventListener("click", generateSampleQuishingQr);

  // Drag-and-drop wiring for both OCR & QR dropzones + Clipboard Paste
  function wireDropzone(zone, onFile) {
    zone.addEventListener("dragover", (e) => {
      e.preventDefault();
      zone.classList.add("dragover");
    });
    zone.addEventListener("dragleave", () => zone.classList.remove("dragover"));
    zone.addEventListener("drop", (e) => {
      e.preventDefault();
      zone.classList.remove("dragover");
      if (e.dataTransfer.files && e.dataTransfer.files[0]) {
        onFile(e.dataTransfer.files[0]);
      }
    });
  }

  wireDropzone(els.ocrDropzone, handleOcrFile);
  wireDropzone(els.qrDropzone, handleQrFile);

  window.addEventListener("paste", (e) => {
    if (activeInputMode !== "ocr" && activeInputMode !== "qr") return;
    const items = e.clipboardData && e.clipboardData.items ? [...e.clipboardData.items] : [];
    const imgItem = items.find((item) => item.type.startsWith("image/"));
    if (!imgItem) return;
    const file = imgItem.getAsFile();
    if (!file) return;
    if (activeInputMode === "ocr") handleOcrFile(file);
    else handleQrFile(file);
  });

  // =========================================================
  // NAVIGATION: PRIMARY TABS & 4-INPUT MODE SWITCHER
  // =========================================================
  els.modeTabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const mode = tab.dataset.mode;
      activeInputMode = mode;
      if (mode !== "qr") stopQrCamera();
      els.modeTabs.forEach((t) => {
        const isActive = t.dataset.mode === mode;
        t.classList.toggle("active", isActive);
        t.setAttribute("aria-selected", String(isActive));
      });
      els.modePanels.forEach((p) => p.classList.toggle("active", p.id === `mode-${mode}`));
    });
  });

  els.navPills.forEach((pill) => {
    pill.addEventListener("click", () => {
      const target = pill.dataset.tab;
      if (target !== "scanner") stopQrCamera();
      els.navPills.forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      els.tabPanels.forEach((panel) => {
        panel.classList.toggle("active", panel.id === `tab-${target}`);
      });
    });
  });

  els.clearHistoryBtn.addEventListener("click", async () => {
    scanHistory = [];
    try {
      localStorage.removeItem(HISTORY_KEY);
    } catch {
      // Ignore
    }
    renderHistory();
    try {
      await apiFetch("/api/history", { method: "DELETE" }, 4000);
      els.totalScansCount.textContent = "0";
    } catch {
      // Ignore when offline
    }
  });

  // =========================================================
  // TAB 2: PHISHING ANATOMY LAB
  // =========================================================
  const visitedFlags = new Set(["1"]);
  let labXrayOn = true;

  function initLab() {
    els.labFlagList.innerHTML = Object.keys(LAB_FLAGS)
      .map(
        (id) =>
          `<button type="button" class="lab-flag-btn ${id === "1" ? "active" : ""}" data-flag-btn="${id}">FLAG #${id}</button>`
      )
      .join("");

    const selectFlag = (id) => {
      const data = LAB_FLAGS[id];
      if (!data) return;
      visitedFlags.add(String(id));
      els.labFoundCount.textContent = String(visitedFlags.size);

      els.hotspotPins.forEach((pin) => pin.classList.toggle("active", pin.dataset.flag === String(id)));
      els.labFlagList
        .querySelectorAll(".lab-flag-btn")
        .forEach((btn) => btn.classList.toggle("active", btn.dataset.flagBtn === String(id)));

      els.labFlagBadge.textContent = data.badge;
      els.labFlagTitle.textContent = data.title;
      els.labFlagDesc.textContent = data.desc;
      els.labFlagTip.textContent = data.tip;
    };

    els.hotspotPins.forEach((pin) => pin.addEventListener("click", () => selectFlag(pin.dataset.flag)));
    els.labFlagList
      .querySelectorAll(".lab-flag-btn")
      .forEach((btn) => btn.addEventListener("click", () => selectFlag(btn.dataset.flagBtn)));

    els.toggleLabXrayBtn.addEventListener("click", () => {
      labXrayOn = !labXrayOn;
      els.mockBrowser.classList.toggle("xray-active", labXrayOn);
      els.toggleLabXrayBtn.classList.toggle("active", labXrayOn);
      els.toggleLabXrayBtn.innerHTML = `<span class="xray-pulse"></span>FORENSIC X-RAY: ${labXrayOn ? "ON" : "OFF"}`;
    });

    let seconds = 298;
    setInterval(() => {
      seconds = seconds > 1 ? seconds - 1 : 298;
      const mins = String(Math.floor(seconds / 60)).padStart(2, "0");
      const secs = String(seconds % 60).padStart(2, "0");
      els.mockCountdown.textContent = `${mins}:${secs}`;
    }, 1000);
  }

  // =========================================================
  // TAB 3: SPOT-THE-FAKE SIMULATOR
  // =========================================================
  let quizIndex = 0;
  let quizScore = 0;
  let quizStreak = 0;

  function renderQuizQuestion() {
    const q = QUIZ_QUESTIONS[quizIndex];
    els.quizQuestionStage.hidden = false;
    els.quizSummaryStage.hidden = true;
    els.quizFeedback.hidden = true;

    els.quizRoundText.textContent = `${quizIndex + 1} / ${QUIZ_QUESTIONS.length}`;
    els.quizScoreText.textContent = String(quizScore);
    els.quizStreakText.textContent = `${quizStreak}🔥`;
    els.quizProgressFill.style.width = `${((quizIndex + 1) / QUIZ_QUESTIONS.length) * 100}%`;

    els.quizScenario.textContent = q.scenario;
    els.quizUrlBox.textContent = q.url;
    els.quizActions.querySelectorAll(".quiz-choice").forEach((btn) => {
      btn.disabled = false;
    });
  }

  function handleQuizAnswer(choice) {
    const q = QUIZ_QUESTIONS[quizIndex];
    const correct = choice === q.answer;
    if (correct) {
      quizScore += 1;
      quizStreak += 1;
    } else {
      quizStreak = 0;
    }

    els.quizScoreText.textContent = String(quizScore);
    els.quizStreakText.textContent = `${quizStreak}🔥`;
    els.quizNavBadge.textContent = `${quizScore}/${QUIZ_QUESTIONS.length}`;

    els.quizActions.querySelectorAll(".quiz-choice").forEach((btn) => {
      btn.disabled = true;
    });

    els.feedbackBadge.textContent = correct ? "ACCURATE DETECTION" : "MISSED SIGNAL";
    els.feedbackBadge.className = `feedback-badge ${correct ? "ok" : "bad"}`;
    els.feedbackText.textContent = q.explanation;
    els.nextQuestionBtn.querySelector(".scan-btn-text").textContent =
      quizIndex === QUIZ_QUESTIONS.length - 1 ? "VIEW FINAL SCORE →" : "NEXT SCENARIO →";
    els.quizFeedback.hidden = false;
  }

  function showQuizSummary() {
    els.quizQuestionStage.hidden = true;
    els.quizSummaryStage.hidden = false;

    const total = QUIZ_QUESTIONS.length;
    let rank = "ROOKIE OBSERVER";
    if (quizScore === total) rank = "APEX CYBER SENTINEL";
    else if (quizScore >= 4) rank = "THREAT ANALYST";

    els.quizRankBadge.textContent = rank;
    els.quizFinalTitle.textContent = `You spotted ${quizScore} out of ${total} scenarios accurately.`;
    els.quizFinalDesc.textContent =
      quizScore >= 5
        ? "Sharp instincts! Keep verifying registrable domains right before the first '/' and watch out for homograph and '@' traps."
        : "Review the Phishing Anatomy Lab and Field Guide to sharpen your domain-reading speed.";

    apiFetch(
      "/api/quiz/submit",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ score: quizScore, total, rank })
      },
      4000
    ).catch(() => {});
  }

  els.quizActions.querySelectorAll(".quiz-choice").forEach((btn) => {
    btn.addEventListener("click", () => handleQuizAnswer(btn.dataset.answer));
  });

  els.nextQuestionBtn.addEventListener("click", () => {
    if (quizIndex < QUIZ_QUESTIONS.length - 1) {
      quizIndex += 1;
      renderQuizQuestion();
    } else {
      showQuizSummary();
    }
  });

  els.restartQuizBtn.addEventListener("click", () => {
    quizIndex = 0;
    quizScore = 0;
    quizStreak = 0;
    els.quizNavBadge.textContent = `0/${QUIZ_QUESTIONS.length}`;
    renderQuizQuestion();
  });

  // =========================================================
  // INITIALIZE
  // =========================================================
  renderHistory();
  initLab();
  renderQuizQuestion();

  apiFetch("/api/health", {}, 3500)
    .then((health) => {
      setBackendStatus(true, health && health.total_scans_logged);
      syncHistoryFromBackend();
    })
    .catch(() => {
      setBackendStatus(false);
    });

  const initialDemoUrl = "http://login.paypal.com.verify-account-now.xyz/signin?session=urgent&redirect=http://evil.ru";
  els.urlInput.value = initialDemoUrl;
  updateProtocolPreview();
  runScan(initialDemoUrl, false, { sourceLabel: "Direct URL" });
})();
