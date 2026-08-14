/**
 * Askie AI — client-side app logic
 * -------------------------------------------------------------------------
 * SECURITY NOTES
 * - This app has no backend and never will (static hosting only). There is
 *   no server-side proxy to hold a provider API key, so this is a "bring
 *   your own key" app: the person using it pastes their own OpenRouter key
 *   into Settings, and the browser calls OpenRouter's API directly.
 * - That key is stored in this browser's localStorage and is sent, with
 *   every request, straight to https://openrouter.ai — never anywhere else.
 *   It is NOT a secret that only the developer knows; it belongs to whoever
 *   is using the app on this device, and anyone with access to this browser
 *   profile (devtools, shared computer, another extension, etc.) can read it
 *   out of localStorage. Users should use a key they're comfortable having
 *   live in browser storage (e.g. one with a spend cap set on OpenRouter),
 *   and should not use this on a shared/public machine.
 * - The CSP's connect-src allows 'self' and https://openrouter.ai only, so
 *   this script cannot be redirected to exfiltrate the key to any other origin
 *   even if the JS were somehow tampered with.
 * - All model output is treated as untrusted text: it is parsed as Markdown
 *   and then run through DOMPurify before ever touching innerHTML. User
 *   input is inserted with textContent only, never innerHTML.
 * - Chat history + settings + API key live only in localStorage on this device.
 * - No inline scripts/handlers are used anywhere (CSP script-src 'self' ...).
 * -------------------------------------------------------------------------
 */
(() => {
  'use strict';

  // ------------------------- Clickjacking guard -----------------------------
  // The CSP above is delivered via a <meta> tag, and per spec `frame-ancestors`
  // (like `sandbox` and `report-uri`) is silently ignored when CSP comes from
  // <meta> rather than a real HTTP response header. That means this page has
  // no actual protection against being embedded in a hostile <iframe> unless
  // the host also sends `X-Frame-Options: DENY` or
  // `Content-Security-Policy: frame-ancestors 'none'` as an HTTP header.
  // As a host-independent fallback, bust out of any frame we're loaded into.
  if (window.top !== window.self) {
    try {
      window.top.location = window.self.location.href;
    } catch (_) {
      // Cross-origin parent blocked the navigation (e.g. a sandboxed iframe
      // without allow-top-navigation) — hide the page instead of leaving a
      // usable UI sitting inside someone else's frame.
      document.documentElement.style.display = 'none';
    }
  }

  // ----------------------------- Config -----------------------------------

  const CONFIG = {
    // No backend exists — the browser talks to OpenRouter directly using a
    // user-supplied API key (see notes above and the Settings modal).
    API_ENDPOINT: 'https://openrouter.ai/api/v1/chat/completions',
    STORAGE_KEYS: {
      HISTORY: 'askie_chat_history_v1',
      SETTINGS: 'askie_settings_v1',
      API_KEY: 'askie_api_key_v1',
      INSTALL_DISMISSED: 'askie_install_dismissed_v1',
    },
    MAX_HISTORY_MESSAGES: 200,   // hard cap on stored messages
    MAX_CONTEXT_MESSAGES: 30,    // how many recent messages we send to the API
    MAX_INPUT_LENGTH: 8000,
    ALLOWED_MODELS: [
      'openai/gpt-4o-mini',
      'openai/gpt-4o',
      'anthropic/claude-3.5-sonnet',
      'google/gemini-2.0-flash-001',
      'meta-llama/llama-3.1-405b-instruct',
      'deepseek/deepseek-chat',
      'qwen/qwen-2.5-72b-instruct',
    ],
    DEFAULT_MODEL: 'openai/gpt-4o-mini',
    TOAST_MS: 4000,
    SYSTEM_PROMPT:
      'You are a helpful, nice and friendly AI friend called Askie. Be concise but thorough. ' +
      'Use markdown formatting when helpful. By default, talk to the user in a simple and ' +
      'informal tone, as if you are talking to a kid. Also use a lot of emojis.',
  };

  // ------------------------------ State ------------------------------------

  /** @type {{id:string, role:'user'|'assistant', content:string, error?:boolean}[]} */
  let messages = [];
  let settings = { model: CONFIG.DEFAULT_MODEL };
  let apiKey = ''; // OpenRouter key, stored separately from other settings
  let activeController = null; // AbortController for in-flight request
  let deferredInstallPrompt = null;
  let recognizer = null;
  let listening = false;

  // ------------------------------ DOM refs ----------------------------------

  const $ = (id) => document.getElementById(id);

  const welcomeScreen = $('welcomeScreen');
  const messagesArea = $('messagesArea');
  const suggestionsContainer = $('suggestionsContainer');
  const messageInput = $('messageInput');
  const sendBtn = $('sendBtn');
  const sendIcon = $('sendIcon');
  const stopIcon = $('stopIcon');
  const voiceBtn = $('voiceBtn');
  const clearBtn = $('clearBtn');
  const settingsBtn = $('settingsBtn');
  const settingsModal = $('settingsModal');
  const settingsModalInner = $('settingsModalInner');
  const apiKeyInput = $('apiKeyInput');
  const modelSelect = $('modelSelect');
  const cancelSettingsBtn = $('cancelSettingsBtn');
  const saveSettingsBtn = $('saveSettingsBtn');
  const errorToast = $('errorToast');
  const installBanner = $('installBanner');
  const installBtn = $('installBtn');
  const dismissInstallBtn = $('dismissInstallBtn');

  // ---------------------------- Utilities -----------------------------------

  function safeLocalStorageGet(key) {
    try {
      return window.localStorage.getItem(key);
    } catch (_) {
      return null;
    }
  }

  function safeLocalStorageSet(key, value) {
    try {
      window.localStorage.setItem(key, value);
      return true;
    } catch (_) {
      return false;
    }
  }

  function safeLocalStorageRemove(key) {
    try {
      window.localStorage.removeItem(key);
    } catch (_) {
      /* ignore */
    }
  }

  function generateId() {
    if (window.crypto && typeof window.crypto.randomUUID === 'function') {
      return window.crypto.randomUUID();
    }
    return 'id-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 10);
  }

  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
  }

  // Every link in model output opens in a new tab with rel="noopener
  // noreferrer", so a malicious/compromised page it points to can never get
  // a handle back on this window (reverse tabnabbing).
  //
  // This is attached lazily (on first use, from inside renderMarkdownSafe)
  // rather than once at script-parse time. Attaching it eagerly only worked
  // because of an implicit assumption that the marked/DOMPurify <script>
  // tags in index.html are synchronous and finish loading before this file
  // runs; if anyone later adds `defer`/`async` to those tags, that eager
  // attachment would silently never happen. Attaching lazily removes that
  // load-order dependency entirely.
  let purifyHookAttached = false;
  function ensurePurifyLinkHook() {
    if (purifyHookAttached) return;
    if (typeof window.DOMPurify === 'undefined' || typeof window.DOMPurify.addHook !== 'function') return;
    window.DOMPurify.addHook('afterSanitizeAttributes', (node) => {
      if (node.tagName === 'A') {
        node.setAttribute('target', '_blank');
        node.setAttribute('rel', 'noopener noreferrer');
      }
    });
    purifyHookAttached = true;
  }

  /**
   * Render assistant markdown safely. Falls back to escaped plain text
   * if marked/DOMPurify failed to load (e.g. CDN blocked).
   */
  function renderMarkdownSafe(rawText) {
    const hasMarked = typeof window.marked !== 'undefined';
    const hasPurify = typeof window.DOMPurify !== 'undefined';

    if (!hasMarked || !hasPurify) {
      return escapeHtml(rawText).replace(/\n/g, '<br>');
    }

    try {
      ensurePurifyLinkHook();
      window.marked.setOptions({ breaks: true, gfm: true, headerIds: false, mangle: false });
      const html = window.marked.parse(rawText);
      return window.DOMPurify.sanitize(html, {
        // Deliberately no 'img': model output shouldn't be able to render
        // arbitrary images, and no 'class': model output shouldn't be able
        // to borrow this page's own CSS classes to spoof UI.
        ALLOWED_TAGS: [
          'a', 'p', 'br', 'strong', 'em', 'code', 'pre', 'ul', 'ol', 'li',
          'blockquote', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'table', 'thead',
          'tbody', 'tr', 'th', 'td', 'hr', 'span', 'del',
        ],
        ALLOWED_ATTR: ['href', 'title', 'target', 'rel'],
        ALLOW_DATA_ATTR: false,
      });
    } catch (_) {
      return escapeHtml(rawText).replace(/\n/g, '<br>');
    }
  }

  function showToast(message, isError = true, icon = null) {
    errorToast.innerHTML = '';
    if (icon) {
      const iconWrap = document.createElement('span');
      iconWrap.className = 'toast-icon';
      iconWrap.setAttribute('aria-hidden', 'true');
      iconWrap.innerHTML = icon; // trusted, static markup from this file's own icon*() helpers
      errorToast.appendChild(iconWrap);
    }
    const textEl = document.createElement('span');
    textEl.textContent = message;
    errorToast.appendChild(textEl);
    errorToast.style.background = isError ? 'var(--warm)' : 'var(--accent)';
    errorToast.classList.add('show');
    window.clearTimeout(showToast._t);
    showToast._t = window.setTimeout(() => {
      errorToast.classList.remove('show');
    }, CONFIG.TOAST_MS);
  }

  function scrollToBottom() {
    messagesArea.scrollTop = messagesArea.scrollHeight;
  }

  // ----------------------------- Persistence --------------------------------

  function loadSettings() {
    const raw = safeLocalStorageGet(CONFIG.STORAGE_KEYS.SETTINGS);
    if (raw) {
      try {
        const parsed = JSON.parse(raw);
        if (parsed && CONFIG.ALLOWED_MODELS.includes(parsed.model)) {
          settings.model = parsed.model;
        }
      } catch (_) {
        /* ignore corrupt settings */
      }
    }
    modelSelect.value = settings.model;

    // API key is stored under its own key, deliberately kept out of the
    // general settings blob so it's easy to clear independently later.
    apiKey = safeLocalStorageGet(CONFIG.STORAGE_KEYS.API_KEY) || '';
    apiKeyInput.value = apiKey;
  }

  function saveSettings() {
    const ok = safeLocalStorageSet(CONFIG.STORAGE_KEYS.SETTINGS, JSON.stringify(settings));
    if (!ok) showToast('Could not save settings — your browser storage may be full.');
  }

  function saveApiKey() {
    const ok = apiKey
      ? safeLocalStorageSet(CONFIG.STORAGE_KEYS.API_KEY, apiKey)
      : (safeLocalStorageRemove(CONFIG.STORAGE_KEYS.API_KEY), true);
    if (!ok) showToast('Could not save API key — your browser storage may be full.');
  }

  function loadHistory() {
    const raw = safeLocalStorageGet(CONFIG.STORAGE_KEYS.HISTORY);
    if (!raw) return;
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        messages = parsed
          .filter((m) => m && typeof m.content === 'string' && (m.role === 'user' || m.role === 'assistant'))
          .slice(-CONFIG.MAX_HISTORY_MESSAGES)
          .map((m) => ({
            id: typeof m.id === 'string' ? m.id : generateId(),
            role: m.role,
            content: m.content,
            error: !!m.error,
          }));
      }
    } catch (_) {
      messages = [];
    }
  }

  function saveHistory() {
    let trimmed = messages.slice(-CONFIG.MAX_HISTORY_MESSAGES);
    let ok = safeLocalStorageSet(CONFIG.STORAGE_KEYS.HISTORY, JSON.stringify(trimmed));

    // If storage is full (large messages, long history), progressively drop
    // older messages rather than silently failing to save anything at all.
    while (!ok && trimmed.length > 1) {
      trimmed = trimmed.slice(Math.ceil(trimmed.length / 2));
      ok = safeLocalStorageSet(CONFIG.STORAGE_KEYS.HISTORY, JSON.stringify(trimmed));
    }

    if (!ok) {
      showToast('Could not save chat history — your browser storage is full.');
    } else if (trimmed.length < messages.length) {
      showToast('Storage was full — older messages were trimmed to keep saving.');
    }
  }

  // ------------------------------ Rendering ---------------------------------

  function updateWelcomeVisibility() {
    const hasMessages = messages.length > 0;
    welcomeScreen.style.display = hasMessages ? 'none' : 'flex';
    messagesArea.style.display = hasMessages ? 'flex' : 'none';
  }

  function iconCopy() {
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>';
  }

  function iconRetry() {
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/></svg>';
  }

  function iconCheck() {
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>';
  }

  function buildMessageActions(msg) {
    const wrap = document.createElement('div');
    wrap.className = 'message-actions';

    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.className = 'msg-action-btn';
    copyBtn.innerHTML = `${iconCopy()}<span>Copy</span>`;
    copyBtn.addEventListener('click', () => copyMessageText(msg.content));
    wrap.appendChild(copyBtn);

    if (msg.role === 'assistant') {
      const retryBtn = document.createElement('button');
      retryBtn.type = 'button';
      retryBtn.className = 'msg-action-btn';
      retryBtn.innerHTML = `${iconRetry()}<span>Retry</span>`;
      retryBtn.addEventListener('click', () => retryFrom(msg.id));
      wrap.appendChild(retryBtn);
    }

    return wrap;
  }

  function avatarSvg(role, isError) {
    if (isError) {
      return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>';
    }
    if (role === 'user') {
      return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>';
    }
    // Askie's own logo, not a generic icon — reuses the <symbol> defined once
    // in index.html so this avatar doesn't duplicate the full path data.
    return '<svg viewBox="0 0 1080 1078"><use href="#askieLogo"></use></svg>';
  }

  function renderMessageEl(msg) {
    const el = document.createElement('div');
    const roleClass = msg.role === 'user' ? 'message-user' : 'message-ai';
    el.className = `message ${roleClass}${msg.error ? ' message-error' : ''}`;
    el.dataset.id = msg.id;

    const avatar = document.createElement('div');
    avatar.className = 'message-avatar';
    avatar.innerHTML = avatarSvg(msg.role, msg.error);

    const bubble = document.createElement('div');
    bubble.className = 'message-bubble';

    if (msg.role === 'user') {
      // User content is always inserted as text, never HTML.
      const p = document.createElement('p');
      p.textContent = msg.content;
      bubble.appendChild(p);
    } else {
      bubble.innerHTML = renderMarkdownSafe(msg.content);
    }

    const contentWrap = document.createElement('div');
    contentWrap.style.display = 'flex';
    contentWrap.style.flexDirection = 'column';
    contentWrap.appendChild(bubble);
    contentWrap.appendChild(buildMessageActions(msg));

    el.appendChild(avatar);
    el.appendChild(contentWrap);

    attachSwipeToCopy(el, msg);

    return el;
  }

  function renderAllMessages() {
    messagesArea.innerHTML = '';
    for (const msg of messages) {
      messagesArea.appendChild(renderMessageEl(msg));
    }
    updateWelcomeVisibility();
    scrollToBottom();
  }

  function appendMessage(msg) {
    messages.push(msg);
    updateWelcomeVisibility();
    messagesArea.appendChild(renderMessageEl(msg));
    scrollToBottom();
    saveHistory();
  }

  // Updates a message in place instead of tearing down and rebuilding its
  // whole DOM subtree. During streaming this runs up to once per animation
  // frame, and replacing the whole node (avatar, action buttons, swipe
  // listeners and all) that often caused a visible flicker/jump as the
  // browser discarded and recreated elements every frame. Only the bubble
  // content (and the avatar, which changes on error) needs to change.
  function updateMessageContent(id, content, opts = {}) {
    const msg = messages.find((m) => m.id === id);
    if (!msg) return;
    msg.content = content;
    if (typeof opts.error === 'boolean') msg.error = opts.error;

    const el = messagesArea.querySelector(`.message[data-id="${CSS.escape(id)}"]`);
    if (el) {
      const bubble = el.querySelector('.message-bubble');
      if (bubble) {
        if (msg.role === 'user') {
          bubble.textContent = '';
          const p = document.createElement('p');
          p.textContent = msg.content;
          bubble.appendChild(p);
        } else {
          bubble.innerHTML = renderMarkdownSafe(msg.content);
        }
      }
      el.classList.toggle('message-error', !!msg.error);
      const avatar = el.querySelector('.message-avatar');
      if (avatar) avatar.innerHTML = avatarSvg(msg.role, msg.error);
    }

    // Writing the full history to localStorage on every streamed frame is
    // expensive and blocks the main thread, which itself contributes to the
    // stutter. Skip persisting for in-progress streaming frames (opts.persist
    // === false) and only save once the message content actually settles.
    if (opts.persist !== false) saveHistory();
  }

  // --------------------------- Copy / swipe ----------------------------------

  async function copyMessageText(text) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
      }
      showToast('Copied to clipboard', false);
    } catch (_) {
      showToast('Could not copy to clipboard');
    }
  }

  function attachSwipeToCopy(el, msg) {
    let startX = 0;
    let startY = 0;
    let tracking = false;
    const THRESHOLD = 60;

    el.addEventListener('touchstart', (e) => {
      if (!e.touches || e.touches.length !== 1) return;
      startX = e.touches[0].clientX;
      startY = e.touches[0].clientY;
      tracking = true;
    }, { passive: true });

    el.addEventListener('touchend', (e) => {
      if (!tracking) return;
      tracking = false;
      const touch = e.changedTouches && e.changedTouches[0];
      if (!touch) return;
      const dx = touch.clientX - startX;
      const dy = touch.clientY - startY;
      if (Math.abs(dx) > THRESHOLD && Math.abs(dx) > Math.abs(dy) * 1.5) {
        copyMessageText(msg.content);
      }
    }, { passive: true });
  }

  // ------------------------------ Sending -------------------------------------

  function setBusy(isBusy) {
    sendIcon.style.display = isBusy ? 'none' : 'block';
    stopIcon.style.display = isBusy ? 'block' : 'none';
    messageInput.disabled = false; // allow typing next message while waiting
  }

  function buildApiMessages() {
    const history = messages
      .filter((m) => !m.error)
      .slice(-CONFIG.MAX_CONTEXT_MESSAGES)
      .map((m) => ({ role: m.role, content: m.content }));
    return [{ role: 'system', content: CONFIG.SYSTEM_PROMPT }, ...history];
  }

  async function requestAssistantReply(assistantMsgId) {
    if (!apiKey) {
      updateMessageContent(
        assistantMsgId,
        'No API key set. Open Settings and add your OpenRouter API key to start chatting.',
        { error: true }
      );
      showToast('Add an OpenRouter API key in Settings first.');
      openSettingsModal();
      return;
    }

    activeController = new AbortController();
    setBusy(true);

    let accumulated = '';
    let receivedAny = false;

    // Re-rendering on every single streamed chunk means re-parsing the
    // *entire* accumulated markdown and re-sanitizing it on every token,
    // which gets expensive (and can visibly stutter) on long responses.
    // Instead, coalesce updates to at most once per animation frame: mark
    // a render as "needed" and let the browser pick it up on its own
    // schedule. `finalized` prevents a frame that was already queued from
    // later overwriting a terminal state (stopped/error/done) with stale
    // in-progress content.
    let renderQueued = false;
    let finalized = false;

    function queueRender() {
      if (renderQueued || finalized) return;
      renderQueued = true;
      requestAnimationFrame(() => {
        renderQueued = false;
        if (finalized) return;
        updateMessageContent(assistantMsgId, accumulated, { persist: false });
        scrollToBottom();
      });
    }

    function finalRender(content, opts) {
      finalized = true;
      updateMessageContent(assistantMsgId, content, opts);
    }

    try {
      const response = await fetch(CONFIG.API_ENDPOINT, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': 'Bearer ' + apiKey,
          // Required by OpenRouter for attribution; harmless to include.
          'HTTP-Referer': window.location.origin,
          'X-Title': 'Askie AI',
        },
        body: JSON.stringify({
          model: settings.model,
          stream: true,
          messages: buildApiMessages(),
        }),
        signal: activeController.signal,
      });

      if (response.status === 401 || response.status === 403) {
        throw new Error('That API key was rejected. Check it in Settings and try again.');
      }

      if (!response.ok) {
        let detail = '';
        try {
          const errJson = await response.json();
          detail = errJson && (errJson.error || errJson.message) || '';
        } catch (_) {
          /* body wasn't JSON */
        }
        throw new Error(
          `Server responded with ${response.status}.${detail ? ' ' + detail : ''}`
        );
      }

      if (!response.body || typeof response.body.getReader !== 'function') {
        // Non-streaming fallback: expect a plain JSON { content } response.
        const data = await response.json();
        accumulated = (data && (data.content || data.message)) || '';
        receivedAny = true;
        updateMessageContent(assistantMsgId, accumulated || '(empty response)');
      } else {
        const reader = response.body.getReader();
        const decoder = new TextDecoder('utf-8');
        let buffer = '';

        // eslint-disable-next-line no-constant-condition
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });

          const lines = buffer.split('\n');
          buffer = lines.pop() || '';

          for (const line of lines) {
            const trimmedLine = line.trim();
            if (!trimmedLine.startsWith('data:')) continue;
            const payload = trimmedLine.slice(5).trim();
            if (payload === '[DONE]') continue;

            try {
              const json = JSON.parse(payload);
              const delta =
                (json.choices &&
                  json.choices[0] &&
                  json.choices[0].delta &&
                  json.choices[0].delta.content) ||
                json.delta ||
                '';
              if (delta) {
                accumulated += delta;
                receivedAny = true;
                queueRender();
              }
            } catch (_) {
              // Not JSON — ignore malformed chunk rather than crash the stream.
            }
          }
        }
      }

      if (!receivedAny) {
        finalRender('(no response received)', { error: true });
      } else if (!finalized) {
        // Stream finished normally: flush the last accumulated chunk
        // immediately rather than waiting for a possibly-already-queued
        // animation frame.
        finalRender(accumulated);
      }
    } catch (err) {
      if (err && err.name === 'AbortError') {
        finalRender(
          accumulated ? accumulated + '\n\n_[stopped]_' : '_[stopped]_'
        );
      } else {
        const friendly =
          err instanceof TypeError
            ? 'Could not reach the server. Check your connection or the API endpoint configuration.'
            : (err && err.message) || 'Something went wrong.';
        finalRender(friendly, { error: true });
        showToast(friendly);
      }
    } finally {
      activeController = null;
      setBusy(false);
    }
  }

  function sendCurrentInput() {
    const raw = messageInput.value;
    const text = raw.trim();
    if (!text) return;

    if (text.length > CONFIG.MAX_INPUT_LENGTH) {
      showToast(`Message is too long (max ${CONFIG.MAX_INPUT_LENGTH} characters).`);
      return;
    }

    if (activeController) {
      showToast('Please wait for the current response to finish (or stop it) first.');
      return;
    }

    messageInput.value = '';
    autoResizeTextarea();

    const userMsg = { id: generateId(), role: 'user', content: text };
    appendMessage(userMsg);

    const assistantMsg = { id: generateId(), role: 'assistant', content: '' };
    appendMessage(assistantMsg);
    showTypingState(assistantMsg.id);

    requestAssistantReply(assistantMsg.id);
  }

  function showTypingState(assistantMsgId) {
    const el = messagesArea.querySelector(`.message[data-id="${CSS.escape(assistantMsgId)}"]`);
    if (!el) return;
    const bubble = el.querySelector('.message-bubble');
    if (!bubble) return;
    bubble.innerHTML =
      '<div class="typing-indicator"><span class="typing-dot"></span><span class="typing-dot"></span><span class="typing-dot"></span></div>';
  }

  function stopGeneration() {
    if (activeController) {
      activeController.abort();
    }
  }

  function retryFrom(assistantMsgId) {
    if (activeController) {
      showToast('Please wait for the current response to finish first.');
      return;
    }
    const idx = messages.findIndex((m) => m.id === assistantMsgId);
    if (idx === -1) return;
    messages[idx].content = '';
    messages[idx].error = false;
    updateMessageContent(assistantMsgId, '');
    showTypingState(assistantMsgId);
    requestAssistantReply(assistantMsgId);
  }

  // ------------------------------ Input UX -------------------------------------

  function autoResizeTextarea() {
    messageInput.style.height = 'auto';
    const max = 100;
    messageInput.style.height = Math.min(messageInput.scrollHeight, max) + 'px';
  }

  messageInput.addEventListener('input', autoResizeTextarea);

  messageInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      sendCurrentInput();
    }
  });

  sendBtn.addEventListener('click', () => {
    if (activeController) {
      stopGeneration();
    } else {
      sendCurrentInput();
    }
  });

  suggestionsContainer.addEventListener('click', (e) => {
    const card = e.target.closest('.suggestion-card');
    if (!card) return;
    const suggestion = card.getAttribute('data-suggestion');
    if (!suggestion) return;
    messageInput.value = suggestion;
    autoResizeTextarea();
    sendCurrentInput();
  });

  // ------------------------------ Voice input -----------------------------------

  function initSpeechRecognition() {
    const SpeechRecognitionCtor =
      window.SpeechRecognition || window.webkitSpeechRecognition || null;

    if (!SpeechRecognitionCtor) {
      voiceBtn.addEventListener('click', () => {
        showToast('Voice input is not supported in this browser.');
      });
      voiceBtn.style.opacity = '0.5';
      return;
    }

    recognizer = new SpeechRecognitionCtor();
    recognizer.continuous = false;
    recognizer.interimResults = true;
    recognizer.lang = (navigator.language || 'en-US');

    let finalTranscript = '';

    recognizer.addEventListener('start', () => {
      listening = true;
      finalTranscript = messageInput.value ? messageInput.value + ' ' : '';
      voiceBtn.classList.add('listening');
    });

    recognizer.addEventListener('result', (event) => {
      let interim = '';
      for (let i = event.resultIndex; i < event.results.length; i++) {
        const result = event.results[i];
        if (result.isFinal) {
          finalTranscript += result[0].transcript;
        } else {
          interim += result[0].transcript;
        }
      }
      messageInput.value = (finalTranscript + interim).trim();
      autoResizeTextarea();
    });

    recognizer.addEventListener('error', (event) => {
      if (event.error !== 'aborted' && event.error !== 'no-speech') {
        showToast('Voice input error: ' + event.error);
      }
    });

    const stopListeningUI = () => {
      listening = false;
      voiceBtn.classList.remove('listening');
    };
    recognizer.addEventListener('end', stopListeningUI);

    voiceBtn.addEventListener('click', () => {
      if (listening) {
        recognizer.stop();
      } else {
        try {
          recognizer.start();
        } catch (_) {
          /* already started, ignore */
        }
      }
    });
  }

  // ------------------------------ Settings modal ----------------------------------

  // Focus trap: while the modal is open, Tab/Shift+Tab should cycle only
  // through elements inside it, and closing it should hand focus back to
  // whatever had it before (the settings button, or — when this modal is
  // opened automatically because no API key is set — whatever the user was
  // last focused on, e.g. the send button).
  let modalPreviouslyFocused = null;

  function getFocusableElements(container) {
    return Array.from(
      container.querySelectorAll(
        'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
      )
    ).filter((el) => el.offsetParent !== null);
  }

  function trapSettingsFocus(e) {
    if (e.key !== 'Tab') return;
    const focusable = getFocusableElements(settingsModalInner);
    if (focusable.length === 0) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  }

  function openSettingsModal() {
    modelSelect.value = settings.model;
    apiKeyInput.value = apiKey;
    modalPreviouslyFocused = document.activeElement;
    settingsModal.classList.add('active');
    settingsModal.setAttribute('aria-hidden', 'false');
    document.addEventListener('keydown', trapSettingsFocus);
    apiKeyInput.focus();
  }

  function closeSettingsModal() {
    settingsModal.classList.remove('active');
    settingsModal.setAttribute('aria-hidden', 'true');
    document.removeEventListener('keydown', trapSettingsFocus);
    if (modalPreviouslyFocused && typeof modalPreviouslyFocused.focus === 'function') {
      modalPreviouslyFocused.focus();
    }
    modalPreviouslyFocused = null;
  }

  settingsBtn.addEventListener('click', openSettingsModal);
  cancelSettingsBtn.addEventListener('click', closeSettingsModal);

  settingsModal.addEventListener('click', (e) => {
    if (e.target === settingsModal) closeSettingsModal();
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && settingsModal.classList.contains('active')) {
      closeSettingsModal();
    }
  });

  saveSettingsBtn.addEventListener('click', () => {
    const chosen = modelSelect.value;
    if (!CONFIG.ALLOWED_MODELS.includes(chosen)) {
      showToast('Unknown model selection.');
      return;
    }
    settings.model = chosen;
    saveSettings();

    apiKey = apiKeyInput.value.trim();
    saveApiKey();

    closeSettingsModal();
    showToast('Settings saved', false);
  });

  // ------------------------------ Clear chat ----------------------------------

  clearBtn.addEventListener('click', () => {
    if (messages.length === 0) return;
    const confirmed = window.confirm('Clear this conversation? This cannot be undone.');
    if (!confirmed) return;

    if (activeController) {
      stopGeneration();
    }
    messages = [];
    safeLocalStorageRemove(CONFIG.STORAGE_KEYS.HISTORY);
    renderAllMessages();
    showToast('Conversation cleared', false, iconCheck());
  });

  // ------------------------------ PWA install banner ----------------------------------

  window.addEventListener('beforeinstallprompt', (e) => {
    e.preventDefault();
    deferredInstallPrompt = e;
    const dismissed = safeLocalStorageGet(CONFIG.STORAGE_KEYS.INSTALL_DISMISSED);
    if (!dismissed) {
      installBanner.classList.add('show');
    }
  });

  installBtn.addEventListener('click', async () => {
    if (!deferredInstallPrompt) return;
    installBanner.classList.remove('show');
    deferredInstallPrompt.prompt();
    try {
      await deferredInstallPrompt.userChoice;
    } catch (_) {
      /* ignore */
    }
    deferredInstallPrompt = null;
  });

  dismissInstallBtn.addEventListener('click', () => {
    installBanner.classList.remove('show');
    safeLocalStorageSet(CONFIG.STORAGE_KEYS.INSTALL_DISMISSED, '1');
  });

  window.addEventListener('appinstalled', () => {
    installBanner.classList.remove('show');
    deferredInstallPrompt = null;
  });

  // ------------------------------ Init ----------------------------------

  function init() {
    loadSettings();
    loadHistory();
    renderAllMessages();
    initSpeechRecognition();
    autoResizeTextarea();

    if ('serviceWorker' in navigator) {
      // Relative path (not "/sw.js") so this still resolves correctly when the
      // app is served from a sub-path, e.g. a GitHub Pages project site.
      navigator.serviceWorker.register('sw.js').catch(() => {
        /* offline support is a nice-to-have, not required for the app to work */
      });
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();