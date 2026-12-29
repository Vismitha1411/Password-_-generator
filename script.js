/* ============================================================================
   SECURE PASSWORD GENERATOR — Web Crypto API Engine & Interactive UI
   100% Client-Side • Zero External Backend • Session-Only History
   ============================================================================ */

(() => {
  'use strict';

  /* --------------------------------------------------------------------------
     Character Sets (curated for broad website compatibility & strong entropy)
     -------------------------------------------------------------------------- */
  const CHAR_SETS = {
    uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lowercase: 'abcdefghijklmnopqrstuvwxyz',
    numbers: '0123456789',
    symbols: '@#$%&!*?^~-+='
  };

  const MAX_HISTORY_ITEMS = 15;
  const MIN_LENGTH = 6;
  const MAX_LENGTH = 32;
  const GUESSES_PER_SECOND = 1e10; // Conservative offline GPU cracking speed (10B/sec)
  const SCRAMBLE_GLYPHS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789@#$%&!*?';

  /* --------------------------------------------------------------------------
     DOM References
     -------------------------------------------------------------------------- */
  const dom = {
    passwordBox: document.getElementById('password-box'),
    passwordOutput: document.getElementById('password-output'),
    passwordScroll: document.getElementById('password-scroll'),
    toggleVisibilityBtn: document.getElementById('toggle-visibility-btn'),
    refreshBtn: document.getElementById('refresh-btn'),
    copyBtn: document.getElementById('copy-btn'),
    entropyValue: document.getElementById('entropy-value'),
    strengthLabel: document.getElementById('strength-label'),
    strengthFill: document.getElementById('strength-fill'),
    strengthProgressbar: document.getElementById('strength-progressbar'),
    crackTime: document.getElementById('crack-time'),
    lengthSlider: document.getElementById('length-slider'),
    lengthValue: document.getElementById('length-value'),
    presetBtns: Array.from(document.querySelectorAll('.preset-btn')),
    optUppercase: document.getElementById('opt-uppercase'),
    optLowercase: document.getElementById('opt-lowercase'),
    optNumbers: document.getElementById('opt-numbers'),
    optSymbols: document.getElementById('opt-symbols'),
    errorBanner: document.getElementById('error-message'),
    errorText: document.getElementById('error-text'),
    generateBtn: document.getElementById('generate-btn'),
    historyList: document.getElementById('history-list'),
    historyEmpty: document.getElementById('history-empty'),
    historyCount: document.getElementById('history-count'),
    clearHistoryBtn: document.getElementById('clear-history-btn'),
    toast: document.getElementById('toast'),
    toastMessage: document.getElementById('toast-message'),
    particleCanvas: document.getElementById('particle-canvas')
  };

  /* --------------------------------------------------------------------------
     Application State (in-memory only — nothing persisted to storage)
     -------------------------------------------------------------------------- */
  const state = {
    currentPassword: '',
    isMasked: false,
    history: [], // Array<{ id, password, length, strength, timestamp, revealed }>
    nextHistoryId: 1,
    scrambleTimer: null,
    toastTimer: null,
    copyResetTimer: null
  };

  const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* --------------------------------------------------------------------------
     Cryptographically Secure Random Helpers (Web Crypto API)
     -------------------------------------------------------------------------- */
  function assertCryptoAvailable() {
    if (!window.crypto || typeof window.crypto.getRandomValues !== 'function') {
      throw new Error('Your browser does not support the Web Crypto API required for secure password generation.');
    }
  }

  /**
   * Returns a uniformly distributed random integer in [0, max) using rejection sampling
   * to avoid modulo bias.
   */
  function cryptoRandomInt(max) {
    if (max <= 0) return 0;
    const buffer = new Uint32Array(1);
    const range = 0x100000000; // 2^32
    const limit = Math.floor(range / max) * max;

    let value;
    do {
      window.crypto.getRandomValues(buffer);
      value = buffer[0];
    } while (value >= limit);

    return value % max;
  }

  /**
   * Fisher-Yates shuffle powered by the Web Crypto API.
   */
  function cryptoShuffle(array) {
    for (let i = array.length - 1; i > 0; i -= 1) {
      const j = cryptoRandomInt(i + 1);
      [array[i], array[j]] = [array[j], array[i]];
    }
    return array;
  }

  /* --------------------------------------------------------------------------
     Password Generation & Strength Analysis
     -------------------------------------------------------------------------- */
  function getSelectedPools() {
    const pools = [];
    if (dom.optUppercase.checked) pools.push(CHAR_SETS.uppercase);
    if (dom.optLowercase.checked) pools.push(CHAR_SETS.lowercase);
    if (dom.optNumbers.checked) pools.push(CHAR_SETS.numbers);
    if (dom.optSymbols.checked) pools.push(CHAR_SETS.symbols);
    return pools;
  }

  function createSecurePassword(length, pools) {
    assertCryptoAvailable();

    const combinedPool = pools.join('');
    const chars = [];

    // Guarantee at least one character from each selected character set
    for (const pool of pools) {
      chars.push(pool[cryptoRandomInt(pool.length)]);
    }

    // Fill remaining slots uniformly from the combined character pool
    while (chars.length < length) {
      chars.push(combinedPool[cryptoRandomInt(combinedPool.length)]);
    }

    // Cryptographically shuffle so guaranteed characters are unpredictably placed
    return cryptoShuffle(chars).join('');
  }

  function evaluateStrength(password) {
    if (!password) {
      return {
        level: 'none',
        label: 'None',
        entropy: 0,
        percent: 0,
        crackText: 'Est. crack time: —'
      };
    }

    let poolSize = 0;
    let classesUsed = 0;

    if (/[A-Z]/.test(password)) {
      poolSize += CHAR_SETS.uppercase.length;
      classesUsed += 1;
    }
    if (/[a-z]/.test(password)) {
      poolSize += CHAR_SETS.lowercase.length;
      classesUsed += 1;
    }
    if (/[0-9]/.test(password)) {
      poolSize += CHAR_SETS.numbers.length;
      classesUsed += 1;
    }
    if (/[^A-Za-z0-9]/.test(password)) {
      poolSize += CHAR_SETS.symbols.length;
      classesUsed += 1;
    }

    const entropy = password.length * Math.log2(Math.max(poolSize, 1));
    const roundedEntropy = Math.round(entropy);

    let level = 'weak';
    let label = 'Weak';
    let percent = 33;

    if (password.length >= 8 && ((entropy >= 72 && classesUsed >= 3) || entropy >= 85)) {
      level = 'strong';
      label = 'Strong';
      percent = 100;
    } else if (password.length >= 8 && entropy >= 48) {
      level = 'medium';
      label = 'Medium';
      percent = 66;
    }

    return {
      level,
      label,
      entropy: roundedEntropy,
      percent,
      crackText: `Est. crack time: ${formatCrackTime(entropy)}`
    };
  }

  function formatCrackTime(entropyBits) {
    if (entropyBits <= 0) return '—';
    // Average attempts = 2^(entropy - 1)
    const log10Seconds = (entropyBits - 1) * Math.LOG10E * Math.LN2 - Math.log10(GUESSES_PER_SECOND);

    if (log10Seconds < -1) return 'Instant';
    if (log10Seconds < 0) return '< 1 second';

    const seconds = Math.pow(10, Math.min(log10Seconds, 18));
    if (seconds < 60) return `${Math.max(1, Math.round(seconds))} sec`;

    const minutes = seconds / 60;
    if (minutes < 60) return `${Math.round(minutes)} min`;

    const hours = minutes / 60;
    if (hours < 24) return `${Math.round(hours)} hrs`;

    const days = hours / 24;
    if (days < 365) return `${Math.round(days)} days`;

    const years = days / 365.25;
    if (years < 1000) return `${Math.round(years)} years`;
    if (years < 1e6) return `${(years / 1000).toFixed(1).replace(/\.0$/, '')}K years`;
    if (years < 1e9) return `${(years / 1e6).toFixed(1).replace(/\.0$/, '')}M years`;
    if (log10Seconds < 21) return `${(years / 1e9).toFixed(1).replace(/\.0$/, '')}B years`;
    return 'Centuries+';
  }

  /* --------------------------------------------------------------------------
     UI Rendering Helpers (safe DOM creation — never injects raw password HTML)
     -------------------------------------------------------------------------- */
  function classifyCharClass(ch) {
    if (ch >= 'A' && ch <= 'Z') return 'ch-upper';
    if (ch >= 'a' && ch <= 'z') return 'ch-lower';
    if (ch >= '0' && ch <= '9') return 'ch-num';
    return 'ch-sym';
  }

  function renderColoredPassword(text) {
    const fragment = document.createDocumentFragment();
    for (let i = 0; i < text.length; i += 1) {
      const span = document.createElement('span');
      const ch = text[i];
      span.className = classifyCharClass(ch);
      span.textContent = ch;
      fragment.appendChild(span);
    }
    dom.passwordOutput.textContent = '';
    dom.passwordOutput.appendChild(fragment);
    dom.passwordOutput.classList.remove('is-masked');
  }

  function renderDisplayedPassword(password, animate = false) {
    if (state.scrambleTimer !== null) {
      cancelAnimationFrame(state.scrambleTimer);
      state.scrambleTimer = null;
    }

    if (!password) {
      dom.passwordOutput.textContent = '';
      const placeholder = document.createElement('span');
      placeholder.className = 'ch-placeholder';
      placeholder.textContent = 'Select at least one option below';
      dom.passwordOutput.appendChild(placeholder);
      dom.passwordOutput.classList.remove('is-masked');
      return;
    }

    if (state.isMasked) {
      dom.passwordOutput.textContent = '•'.repeat(password.length);
      dom.passwordOutput.classList.add('is-masked');
      return;
    }

    if (!animate || prefersReducedMotion) {
      renderColoredPassword(password);
      return;
    }

    // Smooth cyber-scramble reveal that settles into the exact generated password
    const totalFrames = 11;
    let frame = 0;

    function step() {
      frame += 1;
      const revealCount = Math.floor((frame / totalFrames) * password.length);
      let displayStr = '';

      for (let i = 0; i < password.length; i += 1) {
        if (i < revealCount || frame >= totalFrames) {
          displayStr += password[i];
        } else {
          displayStr += SCRAMBLE_GLYPHS[cryptoRandomInt(SCRAMBLE_GLYPHS.length)];
        }
      }

      renderColoredPassword(displayStr);

      if (frame < totalFrames) {
        state.scrambleTimer = requestAnimationFrame(step);
      } else {
        state.scrambleTimer = null;
      }
    }

    state.scrambleTimer = requestAnimationFrame(step);
  }

  function updateStrengthUI(password) {
    const info = evaluateStrength(password);
    dom.strengthLabel.textContent = info.label;
    dom.strengthLabel.dataset.level = info.level;
    dom.strengthFill.dataset.level = info.level;
    dom.strengthProgressbar.setAttribute('aria-valuenow', String(info.percent));
    dom.passwordBox.dataset.strength = info.level === 'none' ? 'weak' : info.level;
    dom.entropyValue.textContent = `${info.entropy} bits`;
    dom.crackTime.textContent = info.crackText;
  }

  function updateSliderVisuals() {
    const value = Number(dom.lengthSlider.value);
    const percent = ((value - MIN_LENGTH) / (MAX_LENGTH - MIN_LENGTH)) * 100;
    dom.lengthSlider.style.setProperty('--fill', `${percent}%`);
    dom.lengthSlider.setAttribute('aria-valuenow', String(value));
    dom.lengthValue.textContent = String(value);

    dom.presetBtns.forEach((btn) => {
      btn.classList.toggle('active', Number(btn.dataset.length) === value);
    });
  }

  function showError(message) {
    dom.errorText.textContent = message;
    dom.errorBanner.classList.remove('hidden');
    dom.passwordBox.classList.add('is-error');

    // Re-trigger shake animation cleanly
    dom.errorBanner.classList.remove('shake');
    void dom.errorBanner.offsetWidth;
    dom.errorBanner.classList.add('shake');
  }

  function clearError() {
    dom.errorBanner.classList.add('hidden');
    dom.errorBanner.classList.remove('shake');
    dom.passwordBox.classList.remove('is-error');
  }

  function showToast(message, variant = 'success') {
    clearTimeout(state.toastTimer);
    dom.toastMessage.textContent = message;
    dom.toast.classList.remove('is-error', 'is-info', 'show');

    if (variant === 'error') {
      dom.toast.classList.add('is-error');
    } else if (variant === 'info') {
      dom.toast.classList.add('is-info');
    }

    void dom.toast.offsetWidth;
    dom.toast.classList.add('show');

    state.toastTimer = setTimeout(() => {
      dom.toast.classList.remove('show');
    }, 2400);
  }

  function updateVisibilityButtonUI() {
    const eyeIcon = dom.toggleVisibilityBtn.querySelector('.icon-eye');
    const eyeOffIcon = dom.toggleVisibilityBtn.querySelector('.icon-eye-off');

    eyeIcon.classList.toggle('hidden', state.isMasked);
    eyeOffIcon.classList.toggle('hidden', !state.isMasked);
    dom.toggleVisibilityBtn.setAttribute('aria-pressed', String(state.isMasked));
    dom.toggleVisibilityBtn.setAttribute('aria-label', state.isMasked ? 'Show password' : 'Hide password');
  }

  /* --------------------------------------------------------------------------
     Clipboard Copy (supports HTTPS, localhost, and file:// fallback)
     -------------------------------------------------------------------------- */
  async function copyToClipboard(text) {
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch {
        // Fall through to legacy textarea method
      }
    }

    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', '');
    textarea.style.position = 'fixed';
    textarea.style.top = '-9999px';
    textarea.style.left = '-9999px';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);

    const selection = document.getSelection();
    const prevRange = selection && selection.rangeCount > 0 ? selection.getRangeAt(0) : null;

    textarea.select();
    textarea.setSelectionRange(0, text.length);

    let copied = false;
    try {
      copied = document.execCommand('copy');
    } catch {
      copied = false;
    }

    document.body.removeChild(textarea);
    if (prevRange && selection) {
      selection.removeAllRanges();
      selection.addRange(prevRange);
    }
    return copied;
  }

  /* --------------------------------------------------------------------------
     Session-Only History Management
     -------------------------------------------------------------------------- */
  function formatClockTime(date) {
    return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  }

  function addHistoryEntry(password) {
    if (!password) return;
    const strength = evaluateStrength(password);
    const entry = {
      id: state.nextHistoryId++,
      password,
      length: password.length,
      strength,
      timestamp: formatClockTime(new Date()),
      revealed: !state.isMasked
    };

    state.history.unshift(entry);
    if (state.history.length > MAX_HISTORY_ITEMS) {
      state.history.pop();
    }
    renderHistory();
  }

  function createSvgIcon(paths) {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('width', '15');
    svg.setAttribute('height', '15');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');

    paths.forEach(([tag, attrs]) => {
      const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
      Object.entries(attrs).forEach(([k, v]) => el.setAttribute(k, v));
      svg.appendChild(el);
    });
    return svg;
  }

  function renderHistory() {
    dom.historyList.textContent = '';
    const hasItems = state.history.length > 0;
    dom.historyEmpty.classList.toggle('hidden', hasItems);
    dom.clearHistoryBtn.disabled = !hasItems;
    dom.historyCount.textContent = String(state.history.length);

    if (!hasItems) return;

    const fragment = document.createDocumentFragment();

    state.history.forEach((entry) => {
      const li = document.createElement('li');
      li.className = 'history-item';

      const pwWrap = document.createElement('div');
      pwWrap.className = 'history-pw-wrap';

      const pwText = document.createElement('span');
      pwText.className = 'history-pw-text';
      pwText.textContent = entry.revealed ? entry.password : '•'.repeat(Math.min(entry.length, 20));
      pwText.title = entry.revealed ? entry.password : 'Hidden password';

      const meta = document.createElement('div');
      meta.className = 'history-meta';

      const strengthDot = document.createElement('span');
      strengthDot.className = 'history-strength-dot';
      strengthDot.dataset.level = entry.strength.level;
      strengthDot.textContent = entry.strength.label;

      const lengthSpan = document.createElement('span');
      lengthSpan.textContent = `${entry.length} chars`;

      const timeSpan = document.createElement('span');
      timeSpan.textContent = entry.timestamp;

      meta.append(strengthDot, lengthSpan, timeSpan);
      pwWrap.append(pwText, meta);

      const actions = document.createElement('div');
      actions.className = 'history-actions';

      // Mini Show/Hide button
      const eyeBtn = document.createElement('button');
      eyeBtn.type = 'button';
      eyeBtn.className = 'mini-btn';
      eyeBtn.title = entry.revealed ? 'Hide' : 'Reveal';
      eyeBtn.setAttribute('aria-label', entry.revealed ? 'Hide history password' : 'Reveal history password');
      eyeBtn.appendChild(
        entry.revealed
          ? createSvgIcon([
              ['path', { d: 'M9.88 9.88A3 3 0 1 0 14.12 14.12' }],
              ['path', { d: 'M10.73 5.08A10.43 10.43 0 0 1 12 5c6.5 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68' }],
              ['path', { d: 'M6.61 6.61A13.53 13.53 0 0 0 2 12s3.5 7 10 7a9.74 9.74 0 0 0 5.39-1.61' }],
              ['line', { x1: '2', y1: '2', x2: '22', y2: '22' }]
            ])
          : createSvgIcon([
              ['path', { d: 'M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z' }],
              ['circle', { cx: '12', cy: '12', r: '3' }]
            ])
      );
      eyeBtn.addEventListener('click', () => {
        entry.revealed = !entry.revealed;
        renderHistory();
      });

      // Mini Copy button
      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'mini-btn';
      copyBtn.title = 'Copy password';
      copyBtn.setAttribute('aria-label', 'Copy this password from history');
      copyBtn.appendChild(
        createSvgIcon([
          ['rect', { x: '9', y: '9', width: '13', height: '13', rx: '2', ry: '2' }],
          ['path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' }]
        ])
      );
      copyBtn.addEventListener('click', async () => {
        const ok = await copyToClipboard(entry.password);
        if (ok) {
          copyBtn.classList.add('copied');
          copyBtn.textContent = '';
          copyBtn.appendChild(createSvgIcon([['polyline', { points: '20 6 9 17 4 12' }]]));
          showToast('History password copied!');
          setTimeout(() => {
            copyBtn.classList.remove('copied');
            copyBtn.textContent = '';
            copyBtn.appendChild(
              createSvgIcon([
                ['rect', { x: '9', y: '9', width: '13', height: '13', rx: '2', ry: '2' }],
                ['path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' }]
              ])
            );
          }, 1400);
        } else {
          showToast('Unable to copy automatically.', 'error');
        }
      });

      actions.append(eyeBtn, copyBtn);
      li.append(pwWrap, actions);
      fragment.appendChild(li);
    });

    dom.historyList.appendChild(fragment);
  }

  /* --------------------------------------------------------------------------
     Main Actions
     -------------------------------------------------------------------------- */
  function generateAndDisplay({ animate = true, recordHistory = true } = {}) {
    const pools = getSelectedPools();

    if (pools.length === 0) {
      state.currentPassword = '';
      renderDisplayedPassword('', false);
      updateStrengthUI('');
      showError('Please select at least one character option to generate a password.');
      return false;
    }

    clearError();

    try {
      const length = Number(dom.lengthSlider.value);
      const newPassword = createSecurePassword(length, pools);
      state.currentPassword = newPassword;
      renderDisplayedPassword(newPassword, animate);
      updateStrengthUI(newPassword);

      if (recordHistory) {
        addHistoryEntry(newPassword);
      }
      return true;
    } catch (err) {
      showError(err.message || 'Unable to generate a secure password.');
      return false;
    }
  }

  function triggerRefreshSpin() {
    const icon = dom.refreshBtn.querySelector('.icon-refresh');
    icon.classList.remove('spinning');
    void icon.offsetWidth;
    icon.classList.add('spinning');
  }

  async function handleCopyCurrent() {
    if (!state.currentPassword) {
      showToast('Generate a password first!', 'error');
      return;
    }

    const ok = await copyToClipboard(state.currentPassword);
    if (!ok) {
      showToast('Clipboard blocked. Select and copy manually.', 'error');
      return;
    }

    const copyIcon = dom.copyBtn.querySelector('.icon-copy');
    const checkIcon = dom.copyBtn.querySelector('.icon-check');
    copyIcon.classList.add('hidden');
    checkIcon.classList.remove('hidden');
    dom.copyBtn.classList.add('copied');

    clearTimeout(state.copyResetTimer);
    state.copyResetTimer = setTimeout(() => {
      copyIcon.classList.remove('hidden');
      checkIcon.classList.add('hidden');
      dom.copyBtn.classList.remove('copied');
    }, 1500);

    showToast('Password copied to clipboard!');
  }

  /* --------------------------------------------------------------------------
     Event Listeners
     -------------------------------------------------------------------------- */
  function bindEvents() {
    dom.lengthSlider.addEventListener('input', () => {
      updateSliderVisuals();
      generateAndDisplay({ animate: false, recordHistory: false });
    });

    // Save to history when user finishes dragging the slider
    dom.lengthSlider.addEventListener('change', () => {
      if (state.currentPassword) {
        addHistoryEntry(state.currentPassword);
      }
    });

    dom.presetBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        dom.lengthSlider.value = btn.dataset.length;
        updateSliderVisuals();
        generateAndDisplay({ animate: true, recordHistory: true });
      });
    });

    [dom.optUppercase, dom.optLowercase, dom.optNumbers, dom.optSymbols].forEach((checkbox) => {
      checkbox.addEventListener('change', () => {
        if (getSelectedPools().length === 0) {
          state.currentPassword = '';
          renderDisplayedPassword('', false);
          updateStrengthUI('');
          showError('Please select at least one character option to generate a password.');
        } else {
          generateAndDisplay({ animate: true, recordHistory: true });
        }
      });
    });

    dom.generateBtn.addEventListener('click', () => {
      triggerRefreshSpin();
      generateAndDisplay({ animate: true, recordHistory: true });
    });

    dom.refreshBtn.addEventListener('click', () => {
      triggerRefreshSpin();
      generateAndDisplay({ animate: true, recordHistory: true });
    });

    dom.copyBtn.addEventListener('click', handleCopyCurrent);

    dom.toggleVisibilityBtn.addEventListener('click', () => {
      state.isMasked = !state.isMasked;
      updateVisibilityButtonUI();
      renderDisplayedPassword(state.currentPassword, false);
    });

    dom.clearHistoryBtn.addEventListener('click', () => {
      if (state.history.length === 0) return;
      state.history = [];
      renderHistory();
      showToast('Session history cleared.', 'info');
    });

    // Clicking the password box text selects it for easy manual copying if visible
    dom.passwordScroll.addEventListener('dblclick', () => {
      if (state.currentPassword) {
        handleCopyCurrent();
      }
    });
  }

  /* --------------------------------------------------------------------------
     Animated Futuristic Background Particles (Canvas)
     -------------------------------------------------------------------------- */
  function initParticleCanvas() {
    const canvas = dom.particleCanvas;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const palette = ['rgba(0, 229, 255,', 'rgba(96, 165, 250,', 'rgba(168, 85, 247,', 'rgba(232, 121, 249,'];
    let particles = [];
    let width = 0;
    let height = 0;
    let dpr = 1;
    let rafId = null;
    let isRunning = true;

    const pointer = { x: null, y: null, radius: 130 };

    function resize() {
      width = window.innerWidth;
      height = window.innerHeight;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      const targetCount = Math.min(72, Math.max(28, Math.floor((width * height) / 19000)));
      particles = Array.from({ length: targetCount }, () => ({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.42,
        vy: (Math.random() - 0.5) * 0.42,
        radius: Math.random() * 1.9 + 0.9,
        alpha: Math.random() * 0.5 + 0.25,
        color: palette[Math.floor(Math.random() * palette.length)]
      }));
    }

    function drawFrame() {
      ctx.clearRect(0, 0, width, height);

      const linkDistance = width < 640 ? 95 : 135;

      for (let i = 0; i < particles.length; i += 1) {
        const p = particles[i];

        if (!prefersReducedMotion) {
          p.x += p.vx;
          p.y += p.vy;

          if (p.x < -10) p.x = width + 10;
          if (p.x > width + 10) p.x = -10;
          if (p.y < -10) p.y = height + 10;
          if (p.y > height + 10) p.y = -10;

          if (pointer.x !== null && pointer.y !== null) {
            const dx = p.x - pointer.x;
            const dy = p.y - pointer.y;
            const dist = Math.hypot(dx, dy);
            if (dist < pointer.radius && dist > 0) {
              const force = (pointer.radius - dist) / pointer.radius;
              p.x += (dx / dist) * force * 0.85;
              p.y += (dy / dist) * force * 0.85;
            }
          }
        }

        // Draw connecting lines between nearby particles
        for (let j = i + 1; j < particles.length; j += 1) {
          const q = particles[j];
          const dx = p.x - q.x;
          const dy = p.y - q.y;
          const dist = Math.hypot(dx, dy);
          if (dist < linkDistance) {
            const opacity = (1 - dist / linkDistance) * 0.16;
            ctx.beginPath();
            ctx.strokeStyle = `rgba(96, 165, 250, ${opacity.toFixed(3)})`;
            ctx.lineWidth = 0.8;
            ctx.moveTo(p.x, p.y);
            ctx.lineTo(q.x, q.y);
            ctx.stroke();
          }
        }

        // Draw glowing particle node
        ctx.beginPath();
        ctx.fillStyle = `${p.color} ${p.alpha})`;
        ctx.arc(p.x, p.y, p.radius, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    function loop() {
      if (!isRunning || prefersReducedMotion) return;
      drawFrame();
      rafId = requestAnimationFrame(loop);
    }

    let resizeTimer;
    window.addEventListener('resize', () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        resize();
        if (prefersReducedMotion) drawFrame();
      }, 150);
    });

    window.addEventListener(
      'mousemove',
      (e) => {
        pointer.x = e.clientX;
        pointer.y = e.clientY;
      },
      { passive: true }
    );

    window.addEventListener('mouseleave', () => {
      pointer.x = null;
      pointer.y = null;
    });

    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        isRunning = false;
        if (rafId) cancelAnimationFrame(rafId);
      } else if (!prefersReducedMotion) {
        isRunning = true;
        loop();
      }
    });

    resize();
    drawFrame();
    if (!prefersReducedMotion) loop();
  }

  /* --------------------------------------------------------------------------
     Initialize Application
     -------------------------------------------------------------------------- */
  function init() {
    updateSliderVisuals();
    updateVisibilityButtonUI();
    bindEvents();
    initParticleCanvas();
    generateAndDisplay({ animate: false, recordHistory: true });
  }

  init();
})();
