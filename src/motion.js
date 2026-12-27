import Lenis from 'lenis';

/* ============================================================================
   APEX QUANTUM 2027 — Unified Lenis Smooth Scroll & Kinetic Typography Engine
   ============================================================================ */

const reducedMotion =
  window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

const scrollListeners = new Set();
const clamp = (v, min, max) => Math.min(max, Math.max(min, v));

// 1. Initialize Lenis Smooth Scroll
let lenis = null;
let scrollVelocity = 0;

if (!reducedMotion) {
  lenis = new Lenis({
    duration: 1.18,
    easing: (t) => Math.min(1, 1.001 - Math.pow(2, -10 * t)),
    orientation: 'vertical',
    gestureOrientation: 'vertical',
    smoothWheel: true,
    wheelMultiplier: 0.92,
    touchMultiplier: 1.4,
    anchors: {
      offset: -88,
    },
  });

  lenis.on('scroll', (e) => {
    scrollVelocity = e.velocity || 0;
  });
}

// 2. Shared header floating state & mobile menu
function initHeader() {
  const header = document.getElementById('site-header');
  const alwaysFloating = header?.dataset.alwaysFloating === 'true';

  if (header && !alwaysFloating) {
    const syncHeader = () => {
      if (window.scrollY > 36) header.classList.add('is-floating');
      else header.classList.remove('is-floating');
    };
    scrollListeners.add(syncHeader);
    syncHeader();
  }

  const btn = document.getElementById('mobile-menu-btn');
  const menu = document.getElementById('mobile-menu');
  if (btn && menu) {
    btn.addEventListener('click', () => {
      const isHidden = menu.hasAttribute('hidden');
      if (isHidden) {
        menu.removeAttribute('hidden');
        btn.setAttribute('aria-expanded', 'true');
      } else {
        menu.setAttribute('hidden', '');
        btn.setAttribute('aria-expanded', 'false');
      }
    });
    menu.querySelectorAll('a').forEach((link) => {
      link.addEventListener('click', () => {
        menu.setAttribute('hidden', '');
        btn.setAttribute('aria-expanded', 'false');
      });
    });
  }
}

// 4. DOM-safe Word Splitter (preserves inline <span> styling like .text-gold / .gold-shimmer)
function splitIntoMaskedWords(el, baseDelayMs = 0, stepMs = 48) {
  if (el.dataset.splitDone === '1') return;
  el.dataset.splitDone = '1';

  let wordIdx = 0;

  function processNode(node, parentClasses = '') {
    if (node.nodeType === Node.TEXT_NODE) {
      const text = node.textContent;
      if (!text || !text.trim()) {
        return document.createTextNode(text || '');
      }
      const frag = document.createDocumentFragment();
      const parts = text.split(/(\s+)/);
      for (const part of parts) {
        if (!part) continue;
        if (/^\s+$/.test(part)) {
          frag.appendChild(document.createTextNode(part));
        } else {
          const mask = document.createElement('span');
          mask.className = 'fx-word-mask';
          const inner = document.createElement('span');
          inner.className = `fx-word-inner ${parentClasses}`.trim();
          inner.textContent = part;
          inner.style.setProperty('--w-delay', `${baseDelayMs + wordIdx * stepMs}ms`);
          wordIdx++;
          mask.appendChild(inner);
          frag.appendChild(mask);
        }
      }
      return frag;
    }

    if (node.nodeType === Node.ELEMENT_NODE) {
      if (node.tagName === 'BR') return node.cloneNode(true);
      const cls = [parentClasses, node.getAttribute('class') || ''].join(' ').trim();
      const frag = document.createDocumentFragment();
      Array.from(node.childNodes).forEach((child) => {
        frag.appendChild(processNode(child, cls));
      });
      return frag;
    }
    return document.createDocumentFragment();
  }

  const nextFrag = document.createDocumentFragment();
  Array.from(el.childNodes).forEach((child) => {
    nextFrag.appendChild(processNode(child, ''));
  });
  el.innerHTML = '';
  el.appendChild(nextFrag);
}

// 5. Quantum Glyph Cipher Scramble
const CIPHER_GLYPHS = '01|⟩⟨ψΦΔΛ#*/+';
function scrambleElement(el, duration = 760) {
  if (reducedMotion || !el || el.dataset.scrambling === '1') return;
  const targetText = el.dataset.scrambleText || el.textContent.trim();
  if (!targetText) return;
  el.dataset.scrambleText = targetText;
  el.dataset.scrambling = '1';
  if (!el.getAttribute('aria-label')) el.setAttribute('aria-label', targetText);

  const start = performance.now();
  const len = targetText.length;

  function frame(now) {
    const progress = clamp((now - start) / duration, 0, 1);
    const revealed = Math.floor(progress * len);
    let out = '';
    for (let i = 0; i < len; i++) {
      const ch = targetText[i];
      if (ch === ' ' || ch === '·' || ch === '—' || ch === ',' || ch === '.' || i < revealed) {
        out += ch;
      } else {
        out += CIPHER_GLYPHS[(Math.floor(now / 36) + i * 7) % CIPHER_GLYPHS.length];
      }
    }
    el.textContent = out;
    if (progress < 1) {
      requestAnimationFrame(frame);
    } else {
      el.textContent = targetText;
      delete el.dataset.scrambling;
    }
  }
  requestAnimationFrame(frame);
}

// 6. Initialize Typography Choreography (Hero, Split Scroll, Scramble, Scrub Manifesto)
function initTypographyFX() {
  // Hero masked headlines
  document.querySelectorAll('[data-fx="hero-title"]').forEach((el) => {
    const step = parseInt(el.dataset.fxStep || '65', 10);
    const delay = parseInt(el.dataset.fxDelay || '80', 10);
    splitIntoMaskedWords(el, delay, step);
    if (reducedMotion) {
      el.classList.add('is-in');
    } else {
      requestAnimationFrame(() => requestAnimationFrame(() => el.classList.add('is-in')));
    }
  });

  // Hero fade/blur blocks
  document.querySelectorAll('[data-fx="hero-fade"]').forEach((el) => {
    if (el.dataset.fxDelay) el.style.setProperty('--fx-delay', `${el.dataset.fxDelay}ms`);
    if (reducedMotion) {
      el.classList.add('is-in');
    } else {
      requestAnimationFrame(() => requestAnimationFrame(() => el.classList.add('is-in')));
    }
  });

  // Scroll-triggered split-word headlines
  const splitEls = document.querySelectorAll('[data-fx="split"]');
  splitEls.forEach((el) => splitIntoMaskedWords(el, 40, 42));

  // Scroll-triggered reveal cards
  const revealCards = document.querySelectorAll('.reveal-card');

  // Cipher scramble labels
  const scrambleEls = document.querySelectorAll('[data-fx="scramble"]');
  scrambleEls.forEach((el) => {
    el.dataset.scrambleText = el.textContent.trim();
    if (el.dataset.scrambleOn === 'load' && !reducedMotion) {
      setTimeout(() => scrambleElement(el, 820), parseInt(el.dataset.fxDelay || '180', 10));
    }
    if (el.dataset.scrambleOn === 'hover' && !reducedMotion) {
      el.addEventListener('mouseenter', () => scrambleElement(el, 480));
    }
  });

  if (reducedMotion || !('IntersectionObserver' in window)) {
    splitEls.forEach((el) => el.classList.add('is-in'));
    revealCards.forEach((el) => el.classList.add('is-in'));
  } else {
    const obs = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            const el = entry.target;
            el.classList.add('is-in');
            if (el.dataset.fx === 'scramble' && el.dataset.scrambleOn !== 'hover') {
              scrambleElement(el, 740);
            }
            obs.unobserve(el);
          }
        });
      },
      { threshold: 0.12, rootMargin: '0px 0px -36px 0px' }
    );

    splitEls.forEach((el) => obs.observe(el));
    revealCards.forEach((el) => obs.observe(el));
    scrambleEls.forEach((el) => {
      if (el.dataset.scrambleOn === 'view') obs.observe(el);
    });
  }

  // Scroll-scrubbed word illumination manifesto
  const scrubBlocks = Array.from(document.querySelectorAll('[data-fx="scrub"]'));
  scrubBlocks.forEach((block) => {
    if (block.dataset.scrubInit === '1') return;
    block.dataset.scrubInit = '1';
    const raw = block.textContent.trim();
    const highlightWords = new Set(
      (block.dataset.highlight || '')
        .split(',')
        .map((w) => w.trim().toLowerCase())
        .filter(Boolean)
    );
    const words = raw.split(/\s+/);
    block.innerHTML = words
      .map((w) => {
        const clean = w.toLowerCase().replace(/[^a-z0-9₹-]/g, '');
        const extra = highlightWords.has(clean) ? ' text-gold' : '';
        return `<span class="scrub-word${extra}">${w}</span>`;
      })
      .join(' ');
    const spans = Array.from(block.querySelectorAll('.scrub-word'));

    if (reducedMotion) {
      spans.forEach((s) => s.classList.add('is-lit'));
      return;
    }

    const updateScrub = () => {
      const rect = block.getBoundingClientRect();
      const vh = window.innerHeight || 800;
      const start = vh * 0.88;
      const end = vh * 0.28;
      const p = clamp((start - rect.top) / Math.max(1, start - end), 0, 1);
      const litCount = Math.round(p * spans.length);
      for (let i = 0; i < spans.length; i++) {
        spans[i].classList.toggle('is-lit', i < litCount);
      }
    };
    scrollListeners.add(updateScrub);
    updateScrub();
  });
}

// 7. Velocity-Reactive Infinite Kinetic Marquee
function initMarquees() {
  const marquees = Array.from(document.querySelectorAll('[data-fx="marquee"]'));
  if (!marquees.length || reducedMotion) return;

  marquees.forEach((viewport) => {
    const track = viewport.querySelector('.kinetic-marquee-track');
    if (!track) return;

    let offset = 0;
    let baseSpeed = parseFloat(viewport.dataset.speed || '0.55');
    let dir = -1;
    let hovered = false;
    let smoothVel = 0;

    viewport.addEventListener('mouseenter', () => { hovered = true; });
    viewport.addEventListener('mouseleave', () => { hovered = false; });

    scrollListeners.add(() => {
      const halfWidth = track.scrollWidth / 2;
      if (!halfWidth) return;

      smoothVel += (scrollVelocity - smoothVel) * 0.1;
      if (Math.abs(smoothVel) > 0.25) {
        dir = smoothVel > 0 ? -1 : 1;
      }

      const speedBoost = Math.min(8, Math.abs(smoothVel) * 0.22);
      const factor = hovered ? 0.22 : 1;
      offset += dir * (baseSpeed + speedBoost) * factor;

      if (offset <= -halfWidth) offset += halfWidth;
      if (offset > 0) offset -= halfWidth;
      track.style.transform = `translate3d(${offset.toFixed(2)}px, 0, 0)`;
    });
  });
}

// 8. Hero & Section Scroll Parallax (`data-parallax="0.18"`)
function initParallax() {
  if (reducedMotion) return;
  const items = Array.from(document.querySelectorAll('[data-parallax]'));
  if (!items.length) return;

  const update = () => {
    const vh = window.innerHeight || 800;
    for (const el of items) {
      const speed = parseFloat(el.dataset.parallax || '0.15');
      const rect = (el.parentElement || el).getBoundingClientRect();
      const centerOffset = rect.top + rect.height * 0.5 - vh * 0.5;
      const y = clamp(-centerOffset * speed, -90, 90);
      el.style.transform = `translate3d(0, ${y.toFixed(1)}px, 0)`;
    }
  };
  scrollListeners.add(update);
  update();
}

// 9. Quantum Build Studio — Flush 16:9 Seamless Loop (resilient autoplay + zero crop)
function initStudioStage() {
  const section = document.getElementById('studio-section');
  const media = document.getElementById('studio-ambient-media');
  if (!media) return;

  media.defaultMuted = true;
  media.muted = true;
  media.loop = true;
  media.playsInline = true;
  media.controls = false;
  media.setAttribute('playsinline', '');
  media.setAttribute('webkit-playsinline', '');
  media.addEventListener('contextmenu', (e) => e.preventDefault());

  const ensurePlay = () => {
    if (document.hidden) return;
    if (media.ended) media.currentTime = 0;
    if (media.paused || media.ended) {
      const p = media.play();
      if (p && typeof p.catch === 'function') p.catch(() => {});
    }
  };

  media.addEventListener('loadeddata', ensurePlay);
  media.addEventListener('loadedmetadata', ensurePlay);
  media.addEventListener('canplay', ensurePlay);
  media.addEventListener('canplaythrough', ensurePlay);
  media.addEventListener('pause', ensurePlay);
  media.addEventListener('ended', () => {
    media.currentTime = 0;
    ensurePlay();
  });
  document.addEventListener('visibilitychange', ensurePlay);
  document.addEventListener('pointerdown', ensurePlay, { passive: true });
  document.addEventListener('touchstart', ensurePlay, { passive: true });
  document.addEventListener('scroll', ensurePlay, { passive: true, capture: true });

  if ('IntersectionObserver' in window) {
    const vidObs = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) ensurePlay();
        });
      },
      { threshold: 0.05 }
    );
    vidObs.observe(media);
  }
  ensurePlay();

  if (reducedMotion || !section) return;

  // Whisper-subtle depth scale without cropping edges on any device
  const updateDepth = () => {
    const r = section.getBoundingClientRect();
    const vh = window.innerHeight || 800;
    const progress = clamp((vh - r.top) / Math.max(1, vh + r.height), 0, 1);
    const scale = 1.0 + (1 - Math.abs(progress - 0.5) * 2) * 0.015;
    media.style.transform = `scale(${scale.toFixed(4)})`;
  };
  scrollListeners.add(updateDepth);
  updateDepth();
}

// 10. Magnetic CTAs + Ambient Cursor Spotlight + Footer Back-to-Top
function initInteractions() {
  document.querySelectorAll('[data-scroll-top]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (lenis && typeof lenis.scrollTo === 'function') {
        lenis.scrollTo(0, { duration: 1.25 });
      } else {
        window.scrollTo({ top: 0, behavior: reducedMotion ? 'auto' : 'smooth' });
      }
    });
  });

  if (reducedMotion) return;

  document.querySelectorAll('[data-magnetic]').forEach((btn) => {
    const strength = parseFloat(btn.dataset.magnetic || '0.18');
    btn.addEventListener('pointermove', (e) => {
      const rect = btn.getBoundingClientRect();
      const x = (e.clientX - rect.left - rect.width * 0.5) * strength;
      const y = (e.clientY - rect.top - rect.height * 0.5) * strength;
      btn.style.transform = `translate3d(${x.toFixed(1)}px, ${y.toFixed(1)}px, 0)`;
    });
    btn.addEventListener('pointerleave', () => {
      btn.style.transform = 'translate3d(0, 0, 0)';
    });
  });

  document.querySelectorAll('[data-spotlight]').forEach((card) => {
    card.addEventListener('pointermove', (e) => {
      const rect = card.getBoundingClientRect();
      card.style.setProperty('--spot-x', `${(e.clientX - rect.left).toFixed(1)}px`);
      card.style.setProperty('--spot-y', `${(e.clientY - rect.top).toFixed(1)}px`);
    }, { passive: true });
  });
}

// 11. Tabular-Nums Animated Counters
function initCounters() {
  const counters = document.querySelectorAll('[data-count-to]');
  if (!counters.length) return;

  const animate = (el) => {
    if (el.dataset.counted === '1') return;
    el.dataset.counted = '1';
    const target = parseInt(el.dataset.countTo || '0', 10);
    const prefix = el.dataset.countPrefix || '';
    const suffix = el.dataset.countSuffix || '';
    if (reducedMotion || !target) {
      el.textContent = `${prefix}${target.toLocaleString('en-IN')}${suffix}`;
      return;
    }
    const start = performance.now();
    const dur = parseInt(el.dataset.countDur || '1100', 10);
    const step = (now) => {
      const t = clamp((now - start) / dur, 0, 1);
      const eased = 1 - Math.pow(1 - t, 4);
      el.textContent = `${prefix}${Math.round(target * eased).toLocaleString('en-IN')}${suffix}`;
      if (t < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  };

  if (reducedMotion || !('IntersectionObserver' in window)) {
    counters.forEach(animate);
    return;
  }

  const obs = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          animate(entry.target);
          obs.unobserve(entry.target);
        }
      });
    },
    { threshold: 0.25 }
  );
  counters.forEach((c) => obs.observe(c));
}

// Expose unified Lenis & Motion API for page scripts
window.ApexMotion = {
  lenis,
  reducedMotion,
  getVelocity: () => scrollVelocity,
  onFrame: (fn) => {
    scrollListeners.add(fn);
    return () => scrollListeners.delete(fn);
  },
  scramble: scrambleElement,
};

// Boot everything & launch unified RAF loop
function boot() {
  initHeader();
  initTypographyFX();
  initMarquees();
  initParallax();
  initStudioStage();
  initInteractions();
  initCounters();

  function raf(time) {
    if (lenis) lenis.raf(time);
    scrollVelocity *= 0.92;
    scrollListeners.forEach((fn) => fn(time, scrollVelocity));
    requestAnimationFrame(raf);
  }
  requestAnimationFrame(raf);

  window.addEventListener('resize', () => {
    if (lenis) lenis.resize();
  }, { passive: true });
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', boot);
} else {
  boot();
}
