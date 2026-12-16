// Ported directly from oil-oil/oil-motion (assets/interactive-motion.ts)
// SmoothDamp physics engine + GPU-only scroll/pointer helpers + reduced-motion guard
window.OilMotion = (() => {
  const clamp = (value, min, max) => Math.min(max, Math.max(min, value));

  const prefersReducedMotion = () =>
    typeof window !== 'undefined' &&
    window.matchMedia &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  const smoothDamp = (current, target, velocity, smoothTime, maxSpeed, deltaTime) => {
    const safeTime = Math.max(0.0001, smoothTime);
    const omega = 2 / safeTime;
    const x = omega * deltaTime;
    const decay = 1 / (1 + x + 0.48 * x * x + 0.235 * x * x * x);
    const originalTarget = target;
    const maxChange = maxSpeed * safeTime;
    const change = clamp(current - target, -maxChange, maxChange);
    const limitedTarget = current - change;
    const temp = (velocity + omega * change) * deltaTime;
    let nextVelocity = (velocity - omega * temp) * decay;
    let nextPosition = limitedTarget + (change + temp) * decay;
    if ((originalTarget - current > 0) === (nextPosition > originalTarget)) {
      nextPosition = originalTarget;
      nextVelocity = 0;
    }
    return [nextPosition, nextVelocity];
  };

  function createSpringValue({ initial = 0, smoothTime = 0.12, maxSpeed = 100, onUpdate }) {
    let position = initial;
    let target = initial;
    let velocity = 0;
    let lastTime = 0;
    let raf = 0;
    let destroyed = false;

    const tick = (now) => {
      raf = 0;
      if (destroyed) return;
      const dt = lastTime ? Math.min((now - lastTime) / 1000, 1 / 30) : 1 / 60;
      lastTime = now;

      if (prefersReducedMotion()) {
        position = target;
        velocity = 0;
      } else {
        [position, velocity] = smoothDamp(position, target, velocity, smoothTime, maxSpeed, dt);
      }

      onUpdate(position);

      if (Math.abs(target - position) > 0.0008 || Math.abs(velocity) > 0.0008) {
        raf = requestAnimationFrame(tick);
      } else {
        position = target;
        velocity = 0;
        lastTime = 0;
        onUpdate(position);
      }
    };

    onUpdate(position);

    return {
      set(nextTarget) {
        target = nextTarget;
        if (prefersReducedMotion()) {
          position = target;
          velocity = 0;
          onUpdate(position);
          return;
        }
        if (!raf && !destroyed) {
          lastTime = 0;
          raf = requestAnimationFrame(tick);
        }
      },
      get() {
        return position;
      },
      destroy() {
        destroyed = true;
        if (raf) cancelAnimationFrame(raf);
        raf = 0;
      }
    };
  }

  function observeReveals(selector = '[data-oil-reveal]') {
    const nodes = Array.from(document.querySelectorAll(selector));
    if (!nodes.length) return;
    if (prefersReducedMotion() || typeof IntersectionObserver === 'undefined') {
      nodes.forEach((el) => el.classList.add('is-visible'));
      return;
    }
    const io = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add('is-visible');
            io.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12, rootMargin: '0px 0px -24px 0px' }
    );
    nodes.forEach((el) => io.observe(el));
  }

  function copyWithFeedback(btn, text, idleLabel) {
    navigator.clipboard?.writeText(text).catch(() => {});
    btn.dataset.copied = '1';
    btn.textContent = 'Copied';
    window.setTimeout(() => {
      delete btn.dataset.copied;
      btn.textContent = idleLabel;
    }, 1500);
  }

  return { clamp, prefersReducedMotion, smoothDamp, createSpringValue, observeReveals, copyWithFeedback };
})();
