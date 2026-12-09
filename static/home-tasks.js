(function () {
  'use strict';

  const stage = document.querySelector('[data-rabbit-animations]');
  const tasks = document.querySelector('[data-home-tasks]');
  const counts = tasks ? Array.from(tasks.querySelectorAll('[data-task-count]')) : [];
  const motion = stage ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
  const poses = stage ? JSON.parse(stage.dataset.rabbitAnimations) : [];
  const assetBase = stage?.dataset.rabbitAssetBase;
  const character = stage?.querySelector('.home-rabbit-character');
  const greeting = document.querySelector('[data-rabbit-greeting]');
  const date = document.querySelector('[data-rabbit-date]');
  const pending = document.querySelector('[data-rabbit-pending]');
  const pendingCount = document.querySelector('[data-rabbit-pending-count]');
  const empty = document.querySelector('[data-rabbit-empty]');
  const timeZone = 'Asia/Shanghai';
  const dayFormat = new Intl.DateTimeFormat('zh-CN', {
    timeZone, year: 'numeric', month: 'numeric', day: 'numeric', weekday: 'long'
  });
  const hourFormat = new Intl.DateTimeFormat('en-GB', {timeZone, hour: 'numeric', hourCycle: 'h23'});
  let poseIndex = 0;
  let rotationTimer;
  let rotationRun = 0;
  let refreshing = false;

  async function showPose(index, run) {
    const src = assetBase + poses[index] + '.webp';
    const image = new Image();
    image.src = src;
    try {
      await image.decode();
    } catch {
      // Retain the current pose if this asset cannot be loaded.
    }
    if (run !== rotationRun || !stage.isConnected) return;
    if (image.naturalWidth) {
      character.src = src;
      poseIndex = index;
    }
    rotationTimer = setTimeout(() => showPose((index + 1) % poses.length, run), 4800);
  }

  function updateRotation() {
    clearTimeout(rotationTimer);
    const run = ++rotationRun;
    if (motion.matches) {
      character.src = assetBase + poses[0] + '.png';
    } else if (!document.hidden) {
      showPose(poseIndex, run);
    }
  }

  function updateBriefingTime() {
    if (!greeting || !date) return;
    const now = new Date();
    const hour = Number(hourFormat.format(now));
    greeting.textContent = hour < 6 || hour >= 18 ? '晚上好' : hour < 12 ? '早上好' : '下午好';
    const parts = Object.fromEntries(dayFormat.formatToParts(now).map(({type, value}) => [type, value]));
    date.dateTime = [parts.year, parts.month.padStart(2, '0'), parts.day.padStart(2, '0')].join('-');
    date.textContent = dayFormat.format(now);
    date.closest('[data-rabbit-date-line]').hidden = false;
  }

  async function refresh() {
    if (document.hidden) return;
    updateBriefingTime();
    if (!tasks?.isConnected || refreshing) return;
    refreshing = true;
    try {
      const response = await fetch(tasks.dataset.homeTasks, {cache: 'no-store'});
      if (!response.ok || response.redirected) return;
      const updatedCounts = await response.json();
      if (!tasks.isConnected) return;
      counts.forEach(element => {
        const count = updatedCounts[element.dataset.taskCount];
        if (!Number.isInteger(count) || count < 0 || element.textContent === String(count)) return;
        element.textContent = count;
        element.closest('.home-task-card').classList.toggle('has-tasks', count > 0);
      });
      if (pendingCount) {
        const total = counts.reduce((sum, count) => sum + Number(count.textContent), 0);
        if (pendingCount.textContent !== String(total)) {
          pendingCount.textContent = total;
          pending.hidden = total === 0;
          empty.hidden = total > 0;
        }
      }
    } catch {
      // Keep the displayed counts during a temporary synchronization error.
    } finally {
      refreshing = false;
    }
  }

  if (character && poses.length) {
    updateRotation();
    motion.addEventListener('change', updateRotation);
    document.addEventListener('visibilitychange', updateRotation);
  }
  let refreshInterval;
  if (tasks || greeting) {
    updateBriefingTime();
    refreshInterval = setInterval(refresh, 15000);
    document.addEventListener('visibilitychange', refresh);
  }
  document.addEventListener('lingtu:before-unmount', () => {
    ++rotationRun;
    clearTimeout(rotationTimer);
    clearInterval(refreshInterval);
    motion?.removeEventListener('change', updateRotation);
    document.removeEventListener('visibilitychange', updateRotation);
    document.removeEventListener('visibilitychange', refresh);
  }, {once: true});
})();
