(function () {
  'use strict';
  function updateFields(selectId, attribute) {
    const select = document.getElementById(selectId);
    if (!select) return;
    select.form.querySelectorAll(`[${attribute}]`).forEach(field => {
      const visible = field.getAttribute(attribute).split(' ').includes(select.value);
      field.hidden = !visible;
      field.querySelectorAll('input, select').forEach(input => {
        input.disabled = !visible;
        input.required = visible && input.hasAttribute('data-monitor-required');
      });
    });
  }

  function updateConfigFields() {
    updateFields('monitorProtocol', 'data-monitor-probes');
    updateFields('monitorConnectivity', 'data-connectivity');
    updateFields('monitorChannelType', 'data-channel-kind');
  }

  function updateRuleAssets() {
    const level = document.getElementById('monitorRuleLevel');
    if (!level) return;
    let eligible = false;
    level.form.querySelectorAll('[data-rule-levels]').forEach(option => {
      const visible = option.dataset.ruleLevels.split(' ').includes(level.value);
      option.hidden = !visible;
      option.querySelector('input').disabled = !visible;
      eligible ||= visible;
    });
    document.getElementById('monitorRuleNoAssets').hidden = eligible;
  }

  let refreshing = false;
  async function refreshSnapshot() {
    const snapshot = document.getElementById('monitorSnapshot');
    const focusedSummary = () => document.activeElement?.matches('[data-monitor-server] > summary')
      ? document.activeElement.parentElement : null;
    const canRefresh = () => snapshot && snapshot.isConnected && !document.hidden &&
      (!snapshot.contains(document.activeElement) || focusedSummary()) && !snapshot.querySelector('button:disabled');
    if (refreshing || !canRefresh()) return;
    refreshing = true;
    try {
      const response = await fetch(snapshot.dataset.refreshUrl, {cache: 'no-store'});
      if (!response.ok || response.redirected) return;
      const page = new DOMParser().parseFromString(await response.text(), 'text/html');
      const updated = page.getElementById('monitorSnapshot');
      if (updated && canRefresh()) {
        const serverRows = new Map(Array.from(snapshot.querySelectorAll('[data-monitor-server]'), row => [
          row.dataset.monitorServer,
          {open: row.open, scrollLeft: row.querySelector('.table-responsive').scrollLeft},
        ]));
        const focusedServer = focusedSummary()?.dataset.monitorServer;
        const tableScroll = snapshot.querySelector('.table-responsive')?.scrollLeft ?? 0;
        let focusTarget;
        snapshot.replaceWith(updated);
        const newTable = updated.querySelector('.table-responsive');
        if (newTable) newTable.scrollLeft = tableScroll;
        updated.querySelectorAll('[data-monitor-server]').forEach(row => {
          const previous = serverRows.get(row.dataset.monitorServer);
          if (!previous) return;
          row.open = previous.open;
          row.querySelector('.table-responsive').scrollLeft = previous.scrollLeft;
          if (row.dataset.monitorServer === focusedServer) focusTarget = row.querySelector('summary');
        });
        focusTarget?.focus({preventScroll: true});
      }
    } catch {
      // Keep the last available snapshot until the next refresh.
    } finally {
      refreshing = false;
    }
  }

  async function saveMonitorSettings(url, body) {
    const response = await fetch(url, {
      method: 'POST',
      headers: {'X-CSRFToken': document.querySelector('meta[name="csrf-token"]').content},
      body,
    });
    const data = await response.json();
    if (!response.ok || !data.ok) throw new Error(data.message || '操作失败，请刷新后重试');
    return data;
  }

  async function saveAutoRepair(toggle) {
    const feedback = document.getElementById('monitor-auto-feedback');
    const enabled = toggle.checked;
    toggle.disabled = true;
    feedback.classList.remove('monitor-error');
    feedback.textContent = '正在保存…';
    try {
      const values = new URLSearchParams({action: 'save_ai_auto_repair', ai_auto_repair: enabled ? '1' : '0'});
      await saveMonitorSettings(toggle.dataset.monitorAutoRepair, values);
      toggle.defaultChecked = enabled;
      feedback.textContent = enabled ? '已开启' : '已关闭';
    } catch {
      toggle.checked = toggle.defaultChecked;
      feedback.classList.add('monitor-error');
      feedback.textContent = '保存失败，请重试。';
    } finally {
      toggle.disabled = false;
    }
  }

  document.addEventListener('change', event => {
    if (event.target.matches('[data-monitor-auto-repair]')) saveAutoRepair(event.target);
    if (['monitorProtocol', 'monitorConnectivity', 'monitorChannelType'].includes(event.target.id)) updateConfigFields();
    if (event.target.id === 'monitorRuleLevel') updateRuleAssets();
  });
  document.addEventListener('click', event => {
    const button = event.target.closest('[data-monitor-recommended]');
    if (!button) return;
    button.form.querySelectorAll('input[data-recommended]').forEach(input => {
      input.value = input.dataset.recommended;
    });
  });
  document.addEventListener('lingtu:page-load', () => {
    updateConfigFields();
    updateRuleAssets();
  });
  document.addEventListener('submit', async event => {
    const form = event.target;
    if (!form.matches('[data-monitor-form]')) return;
    event.preventDefault();
    const button = event.submitter;
    const question = form.dataset.confirm;
    if (question && !window.confirm(question)) return;
    const error = form.querySelector('[data-monitor-error]');
    if (error) error.textContent = '';
    if (button) button.disabled = true;
    try {
      // A form control named "action" can shadow form.action.
      const data = await saveMonitorSettings(form.getAttribute('action'), new FormData(form));
      location.assign(data.redirect);
    } catch (failure) {
      const message = failure instanceof SyntaxError ? '操作失败，请刷新后重试' : failure.message;
      if (error) error.textContent = message;
      else window.alert(message);
      if (button) button.disabled = false;
    }
  });

  updateConfigFields();
  updateRuleAssets();
  setInterval(refreshSnapshot, 15000);
})();
