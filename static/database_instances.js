function initDatabaseInstanceDialogs() {
  const form = document.getElementById('databaseAssetForm');
  if (!form || form.dataset.initialized) return;
  form.dataset.initialized = 'true';
  const manager = document.getElementById('dbManagerDialog');
  const managerStatus = document.getElementById('dbManagerStatus');
  const rows = document.getElementById('dbManagerRows');
  const search = document.getElementById('dbSearch');
  let instances = new Map();
  let managerReady = false;

  function renderRows() {
    const query = search.value.trim().toLowerCase();
    const matches = [...instances.values()].filter(instance =>
      [instance.name, instance.host, instance.port].join(' ').toLowerCase().includes(query));
    rows.replaceChildren(...matches.map(instance => {
      const row = document.createElement('tr');
      const values = [instance.name, instance.host + ':' + instance.port, instance.enabled ? '启用' : '停用'];
      for (const value of values) row.insertCell().textContent = value;
      const actions = row.insertCell();
      actions.className = 'db-actions db-row-actions';
      for (const [action, label] of [
        ['edit', '编辑'], ['test', '测试连接'], [instance.enabled ? 'disable' : 'enable', instance.enabled ? '停用' : '启用'],
      ]) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'db-instance-button db-instance-secondary db-instance-mini';
        button.dataset.instanceAction = action;
        button.dataset.id = String(instance.id);
        button.textContent = label;
        actions.append(button);
      }
      return row;
    }));
    if (managerReady) managerStatus.textContent = matches.length ? matches.length + ' 个实例' : '没有符合条件的实例。';
  }

  function updateInstances(list, options = {}) {
    instances = new Map(list.map(instance => [String(instance.id), instance]));
    managerReady = true;
    renderRows();
    const picker = document.querySelector('[data-db-picker]');
    picker?.dispatchEvent(new CustomEvent('inspection:instances-updated', {
      detail: {instances: list, ...options},
    }));
  }

  search.addEventListener('input', renderRows);
  for (const button of document.querySelectorAll('[data-db-manage]')) {
    button.disabled = false;
    button.addEventListener('click', async () => {
      manager.showModal();
      search.value = '';
      managerReady = false;
      rows.replaceChildren();
      managerStatus.textContent = '正在加载实例…';
      try {
        const response = await fetch('/api/database_instances');
        if (!response.ok) throw new Error('Unable to load instances');
        const result = await response.json();
        updateInstances(result.instances);
      } catch {
        managerStatus.textContent = '实例列表加载失败。关闭窗口后可以重新打开。';
      }
    });
  }
  const assetDialog = document.getElementById('dbAssetDialog');
  const actionDialog = document.getElementById('dbActionDialog');
  const assetMessage = document.getElementById('databaseAssetMessage');
  const submit = form.querySelector('[type="submit"]');
  const backupMode = document.getElementById('dbBackupMode');
  const advanced = document.getElementById('dbAdvanced');
  const actionText = document.getElementById('dbActionText');
  const confirm = document.getElementById('dbActionConfirm');
  const cancel = document.getElementById('dbActionCancel');
  for (const dialog of [manager, assetDialog, actionDialog]) {
    dialog.addEventListener('cancel', event => {
      if (dialog.dataset.busy === 'true') event.preventDefault();
    });
    for (const button of dialog.querySelectorAll('[data-dialog-close]')) {
      button.addEventListener('click', () => {
        if (dialog.dataset.busy !== 'true') dialog.close();
      });
    }
  }

  function toggleMysqlFields() {
    const mysql = form.elements.engine.value === 'mysql';
    form.elements.port.placeholder = mysql ? '默认 3306' : '默认 5236';
    for (const field of form.querySelectorAll('[data-mysql-option]')) field.hidden = !mysql;
    const verify = mysql && form.elements.mysql_tls.checked;
    form.querySelector('[data-mysql-tls-fields]').hidden = !verify;
    form.elements.mysql_tls_ca.required = verify && form.elements.mysql_tls_ca_only.checked;
  }
  form.elements.engine.addEventListener('change', toggleMysqlFields);
  form.elements.mysql_tls.addEventListener('change', toggleMysqlFields);
  form.elements.mysql_tls_ca_only.addEventListener('change', toggleMysqlFields);

  function syncBackupFields() {
    const hasStorage = Boolean(form.elements.backup_server_id.value);
    const hasManifest = backupMode.value === 'manifest';
    form.querySelector('[data-db-backup]').hidden = !hasStorage;
    for (const label of form.querySelectorAll('[data-db-manifest]')) label.hidden = !hasManifest;
    form.querySelector('[data-db-pattern]').hidden = hasManifest;
    form.elements.backup_dir.required = hasStorage;
    form.elements.max_age.required = hasStorage;
    form.elements.manifest.required = hasStorage && hasManifest;
    form.elements.backup_identity.required = hasStorage && hasManifest;
    form.elements.pattern.required = hasStorage && !hasManifest;
  }
  form.elements.backup_server_id.addEventListener('change', syncBackupFields);
  backupMode.addEventListener('change', syncBackupFields);
  form.addEventListener('invalid', event => {
    if (advanced.contains(event.target)) advanced.open = true;
  }, true);

  function openAsset(instance) {
    form.reset();
    form.querySelector('option[data-missing-storage]')?.remove();
    assetMessage.textContent = '';
    advanced.open = false;
    document.getElementById('dbAssetTitle').textContent = instance ? '编辑实例' : '新增实例';
    form.querySelector('[data-db-create-state]').hidden = Boolean(instance);
    form.elements.password.placeholder = instance ? '留空沿用已保存密码' : '';
    const data = instance ? {...instance.config, ...instance} : {};
    const storage = form.elements.backup_server_id;
    if (data.backup_server_id && !Array.from(storage.options).some(option => option.value === String(data.backup_server_id))) {
      const unavailable = new Option('原备份服务器已移除', data.backup_server_id);
      unavailable.dataset.missingStorage = '';
      storage.add(unavailable);
    }
    for (const field of form.elements) {
      if (!field.name || field.name === 'password') continue;
      if (field.type === 'checkbox') {
        field.checked = Boolean(data[field.name] ?? ['enabled', 'mysql_tls'].includes(field.name));
      } else if (data[field.name] !== undefined) {
        field.value = data[field.name];
      }
    }
    backupMode.value = data.manifest ? 'manifest' : 'files';
    toggleMysqlFields();
    syncBackupFields();
    assetDialog.showModal();
    form.querySelector('.db-dialog-body').scrollTop = 0;
    form.elements.name.focus();
  }
  for (const button of document.querySelectorAll('[data-db-edit]')) {
    button.addEventListener('click', () => openAsset());
    button.disabled = false;
  }

  async function post(path, payload) {
    const response = await fetch(path, {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload),
    });
    const result = await response.json();
    return {...result, ok: response.ok && result.ok};
  }

  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (submit.disabled) return;
    const payload = Object.fromEntries(new FormData(form));
    for (const field of ['enabled', 'replica', 'mysql_tls', 'mysql_tls_ca_only']) payload[field] = form.elements[field].checked;
    if (!payload.backup_server_id) {
      Object.assign(payload, {backup_dir: '', manifest: '', backup_identity: '', pattern: '', max_age: 26});
    } else if (backupMode.value === 'files') {
      Object.assign(payload, {manifest: '', backup_identity: ''});
    } else {
      payload.pattern = '';
    }
    assetMessage.textContent = '';
    assetDialog.dataset.busy = 'true';
    submit.disabled = true;
    submit.textContent = '保存中';
    try {
      const result = await post('/api/database_instances', payload);
      if (result.ok) {
        updateInstances(result.instances, {
          createdId: payload.id ? null : result.id,
          message: payload.id ? '实例已保存。' : payload.enabled
            ? '实例已新增，并已选为本次巡检目标。' : '实例已新增，启用后可选为巡检目标。',
        });
        assetDialog.close();
        if (manager.open) search.focus();
      } else {
        assetMessage.textContent = result.msg || result.message || '保存失败';
      }
    } catch {
      assetMessage.textContent = '保存失败，请检查网络后重试。';
    } finally {
      submit.disabled = false;
      submit.textContent = '保存实例';
      assetDialog.dataset.busy = 'false';
    }
  });

  let selectedAction;
  let selectedInstance;
  async function executeAction() {
    actionDialog.dataset.busy = 'true';
    confirm.disabled = true;
    cancel.disabled = true;
    const testing = selectedAction === 'test';
    actionText.textContent = testing ? '正在使用已保存的巡检账号测试连接…' : '正在更新实例状态…';
    try {
      const result = await post(`/api/database_instances/${selectedInstance.id}/${selectedAction}`, {});
      if (result.ok && !testing) {
        updateInstances(result.instances, {message: selectedAction === 'enable' ? '实例已启用。' : '实例已停用。'});
        actionDialog.close();
        if (manager.open) search.focus();
      } else {
        actionText.textContent = result.msg || result.message || '操作失败';
      }
    } catch {
      actionText.textContent = '请求失败，请检查网络后重试。';
    } finally {
      actionDialog.dataset.busy = 'false';
      confirm.disabled = false;
      cancel.disabled = false;
    }
  }
  confirm.addEventListener('click', executeAction);
  rows.addEventListener('click', event => {
      const button = event.target.closest('[data-instance-action]');
      if (!button) return;
      selectedAction = button.dataset.instanceAction;
      selectedInstance = instances.get(button.dataset.id);
      if (!selectedInstance) return;
      if (selectedAction === 'edit') {
        openAsset(selectedInstance);
        return;
      }
      const testing = selectedAction === 'test';
      const enabling = selectedAction === 'enable';
      const verb = testing ? '测试连接' : enabling ? '启用实例' : '停用实例';
      document.getElementById('dbActionTitle').textContent = verb;
      actionText.textContent = enabling
        ? `启用「${selectedInstance.name}」后，巡检任务可使用该实例。`
        : `停用「${selectedInstance.name}」后，引用它的巡检任务会将该实例标记为不可采集。`;
      confirm.textContent = verb;
      confirm.hidden = testing;
      cancel.textContent = testing ? '关闭' : '取消';
      actionDialog.showModal();
      if (testing) executeAction();
  });
}

document.addEventListener('DOMContentLoaded', initDatabaseInstanceDialogs);
document.addEventListener('lingtu:page-load', initDatabaseInstanceDialogs);
