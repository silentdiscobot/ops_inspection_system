(function () {
  'use strict';
  if (!document.getElementById('knowledgePage')) return;
  const get = (id) => document.getElementById(id);
  const route = '/api/ai/knowledge';
  const editor = get('knowledgeEditor');
  const form = get('knowledgeEditorForm');
  const search = get('knowledgeSearch');
  const fields = form.elements;
  const status = get('knowledgeEditorStatus');
  const pageStatus = get('knowledgePageStatus');
  const save = get('knowledgeSave');
  const archive = get('knowledgeArchive');
  const close = get('knowledgeClose');
  const rows = get('knowledgeRows');
  const dropzone = get('knowledgeDropzone');
  const fileGroup = get('knowledgeFileGroup');
  const fileStatus = get('knowledgeFileStatus');
  const fileHelp = get('knowledgeFileHelp');
  const initialFileHelp = fileHelp.textContent;
  const previewFields = get('knowledgeFields');
  const uploadLimit = 5 * 1024 * 1024;
  let current = null;
  let selectedFile = null;
  let previewReady = false;
  let previewController = null;
  let saving = false;
  let listRequest = 0;

  async function request(url, method = 'GET', payload, signal) {
    const options = { method, headers: { Accept: 'application/json' }, credentials: 'same-origin', signal };
    if (payload instanceof FormData) {
      options.body = payload;
    } else if (payload) {
      options.headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(payload);
    }
    const response = await fetch(url, options);
    const data = await response.json().catch(() => ({}));
    if (!response.ok || !data.ok) {
      throw new Error(data.message || ('请求失败（HTTP ' + response.status + '）'));
    }
    return data;
  }

  function appendLink(container, text, href, download) {
    const link = document.createElement('a');
    link.textContent = text;
    link.href = href;
    if (download) link.setAttribute('download', '');
    container.append(link);
  }

  function setFileStatus(message, tone = '') {
    fileStatus.textContent = message;
    fileStatus.dataset.tone = tone;
  }

  function updateBodyCount() {
    const value = fields.body.value;
    get('knowledgeBodyCount').textContent = value ? value.length.toLocaleString('zh-CN') + ' 字' : '';
  }

  function setSaving(busy, caption = '正在保存…') {
    saving = busy;
    save.disabled = busy || (!current && !previewReady);
    archive.disabled = busy;
    close.disabled = busy;
    dropzone.disabled = busy;
    save.textContent = busy ? caption : (current ? '保存修改' : '保存到知识库');
  }

  function openEditor(record) {
    if (saving) return;
    if (previewController) previewController.abort();
    previewController = null;
    current = record;
    selectedFile = null;
    previewReady = false;
    form.reset();
    status.textContent = '';
    status.dataset.tone = '';
    setFileStatus('');
    dropzone.classList.remove('has-file', 'is-dragover');
    get('knowledgeFileName').textContent = '选择文件或拖到这里';
    get('knowledgeFileAction').hidden = true;
    fileHelp.textContent = initialFileHelp;
    const editable = !record || record.editable;
    get('knowledgeEditorTitle').textContent = !record ? '上传文档' : (editable ? '编辑文档' : '查看文档');
    get('knowledgeBodyLabel').textContent = record ? '正文' : '正文预览';
    fileGroup.hidden = Boolean(record);
    previewFields.hidden = !record;
    save.hidden = !editable;
    archive.hidden = !record || !editable;
    close.textContent = editable ? '取消' : '关闭';
    for (const name of ['title', 'tags', 'body']) {
      fields[name].readOnly = !editable;
      fields[name].value = record ? record[name] : '';
    }
    fields.visibility.disabled = !editable;
    fields.visibility.value = record ? record.visibility : 'private';
    updateBodyCount();
    const origin = get('knowledgeOrigin');
    origin.replaceChildren();
    if (record && record.filename) {
      appendLink(origin, '下载原附件', route + '/' + record.id + '/attachment', true);
    }
    if (record && record.source_conversation_id) {
      appendLink(origin, '查看来源会话', '/ai/chat?conversation=' + record.source_conversation_id);
    }
    if (record) archive.textContent = record.archived ? '恢复文档' : '归档文档';
    setSaving(false);
    if (!editor.open) editor.showModal();
    if (!record) dropzone.focus();
  }

  async function openDocument(id) {
    try {
      const data = await request(route + '/' + id);
      openEditor(data.document);
    } catch (error) {
      pageStatus.textContent = error.message;
    }
  }

  async function loadList(message = '') {
    const token = ++listRequest;
    const params = new URLSearchParams({
      q: search.elements.q.value.trim(),
      archived: search.elements.archived.checked ? '1' : '0'
    });
    pageStatus.textContent = '正在加载文档…';
    try {
      const data = await request(route + '?' + params);
      if (token !== listRequest) return;
      rows.replaceChildren();
      for (const item of data.documents) {
        const row = rows.insertRow();
        const link = document.createElement('a');
        link.href = '/ai/knowledge?doc=' + item.id;
        link.textContent = item.title;
        link.addEventListener('click', (event) => {
          if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
          event.preventDefault();
          openDocument(item.id);
        });
        row.insertCell().append(link);
        for (const value of [item.tags || '—', item.source_type === 'upload' ? '上传' : 'AI 会话',
          item.visibility === 'shared' ? '团队共享' : '仅自己', item.updated_at]) {
          row.insertCell().textContent = value;
        }
      }
      pageStatus.textContent = [message, data.documents.length ? '' : '未找到文档。'].filter(Boolean).join(' ');
    } catch (error) {
      if (token === listRequest) pageStatus.textContent = error.message;
    }
  }

  search.addEventListener('submit', (event) => { event.preventDefault(); loadList(); });
  search.elements.archived.addEventListener('change', () => loadList());
  get('knowledgeUpload').addEventListener('click', () => openEditor(null));
  close.addEventListener('click', () => editor.close());
  editor.addEventListener('cancel', (event) => {
    if (saving) event.preventDefault();
  });
  editor.addEventListener('close', () => {
    if (!editor.open && previewController) previewController.abort();
  });
  dropzone.addEventListener('click', () => {
    fields.file.value = '';
    fields.file.click();
  });
  dropzone.addEventListener('dragover', (event) => {
    event.preventDefault();
    if (saving || !event.dataTransfer.types.includes('Files')) return;
    event.dataTransfer.dropEffect = 'copy';
    dropzone.classList.add('is-dragover');
  });
  dropzone.addEventListener('dragleave', (event) => {
    if (!dropzone.contains(event.relatedTarget)) dropzone.classList.remove('is-dragover');
  });
  dropzone.addEventListener('drop', (event) => {
    event.preventDefault();
    dropzone.classList.remove('is-dragover');
    const files = event.dataTransfer.files;
    if (saving || !files.length) return;
    if (files.length !== 1) {
      setFileStatus('每次上传一份文档，请重新选择。', 'error');
      return;
    }
    previewFile(files[0]);
  });
  fields.file.addEventListener('change', () => {
    if (fields.file.files.length) previewFile(fields.file.files[0]);
  });
  fields.body.addEventListener('input', updateBodyCount);

  async function previewFile(file) {
    if (saving) return;
    if (previewController) previewController.abort();
    previewController = null;
    previewReady = false;
    selectedFile = file;
    previewFields.hidden = true;
    fields.title.value = '';
    fields.body.value = '';
    updateBodyCount();
    save.disabled = true;
    dropzone.classList.add('has-file');
    get('knowledgeFileName').textContent = file.name;
    get('knowledgeFileAction').hidden = false;
    const size = file.size >= 1024 * 1024 ? (file.size / (1024 * 1024)).toFixed(1) + ' MB'
      : Math.max(1, Math.ceil(file.size / 1024)) + ' KB';
    fileHelp.textContent = size + ' · 单击可更换文件';
    if (/\.xls$/i.test(file.name)) {
      setFileStatus('请先将旧版 Excel（.xls）另存为 .xlsx 再上传。', 'error');
      return;
    }
    if (!/\.(pdf|xlsx|docx|md|txt)$/i.test(file.name)) {
      setFileStatus('请选择 PDF、Excel（.xlsx）、DOCX、Markdown 或 UTF-8 TXT。', 'error');
      return;
    }
    if (file.size > uploadLimit || file.size === 0) {
      setFileStatus(file.size ? '文件超过 5 MB，请压缩或分段后再上传。' : '文件为空，请重新选择。', 'error');
      return;
    }
    const controller = new AbortController();
    previewController = controller;
    const upload = new FormData();
    upload.set('file', file);
    upload.set('preview', '1');
    setFileStatus('正在提取正文…', 'busy');
    try {
      const data = await request(route, 'POST', upload, controller.signal);
      if (controller !== previewController || !editor.open) return;
      fields.title.value = data.title;
      fields.body.value = data.body;
      previewReady = true;
      previewFields.hidden = false;
      updateBodyCount();
      setFileStatus('正文已提取，可编辑后保存。', 'success');
      save.disabled = false;
    } catch (error) {
      if (controller === previewController && !controller.signal.aborted) {
        setFileStatus(error.message, 'error');
      }
    } finally {
      if (controller === previewController) previewController = null;
    }
  }

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (saving || (current ? !current.editable : (!previewReady || !selectedFile))) return;
    status.textContent = '';
    setSaving(true);
    try {
      const values = new FormData(form);
      if (current) {
        values.delete('file');
        await request(route + '/' + current.id, 'PUT', Object.fromEntries(values));
      } else {
        values.set('file', selectedFile);
        await request(route, 'POST', values);
      }
      editor.close();
      loadList('文档已保存。');
    } catch (error) {
      status.textContent = error.message;
      status.dataset.tone = 'error';
    } finally {
      setSaving(false);
    }
  });
  archive.addEventListener('click', async () => {
    if (saving || !current || !current.editable) return;
    setSaving(true, '正在处理…');
    try {
      await request(route + '/' + current.id, 'PUT', { archived: !current.archived });
      editor.close();
      loadList(current.archived ? '文档已恢复。' : '文档已归档。');
    } catch (error) {
      status.textContent = error.message;
      status.dataset.tone = 'error';
    } finally {
      setSaving(false);
    }
  });

  const requested = new URLSearchParams(location.search).get('doc');
  loadList().then(() => { if (/^\d+$/.test(requested || '')) openDocument(requested); });
})();
