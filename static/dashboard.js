(function () {
  'use strict';
  var nodes = [], topologyPage = 0, pageTimer = null, disposed = false, selectedNodeId = null;
  var clockTimer = null, statusTimer = null, animationFrame = null, lastStatusFingerprint = '';
  var canvas = document.getElementById('networkCanvas'), ctx = canvas.getContext('2d');

  function escapeHtml(value) {
    var div = document.createElement('div'); div.textContent = value == null ? '' : value; return div.innerHTML;
  }
  function clock() {
    var now = new Date();
    document.getElementById('wallTime').textContent = now.toLocaleTimeString('zh-CN', {hour12:false});
    document.getElementById('wallDate').textContent = now.toLocaleDateString('zh-CN', {year:'numeric', month:'2-digit', day:'2-digit', weekday:'short'});
  }
  function nodePosition(index, total) {
    var progress = total > 1 ? index / (total - 1) : 0;
    var radius = 19 + Math.sqrt(progress) * 25;
    var angle = index * 2.3999632297 - Math.PI / 2;
    return {x: 50 + Math.cos(angle) * radius, y: 50 + Math.sin(angle) * radius * .91};
  }
  function statusOf(server) {
    if (server.monitor) return server.monitor;
    if (server.status === 'online') return {state:'online', tone:'normal', label:'正常'};
    if (server.status === 'offline') return {state:'offline', tone:'error', label:'掉线'};
    return {state:'checking', tone:'idle', label:'探测中'};
  }
  function stateClass(state) {
    if (state.state === 'severe') return 'offline severe';
    if (state.state === 'paused') return 'checking paused';
    return {normal:'online', warning:'warning', error:'offline', idle:'checking'}[state.tone] || 'checking';
  }
  function showNodeDetail(server) {
    selectedNodeId = server.id;
    var state = statusOf(server);
    document.getElementById('nodeDetailName').textContent = server.name || server.ip;
    document.getElementById('nodeDetailAddress').textContent = server.ip + ':' + server.port;
    document.getElementById('nodeDetailStatus').textContent = state.label;
    document.getElementById('nodeDetailGroups').textContent = server.groups || '未分组';
    document.getElementById('nodeDetailSource').textContent = state.source === 'monitor' ? '基础监控台' : 'SSH 探测';
    document.getElementById('nodeDetailLastProbe').textContent = state.last_probe || '—';
    document.getElementById('nodeDetailPanel').hidden = false;
  }
  function renderTopology() {
    var universe = document.getElementById('serverNodes'); universe.innerHTML = '';
    var visibleNodes = nodes;
    visibleNodes.forEach(function(server, index) {
      var pos = nodePosition(index, visibleNodes.length), node = document.createElement('div'), state = statusOf(server);
      var depth = .72 + (pos.y / 100) * .48;
      node.className = 'server-node ' + stateClass(state); node.style.left = pos.x + '%'; node.style.top = pos.y + '%'; node.style.setProperty('--node-delay', ((index % 7) * -0.22) + 's'); node.style.setProperty('--node-depth', depth.toFixed(3)); node.style.zIndex = String(Math.round(pos.y) + 3); node.tabIndex = 0;
      node.innerHTML = '<i class="node-halo"></i><span class="server-glyph"><i></i><b></b></span><label><i></i>' + escapeHtml(server.ip) + '</label><small>' + escapeHtml(state.label) + '</small>';
      function openNode() { showNodeDetail(nodes.find(function(item) { return item.id === server.id; }) || server); }
      node.addEventListener('click', openNode);
      node.addEventListener('keydown', function(event){ if (event.key === 'Enter' || event.key === ' ') openNode(); });
      universe.appendChild(node);
    });
    document.getElementById('topologyPager').hidden = true;
  }
  function turnTopology(direction) {
    renderTopology();
  }
  function resetTopologyTimer() {
    clearInterval(pageTimer);
  }
  function render(data) {
    var counts = {normal:0,warning:0,error:0,idle:0};
    nodes.forEach(function(server) { counts[statusOf(server).tone]++; });
    var total = nodes.length, rate = total ? Math.round(counts.normal / total * 100) : 0;
    ['totalCount','onlineCount','offlineCount'].forEach(function(id, i){ document.getElementById(id).textContent = [total, counts.normal, counts.warning + counts.error][i]; });
    document.getElementById('onlineRate').textContent = rate + '%'; document.getElementById('ringRate').textContent = rate;
    document.getElementById('legendOnline').textContent = counts.normal; document.getElementById('legendWarning').textContent = counts.warning;
    document.getElementById('legendOffline').textContent = counts.error; document.getElementById('legendChecking').textContent = counts.idle;
    document.getElementById('statusRing').style.setProperty('--rate', rate * 3.6 + 'deg');
    document.getElementById('lastUpdated').textContent = '数据同步 ' + data.updated_at;
    var list = document.getElementById('nodeList'); list.innerHTML = '';
    document.getElementById('emptyUniverse').hidden = nodes.length !== 0;
    renderTopology(); resetTopologyTimer();
    nodes.slice(0, 200).forEach(function(server) {
      var row = document.createElement('div'), state = statusOf(server); row.className = 'node-row ' + stateClass(state);
      row.innerHTML = '<i></i><div><strong>' + escapeHtml(server.name) + '</strong><span>' + escapeHtml(server.ip) + ':' + server.port + ' · ' + escapeHtml(server.groups) + '</span></div><b>' + escapeHtml(state.label) + '</b>';
      list.appendChild(row);
    });
    var summary = document.getElementById('nodeListSummary'); summary.hidden = nodes.length <= 200;
    summary.textContent = nodes.length > 200 ? '已显示前 200 个节点，共 ' + nodes.length + ' 个' : '';
  }
  function fetchStatus() {
    fetch('/api/dashboard/status', {credentials:'include'}).then(function(res){ if (!res.ok) throw new Error('status ' + res.status); return res.json(); }).then(function(data){
      if (disposed) return;
      nodes = data.servers || [];
      var fingerprint=JSON.stringify(nodes.map(function(server){return [server.id,statusOf(server).state,server.name,server.ip,server.port,server.groups];}));
      if(fingerprint!==lastStatusFingerprint){lastStatusFingerprint=fingerprint;render(data);}else{document.getElementById('lastUpdated').textContent='数据同步 '+data.updated_at;}
      if (selectedNodeId !== null) {
        var selected = nodes.find(function(server) { return server.id === selectedNodeId; });
        if (selected) showNodeDetail(selected);
        else closeNodeDetail();
      }
    }).catch(function(){ if (!disposed) document.getElementById('lastUpdated').textContent = '状态同步暂时中断，正在重试'; });
  }
  function closeNodeDetail() {
    selectedNodeId = null;
    document.getElementById('nodeDetailPanel').hidden = true;
  }
  function syncFullscreenButton() {
    var active = document.fullscreenElement === document.getElementById('opsWall');
    document.getElementById('fullscreenBtn').classList.toggle('active', active);
    document.querySelector('#fullscreenBtn span').textContent = active ? '退出' : '全屏';
  }
  function toggleFullscreen() {
    var wall = document.getElementById('opsWall');
    if (document.fullscreenElement) { document.exitFullscreen(); }
    else if (wall.requestFullscreen) { wall.requestFullscreen(); }
  }
  function draw() {
    if (disposed) return;
    var dpr = window.devicePixelRatio || 1, rect = canvas.getBoundingClientRect();
    if (canvas.width !== rect.width * dpr || canvas.height !== rect.height * dpr) { canvas.width = rect.width*dpr; canvas.height=rect.height*dpr; ctx.setTransform(dpr,0,0,dpr,0,0); }
    ctx.clearRect(0,0,rect.width,rect.height); var t = Date.now()/1000;
    for (var i=0;i<46;i++) { var x=(i*137.5)%rect.width, y=(i*71+t*(5+i%3))%rect.height; ctx.fillStyle='rgba(151,220,255,'+(0.08+(i%5)*0.025)+')'; ctx.beginPath(); ctx.arc(x,y,0.7+(i%3)*0.4,0,Math.PI*2); ctx.fill(); }
    animationFrame = requestAnimationFrame(draw);
  }
  document.getElementById('topologyPrev').addEventListener('click', function(){ turnTopology(-1); resetTopologyTimer(); });
  document.getElementById('topologyNext').addEventListener('click', function(){ turnTopology(1); resetTopologyTimer(); });
  document.getElementById('nodeDetailClose').addEventListener('click', closeNodeDetail);
  document.getElementById('fullscreenBtn').addEventListener('click', toggleFullscreen);
  document.addEventListener('fullscreenchange', syncFullscreenButton);
  document.addEventListener('lingtu:before-unmount', function cleanupDashboard() {
    disposed = true;
    clearInterval(clockTimer); clearInterval(statusTimer); clearInterval(pageTimer);
    if (animationFrame) cancelAnimationFrame(animationFrame);
    document.removeEventListener('fullscreenchange', syncFullscreenButton);
  }, {once:true});
  clock(); clockTimer = setInterval(clock,1000);
  fetchStatus(); statusTimer = setInterval(fetchStatus,15000); draw();
}());
