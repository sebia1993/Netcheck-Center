/* Run production refresh/load functions against controlled HTTP responses. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function harness(api, remote = false) {
  const source = fs.readFileSync(path.join(__dirname, '..', 'web', 'app.js'), 'utf8');
  const section = source.slice(source.indexOf('  async function refreshState()'), source.indexOf('  function notifyNewRun()'));
  // Polling now calls the production account-status projection. Include the real
  // dependency, not a no-op, and provide stable synthetic DOM nodes.
  const accountBegin = source.indexOf('  const accountPath =');
  const accountEnd = source.indexOf('  function displayAccountStorage()', accountBegin);
  const history = source.match(/^  const historicalRun = .*;$/m);
  assert.ok(accountBegin >= 0 && accountEnd > accountBegin && history,
    'real account status and history sections must exist');
  const nodes = new Map();
  const node = selector => {
    if (!nodes.has(selector)) nodes.set(selector, {textContent: '', hidden: false, dataset: {}});
    return nodes.get(selector);
  };
  const ctx = {S: {st: null, run: null, latestId: null, viewing: null}, api, Date,
    $: node, REMOTE: remote, setTimeout: () => 0, clearTimeout: () => {},
    schedulePoll: () => {}, toast: () => {}, loadVrrp: async () => {}, renderAll: () => {}, renderHistory: () => {},
    closeDrawer: () => {}, switchTab: tab => { ctx.S.tab = tab; }, loadRecent: async () => {},
    renderBar: () => {}, renderTopo: () => {}, notifyNewRun: () => {},
    devTrs: () => []}; // state poll harness has no settings table rows
  vm.createContext(ctx);
  const adminBegin = source.indexOf('  const ADMIN_KIND =');
  const adminEnd = source.indexOf('  function canClearAdmin',adminBegin);
  const ifnet = source.match(/^  function ifnetPending\(\).*$/m);
  assert.ok(adminBegin>=0 && adminEnd>adminBegin && ifnet);
  const rowBegin=source.indexOf('  function renderDeviceAccountStates()');
  const rowEnd=source.indexOf('  async function changeDeviceTarget',rowBegin);
  assert.ok(rowBegin>=0 && rowEnd>rowBegin,'actual account row renderer must exist');
  vm.runInContext(source.slice(rowBegin,rowEnd) + history[0] + '\n' + source.slice(accountBegin, accountEnd) + source.slice(adminBegin,adminEnd) + ifnet[0] + '\n' + section, ctx);
  return ctx;
}
const state = id => ({latest_run_id: id, engine: {now: Date.now() / 1000, running: false}, config: {devices: []}});
const deferred = () => {let resolve, reject; const promise = new Promise((a,b) => {resolve=a; reject=b;}); return {promise, resolve, reject};};

function progressHarness() {
  const source = fs.readFileSync(path.join(__dirname, '..', 'web', 'app.js'), 'utf8');
  const start = source.indexOf('  const collectionEnded =');
  const end = source.indexOf('  function renderBar()', start);
  assert.ok(start >= 0 && end > start);
  const nodes = new Map();
  const ctx = {S: {st: {config: {devices: [{id:'a', name:'WLC-01'}, {id:'b', name:'BB-02'}]}}},
    $: id => {
      if (!nodes.has(id)) nodes.set(id, {textContent:''});
      return nodes.get(id);
    }};
  const helpers = source.match(/^  const (historicalRun|rel) = .*;$/gm);
  vm.runInNewContext(helpers.join('\n') + '\n' + source.slice(start, end), ctx);
  return ctx;
}

test('progress counts ended collections, distinguishes prior results and waits for processing', () => {
  const c = progressHarness();
  const engine = {running:true, run_started:100, now:103, run_trigger:'manual', progress:{}};
  c.renderCheckProgress(engine);
  assert.match(c.$('#progressStatus').textContent, /준비 중/);
  assert.equal(c.$('#progressPrevious').textContent, '');
  assert.equal(c.$('#progressMeter').hidden, true);
  c.S.run = {id:12};
  c.S.latestId = 12;
  engine.progress = {a:'접속 중', b:'대기', c:'완료', d:'실패', e:'계정 확인 필요', f:'응답 없음'};
  c.renderCheckProgress(engine);
  assert.match(c.$('#progressStatus').textContent, /전체 점검.*수집 중.*4\/6대.*남은 장비 2대/);
  assert.match(c.$('#progressPrevious').textContent, /이전 점검 결과.*#12/);
  assert.equal(c.$('#progressMeter').value, 4);
  assert.equal(c.$('#progressMeter').max, 6);
  c.S.run = {id:9};
  engine.progress.a = '완료';
  engine.progress.b = '실패';
  c.renderCheckProgress(engine);
  assert.match(c.$('#progressStatus').textContent, /결과 처리 중.*6\/6대.*남은 장비 0대/);
  assert.match(c.$('#progressPrevious').textContent, /선택한 과거 점검 결과.*#9/);
  c.renderCheckProgress({...engine, running:false});
  assert.equal(c.$('#checkProgress').hidden, true);
});

test('slow observations exclude queued devices and reset on reconnect or a single-device run', () => {
  const c = progressHarness();
  const engine = {running:true, run_started:100, now:112, progress:{a:'접속 중', b:'대기'}};
  const tick = now => c.renderCheckProgress({...engine, now});
  tick(112);
  engine.progress.a = 'CPU';
  tick(141);
  assert.equal(c.$('#progressSlow').hidden, true);
  tick(142);
  assert.equal(c.$('#progressElapsed').textContent, '42초 경과');
  assert.equal(c.$('#progressSlow').textContent, '30초 이상 진행 중 · WLC-01');
  c.S.failCount = 1;
  tick(143);
  assert.equal(c.$('#checkProgress').hidden, true);
  c.S.failCount = 0;
  tick(180);
  assert.equal(c.$('#progressSlow').hidden, true);
  assert.equal(c.$('#checkProgress').hidden, false);
  tick(211);
  assert.equal(c.$('#progressSlow').hidden, false);
  engine.run_started = 212;
  engine.run_trigger = 'device-recheck';
  engine.progress = {a:'접속 중'};
  tick(213);
  assert.match(c.$('#progressStatus').textContent, /단독 재점검.*0\/1대/);
  assert.equal(c.$('#progressSlow').hidden, true);
});

test('a failed current run request retries the same run on the next state poll', async () => {
  let reads = 0;
  const c = harness(async url => {
    if (url === '/api/state') return state(7);
    if (url.startsWith('/api/run')) { if (++reads === 1) throw Error('temporary failure'); return {id: 7}; }
    return [];
  });
  await c.refreshState(); await c.refreshState();
  assert.equal(reads, 2);
  assert.equal(c.S.run.id, 7);
});

test('an older run response cannot replace the newer explicitly selected history', async () => {
  const first = deferred(), second = deferred();
  const c = harness(url => url.includes('id=1') ? first.promise : second.promise);
  c.S.latestId = 3;
  const a = c.loadRun(1), b = c.loadRun(2);
  second.resolve({id: 2}); await b;
  first.resolve({id: 1}); await a;
  assert.equal(c.S.run.id, 2);
  assert.equal(c.S.viewing, 2);
});

test('an old state response cannot roll back the latest observed run', async () => {
  const first = deferred(), second = deferred(); let calls = 0;
  const c = harness(url => url === '/api/state' ? (++calls === 1 ? first.promise : second.promise) : Promise.resolve(url.startsWith('/api/run') ? {id: 2} : []));
  const a = c.refreshState(), b = c.refreshState();
  second.resolve(state(2)); await b;
  first.resolve(state(1)); await a;
  assert.equal(c.S.st.latest_run_id, 2);
  assert.equal(c.S.latestId, 2);
});

test('failed history retrieval preserves the previously displayed run', async () => {
  const c = harness(async () => {throw Error('temporary failure');});
  c.S.run = {id: 7}; c.S.latestId = 7;
  await c.loadRun(3);
  assert.equal(c.S.run.id, 7);
  assert.equal(c.S.viewing, null);
});

test('failed selection stays locked over a newer fleet until an explicit choice succeeds', async () => {
  const reads = [];
  const c = harness(async url => {
    if (url === '/api/state') return state(8);
    if (!url.startsWith('/api/run?')) return [];
    reads.push(Number(url.split('id=')[1]));
    if (reads.at(-1) === 3) throw Error('temporary failure');
    return {id:8};
  });
  c.S.run = {id:7}; c.S.latestId = 7;
  const attempt = c.loadRun(3);
  assert.equal(c.S.viewing, null);
  assert.equal(c.S.runSelection.pending, true);
  await attempt;
  await c.refreshState();
  assert.deepEqual(reads, [3]);
  assert.equal(c.S.runSelection.target,3);
  assert.equal(c.S.run.id,7);
  await c.loadRun(null);
  assert.deepEqual(reads,[3,8]);
  assert.equal(c.S.run.id,8);
  assert.equal(c.S.runSelection,null);
});

test('a failed latest refresh keeps old data visible but retries without entering history mode', async () => {
  let reads = 0;
  const c = harness(async url => {
    if (url === '/api/state') return state(8);
    if (url.startsWith('/api/run')) { if (++reads === 1) throw Error('temporary failure'); return {id: 8}; }
    return [];
  });
  c.S.run = {id: 7}; c.S.latestId = 7;
  await c.refreshState();
  assert.equal(c.S.run.id, 7);
  assert.equal(c.S.viewing, null);
  await c.refreshState();
  assert.equal(reads, 2);
  assert.equal(c.S.run.id, 8);
});

test('background refresh respects an explicit history selection while it is loading', async () => {
  const history = deferred();
  const c = harness(url => {
    if (url === '/api/state') return Promise.resolve(state(4));
    if (url.includes('id=1')) return history.promise;
    return Promise.resolve(url.startsWith('/api/run') ? {id: 4} : []);
  });
  c.S.run = {id: 3}; c.S.latestId = 3;
  const selected = c.loadRun(1);
  await c.refreshState();
  assert.equal(c.S.run.id, 3);
  history.resolve({id: 1}); await selected;
  assert.equal(c.S.run.id, 1);
  assert.equal(c.S.viewing, 1);
});

test('a failed selection of the latest history tile still retries the latest run', async () => {
  let reads = 0;
  const c = harness(async url => {
    if (url === '/api/state') return state(8);
    if (url.startsWith('/api/run')) { if (++reads === 1) throw Error('temporary failure'); return {id: 8}; }
    return [];
  });
  c.S.run = {id: 7}; c.S.latestId = 8;
  await c.loadRun(8);
  await c.refreshState();
  assert.equal(reads, 2);
  assert.equal(c.S.run.id, 8);
  assert.equal(c.S.viewing, null);
});

test('recovered events redraw the view even when the run ID has not changed', async () => {
  let events = 0, renders = 0;
  const c = harness(async url => {
    if (url === '/api/state') return state(8);
    if (url.startsWith('/api/run')) return {id: 8};
    if (url.startsWith('/api/events')) {
      if (++events === 1) throw Error('temporary failure');
      return [{run_id: 8, text: 'recovered event'}];
    }
    return [];
  });
  c.renderAll = () => {renders++;};
  await c.refreshState(); const initial = renders;
  await c.refreshState();
  assert.equal(c.S.events[0].text, 'recovered event');
  assert.ok(renders > initial);
});


test('state poll uses real local account projection without exposing remote account actions', async () => {
  const devices = [{id:'denied',enabled:true},{id:'disabled',enabled:false}];
  for (const remote of [false,true]) {
    const accountCalls = [];
    const c = harness(async (url, body) => {
      if (url === '/api/state') return {...state(8),config:{devices}};
      if (url.startsWith('/api/run')) return {id:8,devices:{
        denied:{connected:false,checks:[{key:'ssh',source:'auth'}]}
      }};
      if (url === '/api/device-account') {
        accountCalls.push(body.action);
        return {targets:[{id:'denied',action:'enroll',run_id:8},
          {id:'disabled',action:'enroll',run_id:8},{id:'unknown',action:'enroll',run_id:8}]};
      }
      return [];
    }, remote);
    await c.refreshState();
    await new Promise(setImmediate); // nonblocking account projection settles
    assert.equal(c.S.runError, '');
    assert.deepEqual(accountCalls, remote ? [] : ['status']);
    assert.equal(c.$('#deviceAccountBanner').hidden,false);
    assert.equal(c.$('#deviceAccountOpen').hidden,remote);
    if (!remote) assert.match(c.$('#deviceAccountMessage').textContent,/장비 1대/);
  }
});


test('account management stays neutral only while all exception accounts are available', async () => {
  const targets = [{id:'a',action:'replace'}, {id:'b',action:'replace'}];
  const available = {targets, common_targets:['a','b'],
    account_states:{a:'exception_session', b:'exception_pc'}};
  let status = available;
  const c = harness(async () => status);
  c.S.st = {...state(8),config:{devices:[{id:'a',enabled:true},{id:'b',enabled:true}]}};
  c.S.latestId = 8;
  for (const change of [null, {rejected_exceptions:['a']}, {unverified_exceptions:['b']},
      {rejected_shared:['a']}, {account_states:{}}, {targets:[targets[0],{id:'b',action:'restore'}]},
      {targets:[targets[0],{id:'b',action:'enroll',run_id:8}]}, null]) {
    status = {...available,...change};
    await c.refreshAccountReview(true);
    assert.equal(c.$('#deviceAccountBanner').dataset.mode, change ? 'review' : 'info');
    assert.equal(c.$('#deviceAccountHeading').textContent, change ? '장비별 계정 확인' : '장비별 계정 사용 중');
    assert.equal(c.$('#deviceAccountOpen').hidden,false);
    assert.match(c.$('#deviceAccountMessage').textContent,/2대/);
  }
});

test('event intervals distinguish close checks without inventing a time of occurrence', () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'web', 'app.js'), 'utf8');
  const c = {Date};
  vm.runInNewContext(source.slice(source.indexOf('  const pad ='), source.indexOf('  const num =')), c);
  const t = new Date(2026, 11, 30, 7, 29, 5).getTime() / 1000;
  assert.match(c.whenHtml(null,t,t+9),/07:29:05 ~ 07:29:14 점검 사이 발생/);
  assert.match(c.whenHtml(null,t,t+9,null,true),/07:29:05 ~ 07:29:14 사이 재시작 추정/);
  assert.match(c.whenHtml(null,t,t+61),/07:29 ~ 07:30 점검 사이 발생/);
  for (const end of [t, t+0.23, t-2]) {
    assert.doesNotMatch(c.whenHtml(null,t,end),/~/);
    assert.match(c.whenHtml(null,t,end),/처음 발견/);
    assert.match(c.whenHtml(null,t,end,null,true),/재시작 추정/);
  }
  const midnight = new Date(2026, 11, 31).getTime() / 1000;
  assert.match(c.whenHtml(null,midnight-60,midnight),/12\/30 23:59 ~ 12\/31 00:00/);
  assert.match(c.whenHtml(t+3,t,t+9),/발생 .*07:29:08.*장비 로그/);
  assert.equal(c.whenHtml(null,t,t+9,'recovered'),'');
  assert.equal(c.whenHtml(null,t,null),'');
});

function bulkClearHarness(response, latestId = 77, deviceCommand = true) {
  const source = fs.readFileSync(path.join(__dirname, '..', 'web', 'app.js'), 'utf8');
  const begin = source.indexOf('  const ADMIN_KIND =');
  const end = source.indexOf('  // 버튼 여러 개 고르는 확인 창', begin);
  assert.ok(begin >= 0 && end > begin, 'real production admin section should exist');
  const btn = {disabled: false, textContent: '', addEventListener(name, cb) { if (name === 'click') this.click = cb; }};
  const row = {dataset:{clear:'0'}, addEventListener(name, cb) { this.click = cb; }};
  const panel = {innerHTML: ''};
  const bulk = {innerHTML: '', hidden:true};
  const controls = Object.fromEntries(['#bulkClose','#bulkRecheck','#bulkRecheckLabel','#bulkExecute','#bulkResult'].map(id =>
    [id, {checked:false, addEventListener(name, cb){ this.click=cb; }}]));
  let eventReads = 0;
  const calls = [], messages = [], options = [];
  const devices = {
    bb: {id:'bb', name:'Backbone', role:'BB', platform:'', connected:true,
      checks:[{key:'crc', items:[{target:'Gi1/0/1', level:'warn', value:32}]}]},
    wlc: {id:'wlc', name:'Controller', role:'WLC', connected:true,
      checks:[{key:'radius', items:[{target:'192.0.2.10',level:'warn',value:10}]},
        {key:'port', items:[{target:'GE0/0/0',level:'warn',value:4}]}]}
  };
  const ctx = {
    S: {tab:'admin',latestId, run:{id:77,devices}, st:{config:{devices:[...Object.values(devices),{id:'off', enabled:false}], thresholds:{crc_min:30},admin_clear:{
      crc_comware:deviceCommand ? 'reset counters interface {target}' : '', radius:'clear aaa authentication-server radius statistics',
      port:'clear port link-event'
    }}}},
    REMOTE: false, LV: {warn:'주의'}, whenHtml:()=>'', esc:v=>String(v ?? ''),
    $:sel => sel === '#adminList' ? panel : sel === '#bulkPanel' ? bulk : controls[sel] ||
      (sel === '#adminClearAll' && panel.innerHTML.includes('id="adminClearAll"') ? btn : null),
    $$:selector=>selector==='[data-clear]' && panel.innerHTML.includes('data-clear=') ? [row] : [],
    choose:async(msg, choices)=> { messages.push(msg); options.push(...choices); return 'only'; },
    api:async(path, body)=> {
      calls.push({path, body});
      if (!body.preview) return response;
      const bulk = path.endsWith('clear_all');
      return {review:{run_id:77, devices:[{id:'bb',name:'Backbone',role:'BB',protocol:'ssh',host:'192.0.2.1',
        port:22, targets:bulk ? [] : ['Gi1/0/1'], commands:deviceCommand ? [bulk ? 'reset counters interface' : 'reset counters interface Gi1/0/1'] : []}]}};
    }, loadEvents:async()=>{eventReads++;return true;}, refreshState:async()=>{}, schedulePoll:()=>{}, toast:()=>{}
  };
  vm.createContext(ctx);
  vm.runInContext(source.match(/^  const (historicalRun|reportReady) = .*$/gm).join('\n') + '\n' + source.slice(begin, end), ctx);
  ctx.renderAdmin();
  const open=()=>btn.click({currentTarget:btn});
  const execute=()=>controls['#bulkExecute'].click();
  return {ctx, panel, bulk, calls, messages, options, row, open, execute, controls, eventReads:()=>eventReads,
    click:async()=>{await open();await execute();}};
}

test('admin times follow each target on current and historical runs, never a neighbouring alert', () => {
  for (const latest of [77, 78]) {
    const h = bulkClearHarness({}, latest);
    h.ctx.whenHtml = (_, start, end) => end ? `window=${start ?? '?'}-${end}` : '';
    for (const dev of Object.values(h.ctx.S.run.devices)) {
      dev.target_alarms = {};
      for (const c of dev.checks) {
        Object.assign(c, {last_ok:9, since:10});
        c.items.push({...c.items[0], target:'second'}, {...c.items[0], target:'third'},
                     {...c.items[0], target:'legacy'});
        dev.target_alarms[c.key] = {[c.items[0].target]:{last_ok:9, since:10},
          second:{last_ok:10, since:11}, third:{last_ok:null, since:12}};
      }
    }
    h.ctx.renderAdmin();
    for (const [target, expected] of [['second','window=10-11'],['third','window=?-12'],['legacy','대상별 시각 미확인']]) {
      const rows = h.panel.innerHTML.split('</tr>').filter(s => s.includes('>'+target+'</td>'));
      assert.equal(rows.length, 3);
      for (const row of rows) assert.ok(row.includes(expected), row);
    }
    assert.equal(h.panel.innerHTML.split('window=9-10').length-1, 3);
  }
});

test('bulk preview identifies unresolved individual resets before execution', async () => {
  const h=bulkClearHarness({});
  const api=h.ctx.api;
  h.ctx.api=async (...args)=>({...await api(...args), skipped:['WLC-A · RADIUS · 재점검 필요']});
  await h.open();
  assert.match(h.bulk.innerHTML, /일괄 작업 제외 · WLC-A · RADIUS · 재점검 필요/);
  assert.equal(h.calls.length, 1);
  assert.equal(h.calls[0].body.preview, true);
});

test('bulk clear only hides cleared device and check categories after partial failure', async () => {
  const h=bulkClearHarness({
    ok:false, commands:2, controllers:1, backbones:1, error:'WLC port timed out',
    cleared:[{device:'bb',keys:['crc']},{device:'wlc',keys:['radius']}]
  });
  await h.click();
  const isCleared=(id,key,target)=>h.ctx.clearedRow({dev:{id},check:{key},target});
  assert.equal(isCleared('bb','crc','Gi1/0/1'), true);
  assert.equal(isCleared('wlc','radius','192.0.2.10'), true);
  assert.equal(isCleared('wlc','port','GE0/0/0'), false,
    'failed counter must remain visible for administrator review');
  assert.notEqual(h.ctx.S.adminCleared?.all, true);
  assert.equal(h.ctx.adminCounts().pending, 1);
  h.ctx.S.st.ifnet_pending = [{name:'Controller',display_port:'Gi1/0/1',phy:1,link:0,down:1,state:'DOWN'}];
  h.controls['#bulkClose'].click();
  assert.match(h.panel.innerHTML, /확인할 항목 2건 · 카운터 1 · IFNET 1/);
});

test('saved IFNET alerts never become green when the pending list is empty or hidden', () => {
  const h = bulkClearHarness({});
  const run = h.ctx.S.run;
  run.admin_overview = {complete:2,gaps:{}};
  run.devices.wlc.checks = [];
  run.devices.bb.checks = [{key:'ifnet',level:'warn',items:[{target:'1/0/1'}]}];
  for (const id of [null,77]) {
    h.ctx.S.viewing = id;
    h.ctx.renderAdmin();
    assert.match(h.panel.innerHTML,/점검 당시 IFNET 변동/);
    assert.match(h.panel.innerHTML,/data-admin-gap="bb"/);
    assert.doesNotMatch(h.panel.innerHTML,/✓ 경고 없음|data-ifnet-detail=/);
  }
  run.devices.bb.checks = [];
  h.ctx.renderAdmin();
  assert.match(h.panel.innerHTML,/✓ 경고 없음/);
  run.admin_overview={complete:1,gaps:{bb:{crc:'unparsed'}}};
  h.ctx.renderAdmin();
  assert.doesNotMatch(h.panel.innerHTML,/✓ 경고 없음/);
  assert.match(h.panel.innerHTML,/대상 2대 중 1대 확인 · 확인 불가 1대/);
});

test('admin tab separates alert items from affected devices in the selected run', () => {
  const h = bulkClearHarness({});
  const tab = {};
  h.ctx.$ = () => tab;
  const {S} = h.ctx;
  S.run.devices.wlc.checks = [];
  S.run.admin_overview = {complete:1, gaps:{bb:{crc:'unparsed', ifnet:'unknown'}}, excluded:1, not_applicable:2};
  S.st.ifnet_pending = [{name:'live-only'}];
  S.viewing = S.run.id;
  S.st.config.devices = [];
  h.ctx.renderAdminTab();
  assert.match(tab.innerHTML, /당시 1건.*확인 불가 1대/);
  assert.match(h.ctx.adminCoverage(S.run.admin_overview), /대상 2대 중 1대 확인 · 확인 불가 1대.*해당 없음 2대 · 점검 제외 1대/);
  S.run.devices.bb.checks = [];
  h.ctx.renderAdminTab();
  assert.match(tab.innerHTML, /확인 불가 1대/);
  assert.doesNotMatch(tab.innerHTML, /경고/);
});

test('bulk clear never hides counters of skipped or failed devices', async () => {
  const h=bulkClearHarness({
    ok:false, commands:1, controllers:0, backbones:1, error:'Controller unreachable',
    cleared:[{device:'bb',keys:['crc']}]
  });
  await h.click();
  assert.equal(h.ctx.clearedRow({dev:{id:'wlc'},check:{key:'radius'},target:'192.0.2.10'}),false);
  assert.equal(h.ctx.clearedRow({dev:{id:'wlc'},check:{key:'port'},target:'GE0/0/0'}),false);
});

test('late raw responses cannot replace or copy another selected output', async () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'web', 'app.js'), 'utf8');
  const section = source.slice(source.indexOf('  async function drawRaw('), source.indexOf('  async function drawTrend('));
  const commands = {commands: [{cmd_id: 'cpu', label: 'CPU', duration: 1}, {cmd_id: 'mem', label: 'MEM', duration: 2}]};
  for (const changed of ['command', 'run', 'device', 'closed']) {
    const requests = [], copied = [], nodes = new Map();
    const node = id => {
      if (!nodes.has(id)) nodes.set(id, {events: [], addEventListener(event, fn) { this.events.push(fn); }});
      return nodes.get(id);
    };
    const ctx = {S: {run: {id: 1}, drawer: 'bb1', dtab: 'raw', rawCmd: 'cpu', rawCache: {}},
      api: () => { const pending = deferred(); requests.push(pending); return pending.promise; },
      $: node, $$: () => [], esc: String, copyText: value => copied.push(value)};
    vm.runInNewContext(section, ctx);
    const box = {}, old = ctx.drawRaw(box, commands);
    if (changed === 'closed') {
      ctx.S.drawer = null;
      requests[0].resolve({command: 'old', output: 'old output'});
      await old;
      assert.equal(node('#rawCopy').events.length, 0);
      continue;
    }
    if (changed === 'command') ctx.S.rawCmd = 'mem';
    if (changed === 'run') ctx.S.run = {id: 2};
    if (changed === 'device') ctx.S.drawer = 'bb2';
    const current = ctx.drawRaw(box, commands);
    requests[1].resolve({command: 'current', output: 'current output'});
    await current;
    requests[0].resolve({command: 'old', output: 'old output'});
    await old;
    assert.equal(node('#rawPre').textContent, 'current output', changed);
    node('#rawCopy').events.forEach(fn => fn());
    assert.deepEqual(copied, ['current output'], changed);
  }
});

test('historical admin results have no individual or bulk write controls', () => {
  const h = bulkClearHarness({}, 78);
  assert.doesNotMatch(h.panel.innerHTML, /data-clear=|id="adminClearAll"/);
  assert.match(h.panel.innerHTML, /조회/);
});

test('single and bulk approval shows exact destination and submits the same scope', async () => {
  for (const bulk of [false, true]) {
    const h = bulkClearHarness({ok:true, device_command:true, cleared:[]});
    assert.match(h.panel.innerHTML, /data-clear="0"[^>]*>장비 카운터 초기화</);
    if (bulk) await h.open();
    const scope = h.bulk.innerHTML;
    await (bulk ? h.execute() : h.row.click());
    assert.equal(h.calls.length, 2);
    assert.equal(h.calls[0].body.preview, true);
    assert.equal(h.calls[1].body.review.run_id, 77);
    assert.equal(h.messages.length, bulk ? 0 : 1);
    if (bulk) {
      assert.equal(h.eventReads(), 1);
      assert.equal(h.calls[1].body.recheck, false);
      assert.match(scope, /초기화 후 활성 2대 재점검/);
    } else {
      assert.match(h.messages[0], /장비 카운터 초기화/);
      assert.deepEqual(h.options.map(c=>c.label), ['초기화 후 활성 2대 재점검','초기화만','취소']);
    }
    for (const text of ['77', '192.0.2.1:22', h.calls[1].body.review.devices[0].commands[0]]) {
      assert.ok((bulk ? scope : h.messages[0]).includes(text), text);
    }
  }
  const local = bulkClearHarness({ok:true, device_command:false}, 77, false);
  assert.match(local.panel.innerHTML, /data-clear="0"[^>]*>앱 비교 기준 갱신</);
  await local.row.click();
  assert.match(local.messages[0], /앱 비교 기준 갱신/);
  assert.match(local.messages[0], /장비에 초기화 명령을 보내지 않습니다/);
  assert.deepEqual(local.options.map(c=>c.label), ['갱신 후 활성 2대 재점검','갱신만','취소']);
  assert.deepEqual(local.calls[1].body.review.devices[0].commands, []);
  assert.equal(local.calls[1].body.recheck, false);
  assert.match(local.panel.innerHTML, /확인할 항목 2건 · 카운터 2 · IFNET 0/);
});

test('latest changes while admin approval is open cancel either write', async () => {
  for (const bulk of [false, true]) {
    const h = bulkClearHarness({});
    h.ctx.choose = async () => { h.ctx.S.latestId = 78; return 'clear'; };
    if (bulk) {
      await h.open();
      h.ctx.S.latestId = 78;
      await h.execute();
    } else await h.row.click();
    assert.equal(h.calls.filter(c => !c.body.preview).length, 0);
  }
});

test('closing a bulk preview does not execute and the submit handler consumes a scope once', async () => {
  const h = bulkClearHarness({ok:true, commands:1, cleared:[]});
  await h.open();
  h.controls['#bulkClose'].click();
  assert.equal(h.calls.filter(c => !c.body.preview).length, 0);
  await h.open();
  h.controls['#bulkRecheck'].checked=true;
  h.ctx.S.st.config.devices.push({id:'new',enabled:true});
  h.ctx.renderAdmin();
  assert.equal(h.controls['#bulkRecheckLabel'].textContent, '초기화 후 활성 3대 재점검');
  await Promise.all([h.execute(),h.execute()]);
  const writes=h.calls.filter(c => !c.body.preview);
  assert.equal(writes.length,1);
  assert.equal(writes[0].body.recheck,true);
  assert.equal(h.eventReads(),1);
  assert.deepEqual(h.messages,[]);
});

test('checks drawer distinguishes unobserved alarms from current measurements', () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'web', 'app.js'), 'utf8');
  const section = source.slice(source.indexOf('  function drawChecks('), source.indexOf('  function miniTable('));
  const ctx = {esc: String, $: () => null, $$: () => [], REMOTE: true, whenHtml: () => '',
    LV: {crit:'장애', warn:'주의', unknown:'확인 불가'}, RANK: {unknown:1, warn:2, crit:3}};
  vm.runInNewContext(section, ctx);
  vm.runInNewContext(source.slice(source.indexOf('  function issueText('), source.indexOf('  function renderDevices(')), ctx);
  const unreadable = {admin_coverage:{ifnet:'unparsed'}, checks:[{key:'ifnet', label:'IFNET', level:'ok', summary:'신규 IFNET 변동 없음'}]};
  assert.match(ctx.issueText(unreadable),/출력 해석 불가/);
  assert.equal(unreadable.checks[0].level,'ok');
  const mixed = {checks:[{key:'power',level:'ok'}, {key:'log',level:'info'},
    {key:'crc', level:'excluded'}, {key:'ospf', level:'excluded'}]};
  assert.match(ctx.issueText(mixed), /정상 1 · 참고 1 · 제외 2/);
  const optional = {connected:true, checks:[{key:'crc', label:'링크 CRC', level:'info', summary:'명령 실패'}],
    unobserved_issues:{crc:{label:'링크 CRC',level:'warn'}}};
  assert.match(ctx.issueText(optional), /링크 CRC[\s\S]*마지막 측정 주의 · 현재 확인 불가/);
  assert.doesNotMatch(ctx.issueText(optional), /모두 정상/);
  const box = {}, result = {connected:false, checks:[{key:'ssh', label:'SSH 접속', level:'unknown', summary:'시간 초과'}],
    unobserved_issues:{cpu:{label:'CPU', level:'crit'}, crc:{label:'링크 CRC',level:'warn'},
      ospf:{label:'OSPF',level:'unknown'}}};
  ctx.drawChecks(box, result);
  assert.match(box.innerHTML, /CPU[\s\S]*마지막 측정 장애 · 현재 확인 불가/);
  assert.match(box.innerHTML, /링크 CRC[\s\S]*마지막 측정 주의 · 현재 확인 불가/);
  assert.doesNotMatch(box.innerHTML, /OSPF|class="ic crit"|class="ic warn"/);
  ctx.drawChecks(box, {...result, unobserved_issues:{}});
  assert.doesNotMatch(box.innerHTML, /CPU|마지막 측정/);
});

test('a delayed trend redraw leaves the selected raw pane intact', async () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'web', 'app.js'), 'utf8');
  const section = source.slice(source.indexOf('  async function drawTrend('), source.indexOf('  function switchTab('));
  const response = deferred();
  const ctx = {S: {run: {id: 1}, drawer: 'bb1', dtab: 'trend', trendHours: 168,
    st: {config: {thresholds:{}}}}, api: () => response.promise, $$: () => []};
  vm.runInNewContext(section, ctx);
  const box = {};
  const old = ctx.drawTrend(box, {});
  ctx.S.dtab = 'raw';
  box.innerHTML = 'selected raw output';
  response.resolve({});
  await old;
  assert.equal(box.innerHTML, 'selected raw output');
});

test('completed manual B opens by id despite automatic C and subsequent state polls', async () => {
  const reads = [];
  const c = harness(async url => {
    if (url.startsWith('/api/state')) return {...state(3),
      requested_check: {request_id:'m1', status:'completed', run_id:2}};
    if (url.startsWith('/api/run')) { reads.push(url); return {id:2}; }
    return [];
  });
  Object.assign(c.S, {viewing:1, run:{id:1}, manualCheck:{requestId:'m1'}});
  await c.refreshState(); await c.refreshState();
  assert.deepEqual(reads, ['/api/run?overview=1&id=2']);
  assert.equal(c.S.tab, 'devices');
  assert.equal(c.S.viewing, 2);
  assert.equal(c.S.run.id, 2);
  assert.equal(c.S.manualCheck, null);
});

test('manual completion retains history selected during the request, offers its exact id', async () => {
  const c = harness(async url => {
    if (url.startsWith('/api/state')) return {...state(4),
      requested_check: {request_id:'m1', status:'completed', run_id:3}};
    if (url.startsWith('/api/run')) return {id:2};
    return [];
  });
  Object.assign(c.S, {latestId:4, manualCheck:{requestId:'m1'}});
  await c.loadRun(2);
  await c.refreshState();
  assert.equal(c.S.run.id,2);
  assert.equal(c.S.completedCheck,3);
  assert.equal(c.S.manualCheck,null);
});

test('failed/expired manual requests cannot present another run as their result', async () => {
  for (const status of ['failed','unknown']) {
    const c = harness(async url => url.startsWith('/api/state') ? {...state(3),
      requested_check:{request_id:'m1',status,run_id:null}} : []);
    Object.assign(c.S, {manualCheck:{requestId:'m1'},viewing:1, run:{id:1}});
    await c.refreshState();
    assert.equal(c.S.run.id,1);
    assert.equal(c.S.manualCheck,null);
    assert.ok(c.S.checkError);
  }
});

test('automatic C cannot replace manual B during the result fetch itself', async () => {
  const started = deferred(), delayed = deferred(), reads = [];
  const c = harness(async url => {
    if (url.startsWith('/api/state?')) return {...state(2),
      requested_check:{request_id:'m', status:'completed', run_id:2}};
    if (url === '/api/state') return state(3);
    if (url.startsWith('/api/run')) {
      reads.push(url);
      if (url.endsWith('=2')) { started.resolve(); return delayed.promise; }
      return {id:3};
    }
    return [];
  });
  Object.assign(c.S, {tab:'history', run:{id:1}, latestId:1, manualCheck:{requestId:'m'}});
  const first = c.refreshState();
  await started.promise;
  await c.refreshState();
  delayed.resolve({id:2});
  await first;
  await c.refreshState();
  assert.deepEqual(reads, ['/api/run?overview=1&id=2']);
  assert.equal(c.S.tab,'devices');
  assert.equal(c.S.viewing,2);
  assert.equal(c.S.run.id,2);
  assert.equal(c.S.latestId,3);
});

test('historic counter and IFNET badge is frozen across acknowledgement, latest changes and reload', () => {
  for (const reloaded of [false, true]) {
    const h = bulkClearHarness({}, 78);
    const {S} = h.ctx, tab = {}, select = h.ctx.$;
    h.ctx.$ = sel => sel.includes('data-tab="admin"') ? tab : select(sel);
    S.viewing = reloaded ? S.run.id : null;
    S.run.devices.wlc.checks = [];
    S.run.devices.bb.checks.push({key:'ifnet',level:'warn',items:[
      {target:'Gi1/0/1',count:4}, {target:'Gi1/0/1',count:2}]});
    S.st.ifnet_pending = [{}, {}, {}];
    if (!reloaded) S.adminCleared = {run:77, all:true};
    h.ctx.renderAdminTab();
    h.ctx.renderAdmin();
    assert.match(tab.innerHTML, /당시 2건/);
    assert.match(h.panel.innerHTML, /점검 당시 2건 · 카운터 경고 1건 · IFNET 변동 1포트/);
    assert.doesNotMatch(h.panel.innerHTML, /data-clear=|data-ifnet-detail=|처리 완료|일괄 작업/);
    S.run.devices.wlc.checks = [{key:'ifnet',items:[{target:'Gi1/0/1'}]}];
    assert.equal(h.ctx.adminCounts().pending, 3);
    S.run.devices.wlc.checks = [{key:'ifnet',level:'warn'}];
    h.ctx.renderAdminTab();
    h.ctx.renderAdmin();
    assert.match(tab.innerHTML, /당시 최소 2건/);
    assert.match(h.panel.innerHTML, /IFNET 변동 최소 1포트/);
    S.run.devices.wlc.metrics = {ifnet:{pending_ports:3}};
    h.ctx.renderAdminTab();
    assert.match(tab.innerHTML, /당시 5건/);
  }
});

function trendHarness(points) {
  const source = fs.readFileSync(path.join(__dirname, '..', 'web', 'app.js'), 'utf8');
  const lines = source.slice(source.indexOf('  function trendLine('), source.indexOf('  $("#deviceSearch").addEventListener'));
  const drawer = source.slice(source.indexOf('  async function drawTrend('), source.indexOf('  function switchTab('));
  const ctx = {S:{run:{id:points.at(-1)?.run || 2, started:1}, drawer:'bb1', dtab:'trend',
      trendHours:24, recentTrends:{bb1:points}}, RANK:{ok:0}, $$:()=>[], esc:String,
    hm:t=>String(t)+':00', md:()=> '1/1', full:()=> '1/1', api:async url=>{
      assert.match(url, /trends\?run=\d+&hours=24&device=bb1/);
      return {bb1:points};
    }};
  vm.runInNewContext(lines + drawer, ctx);
  return ctx;
}

test('CPU gaps split sparklines and full charts without hiding zero or interrupting memory', async () => {
  const pts = [0,null,31,34,null,26].map((cpu,i) => ({run:i+1,t:i+8,status:'ok',cpu,mem:43}));
  const ctx = trendHarness(pts);
  const spark = ctx.spark('bb1');
  assert.equal((spark.match(/circle class="l-cpu single"/g)||[]).length,2);
  assert.equal((spark.match(/polyline class="l-cpu"/g)||[]).length,1);
  assert.equal((spark.match(/polyline class="l-mem"/g)||[]).length,1);
  const cpu = ctx.trendChart(pts, 'cpu','CPU',80,95,320);
  assert.equal((cpu.match(/class="gap"/g)||[]).length,2);
  assert.equal((cpu.match(/circle class="l1 single"/g)||[]).length,2);
  assert.doesNotMatch(ctx.trendChart(pts,'mem','메모리',80,95,320), /미수집|class="gap"/);
  const older = trendHarness(pts.slice(0,-1)), box={};
  await older.drawTrend(box,{});
  assert.match(box.innerHTML, /12:00 미수집.*마지막 측정 회차 1\/1 11:00 · 34%/);
  assert.doesNotMatch(box.innerHTML, /26%|13:00/);
  assert.match(ctx.trendChart(pts.slice(0,1),'cpu','CPU',80,95,320), /8:00 0%/);
});

test('exclusion, absent recordings and trend load failures use separate messages', async () => {
  const box={}, ctx = trendHarness([{t:10,run:2,cpu:null,mem:null,excluded:['cpu']}]);
  await ctx.drawTrend(box,{});
  assert.match(box.innerHTML, /CPU 사용률 · 10:00 제외/);
  assert.match(box.innerHTML, /메모리 사용률 · 10:00 미수집/);
  assert.doesNotMatch(box.innerHTML, /마지막 측정 회차/);
  const absent = trendHarness([]);
  await absent.drawTrend(box,{});
  assert.match(box.innerHTML,/장비 기록이 없습니다/);
  absent.S.trendHours = 168;
  absent.api = async()=>{throw Error('offline');};
  await absent.drawTrend(box,{});
  assert.match(box.innerHTML,/불러오지 못했습니다/);
  assert.doesNotMatch(box.innerHTML,/미수집/);
});

test('partial CPU maxima are separate from full readings, including a zero sample', () => {
  const pts=[{run:1,t:9,cpu:95,mem:31},{run:2,t:10,cpu:null,cpu_partial:0,mem:32}];
  const ctx=trendHarness(pts);
  const chart=ctx.trendChart(pts,'cpu','CPU',50,70,320);
  assert.match(chart,/일부 수집/);
  assert.match(chart,/마지막 전체 측정 1\/1 9:00 · 95%/);
  assert.match(chart,/일부 수집 0%/);
  assert.doesNotMatch(chart,/polyline/);
  assert.match(ctx.spark('bb1'),/l-cpu partial/);
  assert.doesNotMatch(ctx.spark('bb1'),/polyline class="l-cpu"/);
  assert.doesNotMatch(ctx.trendChart(pts,'mem','메모리',50,70,320),/일부 수집/);
});

test('partial memory shows used percentages per slot and never joins the full series', () => {
  const pts = [{run:1,t:9,cpu:15,mem:90},{run:2,t:15,cpu:18,mem:null,mem_partial:0}];
  const ctx = trendHarness(pts);
  ctx.S.run.devices = {bb1:{metrics:{mem_detail:{slots:[{slot:'1',free_ratio:100}]}},
    missing_mem_slots:['2'], checks:[{key:'memory',recovery_pending:['2']}]}};
  const chart = ctx.trendChart(pts,'mem','메모리',60,70,320);
  assert.match(chart,/메모리 · 15:00 일부 수집/);
  assert.match(chart,/마지막 전체 측정 1\/1 9:00 · 90%/);
  assert.match(chart,/슬롯 1 0% · 슬롯 2 미수집/);
  assert.match(chart,/일부 수집 0%/);
  assert.doesNotMatch(chart,/polyline/);
  assert.match(ctx.spark('bb1'),/l-mem partial/);
  assert.doesNotMatch(ctx.spark('bb1'),/polyline class="l-mem"/);
  assert.match(ctx.spark('bb1'),/polyline class="l-cpu"/);
  assert.doesNotMatch(ctx.trendChart(pts,'cpu','CPU',50,70,320),/일부 수집/);
});

test('overlapping refreshes cannot hide a device recheck or repeat its acknowledgement', async () => {
  const held = deferred(), waiting = deferred();
  let requests = 0, rendered;
  const c = harness(async url => {
    if (url === '/api/state') return {...state(1), latest_history:{id:3,trigger:'device-recheck'}};
    if (url.startsWith('/api/trends')) {
      if (++requests === 1) { waiting.resolve(); return held.promise; }
      return {a:[{run:3}]};
    }
    if (url.startsWith('/api/run?')) return {id:Number(url.split('id=')[1]),trigger:'device-recheck'};
    return [];
  });
  Object.assign(c.S, {run:{id:1}, latestId:1, historyId:1, trends:{a:[{run:1}]}});
  c.renderAll = () => {rendered = c.S.trends.a[0].run;};
  const slow = c.refreshState();
  await waiting.promise;
  await c.refreshState();
  held.resolve({a:[{run:3}]});
  await slow;
  assert.equal(rendered,3);
  assert.equal(c.S.run.id,1);
  await c.loadRun(3);
  await c.loadRun(2);
  assert.equal(c.S.seenRecheck,3);
});

function historyGridHarness() {
  const source = fs.readFileSync(path.join(__dirname, '..', 'web', 'app.js'), 'utf8');
  const begin = source.indexOf('  function historyMetric(');
  const end = source.indexOf('  function bindHistoryGrid(');
  assert.ok(begin >= 0 && end > begin);
  const ctx = {};
  vm.runInNewContext(source.slice(begin, end), ctx);
  return ctx;
}

test('history preview keeps observed zero, partial zero, unavailable and excluded readings distinct', () => {
  const {historyMetric} = historyGridHarness();
  assert.equal(historyMetric({cpu:0},'cpu','CPU'), 'CPU 0%');
  assert.equal(historyMetric({cpu:null,cpu_partial:0},'cpu','CPU'), 'CPU 일부 수집 0%');
  assert.equal(historyMetric({mem:null},'mem','메모리'), '메모리 측정값 없음');
  assert.equal(historyMetric({mem:null,status:'excluded'},'mem','메모리'), '메모리 점검 제외');
});

test('an empty or out-of-date trend response can recover when the same period is reopened', async () => {
  const ctx = trendHarness([]), box = {};
  const replies = [[], [{run:1,t:10,cpu:56}], [{run:2,t:20,cpu:0,mem:42}]];
  ctx.api = async () => ({bb1:replies.shift()});
  for (let i = 0; i < 2; i++) {
    await ctx.drawTrend(box);
    assert.match(box.innerHTML, /장비 기록이 없습니다/);
    assert.doesNotMatch(box.innerHTML, /trend-probe/);
  }
  await ctx.drawTrend(box);
  assert.match(box.innerHTML, /data-probe-value="cpu">0%/);
  await ctx.drawTrend(box);
  assert.match(box.innerHTML, /data-probe-value="mem">42%/);
  assert.equal(replies.length, 0);
});

test('recent chart communicates lookup state without treating missing readings as zero', () => {
  const ctx = trendHarness([]);
  assert.match(ctx.spark("bb1"), /기록 없음/);
  ctx.S.recentTrends = {bb1:[{cpu:null, mem:null}]};
  assert.match(ctx.spark("bb1"), /측정값 없음/);
  ctx.S.recentTrends.bb1[0].cpu = 0;
  assert.match(ctx.spark("bb1"), /l-cpu single/);
  ctx.S.recentTrends = false;
  assert.match(ctx.spark("bb1"), /추이 조회 실패/);
  ctx.S.recentTrends = null;
  assert.match(ctx.spark("bb1"), /조회 중/);
  ctx.S.run = null;
  assert.match(ctx.spark("bb1"), /첫 점검 전/);
});

test('history keyboard navigation skips single-run gaps without moving into another row or column', () => {
  const {historyDestination} = historyGridHarness();
  const cells = Array.from({length:12}, (_,i) => ({disabled:[0,2,5,7,8].includes(i)}));
  const next = (i,key) => historyDestination(cells,i,4,key);
  assert.equal(next(1,'ArrowRight'), cells[3]);
  assert.equal(next(3,'ArrowLeft'), cells[1]);
  assert.equal(next(1,'ArrowDown'), cells[9]);
  assert.equal(next(9,'ArrowUp'), cells[1]);
  assert.equal(next(3,'Home'), cells[1]);
  assert.equal(next(4,'End'), cells[6]);
  assert.equal(next(3,'ArrowRight'), null);
  assert.equal(next(4,'ArrowLeft'), null);
  assert.equal(next(1,'ArrowUp'), null);
  assert.equal(next(9,'ArrowDown'), null);
  assert.equal(next(1,'Enter'), null);
});

test('shared trend preview keeps real zero, partial zero, exclusions and gaps distinct',async()=>{
  const pts=[
    {run:5,t:1,cpu:0,mem:null,mem_partial:0},
    {run:8,t:6,cpu:null,mem:null,excluded:['cpu'],single:true},
    {run:9,t:7,cpu:null,cpu_partial:25,mem:0}
  ];
  const ctx=trendHarness(pts), box={};
  assert.equal(ctx.trendReading(pts[0],'cpu'),'0%');
  assert.equal(ctx.trendReading(pts[0],'mem'),'일부 수집 0%');
  assert.equal(ctx.trendReading(pts[1],'cpu'),'제외');
  assert.equal(ctx.trendReading(pts[1],'mem'),'미수집');
  assert.match(ctx.trendStamp(pts[1]),/#8.*단독 재점검/);
  await ctx.drawTrend(box);
  assert.match(box.innerHTML,/data-probe-value="cpu">일부 수집 25%/);
  assert.match(box.innerHTML,/data-probe-value="mem">0%/);
  assert.match(box.innerHTML,/type="range"[^>]*max="2" value="2"/);
  assert.equal((box.innerHTML.match(/class="trend-marker"/g)||[]).length,2);
  assert.equal(ctx.S.run.id,9);
  assert.doesNotMatch(ctx.trendProbe(pts.slice(-1)),/type="range"/);
});

test('time-scaled chart hit testing and slider support irregular intervals and coincident records',()=>{
  const pts=[0,1,1,100].map((t,i)=>({run:i+1,t,cpu:i,mem:0}));
  const ctx=trendHarness(pts);
  const {L,R,x}=ctx.trendScale(pts,442);
  assert.equal(x(0),L);
  assert.equal(x(1),L+4);
  assert.equal(x(2),x(1));
  assert.equal(x(3),R);
  assert.equal(ctx.nearestTrendIndex(pts,x,L-2),0);
  assert.equal(ctx.nearestTrendIndex(pts,x,x(1)),2);
  assert.equal(ctx.nearestTrendIndex(pts,x,L+12),2);
  assert.equal(ctx.nearestTrendIndex(pts,x,R+2),3);
  assert.match(ctx.trendProbe(pts),/max="3"/);
  const same=pts.slice(1,3);
  const scale=ctx.trendScale(same,442);
  assert.equal(scale.x(0),(L+R)/2);
  assert.equal(ctx.nearestTrendIndex(same,scale.x,scale.x(0)),1);
});

test('SVG generation failure preserves a usable numeric trend preview and report anchor',async()=>{
  const pts=[{run:4,t:1,cpu:80,mem:0},{run:7,t:2,cpu:0,mem:null}];
  const ctx=trendHarness(pts), box={};
  ctx.trendChart=()=>{throw Error('render failure');};
  await ctx.drawTrend(box);
  assert.match(box.innerHTML,/그래프를 표시할 수 없습니다/);
  assert.match(box.innerHTML,/data-probe-value="cpu">0%/);
  assert.match(box.innerHTML,/data-probe-value="mem">미수집/);
  assert.match(box.innerHTML,/type="range"/);
  assert.equal(ctx.S.run.id,7);
  const absent=trendHarness([]);
  await absent.drawTrend(box);
  assert.doesNotMatch(box.innerHTML,/trend-probe|trend-marker/);
});
