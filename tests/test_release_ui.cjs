/* Run from the repository root with node --test /path/to/test_ui.cjs.
   The real UI functions use a minimal DOM and synthetic replies. No browser or server is started. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(require('node:path').join(__dirname, '..', 'web', 'app.js'), 'utf8');

function element() {
  return {
    textContent: '', innerHTML: '', dataset: {},
    classList: {toggle() {}, add() {}, remove() {}, before() {}},
    querySelectorAll: () => [], querySelector: () => element(),
    addEventListener() {}, setAttribute() {}, remove() {}, before() {}
  };
}
function harness(request, flags = {}) {
  const nodes = new Map();
  const query = key => {
    if (!nodes.has(key)) nodes.set(key, element());
    return nodes.get(key);
  };
  const document = {...element(), createElement:element, querySelector: query, documentElement: element(), body: element()};
  const pending = new Map();
  const reply = json => ({ok: true, json: async () => json});
  const ctx = {
    document, window: {addEventListener() {}, ...flags}, location:{}, setTimeout() {}, setInterval() {}, clearTimeout() {},
    fetch: async (path, opt) => {
      if (path === '/api/heartbeat') return reply({});
      if (request) return reply(await request(path, opt));
      if (path === '/api/state') throw new Error('simulated offline');
      assert.equal(path, '/api/diagnose');
      const id = JSON.parse(opt.body).device;
      return new Promise(resolve => pending.set(id, msg => resolve(reply({ok:true, summary:msg, steps:[]}))));
    }
  };
  // Expose production functions in memory and omit the automatic polling startup.
  const end = source.lastIndexOf('  // 시작');
  assert.ok(end > 0, 'UI startup marker changed, update the harness');
  const expose = 'Object.assign(window, {S, renderVrrp, renderDevices, renderVerdict, openDrawer, ' +
    'closeDrawer, runDiag, renderDrawer, renderBar, refreshState, refreshAccountReview, loadVrrp, canClearAdmin, numField, applyDeviceIdentity, openExcel, renderHistory});})();';
  vm.runInNewContext(source.slice(0, end) + expose, ctx, {filename: 'web/app.js'});
  const device = (id, name, host) => ({id, name, host, role: 'BB', credential:'shared', enabled: true});
  const config = {
    thresholds: {cpu_warn:90, cpu_crit:95, mem_warn:50, mem_crit:70},
    schedule: {enabled:true, interval_minutes:60},
    devices: [device('a', 'NEW-A', '192.0.2.99'), device('b', 'B', '192.0.2.2')]
  };
  const S = ctx.window.S;
  S.st = {config, engine:{running:false, now:1}, credentials:{shared:{}}, credential_profiles:{shared:'Lab'}};
  return {...ctx.window, location:ctx.location, query, pending, device};
}

test('desktop and remote reports cannot export an unconfirmed selection', async () => {
  for (const remote of [true, false]) {
    const requests = [];
    const h = harness(path => { requests.push(path); return {}; }, {NC_DESKTOP:!remote, NC_REMOTE:remote});
    Object.assign(h.S, {run:{id:2,started:100}, latestId:2, trends:{}, events:[]});
    for (const pending of [true,false]) {
      h.S.runSelection = {target:1,history:true,pending};
      h.renderHistory();
      assert.doesNotMatch(h.query('#historyRuns').innerHTML, /data-report=|href="\/report\?/);
      assert.match(h.query('#historyRuns').innerHTML, /disabled>이 회차 보고서 열기/);
      await h.openExcel(2);
      assert.deepEqual(requests,[]);
      assert.equal(h.location.href,undefined);
    }
    h.S.runSelection = null;
    h.renderHistory();
    assert.match(h.query('#historyRuns').innerHTML, remote ? /href="\/report\?id=2/ : /data-report="save"/);
    await h.openExcel(2);
    if (remote) assert.match(h.location.href,/report.xlsx\?id=2/);
    else assert.deepEqual(requests,['/api/excel_open']);
  }
});

test('failed fleet detail shows only the matching saved verdict, never a newer single device', () => {
  const h = harness();
  Object.assign(h.S, {run:{id:1,started:50,devices:{},summary:{overall:'ok',counts:{ok:2},total_devices:2}},
    latestId:2, runSelection:{target:2,pending:false,history:false},runError:'장비별 상세 조회 실패'});
  h.S.st.latest_history = {id:3,trigger:'device-recheck',overall:'ok'};
  for (const [summary, title] of [[{id:2,overall:'crit',started:90},'장애 발생'],
    [{id:3,overall:'ok'},'최신 결과 확인 불가'],[null,'최신 결과 확인 불가']]) {
    h.S.st.latest_fleet_summary = summary;
    h.renderVerdict();
    assert.equal(h.query('#verdictState').textContent,title);
    assert.match(h.query('#verdictMeta').textContent,/이전 결과 #1/);
    assert.equal(h.query('#verdictStats').innerHTML,'');
    assert.equal(h.query('#verdictRecent').innerHTML,'');
  }
});

test('only the matching authentication failure gets a later confirmed connection note', () => {
  const h = harness();
  const [a,b] = h.S.st.config.devices;
  const rows = [a,b].map(d => ({...d,connected:false,checks:[{key:'ssh',source:'auth',level:'unknown'}],status:'unknown'}));
  h.S.run = {id:1,started:50,devices:{a:rows[0],b:rows[1]},summary:{}};
  h.S.latestId = 1;
  const count = n => {
    h.renderDevices();
    assert.equal((h.query('#deviceList').innerHTML.match(/재점검 · 접속 성공/g) || []).length,n);
  };
  h.S.st.account_rechecks = {a:{id:2,started:60},b:{id:3,started:70}};
  count(2);
  rows[0].checks[0].source = 'timeout';
  count(1);
  b.host='192.0.2.58';
  count(0);
  rows[0].checks[0].source = 'exception_auth';
  count(1);
  h.S.st.account_rechecks.a.id = 1;
  count(0);
  h.S.st.account_rechecks.a.id = 2;
  h.S.latestId = 4;
  count(0);
});

test('first start separates a new roster from a paused fleet and defers scheduling', () => {
  const h = harness();
  Object.assign(h.S.st.config, {devices: [], onboarding:true, schedule:{enabled:false}});
  h.renderBar(); h.renderVerdict(); h.renderDevices();
  assert.equal(h.query('#runBtn').disabled, true);
  assert.equal(h.query('#sEnabled').disabled, true);
  assert.match(h.query('#deviceList').innerHTML, /설정 불러오기/);
  assert.match(h.query('#deviceList').innerHTML, /장비 추가/);
  h.S.st.config.devices.push({...h.device('a','A','192.0.2.1'),enabled:false});
  h.renderBar(); h.renderVerdict(); h.renderDevices();
  assert.match(h.query('#verdictLine').textContent, /등록 1대/);
  assert.match(h.query('#deviceList').innerHTML, /점검 대상/);
  h.S.st.config.devices[0].enabled=true;
  h.renderBar();
  assert.equal(h.query('#runBtn').disabled, false);
  h.S.latestId=4;
  h.renderBar();
  assert.equal(h.query('#sEnabled').disabled, false);
});

test('missing shared credentials still allow registered device exceptions to run', async () => {
  const h = harness(async () => ({account_states:{a:"exception_session",b:"needs_account"}}));
  h.S.st.credentials = {};
  h.renderBar();
  assert.equal(h.query('#runLabel').textContent,'계정 입력하기');
  await h.refreshAccountReview(true);
  assert.match(h.query('#credBannerText').textContent,/준비 1대 · 계정 필요 1대/);
  assert.equal(h.query('#runLabel').textContent,'2대 점검 시작');
  h.S.st.config.devices[0].host = "192.0.2.82";
  h.renderBar();
  assert.equal(h.query('#runLabel').textContent,'계정 입력하기');
});

test('unacknowledged VRRP entries outside the first page are not reported as zero', () => {
  const h = harness();
  h.S.st.vrrp_unacked = 1;
  const items = Array.from({length:300}, (_, i) => ({
    device_id:'a', device_name:'Lab', acked:1000, detected:900-i, source:'check'
  }));
  h.S.vrrp = {items, unacked:1};
  h.S.vrrpFilter = 'open';
  h.renderVrrp();
  const html = h.query('#tab-vrrp').innerHTML;
  assert.equal(html.includes('확인할 VRRP 변경이 없습니다'), false, '1 pending item was hidden');
  assert.equal(html.includes('미확인 0'), false);
});

test('historical rows use the measured IP after a device ID has been reassigned', () => {
  const h = harness();
  h.S.latestId = 5;
  h.S.viewing = 3;
  const old = {...h.device('a','OLD-A','192.0.2.1'), status:'crit', metrics:{cpu:85},
    connected:true, checks:[{key:'cpu', label:'CPU', level:'crit', summary:'CPU above limit'}]};
  h.S.run = {id:3, started:1, devices:{a:old}, summary:{thresholds:{cpu_warn:50, cpu_crit:70},
    counts:{crit:1}, overall:'crit', total_devices:1}};
  h.renderDevices();
  const html = h.query('#deviceList').innerHTML;
  const row = html.split('data-dev="a"')[1].split('</button>')[0];
  assert.match(row, /meter-fill crit/);
  assert.match(row, /장애 70%/);
  delete h.S.run.summary.thresholds;
  h.renderDevices();
  assert.match(h.query('#deviceList').innerHTML, /meter-fill crit/);
  assert.doesNotMatch(h.query('#deviceList').innerHTML, /meter-tick/);
  h.openDrawer('a');
  assert.match(h.query('#drawerSub').textContent, /192\.0\.2\.1\b/);
  assert.equal(row.match(/class="ip">([^<]+)/)?.[1], old.host);
});

test('latest totals, filtered rows and evidence survive disabled, removed and reassigned targets', () => {
  for (const change of ['disabled', 'removed', 'reassigned']) {
    const h = harness();
    const devices = h.S.st.config.devices;
    const old = {...devices[0], name:'Measured', status:'crit', connected:true, checks:[], metrics:{}};
    h.S.run = {id:8, started:1, devices:{a:old}, summary:{counts:{crit:1},overall:'crit',total_devices:1}};
    h.S.latestId = 8;
    if (change === 'disabled') devices[0].enabled = false;
    if (change === 'removed') devices.shift();
    if (change === 'reassigned') devices[0].host = '192.0.2.81';
    h.S.deviceFilter = 'crit';
    h.renderVerdict();
    h.renderDevices();
    assert.match(h.query('#verdictStats').innerHTML, /장애 1대 보기/);
    assert.match(h.query('#deviceList').innerHTML, /장애 1대/);
    assert.match(h.query('#deviceList').innerHTML, /Measured/);
    h.S.deviceFilter = null;
    h.renderDevices();
    assert.equal(h.query('#deviceList').innerHTML.match(/class="row" data-dev=/g).length, 1);
    h.openDrawer('a', true);
    assert.match(h.query('#drawerTitle').innerHTML, /Measured/);
    assert.match(h.query('#drawerSub').textContent, /192\.0\.2\.99/);
    assert.equal(h.query('#drawerLiveNotice').hidden, false);
    assert.equal(h.query('#drawerManage').hidden, true);
  }
});

test('a delayed diagnostic from device A does not replace the result for B', async () => {
  const h = harness();
  h.openDrawer('a');
  h.S.dtab = 'diag';
  const first = h.runDiag();
  h.closeDrawer();
  h.openDrawer('b');
  h.S.dtab = 'diag';
  const second = h.runDiag();
  h.pending.get('b')('RESULT_B');
  await second;
  h.pending.get('a')('RESULT_A');
  await first;
  h.S.dtab = 'checks'; h.renderDrawer();
  h.S.dtab = 'diag'; h.renderDrawer();
  assert.equal(h.S.drawer, 'b');
  const html = h.query('#drawerContent').innerHTML;
  assert.equal(html.includes('RESULT_A'), false, 'Device A result shown under device B');
  assert.ok(html.includes('RESULT_B'));
});

test('unknown CPU data for a connected device is not blamed on login or connection', () => {
  const h = harness();
  const device = {...h.S.st.config.devices[0], connected:true, status:'unknown',
    checks:[{key:'cpu', level:'unknown', label:'CPU', summary:'CPU parse failed'}]};
  h.S.run = {id:1, started:1, devices:{a:device}, summary:{overall:'unknown', counts:{unknown:1}, total_devices:1}};
  h.renderVerdict();
  assert.doesNotMatch(h.query('#verdictLine').textContent, /접속하지 못해|접속 계정이 없어/);
});

test('periodic header refresh does not erase a persistent disconnection warning', async () => {
  const h = harness();
  for (let i = 0; i < 4; ++i) await h.refreshState();
  const status = () => h.query('#schedText').textContent + ' ' + h.query('#runtimeText').textContent;
  const warning = /종료|연결|끊김|오프라인/;
  assert.match(status(), warning);
  h.renderBar();
  assert.match(status(), warning);
});

test('the pending VRRP filter requests the desired server page', async () => {
  const calls = [];
  const h = harness(path => {
    calls.push(path);
    return {items:[{device_id:'a', device_name:'BB', detected:1, source:'check'}], unacked:301, total:912};
  });
  assert.equal(await h.loadVrrp('open', 300), true);
  h.renderVrrp();
  assert.deepEqual(calls, ['/api/vrrp?limit=300&offset=300&open=1']);
  const html = h.query('#tab-vrrp').innerHTML;
  assert.match(html, /301~301 \/ 301/);
  assert.match(html, /전체 912/);
  assert.match(html, /data-page="0"/);
  assert.doesNotMatch(html, /data-page="600"/);
});

test('failed background task removal stays visible with automatic checking off', () => {
  const h = harness();
  h.S.st.config.schedule = {enabled:false, background:false};
  h.S.st.background = {ok:false, message:'Removal failed'};
  h.renderBar();
  assert.match(h.query('#runtimeText').textContent, /Removal failed/);
  assert.match(h.query('#bgNote').innerHTML, /Removal failed/);
});

test('offline and stale data disable writes to devices', async () => {
  const h = harness();
  h.S.latestId = 2;
  h.S.run = {id:2};
  assert.equal(h.canClearAdmin(2), true);
  await h.refreshState();
  assert.equal(h.canClearAdmin(2), false);
  assert.equal(h.query('#runBtn').disabled, true);
  h.S.failCount = 0;
  h.S.runError = 'missing run';
  assert.equal(h.canClearAdmin(2), false);
});

test('threshold fields enforce limits for counters and percentages', () => {
  const h = harness();
  for (const key of ['cpu_warn','cpu_crit','mem_warn','mem_crit','client_ratio_pct']) {
    assert.match(h.numField(key, '', 0), /required min="0" max="100" step="any"/);
  }
  assert.match(h.numField('crc_min','',1), /required min="1"\s+step="1"/);
  assert.match(h.numField('client_min_total','',0), /required min="0"\s+step="1"/);
});

test('a reassigned device ID also replaces its baseline reset button', () => {
  const h = harness();
  const control = {...element(), toggleAttribute(name, active) { this[name] = active; }};
  const baseline = element();
  h.S.st.baseline_times={new:1234};
  const tr = {dataset:{id:'old'},
    querySelector: key => key === '[data-f=enabled]' ? control : baseline};
  h.applyDeviceIdentity(tr, {id:'new', enabled:true});
  assert.equal(control['data-device-enabled'], true);
  assert.equal(control.checked, true);
  assert.equal(tr.dataset.id, 'new');
  assert.match(baseline.innerHTML, /data-reset="new"/);
  h.applyDeviceIdentity(tr, null);
  assert.equal(control['data-device-enabled'], false);
  assert.equal(tr.dataset.id, '');
  assert.doesNotMatch(baseline.innerHTML, /data-reset/);
});

test('failed VRRP badge request retries the pending first page, not the old all page', async () => {
  const calls = [];
  const h = harness(path => {
    calls.push(path);
    if (calls.length === 2) throw new Error('temporary failure');
    return {items:[{device_id:'a', device_name:'BB', detected:1, source:'check',
      acked: calls.length === 1 ? 2 : null}], unacked:1, total:301,
      revisions:{devices:{a:"1:4:0"}, all:"1:4:0"}};
  });
  assert.equal(await h.loadVrrp('all', 300), true);
  assert.equal(await h.loadVrrp('open', 0), false);
  h.renderVrrp();
  assert.doesNotMatch(h.query('#tab-vrrp').innerHTML, /data-ack=/);
  assert.equal(await h.loadVrrp(), true);
  h.renderVrrp();
  assert.deepEqual(calls, ['/api/vrrp?limit=300&offset=300',
    '/api/vrrp?limit=300&offset=0&open=1','/api/vrrp?limit=300&offset=0&open=1']);
  assert.equal(h.S.vrrpFilter, 'open');
  assert.equal(h.S.vrrpOffset, 0);
  assert.match(h.query('#tab-vrrp').innerHTML, /data-ack="a"/);
});

test('registered task distinguishes session-only, unreadable and saved accounts', async () => {
  let info = {shared_storage:'saved', account_states:{a:'exception_session', b:'common'}};
  const h = harness(async () => info);
  Object.assign(h.S.st, {windows:true,background:{ok:true,registered:true}});
  h.S.st.engine.next_run=12345;
  await h.refreshAccountReview(true);
  assert.match(h.query('#schedText').textContent,/창 종료 후 계정 사용 불가 1대/);
  h.S.st.config.devices[0].enabled=false;
  h.S.st.credentials.shared={username:"changed",remembered:true};
  info.shared_storage='unknown';
  await h.refreshAccountReview(true);
  assert.match(h.query('#sharedStorageBadge').textContent,/changed.*저장 상태 확인 필요/);
  assert.doesNotMatch(h.query('#sharedStorageBadge').textContent,/PC에 저장/);
  assert.match(h.query('#schedText').textContent,/계정 저장 상태 확인 필요 1대/);
  info.shared_storage='saved';
  await h.refreshAccountReview(true);
  assert.match(h.query('#sharedStorageBadge').textContent,/changed.*PC에 저장/);
  assert.match(h.query('#schedText').textContent,/창 닫아도 점검/);
  info={account_states:{b:'needs_account'},unverified_exceptions:['b'],shared_storage:'saved'};
  await h.refreshAccountReview(true);
  assert.match(h.query('#schedText').textContent,/계정 저장 상태 확인 필요 1대/);
  h.S.st.config.schedule.background=false;
  h.renderBar();
  assert.doesNotMatch(h.query('#schedText').textContent,/창 닫아도|계정 저장 상태/);
});

test('only the latest all-unknown run guides the current schedule and never changes it', () => {
  const calls = [];
  const h = harness(path => calls.push(path));
  const hint = h.query('#firstCheckHint');
  h.S.latestId = 2;
  h.S.run = {id:2, started:1200, summary:{counts:{unknown:2}, total_devices:2}};
  for (const [enabled, background, label] of [
    [true, {}, /다음 점검 전에 계정과 연결 상태/],
    [false, {}, /자동 점검을 켜기 전에/],
    [true, {paused_by_other_installation:true,ok:false}, /다른 설치 폴더/],
    [true, {ownership_unknown:true}, /기존 예약 확인 필요/],
    [true, {ok:false,message:'예약 등록 실패'}, /예약 등록 실패/]
  ]) {
    h.S.st.config.schedule.enabled = enabled;
    h.S.st.background = background;
    const before = JSON.stringify(h.S.st.config.schedule);
    h.renderBar();
    assert.equal(hint.hidden, false);
    assert.match(hint.textContent, label);
    assert.equal(JSON.stringify(h.S.st.config.schedule), before);
  }
  h.S.st.background = {};
  h.S.latestId = 3;
  h.renderBar();
  assert.equal(hint.hidden, true);
  h.S.viewing = 2;
  h.renderBar();
  assert.equal(hint.hidden, true);
  assert.deepEqual(calls, []);
});

test('empty automatic roster waits even if an old next_run is still present', () => {
  const h = harness();
  h.S.st.engine.next_run = 12345;
  h.S.st.config.devices.forEach(d => d.enabled = false);
  h.renderBar();
  assert.equal(h.query('#schedText').textContent, '자동 점검 대기 · 포함 장비 0대');
  assert.equal(h.query('#runBtn').disabled, true);
  h.S.st.config.devices[0].enabled = true;
  h.renderBar();
  assert.match(h.query('#schedText').textContent, /다음 자동 점검/);
});

test('an active schedule in another installation does not promise a local automatic check', () => {
  const h = harness();
  h.S.st.engine.next_run = 12345;
  h.S.st.background = {ok:false, registered:false, paused_by_other_installation:true,
    message:'기존 폴더에서 예약을 확인하세요.'};
  h.renderBar();
  assert.match(h.query('#schedText').textContent, /일시 정지/);
  assert.match(h.query('#runtimeText').textContent,/기존 폴더/);
  assert.equal(h.query('#runBtn').disabled,false);
  h.S.st.background = {ok:false, ownership_unknown:true};
  h.renderBar();
  assert.match(h.query('#schedText').textContent,/예약 확인/);
});
