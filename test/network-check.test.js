'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { inspect, probeHttps, nativeReport } = require('../scripts/network-check');
const result = (stdout = '', status = 0) => ({ stdout, status });
const routeTable = (family, active = '', persistent = '', localized = false) => `IPv${family} ${localized ? 'ルート テーブル' : 'Route Table'}\n===========\n${localized ? 'アクティブ ルート' : 'Active Routes'}:\n${active}\n===========\n${localized ? '固定ルート' : 'Persistent Routes'}:\n${persistent}\n`;

test('Windowsのactive interface・gateway・DNSだけを返す', () => {
  const value = inspect('win32', cmd => result(cmd === 'route.exe' ? routeTable(4, '  0.0.0.0  0.0.0.0  192.0.2.1  192.0.2.2  10') : '{"interfaces_up":1,"ip_address_present":true,"gateway_configured":true,"dns_configured":false}'));
  assert.equal(value.interfaces_up, 1);
  assert.equal(value.default_route_present, true);
  assert.equal(value.dns_configured, false);
});

test('HTTPS診断は証明書検証を維持してDNS失敗とTLS失敗を分ける', () => {
  const commands = [];
  let count = 0;
  const value = probeHttps((cmd, args) => {
    commands.push(args);
    return result('', ++count === 1 ? 6 : 60);
  });
  assert.equal(value.named.state, 'dns_failed');
  assert.equal(value.fixed_ip.state, 'tls_certificate_failed');
  assert.ok(commands.every(args => args[0] === '-q' && !args.includes('-k') && args.includes('--max-time') && args.includes('--output')));
});


test('Windowsのgateway設定と未知の経路表を経路ありと混同しない', () => {
  const value = inspect('win32', cmd => result(cmd === 'route.exe' ? 'unexpected output' : '{"gateway_configured":true,"dns_configured":true}'));
  assert.equal(value.gateway_configured, true);
  assert.equal(value.default_route_present, null);
});

test('WindowsのIPv6 VPN既定経路もgateway設定なしで検出する', () => {
  const value = inspect('win32', (cmd, args) => result(cmd === 'route.exe' && args.includes('-6') ? routeTable(6, '  12  25  ::/0  On-link') : '{}'));
  assert.equal(value.default_route_present, true);
});


test('WindowsのNIC取得失敗も全項目をnullとして残す', () => {
  const value = inspect('win32', () => result('', null));
  for (const key of ['gateway_configured', 'interfaces_up', 'ip_address_present', 'default_route_present', 'dns_configured']) assert.equal(value[key], null);
});

test('Windowsの固定ルートだけでは現在の既定経路ありと判定しない', () => {
  const value = inspect('win32', (cmd, args) => result(cmd === 'route.exe' && args.includes('-4') ? '固定ルート:\n  0.0.0.0  0.0.0.0  192.0.2.1  10\n' : '{}'));
  assert.equal(value.default_route_present, null);
});

test('WindowsのIPv6固定ルートを言語によらず現在の経路と混同しない', () => {
  for (const localized of [false, true]) {
    const value = inspect('win32', (cmd, args) => result(cmd === 'route.exe' && args.includes('-6') ? routeTable(6, '  1  331  ::1/128  On-link', '  12  25  ::/0  On-link', localized) : '{}'));
    assert.equal(value.default_route_present, null);
    const active = inspect('win32', (cmd, args) => result(cmd === 'route.exe' && args.includes('-6') ? routeTable(6, '  12  25  ::/0  On-link', '', localized) : '{}'));
    assert.equal(active.default_route_present, true);
  }
});

test('区切りのないWindows経路出力は未観測', () => {
  const windows = inspect('win32', cmd => result(cmd === 'route.exe' ? ' 12 25 ::/0 On-link' : '{}'));
  assert.equal(windows.default_route_present, null);
});

test('Mac compatibility CLI requests exactly one native observation and keeps only its historical fields', () => {
  for (const active of [false, true]) {
    const calls = [];
    const run = (helper, args) => {
      assert.match(helper, /tune-agent$/);
      calls.push(args);
      return result(JSON.stringify({schema:'katala_network_check.v1',platform:'darwin',active_probes:active,
        default_route_present:true,interface_up:false,ip_address_present:'private',https:{named:{state:'reachable',http_status:403,extra:'private'},fixed_ip:{state:'tls_failed'}}}));
    };
    const report = nativeReport('darwin', active, run);
    assert.deepEqual(calls, [active ? ['network-probe','--probe'] : ['network-probe']]);
    assert.equal(report.default_route_present,true);
    assert.equal(report.ip_address_present,null);
    if (active) assert.deepEqual(report.https,{named:{state:'reachable',http_status:403},fixed_ip:{state:'tls_failed'}});
    else assert.equal(report.active_probes,false);
    assert.doesNotMatch(JSON.stringify(report),/private/);
  }
});

test('Mac compatibility CLI reports an older helper without probing', () => {
  const calls = [];
  const report = nativeReport('darwin', true, (_,args) => { calls.push(args); return result('',2); });
  assert.deepEqual(calls,[['network-probe','--probe']]);
  assert.equal(report.error,'native_helper_update_required');
  assert.equal(report.default_route_present,null);
});

test('Windows standalone CLI keeps the historical shape while using the native observations', () => {
  const result = nativeReport('win32', false, (helper, args) => {
    assert.match(helper, /tune-agent\.exe$/);
    assert.deepEqual(args, ['network-probe']);
    return { status: 0, stdout: JSON.stringify({schema:'katala_network_check.v1',platform:'win32',active_probes:false,interfaces_up:2,gateway_configured:true,dns_configured:false,default_route_present:false,ip_address_present:true,private:'private'}) };
  });
  assert.deepEqual(result,{platform:'win32',interfaces_up:2,default_route_present:null,ip_address_present:true,dns_configured:false,gateway_configured:true,active_probes:false});
});
