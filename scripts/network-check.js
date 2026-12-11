#!/usr/bin/env node
'use strict';
// 手動実行だけ。設定・サービスを変えず、IP・SSID・DNS名・通信本文を出力しない。
const { spawnSync } = require('node:child_process');
const { homedir } = require('node:os');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
function execute(command, args, timeout = 5000) {
  return spawnSync(command, args, { encoding: 'utf8', timeout, maxBuffer: 128 * 1024, windowsHide: true });
}
function inspect(platform = process.platform, run = execute) {
  const value = { platform, default_route_present: null, ip_address_present: null, dns_configured: null };
  if (platform === 'win32') {
    value.gateway_configured = null;
    value.interfaces_up = null;
    // .NETのNIC状態を読む。CIM棚卸しを避け、仮想NICを含む接続中インターフェースだけを数える。
    const probe=readFileSync(join(__dirname,'../probes/win_network.ps1'),'utf8');
    const usable=probe.slice(probe.indexOf('function Test-UsableAddress'),probe.indexOf('function Inspect-Network'));
    const source = '[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false);$ErrorActionPreference="Stop";'+usable+';$a=@([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()|Where-Object {$_.OperationalStatus -eq "Up" -and $_.NetworkInterfaceType -ne "Loopback"});$p=@($a|ForEach-Object {$_.GetIPProperties()});$ip=@($p|ForEach-Object {$_.UnicastAddresses}|Where-Object {Test-UsableAddress $_.Address});$g=@($p|ForEach-Object {$_.GatewayAddresses}|Where-Object {$_.Address.ToString() -notin @("0.0.0.0","::")});$d=@($p|ForEach-Object {$_.DnsAddresses});@{interfaces_up=$a.Count;ip_address_present=($ip.Count -gt 0);gateway_configured=($g.Count -gt 0);dns_configured=($d.Count -gt 0)}|ConvertTo-Json -Compress';
    const res = run('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(source, 'utf16le').toString('base64')]);
    if (res.status === 0) {
      try {
        const data = JSON.parse((res.stdout || '').trim().replace(/^\uFEFF/, ''));
        for (const key of ['ip_address_present', 'gateway_configured', 'dns_configured']) {
          if (typeof data[key] === 'boolean') value[key] = data[key];
        }
        if (Number.isSafeInteger(data.interfaces_up) && data.interfaces_up >= 0) value.interfaces_up = data.interfaces_up;
      } catch { /* 未観測として null を保つ */ }
    }
    // Gateway設定は経路の存在と異なる。VPN等の既定経路も実際の経路表で確認する。
    const v4 = run('route.exe', ['print', '-4']);
    const v6 = run('route.exe', ['print', '-6']);
    // IPv4/IPv6見出し後の最初の区切り内だけが現在の表。固定ルートは次の区切り以降。
    // 日本語等のActive/Persistent見出し文言には依存せず、未知の形式は採用しない。
    const activeTable = (res, family) => {
      if (res.status !== 0) return '';
      const sections = (res.stdout || '').split(/^={3,}[ \t]*\r?$/m);
      const header = sections.findIndex(section => new RegExp(`^\\s*IPv${family}\\b`, 'm').test(section));
      return header >= 0 && header + 2 < sections.length ? sections[header + 1] : '';
    };
    if (/^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+\S+\s+\d+\.\d+\.\d+\.\d+\s+\d+\s*$/m.test(activeTable(v4, 4))
      || /^\s*\d+\s+\d+\s+::\/0\s+\S+[ \t]*\r?$/m.test(activeTable(v6, 6))) value.default_route_present = true;
    // 形式・言語・取得範囲の違いを経路なしと断定しない。見つからない時は null。
  } else value.unsupported_platform = true;
  return value;
}
function probeHttps(run = execute) {
  const errors = { 6: 'dns_failed', 7: 'connect_failed', 28: 'timed_out', 35: 'tls_failed', 60: 'tls_certificate_failed' };
  const one = (url) => {
    const res = run(process.platform === 'win32' ? 'curl.exe' : 'curl', ['-q', '--proto', '=https', '--tlsv1.2', '--connect-timeout', '2', '--max-time', '4', '--silent', '--output', process.platform === 'win32' ? 'NUL' : '/dev/null', '--write-out', '%{http_code}', url]);
    const http = Number((res.stdout || '').trim());
    return res.status === 0 && Number.isInteger(http) && http >= 100 && http <= 599
      ? { state: 'reachable', http_status: http }
      : { state: errors[res.status] || (res.error?.code === 'ETIMEDOUT' ? 'timed_out' : res.error?.code === 'ENOENT' ? 'tool_missing' : 'unavailable') };
  };
  return { named: one('https://www.apple.com/'), fixed_ip: one('https://1.1.1.1/cdn-cgi/trace') };
}
// Preserve the compatibility CLI summary while the native agent owns OS observations.
function nativeReport(platform, active, run = execute) {
  const report = { platform };
  const flags = ['default_route_present', 'ip_address_present', 'dns_configured', ...(platform === 'darwin' ? ['interface_up', 'link_active'] : ['gateway_configured'])];
  if (platform === 'win32') report.interfaces_up = null;
  for (const key of flags) report[key] = null;
  if (!active) report.active_probes = false;
  const helper = join(homedir(), '.katala-tune', 'bin', platform === 'win32' ? 'tune-agent.exe' : 'tune-agent');
  const result = run(helper, active ? ['network-probe', '--probe'] : ['network-probe'], 35000);
  if ([2, 126, 127].includes(result.status) || ['ENOENT', 'EACCES'].includes(result.error?.code)) return { ...report, error: 'native_helper_update_required' };
  if (result.status !== 0) return { ...report, error: 'unavailable' };
  let data;
  try { data = JSON.parse(result.stdout); } catch { return { ...report, error: 'invalid_report' }; }
  if (data?.schema !== 'katala_network_check.v1' || data.platform !== platform || data.active_probes !== active) return { ...report, error: 'invalid_report' };
  for (const key of flags) if (typeof data[key] === 'boolean') report[key] = data[key];
  if (platform === 'win32') {
    if (Number.isSafeInteger(data.interfaces_up) && data.interfaces_up >= 0 && data.interfaces_up <= 10000) report.interfaces_up = data.interfaces_up;
    // The legacy standalone CLI only reported a positively identified default route.
    if (!report.default_route_present) report.default_route_present = null;
  }
  if (active) {
    report.https = {};
    for (const key of ['named', 'fixed_ip']) {
      const row = data.https?.[key];
      if (row?.state === 'reachable' && Number.isInteger(row.http_status) && row.http_status >= 100 && row.http_status <= 599) {
        report.https[key] = { state: 'reachable', http_status: row.http_status };
      } else {
        const known = ['dns_failed', 'connect_failed', 'timed_out', 'tls_failed', 'tls_certificate_failed', 'tool_missing'];
        report.https[key] = { state: known.includes(row?.state) ? row.state : 'unavailable' };
      }
    }
  }
  return report;
}
if (require.main === module) {
  const args = process.argv.slice(2);
  if (args.some(arg => arg !== '--probe')) {
    console.error('使い方: npm run network -- [--probe]');
    process.exitCode = 2;
  } else {
    const active = args.includes('--probe');
    let fields;
    if (['darwin', 'win32'].includes(process.platform)) fields = nativeReport(process.platform, active);
    if (!fields || (process.platform === 'win32' && fields.error === 'native_helper_update_required')) {
      fields = inspect();
      if (active) fields.https = probeHttps();
      else fields.active_probes = false;
    }
    const value = { schema: 'katala_network_check.v1', observed_at: new Date().toISOString(), ...fields };
    console.log(JSON.stringify(value));
  }
}
module.exports = { inspect, probeHttps, nativeReport };
