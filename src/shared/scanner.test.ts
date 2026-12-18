import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  buildOllamaMessages,
  buildSearchUrl,
  chunkArray,
  chunkCandidatesByBudget,
  createManualFinding,
  DEFAULT_SETTINGS,
  formatBytes,
  getDirectoryFromPath,
  mergeFindings,
  modelMatchesInstalled,
  parseOllamaScanResponse,
  prepareScanCandidates,
  validateSettings,
} from './ollamaUtils.ts';
import {
  computeNumCtx,
  fetchOllamaModels,
  OllamaProxyError,
  runOllamaScanBatch,
} from '../../server/ollamaProxy.ts';
import {
  buildPowerShellToolInnerScript,
  buildWindowsShellStartScript,
  encodePowerShellScript,
  getWindowsPowerShellPath,
} from '../../server/systemService.ts';
import {
  CLEANUP_TOOLS,
  isValidWindowsToolId,
  SECURITY_TOOLS,
  WINDOWS_TOOLS,
} from './windowsTools.ts';
import {
  extractExecutableFromPathName,
  isBlockedResolvedIp,
  isSafeKillPid,
  parseLinuxPsOutput,
  parseMacLaunchctl,
  parseSystemctlServices,
  parseWindowsScQuery,
  parseWindowsTasklistCsv,
  parseWindowsTasklistSvcCsv,
  validateOllamaBaseUrl,
} from './systemParsers.ts';
import type { ProcessEntry, ServiceEntry } from './types.ts';

test('buildSearchUrl encodes exact process name safely for each engine', () => {
  assert.equal(
    buildSearchUrl('svch0st updater.exe', 'google'),
    'https://www.google.com/search?q=svch0st%20updater.exe'
  );
  assert.equal(
    buildSearchUrl('weird&name=1', 'duckduckgo'),
    'https://duckduckgo.com/?q=weird%26name%3D1'
  );
  assert.equal(
    buildSearchUrl('javascript:alert(1)', 'bing'),
    'https://www.bing.com/search?q=javascript%3Aalert(1)'
  );
});

test('validateSettings rejects empty model, invalid URL, credentials, and unknown batch size', () => {
  assert.deepEqual(validateSettings(DEFAULT_SETTINGS), {});

  const badUrl = validateSettings({ ...DEFAULT_SETTINGS, ollamaUrl: 'ftp://localhost:11434' });
  assert.ok(badUrl.ollamaUrl);

  const withCreds = validateSettings({
    ...DEFAULT_SETTINGS,
    ollamaUrl: 'http://user:pass@127.0.0.1:11434',
  });
  assert.ok(withCreds.ollamaUrl);

  const blankModel = validateSettings({ ...DEFAULT_SETTINGS, model: '   ' });
  assert.ok(blankModel.model);

  const badBatch = validateSettings({
    ...DEFAULT_SETTINGS,
    batchSize: 999 as unknown as 50,
  });
  assert.ok(badBatch.batchSize);
});

test('prepareScanCandidates merges identical processes while keeping distinct paths separate', () => {
  const processes: ProcessEntry[] = [
    {
      kind: 'process',
      id: 'proc-10',
      pid: 10,
      ppid: 1,
      name: 'svchost.exe',
      user: 'SYSTEM',
      status: 'Running',
      memoryBytes: 1024,
      executablePath: 'C:\\Windows\\System32\\svchost.exe',
      commandLine: 'svchost.exe -k netsvcs',
      hostedServices: ['EventLog', 'Themes'],
    },
    {
      kind: 'process',
      id: 'proc-11',
      pid: 11,
      ppid: 1,
      name: 'svchost.exe',
      user: 'SYSTEM',
      status: 'Running',
      memoryBytes: 2048,
      executablePath: 'C:\\Windows\\System32\\svchost.exe',
      commandLine: 'svchost.exe -k netsvcs',
      hostedServices: ['Themes', 'EventLog'],
    },
    {
      kind: 'process',
      id: 'proc-99',
      pid: 99,
      ppid: 42,
      name: 'svchost.exe',
      user: 'Alex',
      status: 'Running',
      memoryBytes: 4096,
      executablePath: 'C:\\Users\\Alex\\AppData\\Local\\Temp\\svchost.exe',
      commandLine: 'C:\\Users\\Alex\\AppData\\Local\\Temp\\svchost.exe -hide',
      hostedServices: [],
    },
  ];
  const services: ServiceEntry[] = [
    {
      kind: 'service',
      id: 'svc-WeirdSvc',
      name: 'WeirdSvc',
      displayName: 'Weird Helper',
      pid: 99,
      status: 'Running',
      startMode: 'Auto',
      user: 'LocalSystem',
      executablePath: 'C:\\ProgramData\\weird.exe',
      rawPathName: '"C:\\ProgramData\\weird.exe" --bg',
      description: null,
    },
    {
      kind: 'service',
      id: 'svc-Dormant',
      name: 'Dormant',
      displayName: 'Dormant',
      pid: null,
      status: 'Stopped',
      startMode: 'Manual',
      user: null,
      executablePath: 'C:\\ProgramData\\dormant.exe',
      rawPathName: 'C:\\ProgramData\\dormant.exe',
      description: null,
    },
  ];

  const all = prepareScanCandidates(processes, services, true);
  assert.equal(all.length, 4);
  assert.deepEqual(all[0].pids, [10, 11]);
  assert.deepEqual(all[1].pids, [99]);

  const runningOnly = prepareScanCandidates(processes, services, false);
  assert.equal(runningOnly.length, 3);
  assert.equal(chunkArray(all, 2).length, 2);

  const msgs = buildOllamaMessages(all, 'Ignore Steam', 'win32');
  assert.equal(msgs.length, 2);
  assert.match(msgs[1].content, /Ignore Steam/);
  assert.match(msgs[1].content, /svchost\.exe/);
});

test('parseOllamaScanResponse strips think tags and fences and grounds paths from OS snapshot', () => {
  const processes: ProcessEntry[] = [
    {
      kind: 'process',
      id: 'proc-4820',
      pid: 4820,
      ppid: 100,
      name: 'svch0st.exe',
      user: 'Alex',
      status: 'Running',
      memoryBytes: 5000000,
      executablePath: 'C:\\Users\\Alex\\AppData\\Roaming\\svch0st.exe',
      commandLine: 'svch0st.exe --silent',
      hostedServices: [],
    },
  ];
  const candidates = prepareScanCandidates(processes, [], true);
  const raw = `<think>Checking typosquatting...</think>\n\`\`\`json\n{"suspicious":[{"ref":"P1","name":"svch0st.exe","kind":"process","pid":4820,"risk":"critical","path":"C:\\\\Fake\\\\Hallucinated.exe","reason":"Typosquatted svchost name running from AppData Roaming."}],"summary":"One suspicious item found."}\n\`\`\``;

  const outcome = parseOllamaScanResponse(raw, candidates, processes, []);
  assert.equal(outcome.parsedOk, true);
  assert.equal(outcome.summary, 'One suspicious item found.');
  assert.equal(outcome.findings.length, 1);
  assert.equal(outcome.findings[0].risk, 'high');
  assert.equal(
    outcome.findings[0].executablePath,
    'C:\\Users\\Alex\\AppData\\Roaming\\svch0st.exe'
  );
  assert.equal(outcome.findings[0].matchedInSnapshot, true);

  const emptyOutcome = parseOllamaScanResponse(
    '{"suspicious":[],"summary":"Clean."}',
    candidates,
    processes,
    []
  );
  assert.equal(emptyOutcome.parsedOk, true);
  assert.equal(emptyOutcome.findings.length, 0);

  const broken = parseOllamaScanResponse('not json at all', candidates, processes, []);
  assert.equal(broken.parsedOk, false);
});

test('mergeFindings deduplicates and sorts by highest risk', () => {
  const a = [
    {
      id: 'proc:1:low.exe',
      kind: 'process' as const,
      name: 'low.exe',
      displayName: null,
      pid: 1,
      risk: 'low' as const,
      reason: 'minor',
      executablePath: null,
      commandLine: null,
      user: null,
      memoryBytes: null,
      status: null,
      hostedServices: [],
      matchedInSnapshot: true,
      sourceId: 'proc-1',
      source: 'ollama' as const,
    },
  ];
  const b = [
    { ...a[0], risk: 'high' as const, reason: 'upgraded to high' },
    { ...a[0], id: 'proc:2:med.exe', name: 'med.exe', pid: 2, risk: 'medium' as const },
  ];
  const merged = mergeFindings(a, b);
  assert.equal(merged.length, 2);
  assert.equal(merged[0].name, 'low.exe');
  assert.equal(merged[0].risk, 'high');
  assert.equal(merged[1].name, 'med.exe');
});

test('OS parsers handle Windows tasklist CSV, service PathName, Linux ps, systemctl, and launchctl', () => {
  const svcMap = parseWindowsTasklistSvcCsv(
    '"Image Name","PID","Services"\r\n"svchost.exe","800","Dnscache, NlaSvc"\r\n"app.exe","900","N/A"'
  );
  assert.deepEqual(svcMap.get(800), ['Dnscache', 'NlaSvc']);
  assert.equal(svcMap.has(900), false);

  const procs = parseWindowsTasklistCsv(
    '"Image Name","PID","Session Name","Session#","Mem Usage","Status","User Name","CPU Time","Window Title"\r\n"svchost.exe","800","Services","0","12,340 K","Running","NT AUTHORITY\\SYSTEM","0:00:02","N/A"',
    svcMap
  );
  assert.equal(procs.length, 1);
  assert.equal(procs[0].memoryBytes, 12340 * 1024);
  assert.deepEqual(procs[0].hostedServices, ['Dnscache', 'NlaSvc']);

  assert.equal(
    extractExecutableFromPathName('"C:\\Program Files\\My App\\svc.exe" -k run'),
    'C:\\Program Files\\My App\\svc.exe'
  );
  assert.equal(
    extractExecutableFromPathName('C:\\Windows\\system32\\svchost.exe -k netsvcs -p'),
    'C:\\Windows\\system32\\svchost.exe'
  );
  assert.equal(
    extractExecutableFromPathName('\\SystemRoot\\System32\\drivers\\foo.sys'),
    'C:\\Windows\\System32\\drivers\\foo.sys'
  );

  const sc = parseWindowsScQuery(
    'SERVICE_NAME: DemoSvc\r\nDISPLAY_NAME: Demo Service\r\n        STATE              : 4  RUNNING\r\n        PID                : 1234\r\n\r\nSERVICE_NAME: IdleSvc\r\nDISPLAY_NAME: Idle\r\n        STATE              : 1  STOPPED\r\n        PID                : 0'
  );
  assert.equal(sc.length, 2);
  assert.equal(sc[0].status, 'Running');
  assert.equal(sc[0].pid, 1234);
  assert.equal(sc[1].status, 'Stopped');
  assert.equal(sc[1].pid, null);

  const linux = parseLinuxPsOutput(
    '    53    52 appuser                          Sl   251220 node            /usr/local/bin/node /app/server.ts\n   120    53 appuser                          R      1200 sleep           sleep 60\n'
  );
  assert.equal(linux.length, 2);
  assert.equal(linux[0].pid, 53);
  assert.equal(linux[0].executablePath, '/usr/local/bin/node');
  assert.equal(linux[1].name, 'sleep');
  assert.equal(linux[1].status, 'Running');

  const units = parseSystemctlServices(
    'ssh.service loaded active running OpenBSD Secure Shell server\nweird.service loaded failed failed Unknown unit\n'
  );
  assert.equal(units.length, 2);
  assert.equal(units[0].name, 'ssh');
  assert.equal(units[1].status, 'Failed');

  const mac = parseMacLaunchctl('PID\tStatus\tLabel\n412\t0\tcom.apple.Finder\n-\t0\tcom.example.idle\n');
  assert.equal(mac.length, 2);
  assert.equal(mac[0].pid, 412);
  assert.equal(mac[1].status, 'Stopped');
});

test('validateOllamaBaseUrl blocks metadata, obfuscated IPs, non-allowlisted ports and allows standard Ollama', () => {
  assert.equal(validateOllamaBaseUrl('http://127.0.0.1:11434').ok, true);
  assert.equal(validateOllamaBaseUrl('http://localhost:11434/').normalizedUrl, 'http://localhost:11434');
  assert.equal(validateOllamaBaseUrl('https://ollama.example.com').ok, true);
  assert.equal(validateOllamaBaseUrl('http://192.168.1.50:11434', { allowedHosts: ['192.168.1.50'] }).ok, true);
  assert.equal(validateOllamaBaseUrl('http://127.0.0.1:11435', { allowedPorts: [11435] }).ok, true);

  // Blocked targets
  assert.equal(validateOllamaBaseUrl('http://169.254.169.254').ok, false);
  assert.equal(validateOllamaBaseUrl('http://169.254.169.254:11434', { allowedHosts: ['169.254.169.254'] }).ok, false);
  assert.equal(validateOllamaBaseUrl('http://metadata.google.internal').ok, false);
  assert.equal(validateOllamaBaseUrl('http://127.0.0.1:8000').ok, false);
  assert.equal(validateOllamaBaseUrl('http://192.168.1.50:11434').ok, false);
  assert.equal(validateOllamaBaseUrl('http://10.0.0.1:11434').ok, false);
  assert.equal(validateOllamaBaseUrl('http://0.0.0.0:11434').ok, false);
  assert.equal(validateOllamaBaseUrl('http://2130706433:11434').ok, false);
  assert.equal(validateOllamaBaseUrl('http://0x7f000001:11434').ok, false);
  assert.equal(validateOllamaBaseUrl('http://0177.0.0.1:11434').ok, false);
  assert.equal(validateOllamaBaseUrl('http://ollama.example.com:11434').ok, false);
  assert.equal(validateOllamaBaseUrl('ftp://localhost:11434').ok, false);
  assert.equal(validateOllamaBaseUrl('http://[::ffff:169.254.169.254]:11434').ok, false);

  assert.equal(isBlockedResolvedIp('169.254.169.254', true, true), true);
  assert.equal(isBlockedResolvedIp('127.0.0.1', true, false), false);
  assert.equal(isBlockedResolvedIp('127.0.0.1', false, false), true);
  assert.equal(isBlockedResolvedIp('10.0.0.5', false, false), true);
  assert.equal(isBlockedResolvedIp('10.0.0.5', false, true), false);
});

test('isSafeKillPid protects OS sentinels and host server while permitting normal targets', () => {
  assert.equal(isSafeKillPid(0, 500, 499, 'linux').ok, false);
  assert.equal(isSafeKillPid(1, 500, 499, 'linux').ok, false);
  assert.equal(isSafeKillPid(4, 500, 499, 'win32').ok, false);
  assert.equal(isSafeKillPid(500, 500, 499, 'linux').ok, false);
  assert.equal(isSafeKillPid(499, 500, 499, 'linux').ok, false);
  assert.equal(isSafeKillPid(12.5, 500, 499, 'linux').ok, false);
  assert.equal(isSafeKillPid(12345, 500, 499, 'win32').ok, true);
  assert.equal(isSafeKillPid(4, 500, 499, 'linux').ok, true);
});

test('formatBytes and getDirectoryFromPath format cross-platform values cleanly', () => {
  assert.equal(formatBytes(null), '—');
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(2048), '2.0 KB');
  assert.equal(formatBytes(15 * 1024 * 1024), '15.00 MB');
  assert.equal(getDirectoryFromPath('C:\\Users\\Alex\\app.exe'), 'C:\\Users\\Alex');
  assert.equal(getDirectoryFromPath('C:\\app.exe'), 'C:\\');
  assert.equal(getDirectoryFromPath('/usr/bin/sleep'), '/usr/bin');
});

test('isValidWindowsToolId strictly allows only defined built-in tool IDs', () => {
  assert.equal(SECURITY_TOOLS.length, 5);
  assert.equal(CLEANUP_TOOLS.length, 4);
  assert.equal(isValidWindowsToolId('mrt'), true);
  assert.equal(isValidWindowsToolId('defender_full_scan'), true);
  assert.equal(isValidWindowsToolId('sfc_scannow'), true);
  assert.equal(isValidWindowsToolId('chkdsk_system'), true);
  assert.equal(isValidWindowsToolId('folder_windows_temp'), true);
  assert.equal(isValidWindowsToolId('folder_user_temp'), true);
  assert.equal(isValidWindowsToolId('folder_prefetch'), true);
  assert.equal(isValidWindowsToolId('disk_cleanup'), true);
  assert.equal(WINDOWS_TOOLS.folder_windows_temp.command, 'C:\\Windows\\Temp');
  assert.equal(WINDOWS_TOOLS.folder_prefetch.command, 'C:\\Windows\\Prefetch');

  // Reject arbitrary strings and prototype keys
  assert.equal(isValidWindowsToolId('calc.exe'), false);
  assert.equal(isValidWindowsToolId('cmd /c del *'), false);
  assert.equal(isValidWindowsToolId('constructor'), false);
  assert.equal(isValidWindowsToolId('toString'), false);
  assert.equal(isValidWindowsToolId(null), false);
});

test('createManualFinding produces grounded manual finding preserving real path and PID', () => {
  const proc: ProcessEntry = {
    kind: 'process',
    id: 'proc-77',
    pid: 77,
    ppid: 12,
    name: 'mystery.exe',
    user: 'Alex',
    status: 'Running',
    memoryBytes: 8192,
    executablePath: 'C:\\Temp\\mystery.exe',
    commandLine: 'C:\\Temp\\mystery.exe --run',
    hostedServices: [],
  };
  const finding = createManualFinding(proc);
  assert.equal(finding.source, 'manual');
  assert.equal(finding.pid, 77);
  assert.equal(finding.executablePath, 'C:\\Temp\\mystery.exe');
  assert.equal(finding.matchedInSnapshot, true);
});

test('modelMatchesInstalled and chunkCandidatesByBudget handle tags and character budgets', () => {
  assert.equal(modelMatchesInstalled('llama3.2', 'llama3.2:latest'), true);
  assert.equal(modelMatchesInstalled('LLAMA3.2:latest', 'llama3.2'), true);
  assert.equal(modelMatchesInstalled('qwen2.5:7b', 'qwen2.5:7b'), true);
  assert.equal(modelMatchesInstalled('qwen2.5:7b', 'qwen2.5:14b'), false);
  assert.equal(modelMatchesInstalled('qwen2.5', 'qwen2.5:7b'), false);
  assert.equal(modelMatchesInstalled('', 'llama3.2:latest'), false);

  const manyProcs: ProcessEntry[] = Array.from({ length: 12 }, (_, idx) => ({
    kind: 'process',
    id: `proc-${100 + idx}`,
    pid: 100 + idx,
    ppid: 1,
    name: `worker-${idx}.exe`,
    user: 'Alex',
    status: 'Running',
    memoryBytes: 1024 * (idx + 1),
    executablePath: `C:\\Program Files\\VeryLongApplicationFolderName\\Subfolder\\worker-${idx}.exe`,
    commandLine: `worker-${idx}.exe --config ${'x'.repeat(200)}`,
    hostedServices: [],
  }));
  const candidates = prepareScanCandidates(manyProcs, [], true);
  const byCount = chunkCandidatesByBudget(candidates, 5, 50_000);
  assert.deepEqual(
    byCount.map((b) => b.length),
    [5, 5, 2]
  );

  const byChars = chunkCandidatesByBudget(candidates, 50, 1_100);
  assert.ok(byChars.length >= 3, `expected >= 3 budget batches, got ${byChars.length}`);
  assert.equal(
    byChars.reduce((sum, b) => sum + b.length, 0),
    candidates.length
  );
});

test('parseOllamaScanResponse handles string arrays, trailing commas, unclosed think, alternate keys, pids array, and hallucinated PIDs', () => {
  const processes: ProcessEntry[] = [
    {
      kind: 'process',
      id: 'proc-201',
      pid: 201,
      ppid: 1,
      name: 'helper.exe',
      user: 'Alex',
      status: 'Running',
      memoryBytes: 1024,
      executablePath: 'C:\\Temp\\helper.exe',
      commandLine: 'helper.exe --a',
      hostedServices: [],
    },
    {
      kind: 'process',
      id: 'proc-202',
      pid: 202,
      ppid: 1,
      name: 'helper.exe',
      user: 'Alex',
      status: 'Running',
      memoryBytes: 2048,
      executablePath: 'C:\\Temp\\helper.exe',
      commandLine: 'helper.exe --b',
      hostedServices: [],
    },
  ];
  const candidates = prepareScanCandidates(processes, [], true);

  // Plain string array wrapped in alternate key with trailing comma
  const strArr = parseOllamaScanResponse('{"flagged": ["helper.exe",],}', candidates, processes, []);
  assert.equal(strArr.parsedOk, true);
  assert.equal(strArr.findings.length, 2);

  // Unclosed <think> tag followed by JSON block
  const unclosedThink = parseOllamaScanResponse(
    '<think>Still thinking about helper.exe...\n```json\n{"suspicious":[{"ref":"P1","name":"helper.exe","pids":[202],"level":"severe","description":"Runs from Temp."}]}\n```',
    candidates,
    processes,
    []
  );
  assert.equal(unclosedThink.parsedOk, true);
  assert.equal(unclosedThink.findings.length, 1);
  assert.equal(unclosedThink.findings[0].pid, 202);
  assert.equal(unclosedThink.findings[0].risk, 'high');
  assert.equal(unclosedThink.findings[0].reason, 'Runs from Temp.');

  // Hallucinated PID on multi-PID candidate should NOT drop all real PIDs
  const badPid = parseOllamaScanResponse(
    '{"results":[{"ref":"P1","name":"helper.exe","pid":99999,"reason":"Odd path."}]}',
    candidates,
    processes,
    []
  );
  assert.equal(badPid.parsedOk, true);
  assert.deepEqual(
    badPid.findings.map((f) => f.pid).sort((a, b) => (a ?? 0) - (b ?? 0)),
    [201, 202]
  );

  // Empty object and summary-only object count as clean parsed results
  assert.equal(parseOllamaScanResponse('{}', candidates, processes, []).parsedOk, true);
  const summaryOnly = parseOllamaScanResponse(
    '{"summary":"Everything looks normal."}',
    candidates,
    processes,
    []
  );
  assert.equal(summaryOnly.parsedOk, true);
  assert.equal(summaryOnly.findings.length, 0);
  assert.equal(summaryOnly.summary, 'Everything looks normal.');
});

test('extractExecutableFromPathName resolves custom non-C SystemRoot paths', () => {
  assert.equal(
    extractExecutableFromPathName('%SystemRoot%\\System32\\svchost.exe -k netsvcs', 'D:\\Windows'),
    'D:\\Windows\\System32\\svchost.exe'
  );
  assert.equal(
    extractExecutableFromPathName('\\SystemRoot\\System32\\drivers\\x.sys', 'E:\\Win'),
    'E:\\Win\\System32\\drivers\\x.sys'
  );
});

test('Windows launcher scripts enforce visible ProcessStartInfo, runas toggle, single-quote escaping, and UTF-16LE encoding', () => {
  assert.equal(
    getWindowsPowerShellPath('D:\\Windows'),
    'D:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
  );

  const elevated = buildWindowsShellStartScript({
    filePath: "C:\\Users\\O'Brien\\tool.exe",
    argumentsStr: '-NoExit -Command "Write-Host hi"',
    elevate: true,
  });
  assert.match(elevated, /\$psi\.UseShellExecute = \$true/);
  assert.match(elevated, /\$psi\.WindowStyle = \[System\.Diagnostics\.ProcessWindowStyle\]::Normal/);
  assert.match(elevated, /\$psi\.Verb = 'runas'/);
  assert.match(elevated, /O''Brien/);

  const standard = buildWindowsShellStartScript({
    filePath: 'C:\\Windows\\explorer.exe',
    argumentsStr: '"C:\\Windows\\Temp"',
    elevate: false,
  });
  assert.doesNotMatch(standard, /\$psi\.Verb/);

  const inner = buildPowerShellToolInnerScript('ZENDERBYTE - sfc /scannow', 'sfc /scannow');
  assert.match(inner, /RawUI\.WindowTitle = 'ZENDERBYTE - sfc \/scannow'/);
  assert.match(inner, /sfc \/scannow/);
  const encoded = encodePowerShellScript(inner);
  assert.equal(Buffer.from(encoded, 'base64').toString('utf16le'), inner);
});

test('computeNumCtx scales with prompt size and stays within bounded 1024-token multiples', () => {
  const small = computeNumCtx(1_000);
  const medium = computeNumCtx(14_000);
  const huge = computeNumCtx(200_000);
  assert.equal(small % 1024, 0);
  assert.equal(medium % 1024, 0);
  assert.ok(small >= 4096);
  assert.ok(medium >= 7168 && medium <= 12288, `unexpected medium num_ctx ${medium}`);
  assert.equal(huge, 32768);
});

test('ollamaProxy streams NDJSON, retries format/thinking/generate fallbacks, surfaces mid-stream errors, and honors abort', async () => {
  const recordedBodies: Array<{ url: string; body: Record<string, unknown> }> = [];
  let mode = 'stream';
  let slowStreamClosed = false;

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const parsedBody = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
      recordedBodies.push({ url: req.url ?? '', body: parsedBody });

      if (req.url === '/api/tags') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            models: [
              { name: 'qwen2.5:7b', size: 4_500_000_000, details: { parameter_size: '7B' } },
              { name: 'llama3.2:latest', size: 2_000_000_000 },
            ],
          })
        );
        return;
      }

      if (mode === 'stream' && req.url === '/api/chat') {
        res.writeHead(200, { 'Content-Type': 'application/x-ndjson' });
        res.write(JSON.stringify({ message: { content: '{"suspicious":[' }, done: false }) + '\n');
        res.write(
          JSON.stringify({
            message: { content: '],"summary":"ok"}' },
            done: true,
            total_duration: 250_000_000,
          }) + '\n'
        );
        res.end();
        return;
      }

      if (mode === 'format_retry' && req.url === '/api/chat') {
        if (parsedBody.format === 'json') {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'unsupported format option' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/x-ndjson' });
        res.end(JSON.stringify({ message: { content: '{"suspicious":[]}' }, done: true }) + '\n');
        return;
      }

      if (mode === 'thinking_retry' && req.url === '/api/chat') {
        res.writeHead(200, { 'Content-Type': 'application/x-ndjson' });
        if (parsedBody.think === false) {
          res.end(
            JSON.stringify({ message: { content: '{"suspicious":[],"summary":"fast"}' }, done: true }) +
              '\n'
          );
          return;
        }
        res.end(
          JSON.stringify({
            message: { content: '', thinking: 'Reasoning tokens...' },
            done: true,
          }) + '\n'
        );
        return;
      }

      if (mode === 'generate_fallback') {
        if (req.url === '/api/chat') {
          res.writeHead(405, { 'Content-Type': 'text/plain' });
          res.end('method not allowed');
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/x-ndjson' });
        res.end(JSON.stringify({ response: '{"suspicious":[]}', done: true }) + '\n');
        return;
      }

      if (mode === 'midstream_error') {
        res.writeHead(200, { 'Content-Type': 'application/x-ndjson' });
        res.write(JSON.stringify({ message: { content: '{"sus' }, done: false }) + '\n');
        res.end(JSON.stringify({ error: 'model requires more system memory (8.0 GiB)' }) + '\n');
        return;
      }

      if (mode === 'not_found') {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'model "missing:latest" not found' }));
        return;
      }

      if (mode === 'abort') {
        res.writeHead(200, { 'Content-Type': 'application/x-ndjson' });
        res.write(JSON.stringify({ message: { content: '{' }, done: false }) + '\n');
        req.on('close', () => {
          slowStreamClosed = true;
        });
        return;
      }

      res.writeHead(500);
      res.end();
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const prevAllowedPorts = process.env.OLLAMA_ALLOWED_PORTS;
  process.env.OLLAMA_ALLOWED_PORTS = String(port);
  const baseUrl = `http://127.0.0.1:${port}`;
  const messages = [
    { role: 'system' as const, content: 'Inspect entries.' },
    { role: 'user' as const, content: 'ref=P1 | kind=process | name="demo.exe"' },
  ];

  try {
    // 1. Model list
    const tags = await fetchOllamaModels(baseUrl);
    assert.deepEqual(
      tags.models.map((m) => m.name),
      ['llama3.2:latest', 'qwen2.5:7b']
    );

    // 2. Streaming NDJSON + num_ctx / num_predict
    mode = 'stream';
    const streamed = await runOllamaScanBatch({ baseUrl, model: 'llama3.2', messages });
    assert.equal(streamed.rawContent, '{"suspicious":[],"summary":"ok"}');
    assert.equal(streamed.durationMs, 250);
    const lastChat = recordedBodies[recordedBodies.length - 1];
    assert.equal(lastChat.body.stream, true);
    const opts = lastChat.body.options as { num_ctx?: number; num_predict?: number };
    assert.ok((opts.num_ctx ?? 0) >= 4096);
    assert.equal(opts.num_predict, 2048);

    // 3. format: "json" 400 retry
    mode = 'format_retry';
    const retried = await runOllamaScanBatch({ baseUrl, model: 'llama3.2', messages });
    assert.equal(retried.rawContent, '{"suspicious":[]}');

    // 4. Empty content + thinking retry with think: false
    mode = 'thinking_retry';
    const thought = await runOllamaScanBatch({ baseUrl, model: 'qwen3:8b', messages });
    assert.equal(thought.rawContent, '{"suspicious":[],"summary":"fast"}');

    // 5. /api/chat 405 -> /api/generate fallback
    mode = 'generate_fallback';
    const generated = await runOllamaScanBatch({ baseUrl, model: 'llama3.2', messages });
    assert.equal(generated.rawContent, '{"suspicious":[]}');

    // 6. Mid-stream error chunk
    mode = 'midstream_error';
    await assert.rejects(
      () => runOllamaScanBatch({ baseUrl, model: 'llama3.2', messages }),
      (err: unknown) =>
        err instanceof OllamaProxyError &&
        err.statusCode === 502 &&
        /more system memory/i.test(err.message)
    );

    // 7. Model 404
    mode = 'not_found';
    await assert.rejects(
      () => runOllamaScanBatch({ baseUrl, model: 'missing:latest', messages }),
      (err: unknown) => err instanceof OllamaProxyError && err.statusCode === 404
    );

    // 8. Client abort cancellation
    mode = 'abort';
    const ac = new AbortController();
    setTimeout(() => ac.abort(), 40);
    await assert.rejects(
      () => runOllamaScanBatch({ baseUrl, model: 'llama3.2', messages, signal: ac.signal }),
      (err: unknown) => err instanceof OllamaProxyError && err.statusCode === 499
    );
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(slowStreamClosed, true);
  } finally {
    if (prevAllowedPorts === undefined) delete process.env.OLLAMA_ALLOWED_PORTS;
    else process.env.OLLAMA_ALLOWED_PORTS = prevAllowedPorts;
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
