import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { lstatSync, mkdirSync } from "node:fs";
import { chmod, link, lstat, mkdir, mkdtemp, readFile, readdir, realpath, rename, rm, stat, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

export const DEFAULT_WINDOWS_TIMEOUT_SECONDS = 30;
export const DEFAULT_WINDOWS_IDLE_TIMEOUT_SECONDS = 30;
export const MAX_AUTO_IDLE_TIMEOUT_SECONDS = 90;
export const DEFAULT_WINDOWS_COPY_TIMEOUT_SECONDS = 60;
export const MAX_WINDOWS_TIMEOUT_SECONDS = 600;
export const DEFAULT_WINDOWS_STAGE_DIR = "C:\\Temp\\pi";

// Leave room for OpenSSH's outer cmd.exe invocation within its 8191-character limit.
const INLINE_COMMAND_CHAR_LIMIT = 8000;
const CLEANUP_TIMEOUT_SECONDS = 10;
const TERM_GRACE_MS = 1000;
const EXIT_PIPE_IDLE_MS = 100;
const FORCE_SETTLE_GRACE_MS = 500;
const CLEANUP_MARKER_START = "__PI_WIN_CLEANUP_JSON_START__";
const CLEANUP_MARKER_END = "__PI_WIN_CLEANUP_JSON_END__";
const SSH_CONNECT_TIMEOUT_SECONDS = 10;
const SSH_CONTROL_PERSIST_SECONDS = 120;
// A live multiplexed connection can retain handles to finished Windows shells.
const SSH_DIRECT_CONNECTION_OPTIONS = ["-o", "ControlMaster=no", "-o", "ControlPath=none"];
const SSH_AUTH_DENIED = /^[^\r\n]+@[^\r\n]+: Permission denied \([a-z,-]+\)\.?$/im;
const STREAM_TAIL_BYTES = 50 * 1024;
const SESSION_IDLE_MS = 120000;
const WINDOWS_PRIVATE_DIR = "(Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'PiWindowsTools')";
const windowsSessions = new Map();
const discoveredShells = new WeakMap();
const SHELL_CACHE_MS = 60_000;
const WINDOWS_POWERSHELL_BOOTSTRAP = "%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";

const CONTROL_CHAR = /[\x00-\x1f\x7f]/;

export const WINDOWS_LONG_SLEEP_ERROR =
  "Refusing blind foreground sleep >= 30s in run_remote_windows_command. " +
  "Use a short polling loop instead (e.g., check status every 2-3s up to ~20s and break as soon as ready) so the tool returns immediately when work completes.";

export const WINDOWS_BULK_KILL_SHELL_ERROR =
  "Refusing bulk kill of cmd.exe/sshd in run_remote_windows_command — your Windows OpenSSH session runs under sshd -> cmd.exe -> powershell.exe, " +
  "so bulk-killing cmd drops SSH (exit 255). Target specific child PIDs instead.";

export const WINDOWS_CMD_SUBSHELL_ERROR =
  "Avoid 'cmd /c' inside run_remote_windows_command. Invoke executables and .cmd/.bat scripts with PowerShell's call operator, " +
  "for example & 'C:\\path\\tool.exe' arg1 arg2. Use 'first; second' for cmd's '&', or 'first; if ($?) { second }' for '&&'.";

const PS_SLEEP_SECONDS = /\b(?:Start-Sleep|sleep)\s+(?:-(?:Seconds|s)\s+)?(\d+(?:\.\d+)?)\b/gi;
const PS_SLEEP_MS = /\b(?:Start-Sleep|sleep)\s+-(?:Milliseconds|m)\s+(\d+(?:\.\d+)?)\b/gi;
const THREAD_SLEEP_MS = /\bThread\]::Sleep\(\s*(\d+)\s*\)/gi;
const CMD_TIMEOUT_SECONDS = /\btimeout(?:\.exe)?\s+\/t\s+(\d+)\b/gi;
const BULK_KILL_STOP_PROCESS = /\bStop-Process\b[^\n;]*-(?:Name|ProcessName)\s+["']?(?:cmd(?:\.exe)?|sshd(?:\.exe)?)\b/i;
const BULK_KILL_GET_PROCESS_PIPE = /\b(?:Get-Process|gps)\s+(?:-(?:Name)\s+)?["']?(?:cmd(?:\.exe)?|sshd(?:\.exe)?)\b[^\n;]*\|\s*(?:[^\n;]*\|\s*)?Stop-Process\b/i;
const BULK_KILL_TASKKILL = /\btaskkill(?:\.exe)?\b[^\n;]*\/im\s+["']?(?:cmd\.exe|sshd\.exe)\b/i;
const CMD_SUBSHELL_LINE = /(?:^|[;&|(])\s*(?:&\s*)?["']?(?:(?:[A-Za-z]:\\[^\s"']*\\)?cmd(?:\.exe)?)["']?\s+\/[ck]\b/i;
const WINDOWS_LOCAL_PATH = /^(?:[A-Za-z]:[\\/]|\\\\)/;

const POWERSHELL_LITERAL = /@'[^\S\r\n]*\r?\n[\s\S]*?^'@|@"[^\S\r\n]*\r?\n[\s\S]*?^"@|<#[\s\S]*?(?:#>|(?![\s\S]))|'(?:''|[^'])*(?:'|$)|"(?:`[\s\S]|""|[^"`])*(?:"|$)|`[\s\S]|#[^\r\n]*/gm;

export function hasLongWindowsSleep(script) {
  if (typeof script !== "string") return false;
  // Ignore quoted examples, here-strings and comments. Preserve newlines so
  // code on the next line is still inspected.
  const code = script.replace(POWERSHELL_LITERAL, (value) => value.replace(/[^\r\n]/g, " "));
  for (const [, value] of code.matchAll(PS_SLEEP_SECONDS)) {
    if (Number(value) >= 30) return true;
  }
  for (const [, value] of code.matchAll(PS_SLEEP_MS)) {
    if (Number(value) >= 30_000) return true;
  }
  for (const [, value] of code.matchAll(THREAD_SLEEP_MS)) {
    if (Number(value) >= 30_000) return true;
  }
  for (const [, value] of code.matchAll(CMD_TIMEOUT_SECONDS)) {
    if (Number(value) >= 30) return true;
  }
  return false;
}

export function isBulkKillSshShell(script) {
  if (typeof script !== "string") return false;
  return BULK_KILL_STOP_PROCESS.test(script) || BULK_KILL_GET_PROCESS_PIPE.test(script) || BULK_KILL_TASKKILL.test(script);
}

export function isCmdSubshellUsage(script) {
  if (typeof script !== "string") return false;
  for (const rawLine of script.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    if (CMD_SUBSHELL_LINE.test(line)) return true;
  }
  return false;
}

export function isWindowsLocalPathError(localPath, platform = process.platform) {
  return platform !== "win32" && typeof localPath === "string" && WINDOWS_LOCAL_PATH.test(localPath.trim());
}

export function psSingleQuote(value) {
  return `'${String(value).replaceAll("'", "''")}'`;
}

export function encodePowerShellCommand(script) {
  return Buffer.from(String(script), "utf16le").toString("base64");
}

export function normalizeWindowsScpPath(remotePath) {
  return String(remotePath).replaceAll("\\", "/");
}

function validateNonEmptyLine(value, label, { allowSpaces = false, forbidQuotes = false, forbidLeadingDash = false } = {}) {
  if (typeof value !== "string" || !value.trim()) {
    throw new Error(`${label} must be a non-empty string`);
  }
  const trimmed = value.trim();
  if (CONTROL_CHAR.test(trimmed)) {
    throw new Error(`${label} must not contain control characters or newlines`);
  }
  if (!allowSpaces && /\s/.test(trimmed)) {
    throw new Error(`${label} must not contain whitespace`);
  }
  if (forbidQuotes && trimmed.includes('"')) {
    throw new Error(`${label} must not contain double quotes`);
  }
  if (forbidLeadingDash && trimmed.startsWith("-")) {
    throw new Error(`${label} must not start with '-'`);
  }
  return trimmed;
}

function validatePort(port) {
  if (port === undefined) return undefined;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new RangeError("port must be an integer between 1 and 65535");
  }
  return port;
}

function validateTimeout(value, fallback, name) {
  const resolved = value === undefined ? fallback : value;
  if (!Number.isFinite(resolved) || resolved < 0 || resolved > MAX_WINDOWS_TIMEOUT_SECONDS) {
    throw new RangeError(`${name} must be a finite number from 0 to ${MAX_WINDOWS_TIMEOUT_SECONDS} seconds`);
  }
  return resolved;
}

function validateShellPreference(shell) {
  const resolved = shell ?? "powershell";
  if (["powershell", "pwsh", "auto"].includes(resolved)) return resolved;
  throw new Error("shell must be 'powershell', 'pwsh', or 'auto'");
}

const windowsExecutable = (path) => (/[ \t&()^]/.test(path) ? `"${path}"` : path);

function validateMode(mode) {
  const resolved = mode ?? "headless";
  if (!["headless", "desktop", "background", "daemon", "screenshot"].includes(resolved)) {
    throw new Error("mode must be 'headless', 'desktop', 'background', 'daemon', or 'screenshot'");
  }
  return resolved;
}

export function controlSocketPath({ host, user, port, baseDir = tmpdir() }) {
  const uid = typeof process.getuid === "function" ? process.getuid() : "u";
  const dir = join(baseDir, `pi-winssh-${uid}`);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const info = lstatSync(dir);
  if (!info.isDirectory() || info.isSymbolicLink() || (typeof process.getuid === "function" && info.uid !== process.getuid())) {
    throw new Error(`Unsafe SSH control socket directory: ${dir}`);
  }
  const digest = createHash("sha256")
    .update(`${user ?? ""}\0${host}\0${port ?? 22}`)
    .digest("hex")
    .slice(0, 16);
  return join(dir, `c-${digest}`);
}

export function buildSshArgs({ host, user, port, controlPath, remoteCommand }) {
  const args = [
    "-n",
    "-o", "BatchMode=yes",
    "-o", "LogLevel=ERROR",
    "-o", `ConnectTimeout=${SSH_CONNECT_TIMEOUT_SECONDS}`,
    "-o", "ServerAliveInterval=5",
    "-o", "ServerAliveCountMax=3",
  ];
  if (controlPath) {
    args.push(
      "-o", "ControlMaster=auto",
      "-o", `ControlPersist=${SSH_CONTROL_PERSIST_SECONDS}`,
      "-o", `ControlPath=${controlPath}`,
    );
  } else {
    args.push(...SSH_DIRECT_CONNECTION_OPTIONS);
  }
  if (port !== undefined) args.push("-p", String(port));
  if (user !== undefined) args.push("-l", user);
  args.push("--", host, remoteCommand);
  return args;
}

export function buildScpArgs({ host, user, port, controlPath, direction, localPath, remotePath, recursive = false }) {
  const args = [
    "-o", "BatchMode=yes",
    "-o", "LogLevel=ERROR",
    "-o", `ConnectTimeout=${SSH_CONNECT_TIMEOUT_SECONDS}`,
    "-o", "ServerAliveInterval=5",
    "-o", "ServerAliveCountMax=3",
  ];
  if (controlPath) {
    args.push(
      "-o", "ControlMaster=auto",
      "-o", `ControlPersist=${SSH_CONTROL_PERSIST_SECONDS}`,
      "-o", `ControlPath=${controlPath}`,
    );
  } else {
    args.push(...SSH_DIRECT_CONNECTION_OPTIONS);
  }
  if (user !== undefined) args.push("-o", `User="${user}"`);
  if (port !== undefined) args.push("-P", String(port));
  if (recursive) args.push("-r");
  const normalizedRemote = `${host}:${normalizeWindowsScpPath(remotePath)}`;
  args.push("--");
  if (direction === "upload") args.push(localPath, normalizedRemote);
  else args.push(normalizedRemote, localPath);
  return args;
}

function withPowerShellExitStatus(script) {
  // The separator preserves syntax errors in unfinished statements. The single
  // appended if leaves the user's last statement at index -2 in the script AST.
  if (script.endsWith("`")) return script;
  // Omit variable resolution from scripts that cannot use it to keep inline payloads short.
  const mayUseVariable = script.includes("$");
  const commandTarget = [
    "(&{param($last)",
    "if($last -is [Management.Automation.Language.PipelineAst]){",
    "  $cmd=$last.PipelineElements[-1]",
    "  if($cmd.GetType().Name -eq 'CommandAst'){",
    ...(mayUseVariable ? [
      "    $token=$cmd.CommandElements[0]",
      "    if($token.GetType().Name -eq 'VariableExpressionAst'){return $token.VariablePath}",
    ] : []),
    "    $cmd.GetCommandName()",
    "  }",
    "}",
    "} ($MyInvocation.MyCommand.ScriptBlock.Ast.EndBlock.Statements[-2]))",
  ].join("\n");
  // Resolve a variable in the user's scope, where the command was invoked.
  const commandName = mayUseVariable
    ? `$(switch ${commandTarget}{{$_ -is [Management.Automation.VariablePath]}{$ExecutionContext.SessionState.PSVariable.GetValue($_.UserPath)} default{$_}})`
    : commandTarget;
  return script + [
    "\n;",
    "if($?){exit 0}else{exit (&{",
    "param($code,$name)",
    // Windows PowerShell can mark redirected native stderr as failure at exit 0.
    "if(!$code -and $Error.Count -and $Error[0].FullyQualifiedErrorId -like 'NativeCommandError*'){return 0}",
    // A PowerShell failure can leave an earlier native exit code in LASTEXITCODE.
    // Keep that code only when the final command resolves to an application.
    `if($code${mayUseVariable ? " -and $name -is [string]" : ""} -and $name){`,
    "  $info=$ExecutionContext.InvokeCommand.GetCommand($name,'All')",
    "  if($info -is [Management.Automation.AliasInfo]){$info=$info.ResolvedCommand}",
    "  if($info -is [Management.Automation.ApplicationInfo]){return $code}",
    "}",
    "1",
    `} $LASTEXITCODE ${commandName})}`,
  ].join("\n");
}

function exitReceiptPrefix(runId) {
  return `\x1ePI_EXIT_${runId}=`;
}

function writeExitReceipt(runId, code) {
  return `[Console]::Error.Write((${psSingleQuote(exitReceiptPrefix(runId))}+${code}+[char]31));exit 0`;
}

export function buildHeadlessWrapper({
  runId,
  script,
  cwd = DEFAULT_WINDOWS_STAGE_DIR,
  stageDir = DEFAULT_WINDOWS_STAGE_DIR,
  selfDelete = false,
}) {
  const pidPath = `${stageDir}\\.run-${runId}.pid`;
  const selfDeleteLine = selfDelete
    ? "  if ($PSCommandPath) { Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue }"
    : "";

  return [
    "$ProgressPreference='SilentlyContinue';$ErrorActionPreference='Continue';$PSDefaultParameterValues['Out-String:Width']=4096",
    "$u=[Text.UTF8Encoding]::new($false);[Console]::InputEncoding=$u;[Console]::OutputEncoding=$u;$OutputEncoding=$u",
    `$env:PI_WIN_RUN_ID=${psSingleQuote(runId)};$s=${psSingleQuote(stageDir)};$c=${cwd === stageDir ? "$s" : psSingleQuote(cwd)};$p=${psSingleQuote(pidPath)}`,
    "$null=New-Item -ItemType Directory -Force -Path $s",
    "Set-Content -LiteralPath $p -Value ([string]$PID) -Encoding Ascii -NoNewline",
    "if(-not(Test-Path -LiteralPath $c -PathType Container)){[Console]::Error.WriteLine(\"Remote working directory does not exist: $c\");Remove-Item -LiteralPath $p -Force -EA 0;exit 2}",
    "Set-Location -LiteralPath $c;$ec=1;$f=$null;$global:LASTEXITCODE=0",
    "try{",
    `  $d=${WINDOWS_PRIVATE_DIR};$null=[IO.Directory]::CreateDirectory($d);$f=Join-Path $d ${psSingleQuote(`run-${runId}.ps1`)}`,
    `  [IO.File]::WriteAllText($f,${psSingleQuote(withPowerShellExitStatus(script))},[Text.UTF8Encoding]::new($true))`,
    "  & $f",
    "  $ec=[int]$global:LASTEXITCODE",
    "}catch{",
    "  [Console]::Error.WriteLine(($_|Out-String).TrimEnd())",
    "  if($_.ScriptStackTrace){[Console]::Error.WriteLine($_.ScriptStackTrace)}",
    "  $ec=1",
    "}finally{",
    "  if($f){Remove-Item -LiteralPath $f -Force -EA 0}",
    "  $__j=@(Get-Job -EA 0);if($__j.Count -gt 0){$__j|Stop-Job -EA 0;$__j|Remove-Job -Force -EA 0}",
    "  $kids=@(Get-CimInstance Win32_Process -Filter \"ParentProcessId=$PID\" -EA 0)",
    "  if($kids.Count -gt 0){$kn=($kids|ForEach-Object{\"$($_.Name)($($_.ProcessId))\"})-join ', ';[Console]::Error.WriteLine(\"[pi-note] $($kids.Count) spawned child process(es) still running after script exit: $kn\")}",
    "  Remove-Item -LiteralPath $p -Force -EA 0",
    ...(selfDeleteLine ? [selfDeleteLine] : []),
    "}",
    writeExitReceipt(runId, "$ec"),
  ].join("\n");
}

export function buildDesktopWrapper({
  runId,
  script,
  cwd = DEFAULT_WINDOWS_STAGE_DIR,
  stageDir = DEFAULT_WINDOWS_STAGE_DIR,
  timeoutSeconds = DEFAULT_WINDOWS_TIMEOUT_SECONDS,
  shellExe = "powershell.exe",
  selfDelete = false,
}) {
  const runnerPath = `${stageDir}\\ui-${runId}.ps1`;
  const outPath = `${stageDir}\\ui-${runId}.out`;
  const errPath = `${stageDir}\\ui-${runId}.err`;
  const rcPath = `${stageDir}\\ui-${runId}.rc`;
  const pidPath = `${stageDir}\\.run-${runId}.pid`;
  const taskName = `PiWinDesktop_${runId.replace(/[^A-Za-z0-9_]/g, "")}`;
  const waitLimit = timeoutSeconds > 0 ? timeoutSeconds : undefined;

  // A script file gives an explicit PowerShell 'exit N' its own scope.
  // Exiting an inline ScriptBlock would skip the assignment of the exit code.
  const userScriptPath = runnerPath + ".user.ps1";
  const userScriptB64 = Buffer.from("\uFEFF" + withPowerShellExitStatus(script), "utf8").toString("base64");
  const innerLines = [
    "$ProgressPreference = 'SilentlyContinue'",
    "$ErrorActionPreference = 'Continue'",
    "$PSDefaultParameterValues['Out-String:Width'] = 4096",
    "$u = [System.Text.UTF8Encoding]::new($false)",
    "[Console]::InputEncoding = $u; [Console]::OutputEncoding = $u; $OutputEncoding = $u",
    `$env:PI_WIN_RUN_ID = ${psSingleQuote(runId)}`,
    `Set-Content -LiteralPath ${psSingleQuote(pidPath)} -Value ([string]$PID) -Encoding Ascii -NoNewline`,
    `$__piOut = New-Object System.IO.StreamWriter(${psSingleQuote(outPath)}, $false, $u)`,
    `$__piErr = New-Object System.IO.StreamWriter(${psSingleQuote(errPath)}, $false, $u)`,
    "$__piOut.AutoFlush = $true; $__piErr.AutoFlush = $true",
    "$__piExit = 0",
    "try {",
    `  Set-Location -LiteralPath ${psSingleQuote(cwd)}`,
    "  $global:LASTEXITCODE = 0",
    `  [IO.File]::WriteAllBytes(${psSingleQuote(userScriptPath)}, [Convert]::FromBase64String(${psSingleQuote(userScriptB64)}))`,
    `  & ${psSingleQuote(userScriptPath)} 2>&1 | ForEach-Object {`,
    "    if ($_ -is [System.Management.Automation.ErrorRecord]) { $__piErr.WriteLine(($_ | Out-String).TrimEnd()) }",
    "    else { $__piOut.WriteLine([string]$_) }",
    "  }",
    "  if ($null -ne $global:LASTEXITCODE -and $global:LASTEXITCODE -ne 0) { $__piExit = [int]$global:LASTEXITCODE }",
    "} catch {",
    "  $__piErr.WriteLine(($_ | Out-String).TrimEnd())",
    "  if ($_.ScriptStackTrace) { $__piErr.WriteLine($_.ScriptStackTrace) }",
    "  $__piExit = 1",
    "} finally {",
    "  $__j = @(Get-Job -ErrorAction SilentlyContinue); if ($__j.Count -gt 0) { $__j | Stop-Job -ErrorAction SilentlyContinue; $__j | Remove-Job -Force -ErrorAction SilentlyContinue }",
    `  Remove-Item -LiteralPath ${psSingleQuote(userScriptPath)} -Force -ErrorAction SilentlyContinue`,
    "  $__piOut.Dispose(); $__piErr.Dispose()",
    `  Set-Content -LiteralPath ${psSingleQuote(rcPath)} -Value ([string]$__piExit) -Encoding Ascii -NoNewline`,
    "}",
  ].join("\n");

  const innerB64 = Buffer.from("\uFEFF" + innerLines, "utf8").toString("base64");
  const selfDeleteLine = selfDelete
    ? "  if ($PSCommandPath) { Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue }"
    : "";
  return [
    "$ProgressPreference = 'SilentlyContinue'",
    "$PSDefaultParameterValues['Out-String:Width'] = 4096",
    "$u = [System.Text.UTF8Encoding]::new($false); [Console]::OutputEncoding = $u; $OutputEncoding = $u",
    `$__piStage = ${psSingleQuote(stageDir)}`,
    "$null = New-Item -ItemType Directory -Force -Path $__piStage",
    `$__piCwd = ${psSingleQuote(cwd)}`,
    "if ($__piCwd -eq $__piStage) { $null = New-Item -ItemType Directory -Force -Path $__piCwd }",
    "if (-not (Test-Path -LiteralPath $__piCwd -PathType Container)) {",
    "  [Console]::Error.WriteLine(\"Remote working directory does not exist: $__piCwd\")",
    "  exit 2",
    "}",
    "$__piActiveUser = $null",
    "$__piSessions = (query session 2>$null)",
    "foreach ($__line in @($__piSessions)) {",
    "  if ($__line -match '^\\s*>?(?:console|rdp-tcp#\\d+)\\s+(.+?)\\s+\\d+\\s+Active\\b') {",
    "    $__piActiveUser = $Matches[1].Trim()",
    "    break",
    "  }",
    "}",
    "if (-not $__piActiveUser) {",
    "  [Console]::Error.WriteLine('No active logged-in Windows desktop session found; cannot run in desktop mode.')",
    "  exit 3",
    "}",
    "try {",
    "  $__csUser = (Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).UserName",
    "  if ($__csUser -and $__csUser.Trim()) { $__piActiveUser = $__csUser.Trim() }",
    "} catch {}",
    `$__piRunner = ${psSingleQuote(runnerPath)}`,
    `[System.IO.File]::WriteAllBytes($__piRunner, [Convert]::FromBase64String(${psSingleQuote(innerB64)}))`,
    `$__piTask = ${psSingleQuote(taskName)}`,
    "$__piExit = 1",
    "try {",
    `  $__action = New-ScheduledTaskAction -Execute ${psSingleQuote(shellExe)} -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File ' + $__piRunner)`,
    "  $__isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
    "  $__principal = if ($__isAdmin) { New-ScheduledTaskPrincipal -UserId $__piActiveUser -LogonType Interactive -RunLevel Highest } else { New-ScheduledTaskPrincipal -UserId $__piActiveUser -LogonType Interactive }",
    "  $__settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew",
    "  $null = Register-ScheduledTask -TaskName $__piTask -Action $__action -Principal $__principal -Settings $__settings -Force",
    "  Start-ScheduledTask -TaskName $__piTask",
    ...(waitLimit === undefined ? [] : [`  $__deadline = (Get-Date).AddSeconds(${waitLimit})`]),
    "  $__outPos = 0L; $__errPos = 0L",
    "  function __piDrain([string]$path, [ref]$pos, $writer) {",
    "    if (-not (Test-Path -LiteralPath $path)) { return }",
    "    $fs = $null",
    "    try {",
    "      $fs = [System.IO.FileStream]::new($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)",
    "      if ($fs.Length -le $pos.Value) { return }",
    "      $null = $fs.Seek($pos.Value, [System.IO.SeekOrigin]::Begin)",
    "      $rem = [int]($fs.Length - $pos.Value)",
    "      $buf = New-Object byte[] $rem",
    "      $n = $fs.Read($buf, 0, $rem)",
    "      if ($n -gt 0) { $pos.Value += $n; $writer.Write($u.GetString($buf, 0, $n)); $writer.Flush() }",
    "    } catch {} finally { if ($fs) { $fs.Dispose() } }",
    "  }",
    `  while (-not (Test-Path -LiteralPath ${psSingleQuote(rcPath)})${waitLimit === undefined ? "" : " -and (Get-Date) -lt $__deadline"}) {`,
    `    __piDrain ${psSingleQuote(outPath)} ([ref]$__outPos) ([Console]::Out)`,
    `    __piDrain ${psSingleQuote(errPath)} ([ref]$__errPos) ([Console]::Error)`,
    "    Start-Sleep -Milliseconds 300",
    "  }",
    `  __piDrain ${psSingleQuote(outPath)} ([ref]$__outPos) ([Console]::Out)`,
    `  __piDrain ${psSingleQuote(errPath)} ([ref]$__errPos) ([Console]::Error)`,
    `  if (Test-Path -LiteralPath ${psSingleQuote(rcPath)}) {`,
    `    $__piExit = [int](Get-Content -LiteralPath ${psSingleQuote(rcPath)} -Raw).Trim()`,
    "  } else {",
    "    [Console]::Error.WriteLine('Desktop task did not finish before deadline.')",
    "    $__piExit = 124",
    "  }",
    "} finally {",
    "  Stop-ScheduledTask -TaskName $__piTask -ErrorAction SilentlyContinue",
    "  Unregister-ScheduledTask -TaskName $__piTask -Confirm:$false -ErrorAction SilentlyContinue",
    `  foreach ($__p in @(${psSingleQuote(runnerPath)}, ${psSingleQuote(outPath)}, ${psSingleQuote(errPath)}, ${psSingleQuote(rcPath)}, ${psSingleQuote(pidPath)})) {`,
    "    Remove-Item -LiteralPath $__p -Force -ErrorAction SilentlyContinue",
    "  }",
    ...(selfDeleteLine ? [selfDeleteLine] : []),
    "}",
    writeExitReceipt(runId, "$__piExit"),
  ].join("\n");
}

const JOB_STATE = String.raw`function Read-JobResult {
  if ([IO.File]::Exists("$base.rc")) {
    $code = [int][IO.File]::ReadAllText("$base.rc")
    $state = if ($code -eq 0) { 'completed' } else { 'failed' }
    return @{ state = $state; exit_code = $code }
  }
  if ([IO.File]::Exists("$base.cancelled")) { return @{ state = 'cancelled'; exit_code = $null } }
}
function Get-JobProcess([string]$path) {
  $processId, $ticks = [IO.File]::ReadAllText($path).Split(',')
  if ([int]$processId -le 0) { return }
  $process = Get-Process -Id $processId -ErrorAction SilentlyContinue
  if ($process) {
    try {
      if ($process.StartTime.ToUniversalTime().Ticks -eq [long]$ticks -and -not $process.HasExited) { return $process }
    } catch {
      if (Get-Process -Id $processId -ErrorAction SilentlyContinue) { throw }
    }
    $process.Dispose()
  }
}
function Read-JobState {
  $result = Read-JobResult
  if ($result) { return $result }
  if ([IO.File]::Exists("$base.identity")) {
    $process = Get-JobProcess "$base.identity"
    if ($process) { return @{ state = 'running'; exit_code = $null; process = $process } }
  } else {
    if (-not [IO.File]::Exists("$base.spawned")) { return @{ state = 'starting'; exit_code = $null } }
    $process = Get-JobProcess "$base.spawned"
    if ($process) {
      $process.Dispose()
      return @{ state = 'starting'; exit_code = $null }
    }
  }
  # The runner can publish its exit code while we check the process.
  $result = Read-JobResult
  if ($result) { return $result }
  return @{ state = 'lost'; exit_code = $null }
}
`;

// Installed beside the job's logs at launch. Subsequent operations require one
// SSH call and never re-submit the user's script.
const JOB_CONTROLLER = String.raw`param(
  [string]$Action, [long]$StdoutOffset, [long]$StderrOffset,
  [int]$MaxBytes, [double]$WaitSeconds
)
$ErrorActionPreference = 'Stop'
$base = $PSCommandPath.Substring(0, $PSCommandPath.Length - '.control.ps1'.Length)
${JOB_STATE}
function Read-Log([string]$name, [long]$offset) {
  $path = "$base.$name"
  $length = 0L
  $data = ''
  if ([IO.File]::Exists($path)) {
    $stream = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
    try {
      $length = $stream.Length
      if ($Action -eq 'output' -and $offset -lt $length) {
        $stream.Position = $offset
        $count = [int][Math]::Min([long]$MaxBytes, $length - $offset)
        $buffer = New-Object byte[] $count
        $read = $stream.Read($buffer, 0, $count)
        $data = [Convert]::ToBase64String($buffer, 0, $read)
      }
    } finally { $stream.Dispose() }
  }
  if ($offset -gt $length) { throw "Offset exceeds $name length ($length bytes)" }
  return @{ length = $length; data = $data }
}
$deadline = [DateTime]::UtcNow.AddSeconds($WaitSeconds)
do {
  $result = Read-JobState
  if ($Action -ne 'wait' -or $result.state -notin @('running','starting') -or [DateTime]::UtcNow -ge $deadline) { break }
  if ($result.process) { $result.process.Dispose() }
  Start-Sleep -Milliseconds 200
} while ($true)
if ($Action -eq 'cancel' -and $result.state -eq 'starting') { throw 'Job identity is still being published; retry cancel.' }
if ($Action -eq 'cancel' -and $result.state -eq 'running') {
  $process = $result.process
  # Keep a verified process handle pinned while asking Windows to terminate the tree.
  $null = $process.Handle
  if (-not $process.HasExited) {
    $command = (Get-CimInstance Win32_Process -Filter ("ProcessId=" + $process.Id)).CommandLine
    if (-not $process.HasExited) {
      $runner = [Regex]::Escape("$base.ps1")
      if ($command -notmatch ('-File\s+"?' + $runner + '"?\s*$')) { throw 'Windows job runner identity could not be verified.' }
      & taskkill.exe /T /F /PID $process.Id | Out-Null
      if ($LASTEXITCODE -eq 0) {
        if (-not [IO.File]::Exists("$base.rc")) { [IO.File]::WriteAllText("$base.cancelled", 'cancelled') }
      } elseif (-not $process.HasExited) { throw 'Windows could not cancel the job tree.' }
    }
  }
  $process.Dispose()
  $result = Read-JobState
}
if ($result.process) { $result.process.Dispose() }
$result.Remove('process')
$result.stdout = Read-Log 'out' $StdoutOffset
$result.stderr = Read-Log 'err' $StderrOffset
$result | ConvertTo-Json -Compress -Depth 3
`;

const DAEMON_JOB_SOURCE = String.raw`
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class PiDaemonJob {
    [StructLayout(LayoutKind.Sequential)]
    private struct BasicLimits {
        public long ProcessTime, JobTime;
        public uint Flags;
        public UIntPtr MinWorkingSet, MaxWorkingSet;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass, SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters {
        public ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedLimits {
        public BasicLimits Basic;
        public IoCounters Io;
        public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Accounting {
        public long TotalUser, TotalKernel, PeriodUser, PeriodKernel;
        public uint PageFaults, TotalProcesses, ActiveProcesses, TerminatedProcesses;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateJobObject(IntPtr attributes, string name);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(SafeFileHandle job, IntPtr process);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(SafeFileHandle job, int kind, ref ExtendedLimits limits, int size);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool QueryInformationJobObject(SafeFileHandle job, int kind, out Accounting accounting, int size, IntPtr returned);

    public static SafeFileHandle TrackCurrentProcess() {
        var job = CreateJobObject(IntPtr.Zero, null);
        if (job.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        var limits = new ExtendedLimits();
        limits.Basic.Flags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if (SetInformationJobObject(job, 9, ref limits, Marshal.SizeOf(typeof(ExtendedLimits))) &&
            AssignProcessToJobObject(job, GetCurrentProcess())) return job;
        var error = new Win32Exception(Marshal.GetLastWin32Error());
        job.Dispose();
        throw error;
    }

    public static uint ActiveProcesses(SafeFileHandle job) {
        Accounting accounting;
        if (!QueryInformationJobObject(job, 1, out accounting, Marshal.SizeOf(typeof(Accounting)), IntPtr.Zero)) {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        return accounting.ActiveProcesses;
    }
}
`;

export function buildBackgroundWrapper({
  runId,
  script,
  cwd = DEFAULT_WINDOWS_STAGE_DIR,
  stageDir = DEFAULT_WINDOWS_STAGE_DIR,
  shellExe = "powershell.exe",
  selfDelete = false,
  daemon = false,
  waitForDaemonChildren = true,
}) {
  const runnerPath = `${stageDir}\\bg-${runId}.ps1`;
  const pidPath = `${stageDir}\\bg-${runId}.pid`;
  const outPath = `${stageDir}\\bg-${runId}.out`;
  const errPath = `${stageDir}\\bg-${runId}.err`;
  const rcPath = `${stageDir}\\bg-${runId}.rc`;

  const jobBase = `${stageDir}\\bg-${runId}`;
  // A script file gives an explicit PowerShell 'exit N' its own scope.
  // Exiting an inline ScriptBlock would skip the assignment of the exit code.
  const userScriptPath = runnerPath + ".user.ps1";
  const userScriptB64 = Buffer.from("\uFEFF" + withPowerShellExitStatus(script), "utf8").toString("base64");
  const innerLines = [
    "$ProgressPreference = 'SilentlyContinue'",
    "$ErrorActionPreference = 'Continue'",
    "$PSDefaultParameterValues['Out-String:Width'] = 4096",
    "$u = [System.Text.UTF8Encoding]::new($false)",
    `$env:PI_WIN_RUN_ID = ${psSingleQuote(runId)}`,
    `$__base = ${psSingleQuote(jobBase)}`,
    "$__piOut = $null; $__piErr = $null",
    ...(daemon ? ["$__daemonJob = $null"] : []),
    "$__piExit = 0",
    "try {",
    "  $__ticks = (Get-Process -Id $PID -ErrorAction Stop).StartTime.ToUniversalTime().Ticks",
    '  [IO.File]::WriteAllText("$__base.identity.tmp", "$PID,$__ticks"); [IO.File]::Move("$__base.identity.tmp", "$__base.identity")',
    `  Set-Content -LiteralPath ${psSingleQuote(pidPath)} -Value ([string]$PID) -Encoding Ascii -NoNewline`,
    `  $__piOut = [IO.StreamWriter]::new(${psSingleQuote(outPath)}, $false, $u)`,
    `  $__piErr = [IO.StreamWriter]::new(${psSingleQuote(errPath)}, $false, $u)`,
    "  $__piOut.AutoFlush = $true; $__piErr.AutoFlush = $true",
    "  [Console]::InputEncoding = $u; [Console]::OutputEncoding = $u; $OutputEncoding = $u",
    "  Set-Location -LiteralPath ([Environment]::CurrentDirectory) -ErrorAction Stop",
    ...(daemon ? [
      `  Add-Type -ErrorAction Stop -TypeDefinition ${psSingleQuote(DAEMON_JOB_SOURCE)}`,
      "  $__daemonJob = [PiDaemonJob]::TrackCurrentProcess()",
    ] : []),
    "  $global:LASTEXITCODE = 0",
    `  [IO.File]::WriteAllBytes(${psSingleQuote(userScriptPath)}, [Convert]::FromBase64String(${psSingleQuote(userScriptB64)}))`,
    `  & ${psSingleQuote(userScriptPath)} 2>&1 | ForEach-Object {`,
    "    if ($_ -is [System.Management.Automation.ErrorRecord]) { $__piErr.WriteLine(($_ | Out-String).TrimEnd()) }",
    "    else { $__piOut.WriteLine([string]$_) }",
    "  }",
    "  if ($null -ne $global:LASTEXITCODE -and $global:LASTEXITCODE -ne 0) { $__piExit = [int]$global:LASTEXITCODE }",
    ...(daemon && waitForDaemonChildren ? [
      "  if ($__piExit -eq 0) {",
      "    while ([PiDaemonJob]::ActiveProcesses($__daemonJob) -gt 1) { Start-Sleep -Milliseconds 250 }",
      "  }",
    ] : []),
    "} catch {",
    "  $__piExit = 1",
    "  $__writer = if ($__piErr) { $__piErr } else { [Console]::Error }",
    "  $__writer.WriteLine(($_ | Out-String).TrimEnd())",
    "  if ($_.ScriptStackTrace) { $__writer.WriteLine($_.ScriptStackTrace) }",
    "} finally {",
    "  $__j = @(Get-Job -ErrorAction SilentlyContinue); if ($__j.Count -gt 0) { $__j | Stop-Job -ErrorAction SilentlyContinue; $__j | Remove-Job -Force -ErrorAction SilentlyContinue }",
    `  Remove-Item -LiteralPath ${psSingleQuote(userScriptPath)} -Force -ErrorAction SilentlyContinue`,
    "  if ($__piOut) { $__piOut.Dispose() }",
    "  if ($__piErr) { $__piErr.Dispose() }",
    '  [IO.File]::WriteAllText("$__base.rc.tmp", [string]$__piExit); [IO.File]::Move("$__base.rc.tmp", "$__base.rc")',
    ...(daemon ? ["  if ($__daemonJob) { $__daemonJob.Dispose() }"] : []),
    "}",
  ].join("\n");

  const innerB64 = Buffer.from("\uFEFF" + innerLines, "utf8").toString("base64");
  const controllerB64 = Buffer.from(JOB_CONTROLLER, "utf8").toString("base64");
  const selfDeleteLine = selfDelete
    ? "  if ($PSCommandPath) { Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue }"
    : "";

  return [
    "$ProgressPreference = 'SilentlyContinue'; $ErrorActionPreference = 'Stop'",
    "$u = [System.Text.UTF8Encoding]::new($false); [Console]::OutputEncoding = $u; $OutputEncoding = $u",
    `$base = ${psSingleQuote(jobBase)}`,
    JOB_STATE,
    `$__piStage = ${psSingleQuote(stageDir)}`,
    "$null = New-Item -ItemType Directory -Force -Path $__piStage",
    `$__piCwd = ${psSingleQuote(cwd)}`,
    "if ($__piCwd -eq $__piStage) { $null = New-Item -ItemType Directory -Force -Path $__piCwd }",
    "if (-not (Test-Path -LiteralPath $__piCwd -PathType Container)) {",
    "  [Console]::Error.WriteLine(\"Remote working directory does not exist: $__piCwd\")",
    "  exit 2",
    "}",
    `$__piRunner = ${psSingleQuote(runnerPath)}`,
    "try {",
    `  $__claim = ${psSingleQuote(jobBase + ".launch")}`,
    `  $__controller = ${psSingleQuote(jobBase + ".control.ps1")}`,
    "  $__previousLaunch = [IO.File]::Exists($__controller)",
    "  if (-not $__previousLaunch) {",
    "    try { [IO.File]::Open($__claim, 'CreateNew', 'Write', 'None').Dispose() }",
    "    catch [IO.IOException] { if (-not [IO.File]::Exists($__claim)) { throw }; $__previousLaunch = $true }",
    "  }",
    "  if ($__previousLaunch) {",
    "    Write-Output ('__PI_WINDOWS_JOB__' + (@{status='existing';exit_code=$null} | ConvertTo-Json -Compress))",
    "    return",
    "  }",
    "  try {",
    `    $__exe = (Get-Command -Name ${psSingleQuote(shellExe)} -CommandType Application | Select-Object -First 1).Path`,
    `    $__command = '"{0}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{1}"' -f $__exe, $__piRunner`,
    "    $__directory = Convert-Path -LiteralPath $__piCwd",
    "    $__environment = [string[]]@(",
    '      [Environment]::GetEnvironmentVariables().GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }',
    "    )",
    "    $__startup = New-CimInstance -ClassName Win32_ProcessStartup -ClientOnly -Property @{",
    "      ShowWindow = [uint16]0; EnvironmentVariables = $__environment",
    "    }",
    `    [IO.File]::WriteAllBytes($__piRunner, [Convert]::FromBase64String(${psSingleQuote(innerB64)}))`,
    `    [IO.File]::WriteAllBytes("$__controller.tmp", [Convert]::FromBase64String(${psSingleQuote(controllerB64)}))`,
    '    [IO.File]::Move("$__controller.tmp", $__controller)',
    "  } catch {",
    '    Remove-Item -LiteralPath $__piRunner, "$__controller.tmp", $__claim -Force -ErrorAction SilentlyContinue',
    "    throw",
    "  }",
    "  # The local WMI service starts the runner outside the OpenSSH session job.",
    "  $__created = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{",
    "    CommandLine = $__command; CurrentDirectory = $__directory; ProcessStartupInformation = $__startup",
    "  }",
    "  if ($__created.ReturnValue -ne 0) {",
    '    $__message = "Windows could not start the background job (Win32_Process.Create returned $($__created.ReturnValue))."',
    '    [IO.File]::WriteAllText("$base.err", $__message + [Environment]::NewLine)',
    '    [IO.File]::WriteAllText("$base.rc.tmp", "1"); [IO.File]::Move("$base.rc.tmp", "$base.rc")',
    "    [Console]::Error.WriteLine($__message)",
    "  } else {",
    "    # Startup tracking can report an early exit. Only the runner publishes its cancel identity.",
    "    $__bgPid = [int]$__created.ProcessId; $__ticks = 0L",
    "    try { $__ticks = (Get-Process -Id $__bgPid -ErrorAction Stop).StartTime.ToUniversalTime().Ticks } catch {}",
    '    [IO.File]::WriteAllText("$base.spawned.tmp", "$__bgPid,$__ticks"); [IO.File]::Move("$base.spawned.tmp", "$base.spawned")',
    "  }",
    "  $__state = Read-JobState",
    "  if ($__state.process) { $__state.process.Dispose() }",
    "  Write-Output ('__PI_WINDOWS_JOB__' + (@{status=$__state.state;exit_code=$__state.exit_code} | ConvertTo-Json -Compress))",
    `  Write-Output ("Background Windows job ${runId} status: " + $__state.state)`,
    `  Write-Output ("Stdout log: ${outPath}")`,
    `  Write-Output ("Stderr log: ${errPath}")`,
    `  Write-Output ("Exit code file: ${rcPath}")`,
    `  Write-Output ("Script: ${runnerPath}")`,
    `  Write-Output 'Use run_remote_windows_command with job_id=${runId} and job_action=status, output, wait, or cancel.'`,
    "} finally {",
    ...(selfDeleteLine ? [selfDeleteLine] : []),
    "}",
    "exit 0",
  ].join("\n");
}

export function buildCleanupScript({ runId, stageDir = DEFAULT_WINDOWS_STAGE_DIR, wrapRemotePath }) {
  const pidPath = `${stageDir}\\.run-${runId}.pid`;
  const taskName = `PiWinDesktop_${runId.replace(/[^A-Za-z0-9_]/g, "")}`;
  const tempFiles = [
    pidPath,
    `${stageDir}\\ui-${runId}.ps1`,
    `${stageDir}\\ui-${runId}.ps1.user.ps1`,
    `${stageDir}\\ui-${runId}.out`,
    `${stageDir}\\ui-${runId}.err`,
    `${stageDir}\\ui-${runId}.rc`,
    ...(wrapRemotePath ? [wrapRemotePath] : []),
  ];
  return [
    "$ProgressPreference='SilentlyContinue';$u=[Text.UTF8Encoding]::new($false);[Console]::OutputEncoding=$u;$OutputEncoding=$u",
    `$pf=${psSingleQuote(pidPath)};$r=$null`,
    "if(Test-Path -LiteralPath $pf){$raw=(Get-Content -LiteralPath $pf -Raw -EA 0).Trim();if($raw -match '^\\d+$'){$r=[int]$raw}}",
    "$rep=[ordered]@{rootPid=$r;processes=@()}",
    "if($r){",
    "$all=@(Get-CimInstance Win32_Process -EA 0);$bp=@{};$by=@{}",
    "foreach($p in $all){$by[[int]$p.ProcessId]=$p;$pp=[int]$p.ParentProcessId;if(-not $bp[$pp]){$bp[$pp]=@()};$bp[$pp]+=[int]$p.ProcessId}",
    "$q=[Collections.Queue]::new();$s=[Collections.Generic.HashSet[int]]::new();$ord=@()",
    "if($by.ContainsKey($r)){$q.Enqueue($r);$null=$s.Add($r)}",
    "while($q.Count -gt 0){$cur=$q.Dequeue();$ord+=$cur;foreach($k in @($bp[$cur])){if($k -and $s.Add($k)){$q.Enqueue($k)}}}",
    "foreach($i in $ord){",
    "$c=$by[$i];$gp=Get-Process -Id $i -EA 0;$cpu=if($gp -and $null -ne $gp.CPU){[math]::Round([double]$gp.CPU,2)}else{$null}",
    "$wt=if($gp -and $gp.MainWindowTitle){[string]$gp.MainWindowTitle}else{''};$ds=''",
    "try{if($gp -and $gp.MainModule.FileVersionInfo){$ds=[string]$gp.MainModule.FileVersionInfo.FileDescription}}catch{}",
    "$cl=if($c -and $c.CommandLine){$c.CommandLine.Substring(0,[Math]::Min(180,$c.CommandLine.Length))}else{''}",
    "$rep.processes+=[ordered]@{pid=$i;isRoot=($i -eq $r);name=if($c){[string]$c.Name}else{''};cpu=$cpu;windowTitle=$wt;description=$ds;commandLine=$cl}",
    "}",
    "[array]::Reverse($ord);foreach($i in $ord){if($i -ne $PID){Stop-Process -Id $i -Force -EA 0}}",
    "}",
    `Stop-ScheduledTask -TaskName ${psSingleQuote(taskName)} -EA 0;Unregister-ScheduledTask -TaskName ${psSingleQuote(taskName)} -Confirm:$false -EA 0`,
    `foreach($f in @(${tempFiles.map(psSingleQuote).join(",")})){Remove-Item -LiteralPath $f -Force -EA 0}`,
    `Remove-Item -LiteralPath (Join-Path ${WINDOWS_PRIVATE_DIR} ${psSingleQuote(`run-${runId}.ps1`)}) -Force -EA 0`,
    `Write-Output ${psSingleQuote(CLEANUP_MARKER_START)};Write-Output ($rep|ConvertTo-Json -Depth 4 -Compress);Write-Output ${psSingleQuote(CLEANUP_MARKER_END)}`,
  ].join("\n");
}

export function parseCleanupReport(stdout) {
  if (typeof stdout !== "string") return null;
  const start = stdout.indexOf(CLEANUP_MARKER_START);
  const end = stdout.indexOf(CLEANUP_MARKER_END);
  if (start === -1 || end === -1 || end <= start) return null;
  const payload = stdout.slice(start + CLEANUP_MARKER_START.length, end).trim();
  if (!payload) return null;
  try {
    const parsed = JSON.parse(payload);
    if (!parsed || typeof parsed !== "object") return null;
    const rawProcs = Array.isArray(parsed.processes)
      ? parsed.processes
      : parsed.processes && typeof parsed.processes === "object"
        ? [parsed.processes]
        : [];
    return { rootPid: parsed.rootPid ?? null, processes: rawProcs };
  } catch {
    return null;
  }
}

export function formatTimeoutDiagnosis(report, { hadOutput = false, elapsedSeconds = 0, idleSeconds } = {}) {
  if (!report) return "";
  const descendants = report.processes.filter((proc) => !proc.isRoot);
  const targets = descendants.length > 0 ? descendants : report.processes;
  if (targets.length === 0) return "";
  const lines = [`Remote cleanup terminated ${report.processes.length} process(es):`];
  let suspiciousDialog = false;
  for (const proc of targets.slice(0, 8)) {
    const parts = [`- ${proc.name || "process"} (PID ${proc.pid})`];
    if (proc.cpu !== null && proc.cpu !== undefined) parts.push(`cpu=${proc.cpu}s`);
    if (proc.windowTitle) {
      parts.push(`window=${JSON.stringify(proc.windowTitle)}`);
      suspiciousDialog = true;
    }
    if (proc.description) parts.push(`desc=${JSON.stringify(proc.description)}`);
    if (proc.commandLine) parts.push(`cmd=${JSON.stringify(proc.commandLine)}`);
    lines.push(parts.join(" "));
  }
  const lowCpu = descendants.length > 0 && descendants.every((proc) =>
    typeof proc.cpu === "number" && (proc.cpu <= 1.0 || (elapsedSeconds > 0 && proc.cpu / elapsedSeconds < 0.02)),
  );
  const quietTooLong = idleSeconds !== undefined ? idleSeconds >= 20 : !hadOutput;
  if (suspiciousDialog || (quietTooLong && lowCpu)) {
    lines.push(
      "Hint: Remote process appears blocked on a hidden GUI dialog, UAC prompt, or invalid CLI flag. " +
      "Use mode 'screenshot' to capture the active Windows desktop and inspect the executable flags and window title above.",
    );
  }
  if (descendants.length) {
    lines.push("To launch a long-lived process, rerun its launch script explicitly with mode 'daemon'.");
  }
  return lines.join("\n");
}

export function defaultSpawnProcess(command, args, { signal, timeoutSeconds, idleTimeoutSeconds, onData } = {}) {
  return new Promise((resolvePromise, rejectPromise) => {
    if (signal?.aborted) {
      resolvePromise({ exitCode: null, exitSignal: undefined, outcome: "aborted" });
      return;
    }
    const child = spawn(command, args, {
      detached: process.platform !== "win32",
      stdio: ["ignore", "pipe", "pipe"],
    });
    let outcome;
    let wallTimer;
    let idleTimer;
    let killTimer;
    let drainTimer;
    let forceSettleTimer;
    let settled = false;
    let exited = false;
    let exitInfo = { exitCode: null, exitSignal: undefined };
    let stdoutEnded = !child.stdout;
    let stderrEnded = !child.stderr;

    const killChild = (sig) => {
      if (!child.pid) return;
      try {
        if (process.platform !== "win32") process.kill(-child.pid, sig);
        else child.kill(sig);
      } catch {
        try { child.kill(sig); } catch { /* already dead */ }
      }
    };

    const clearTimers = () => {
      if (wallTimer) { clearTimeout(wallTimer); wallTimer = undefined; }
      if (idleTimer) { clearTimeout(idleTimer); idleTimer = undefined; }
      if (killTimer) { clearTimeout(killTimer); killTimer = undefined; }
      if (drainTimer) { clearTimeout(drainTimer); drainTimer = undefined; }
      if (forceSettleTimer) { clearTimeout(forceSettleTimer); forceSettleTimer = undefined; }
    };

    const destroyStreams = () => {
      try { child.stdout?.destroy(); } catch { /* ignore */ }
      try { child.stderr?.destroy(); } catch { /* ignore */ }
    };

    const settle = (result) => {
      if (settled) return;
      settled = true;
      clearTimers();
      if (signal) signal.removeEventListener("abort", onAbort);
      destroyStreams();
      resolvePromise(result);
    };

    const settleAfterExit = () => {
      const finalOutcome = outcome ?? (exitInfo.exitSignal ? "signaled" : "exited");
      settle({ exitCode: exitInfo.exitCode, exitSignal: exitInfo.exitSignal, outcome: finalOutcome });
    };

    const maybeFinishDrain = () => {
      if (exited && stdoutEnded && stderrEnded) settleAfterExit();
    };

    const interrupt = (reason) => {
      if (outcome) return;
      outcome = reason;
      if (exited) {
        settleAfterExit();
        return;
      }
      clearTimers();
      killChild("SIGTERM");
      killTimer = setTimeout(() => killChild("SIGKILL"), TERM_GRACE_MS);
      // Safety net: never hang even if a detached OpenSSH [mux] daemon keeps stdio FDs open.
      forceSettleTimer = setTimeout(() => {
        settle({ exitCode: exitInfo.exitCode, exitSignal: exitInfo.exitSignal ?? "SIGKILL", outcome });
      }, TERM_GRACE_MS + FORCE_SETTLE_GRACE_MS);
    };

    const resetIdleTimer = () => {
      if (idleTimer) clearTimeout(idleTimer);
      if (idleTimeoutSeconds > 0 && !outcome && !exited) {
        idleTimer = setTimeout(() => interrupt("idle_timeout"), idleTimeoutSeconds * 1000);
      }
    };

    const onAbort = () => interrupt("aborted");

    if (timeoutSeconds > 0) {
      wallTimer = setTimeout(() => interrupt("timeout"), timeoutSeconds * 1000);
    }
    resetIdleTimer();
    if (signal) signal.addEventListener("abort", onAbort, { once: true });

    const armDrainTimer = () => {
      if (drainTimer) clearTimeout(drainTimer);
      drainTimer = setTimeout(settleAfterExit, EXIT_PIPE_IDLE_MS);
    };

    const receive = (chunk, stream) => {
      if (settled) return;
      if (exited) armDrainTimer();
      else resetIdleTimer();
      onData?.(chunk, stream);
    };
    child.stdout?.on("data", (chunk) => receive(chunk, "stdout"));
    child.stderr?.on("data", (chunk) => receive(chunk, "stderr"));
    child.stdout?.once("end", () => {
      stdoutEnded = true;
      maybeFinishDrain();
    });
    child.stderr?.once("end", () => {
      stderrEnded = true;
      maybeFinishDrain();
    });

    child.once("error", (error) => {
      if (settled) return;
      settled = true;
      clearTimers();
      if (signal) signal.removeEventListener("abort", onAbort);
      destroyStreams();
      rejectPromise(error);
    });

    // Drain inherited pipes while output arrives. The wall deadline still applies,
    // and an idle handle releases the call even if 'close' never fires.
    child.once("exit", (code, exitSignal) => {
      exited = true;
      if (idleTimer) clearTimeout(idleTimer);
      exitInfo = { exitCode: code, exitSignal: exitSignal ?? undefined };
      if (outcome || (stdoutEnded && stderrEnded)) {
        settleAfterExit();
        return;
      }
      armDrainTimer();
    });
  });
}

async function runAuthenticatedProcess(spawnProcess, command, args, settings) {
  const { onData, signal, timeoutSeconds } = settings;
  const deadline = timeoutSeconds > 0 ? performance.now() + timeoutSeconds * 1000 : Infinity;
  // OpenSSH logs its own authentication errors here. Remote stderr stays on
  // the pipe, so a user script can never cause an SSH execution retry.
  const logDir = command === "ssh" ? await mkdtemp(join(tmpdir(), "pi-win-ssh-")) : undefined;
  try {
    for (let attempt = 0; ; attempt++) {
      const logPath = logDir ? join(logDir, `attempt-${attempt}.log`) : undefined;
      const scpStderr = [];
      let scpBytes = 0;
      let hadOutput = false;
      const result = await spawnProcess(command, logPath ? ["-E", logPath, ...args] : args, {
        ...settings,
        timeoutSeconds: deadline === Infinity ? timeoutSeconds : Math.max(0.001, (deadline - performance.now()) / 1000),
        onData: (chunk, stream) => {
          if (!logPath && !hadOutput && stream === "stderr" && scpBytes + chunk.length <= 4096) {
            scpStderr.push(Buffer.from(chunk));
            scpBytes += chunk.length;
          } else {
            hadOutput = true;
            for (const pending of scpStderr.splice(0)) onData?.(pending, "stderr");
            onData?.(chunk, stream);
          }
        },
      });
      const diagnostic = logPath ? await readFile(logPath).catch((error) => {
        if (error.code === "ENOENT") return Buffer.alloc(0);
        throw error;
      }) : Buffer.concat(scpStderr);
      const rejected = result.outcome === "exited" && (result.exitCode === 255 || (!logPath && result.exitCode === 1)) &&
        !hadOutput && SSH_AUTH_DENIED.test(diagnostic.toString("utf8"));
      const backoff = 250 * (attempt + 1);
      if (!rejected || attempt >= 2 || signal?.aborted || performance.now() + backoff >= deadline) {
        if (diagnostic.length) onData?.(diagnostic, "stderr");
        return result;
      }
      try { await delay(backoff, undefined, { signal }); }
      catch (error) {
        if (signal?.aborted) return { outcome: "aborted", exitCode: null };
        throw error;
      }
    }
  } finally {
    if (logDir) await rm(logDir, { recursive: true, force: true });
  }
}

async function runSimpleSubprocess(spawnProcess, command, args, timeoutSeconds, signal, maximumBytes = 1024 * 1024) {
  let received = 0;
  const stdoutChunks = [];
  const stderrChunks = [];
  const result = await runAuthenticatedProcess(spawnProcess, command, args, {
    signal, timeoutSeconds,
    idleTimeoutSeconds: 0,
    onData: (chunk, stream) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      received += buf.length;
      if (received > maximumBytes) return;
      if (stream === "stdout") stdoutChunks.push(buf);
      else stderrChunks.push(buf);
    },
  });
  if (received > maximumBytes) throw new Error("Remote transport response exceeded its byte limit");
  return {
    ...result,
    stdout: Buffer.concat(stdoutChunks).toString("utf8"),
    stderr: Buffer.concat(stderrChunks).toString("utf8"),
  };
}

async function discoverWindowsShell(target, preference, { spawnProcess, hostDefaults, signal, remainingTime }) {
  let cache = hostDefaults && discoveredShells.get(hostDefaults);
  if (hostDefaults && !cache) {
    cache = new Map();
    discoveredShells.set(hostDefaults, cache);
  }
  const key = JSON.stringify([target.host, target.user, target.port, preference]);
  const previous = cache?.get(key);
  if (previous && previous.expires > performance.now()) return previous.shell;

  const probe = [
    "$ErrorActionPreference='Stop'",
    "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)",
    "function Find-Shell($name,$root,$relative){",
    "  $found=(Get-Command -Name $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source",
    "  if($found){return $found}",
    "  if($root){$path=Join-Path $root $relative;if(Test-Path -LiteralPath $path -PathType Leaf){return $path}}",
    "}",
    "$path=$null;$version=$null",
    ...(preference !== "powershell" ? ["$path=Find-Shell 'pwsh.exe' $env:ProgramFiles 'PowerShell\\7\\pwsh.exe'"] : []),
    ...(preference !== "pwsh" ? ["if(!$path){$path=Find-Shell 'powershell.exe' $env:SystemRoot 'System32\\WindowsPowerShell\\v1.0\\powershell.exe'}"] : []),
    "if($path){",
    "  if($path -ieq (Join-Path $PSHOME 'powershell.exe')){$version=$PSVersionTable.PSVersion.ToString()}",
    "  else{$version=& $path -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.ToString()';if($LASTEXITCODE -ne 0){throw 'PowerShell version probe failed'}}",
    "}",
    "Write-Output ('__PI_WIN_SHELL__'+(@{executable=$path;version=$version}|ConvertTo-Json -Compress))",
  ].join("\n");
  const encoded = encodePowerShellCommand(probe);
  const run = (bootstrap) => runSimpleSubprocess(spawnProcess, "ssh", buildSshArgs({
    ...target, remoteCommand: `${bootstrap} -NoProfile -NonInteractive -EncodedCommand ${encoded}`,
  }), remainingTime(SSH_CONNECT_TIMEOUT_SECONDS), signal, 16 * 1024);

  let reply = await run("powershell.exe");
  if (reply.outcome === "exited" && reply.exitCode !== 0 && reply.exitCode !== 255) {
    reply = await run(WINDOWS_POWERSHELL_BOOTSTRAP);
  }
  if (reply.outcome !== "exited" || reply.exitCode !== 0) {
    const status = reply.exitCode === 255 ? sshFailureHint(target.user) : "Could not resolve PowerShell on the Windows host";
    const sshExit = shellExitDetails(reply);
    throw Object.assign(new Error([status, reply.stderr.trim()].filter(Boolean).join("\n")), {
      resultDetails: { shellExit: { ...sshExit, code: null }, windowsSsh: { ...target, sshExit } },
    });
  }
  const marker = /^__PI_WIN_SHELL__(.*)$/m.exec(reply.stdout);
  if (!marker) throw new Error("Invalid Windows PowerShell discovery response");
  const shell = JSON.parse(marker[1]);
  if (shell?.executable === null) throw new Error(`PowerShell selection '${preference}' was not found on the Windows host`);
  if (typeof shell?.executable !== "string" || !/^[a-z]:\\[^"%<>|?*\x00-\x1f]+\.exe$/i.test(shell.executable) || typeof shell.version !== "string" ||
      !/^\d+(?:\.\d+)+(?:[-+][A-Za-z0-9.-]+)?$/.test(shell.version)) {
    throw new Error("Invalid Windows PowerShell executable or version");
  }
  cache?.set(key, { shell, expires: performance.now() + SHELL_CACHE_MS });
  return shell;
}

export function resolveTargetConnection(params, hostDefaults) {
  const host = validateNonEmptyLine(params?.host, "host", { forbidLeadingDash: true });
  const remembered = hostDefaults?.get(host);
  const userExplicit = params?.user !== undefined;
  const user = userExplicit
    ? validateNonEmptyLine(params.user, "user", { allowSpaces: true, forbidQuotes: true, forbidLeadingDash: true })
    : remembered?.user;
  const port = params?.port !== undefined ? validatePort(params.port) : remembered?.port;
  return { host, user, port, userExplicit, reusedUser: !userExplicit && user !== undefined };
}

function rememberTargetConnection(hostDefaults, { host, user, port }) {
  if (!hostDefaults) return;
  const current = hostDefaults.get(host) ?? {};
  const next = {
    ...(user !== undefined ? { user } : current.user !== undefined ? { user: current.user } : {}),
    ...(port !== undefined ? { port } : current.port !== undefined ? { port: current.port } : {}),
  };
  if (next.user !== undefined || next.port !== undefined) hostDefaults.set(host, next);
}

export function resolveIdleTimeoutSeconds(explicitTimeout, explicitIdleTimeout) {
  if (explicitIdleTimeout !== undefined) {
    return validateTimeout(explicitIdleTimeout, DEFAULT_WINDOWS_IDLE_TIMEOUT_SECONDS, "idle_timeout");
  }
  if (explicitTimeout !== undefined && explicitTimeout > 0) {
    return Math.min(validateTimeout(explicitTimeout, DEFAULT_WINDOWS_IDLE_TIMEOUT_SECONDS, "timeout"), MAX_AUTO_IDLE_TIMEOUT_SECONDS);
  }
  return DEFAULT_WINDOWS_IDLE_TIMEOUT_SECONDS;
}

function createWindowsOutput() {
  const streams = {
    stdout: { tail: Buffer.alloc(0), truncated: false },
    stderr: { tail: Buffer.alloc(0), truncated: false },
  };
  const format = (name, final) => {
    const { tail, truncated } = streams[name];
    let start = 0;
    // A bounded tail can start inside a UTF-8 character.
    if (truncated) {
      while (start < tail.length && (tail[start] & 0xc0) === 0x80) start++;
    }
    const text = new TextDecoder("utf-8").decode(tail.subarray(start), { stream: !final });
    return truncated ? "[... output truncated ...]\n" + text : text;
  };
  const snapshot = (final) => {
    const stdout = format("stdout", final);
    const stderr = format("stderr", final);
    let text = stdout;
    if (stderr) {
      const prefix = stdout ? "[stdout]\n" + stdout + (stdout.endsWith("\n") ? "" : "\n") : "";
      text = prefix + "[stderr]\n" + stderr;
    }
    return { text, details: {} };
  };
  return {
    append(stream, data) {
      if (stream !== "stdout" && stream !== "stderr") throw new Error("Unknown Windows output stream");
      const state = streams[stream];
      const chunk = Buffer.isBuffer(data) ? data : Buffer.from(data);
      const overflow = state.tail.length + chunk.length - STREAM_TAIL_BYTES;
      if (overflow > 0) state.truncated = true;
      state.tail = Buffer.concat([
        state.tail.subarray(Math.max(overflow, 0)),
        chunk.subarray(Math.max(overflow - state.tail.length, 0)),
      ]);
    },
    snapshot: () => snapshot(false),
    finish: () => snapshot(true),
  };
}

function shellExitDetails({ exitCode, exitSignal, outcome }) {
  return {
    code: exitCode ?? null,
    outcome: outcome === "idle_timeout" ? "timeout" : outcome,
    ...(exitSignal ? { signal: exitSignal } : {}),
    ...(outcome === "idle_timeout" || outcome === "timeout"
      ? { timeoutKind: outcome === "idle_timeout" ? "idle" : "wall" }
      : {}),
  };
}

function sshFailureHint(user) {
  return user === undefined
    ? "SSH transport failed (exit code 255). Note: 'user' was omitted so SSH defaulted to your local Linux username; pass the Windows SSH username via 'user'."
    : "SSH transport failed (exit code 255 — check host reachability, key auth, or username)";
}

function readExitReceipt(runId, onStderr) {
  const prefix = exitReceiptPrefix(runId);
  let pending = "";
  let code;
  const emit = (text) => {
    if (text.length) onStderr(Buffer.from(text, "latin1"));
  };
  return {
    get code() { return code; },
    push(chunk) {
      const text = pending + Buffer.from(chunk).toString("latin1");
      pending = "";
      const start = text.lastIndexOf(prefix);
      const end = start === -1 ? -1 : text.indexOf("\x1f", start + prefix.length);
      if (end !== -1) {
        const value = text.slice(start + prefix.length, end);
        if (/^-?\d{1,10}$/.test(value)) {
          code = Number(value);
          emit(text.slice(0, start) + text.slice(end + 1));
          return;
        }
      }
      // Hold only a possible split receipt, preserving all other bytes unchanged.
      const candidate = text.lastIndexOf("\x1e");
      if (candidate !== -1) {
        const tail = text.slice(candidate);
        if (prefix.startsWith(tail) || (tail.startsWith(prefix) && /^-?\d{0,10}$/.test(tail.slice(prefix.length)))) {
          pending = tail;
          emit(text.slice(0, candidate));
          return;
        }
      }
      emit(text);
    },
    finish() { emit(pending); },
  };
}

async function fileInfo(path, readStat = stat) {
  try { return await readStat(path); }
  catch (error) { if (error.code !== "ENOENT") throw error; }
}

let publication = Promise.resolve();

async function planDownload(source, target, recursive, steps) {
  const incoming = await lstat(source);
  const previous = await fileInfo(target, lstat);
  if (incoming.isDirectory() && recursive) {
    if (previous && !previous.isDirectory()) throw new Error("Expected a directory at " + target);
    const children = (await readdir(source)).sort();
    const childSteps = previous ? steps : [];
    for (const child of children) {
      await planDownload(join(source, child), join(target, child), recursive, childSteps);
    }
    if (!previous) steps.push({ source, target, directory: true });
    return;
  }
  if (!incoming.isFile() || (previous && !previous.isFile())) {
    throw new Error("Expected a regular downloaded file at " + target);
  }
  if (previous) await chmod(source, previous.mode & 0o777);
  steps.push({ source, target, previous });
}

// Transfer into a private sibling directory so a failed download cannot truncate
// a previous file. Keep scp's directory-target and wildcard semantics.
async function stageDownload(destination, recursive) {
  const existing = await fileInfo(destination);
  if (existing && !existing.isDirectory() && !existing.isFile()) {
    throw new Error("Download destination must be a regular file or directory");
  }
  const resolved = existing ? await realpath(destination) : destination;
  const directoryTarget = existing?.isDirectory();
  const parent = directoryTarget ? resolved : dirname(resolved);
  if (!existing) await mkdir(parent, { recursive: true });
  const tempDir = await mkdtemp(join(parent, ".pi-download-"));
  const path = join(tempDir, "payload");
  try {
    if (directoryTarget) await mkdir(path);
  } catch (error) {
    await rm(tempDir, { recursive: true, force: true });
    throw error;
  }
  let preserveStage = false;
  const publish = async (signal) => {
    const steps = [];
    if (directoryTarget) {
      for (const entry of (await readdir(path)).sort()) {
        await planDownload(join(path, entry), join(resolved, entry), recursive, steps);
      }
    } else {
      await planDownload(path, resolved, recursive, steps);
    }
    const applied = [];
    try {
      for (const [index, step] of steps.entries()) {
        signal?.throwIfAborted();
        const backup = step.previous ? join(tempDir, "backup-" + index) : undefined;
        if (backup) await link(step.target, backup);
        await rename(step.source, step.target);
        applied.push({ ...step, backup });
      }
    } catch (error) {
      const failures = [];
      for (const { source, target, backup, directory } of applied.reverse()) {
        try {
          if (backup) await rename(backup, target);
          else if (directory) await rename(target, source);
          else await unlink(target);
        } catch (rollbackError) {
          failures.push(rollbackError);
        }
      }
      if (failures.length) {
        preserveStage = true;
        throw new AggregateError([error, ...failures], "Download rollback failed. Recovery files are in " + tempDir);
      }
      throw error;
    }
  };
  return {
    path,
    publish(signal) {
      const result = publication.then(() => publish(signal));
      publication = result.catch(() => {});
      return result;
    },
    async cleanup() {
      if (!preserveStage) await rm(tempDir, { recursive: true, force: true });
    },
  };
}

export async function executeWindowsCopy(params, {
  cwd = process.cwd(),
  signal,
  onUpdate,
  spawnProcess = defaultSpawnProcess,
  createOutput = createWindowsOutput,
  statPath = stat,
  hostDefaults,
} = {}) {
  const { host, user, port, userExplicit } = resolveTargetConnection(params, hostDefaults);
  const direction = params?.direction;
  if (direction !== "upload" && direction !== "download") {
    throw new Error("direction must be 'upload' or 'download'");
  }
  const localRaw = validateNonEmptyLine(params?.local_path, "local_path", { allowSpaces: true });
  if (isWindowsLocalPathError(localRaw)) {
    throw new Error(`local_path looks like a Windows path ('${localRaw}'); pass a Linux local path such as '/tmp/file'`);
  }
  const remotePath = validateNonEmptyLine(params?.remote_path, "remote_path", { allowSpaces: true });
  const recursive = Boolean(params?.recursive);
  const timeoutSeconds = validateTimeout(params?.timeout, DEFAULT_WINDOWS_COPY_TIMEOUT_SECONDS, "timeout");
  const localPath = resolve(cwd, localRaw);

  if (direction === "upload") {
    const info = await statPath(localPath).catch(() => null);
    if (!info) throw new Error(`Local path does not exist: ${localPath}`);
    if (info.isDirectory() && !recursive) {
      throw new Error(`Local path is a directory; set recursive: true to upload: ${localPath}`);
    }
  }

  const startedAt = Date.now();
  let download;
  let result;
  let snapshot;
  let phase = "stage";
  const progress = (text, details = {}) => {
    try { onUpdate?.({ text, details: { ...details, windowsCopy: { phase, direction, host } } }); }
    catch { /* Progress observers do not participate in the transfer. */ }
  };
  try {
    if (signal?.aborted) throw new Error("File transfer aborted");
    download = direction === "download" ? await stageDownload(localPath, recursive) : undefined;
    const args = buildScpArgs({ host, user, port, direction,
      localPath: download?.path ?? localPath, remotePath, recursive });
    phase = "transfer";
    const output = createOutput();
    progress(direction === "download" ? "Downloading files" : "Uploading files");
    let lastUpdate = -Infinity;
    try {
      result = await runAuthenticatedProcess(spawnProcess, "scp", args, {
        signal,
        timeoutSeconds,
        idleTimeoutSeconds: timeoutSeconds,
        onData: (chunk, stream) => {
          output.append(stream, chunk);
          if (onUpdate && performance.now() - lastUpdate >= 100) {
            lastUpdate = performance.now();
            const update = output.snapshot();
            progress(update.text, update.details);
          }
        },
      });
    } finally {
      snapshot = await (output.finishAsync?.() ?? output.finish());
    }
    if (result.outcome !== "exited" || result.exitCode !== 0) {
      let status = result.outcome === "aborted"
        ? "File transfer aborted"
        : result.outcome === "timeout" || result.outcome === "idle_timeout"
          ? `File transfer timed out after ${timeoutSeconds} seconds`
          : result.outcome === "signaled" ? `scp terminated by signal ${result.exitSignal}`
            : `scp exited with code ${result.exitCode}`;
      if (!userExplicit && user === undefined && /Permission denied/i.test(snapshot.text)) {
        status += ". Note: 'user' was omitted so scp used your local Linux username; pass the Windows SSH username via 'user'.";
      }
      const text = [snapshot.text, status].filter(Boolean).join("\n\n");
      throw new Error(text);
    }
    if (signal?.aborted) throw new Error("File transfer aborted");
    if (download) {
      phase = "publish";
      progress("Publishing downloaded files");
      await download.publish(signal);
    }
  } catch (error) {
    const shellExit = result && phase === "transfer" && !signal?.aborted
      ? shellExitDetails(result) : { code: null, outcome: signal?.aborted ? "aborted" : "error" };
    if (error instanceof Error) {
      error.resultDetails = { ...snapshot?.details, shellExit, windowsCopy: { phase, direction, host } };
    }
    throw error;
  } finally {
    await download?.cleanup();
  }
  const elapsedMs = Date.now() - startedAt;
  rememberTargetConnection(hostDefaults, { host, user, port });
  let sizeInfo = "";
  const statInfo = await statPath(localPath).catch(() => null);
  if (statInfo && statInfo.isFile()) sizeInfo = ` (${statInfo.size} bytes)`;
  const arrow = direction === "upload"
    ? `${localPath} -> ${host}:${normalizeWindowsScpPath(remotePath)}`
    : `${host}:${normalizeWindowsScpPath(remotePath)} -> ${localPath}`;
  return {
    text: `Transferred ${arrow}${sizeInfo} in ${elapsedMs}ms.`,
    details: { direction, host, localPath, remotePath, bytes: statInfo?.isFile() ? statInfo.size : undefined,
      elapsedMs, shellExit: shellExitDetails(result) },
  };
}

export const JOB_ACTIONS = Object.freeze(["status", "output", "wait", "cancel", "list", "prune"]);
export const MAX_JOB_OUTPUT_BYTES = 8192;
export const MAX_JOB_WAIT_SECONDS = 60;
function integerOption(value, fallback, minimum, maximum, name) {
  const result = value ?? fallback;
  if (!Number.isSafeInteger(result) || result < minimum || result > maximum) {
    throw new RangeError(`${name} must be an integer from ${minimum} through ${maximum}`);
  }
  return result;
}

function decodeJobLog(page, offset, maxBytes) {
  if (!page || !Number.isSafeInteger(page.length) || page.length < offset ||
      typeof page.data !== "string" || page.data.length > Math.ceil(maxBytes / 3) * 4) {
    throw new Error("Invalid Windows job log response");
  }
  const bytes = Buffer.from(page.data, "base64");
  if (bytes.length > Math.min(maxBytes, page.length - offset) || bytes.toString("base64") !== page.data) {
    throw new Error("Invalid Windows job log page");
  }
  // Streaming decode leaves an incomplete UTF-8 character for the next cursor.
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes, { stream: true });
  return { text, next: offset + Buffer.byteLength(text), length: page.length };
}

async function windowsJobAction(params, { host, user, port, hostDefaults, signal, spawnProcess, resolveShell }) {
  const { job_action: action, job_id: jobId } = params;
  for (const name of ["script", "script_file", "cwd", "mode", "idle_timeout"]) {
    if (params[name] !== undefined) throw new Error(`${name} cannot be combined with job_action`);
  }
  if (action !== "output" && [params.stdout_offset, params.stderr_offset, params.max_bytes].some((value) => value !== undefined)) {
    throw new Error("Stream offsets and max_bytes apply to job_action output");
  }
  if (params.wait_timeout !== undefined && action !== "wait") throw new Error("wait_timeout applies to job_action wait");
  const indexOptions = [params.job_limit, params.job_offset, params.older_than];
  if (action === "list" || action === "prune") {
    return windowsJobIndex(params, { host, user, port }, { hostDefaults, signal, spawnProcess, resolveShell });
  }
  if (indexOptions.some((value) => value !== undefined)) throw new Error("Job index options apply to list or prune");
  if (!JOB_ACTIONS.includes(action) || typeof jobId !== "string" || !/^pi-[a-f0-9]{12}$/.test(jobId)) {
    throw new Error("Provide job_action and the job_id returned by a detached Windows run");
  }
  const outOffset = integerOption(params.stdout_offset, 0, 0, Number.MAX_SAFE_INTEGER, "stdout_offset");
  const errOffset = integerOption(params.stderr_offset, 0, 0, Number.MAX_SAFE_INTEGER, "stderr_offset");
  const maxBytes = integerOption(params.max_bytes, 2048, 4, MAX_JOB_OUTPUT_BYTES, "max_bytes");
  const waitSeconds = params.wait_timeout ?? (action === "wait" ? 10 : 0);
  if (!Number.isFinite(waitSeconds) || waitSeconds < 0 || waitSeconds > MAX_JOB_WAIT_SECONDS) {
    throw new Error(`wait_timeout must be between 0 and ${MAX_JOB_WAIT_SECONDS} seconds`);
  }
  const preference = validateShellPreference(params.shell);
  const timeout = validateTimeout(params.timeout, Math.max(DEFAULT_WINDOWS_TIMEOUT_SECONDS, waitSeconds + SSH_CONNECT_TIMEOUT_SECONDS + 2), "timeout");
  const deadline = timeout > 0 ? performance.now() + timeout * 1000 : Infinity;
  const remainingTime = (phaseLimit = Infinity) => {
    const remaining = Math.min(phaseLimit, (deadline - performance.now()) / 1000);
    if (remaining <= 0) throw new Error(`Windows job ${action} timed out`);
    return Number.isFinite(remaining) ? remaining : 0;
  };
  const shell = await resolveShell({ host, user, port }, preference, { spawnProcess, hostDefaults, signal, remainingTime });
  const scriptPath = `${DEFAULT_WINDOWS_STAGE_DIR}\\bg-${jobId}.control.ps1`;
  const remoteCommand = `${windowsExecutable(shell.executable)} -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ${scriptPath} ${action} ${outOffset} ${errOffset} ${maxBytes} ${waitSeconds}`;
  const args = buildSshArgs({ host, user, port, remoteCommand });
  const reply = await runSimpleSubprocess(spawnProcess, "ssh", args, remainingTime(), signal, 128 * 1024);
  if (reply.outcome !== "exited" || reply.exitCode !== 0) {
    throw new Error(`Windows job ${action} failed (${reply.outcome}${reply.exitCode == null ? "" : ` ${reply.exitCode}`}): ${reply.stderr.trim()}`);
  }
  let result;
  try { result = JSON.parse(reply.stdout); } catch { throw new Error("Invalid Windows job status response"); }
  if (!result || !["starting", "running", "completed", "failed", "cancelled", "lost"].includes(result.state) ||
      (["completed", "failed"].includes(result.state) ? !Number.isSafeInteger(result.exit_code) : result.exit_code !== null)) {
    throw new Error("Invalid Windows job status response");
  }
  const out = decodeJobLog(result.stdout, outOffset, maxBytes);
  const err = decodeJobLog(result.stderr, errOffset, maxBytes);
  const details = {
    job_id: jobId, status: result.state, exit_code: result.exit_code,
    stdout_bytes: out.length, stderr_bytes: err.length,
    ...(action === "output" ? { next_stdout_offset: out.next, next_stderr_offset: err.next,
      has_more: out.next < out.length || err.next < err.length } : {}),
  };
  rememberTargetConnection(hostDefaults, { host, user, port });
  const content = [JSON.stringify(details)];
  if (out.text) content.push("[stdout]\n" + out.text);
  if (err.text) content.push("[stderr]\n" + err.text);
  return { text: content.join("\n"), details: { ...details, windowsSsh: { host, user, port, shell, sshExit: shellExitDetails(reply) } } };
}

async function windowsJobIndex(params, target, options) {
  const prune = params.job_action === "prune";
  const id = params.job_id;
  if (id !== undefined && (!prune || typeof id !== "string" || !/^pi-[a-f0-9]{12}$/.test(id))) {
    throw new Error("Only job_action 'prune' accepts an optional job_id when enumerating jobs");
  }
  if (prune && params.job_offset !== undefined) throw new Error("job_offset applies to job_action list");
  if (!prune && params.older_than !== undefined) throw new Error("older_than applies to job_action prune");
  const limit = integerOption(params.job_limit, 50, 1, 100, "job_limit");
  const offset = integerOption(params.job_offset, 0, 0, 1000000, "job_offset");
  const age = integerOption(params.older_than, 7 * 86400, 0, 10 * 365 * 86400, "older_than");
  const script = [
    "$ErrorActionPreference = 'Stop'",
    JOB_STATE,
    `$stage = ${psSingleQuote(DEFAULT_WINDOWS_STAGE_DIR)}`,
    `$filter = ${psSingleQuote(id ? `bg-${id}.control.ps1` : "bg-pi-*.control.ps1")}`,
    "$rows = [Collections.Generic.List[object]]::new()",
    "if (Test-Path -LiteralPath $stage -PathType Container) {",
    "  $files = @(Get-ChildItem -LiteralPath $stage -Filter $filter -File | Where-Object { $_.Name -cmatch '^bg-pi-[0-9a-f]{12}\\.control\\.ps1$' } | Sort-Object LastWriteTimeUtc, Name -Descending)",
    ...(prune ? [`  $cutoff = [DateTime]::UtcNow.AddSeconds(-${age})`, `  $private = ${WINDOWS_PRIVATE_DIR}`] : []),
    `  foreach ($file in @($files | Select-Object -Skip ${offset}${prune ? "" : ` -First ${limit}`})) {`,
    "    $base = Join-Path $stage $file.Name.Substring(0, $file.Name.Length - '.control.ps1'.Length)",
    "    $row = [ordered]@{ job_id = $file.Name.Substring(3, 15); status = 'unknown'; exit_code = $null; created_at = $file.LastWriteTimeUtc.ToString('o') }",
    "    try {",
    "      $state = Read-JobState",
    "      if ($state.process) { $state.process.Dispose() }",
    "      $row.status = $state.state; $row.exit_code = $state.exit_code",
    ...(prune ? [
      "      if ($state.state -notin @('completed','failed','cancelled','lost')) { continue }",
      '      $members = @("$base.out", "$base.err", "$base.rc", "$base.cancelled", "$base.identity", "$base.spawned", $file.FullName)',
      "      $recent = $members | Where-Object { [IO.File]::Exists($_) -and [IO.File]::GetLastWriteTimeUtc($_) -gt $cutoff } | Select-Object -First 1",
      "      if ($recent) { continue }",
      "      if ([IO.Directory]::Exists($private)) {",
      '        Get-ChildItem -LiteralPath $private -Filter "bg-$($row.job_id).session-*" -File |',
      "          Where-Object { $_.Name -cmatch '^bg-pi-[a-f0-9]{12}\\.session-pi-[a-f0-9]{12}\\.(request|tmp|ps1|out|err|rc|rc\\.tmp)$' } | Remove-Item -Force",
      "      }",
      "      # Remove the launch claim last so a retry cannot race removal of the old runner.",
      "      foreach ($suffix in @('out','err','ps1.user.ps1','ps1','pid','rc.tmp','identity.tmp','spawned.tmp','control.ps1.tmp','rc','cancelled','identity','spawned','control.ps1','launch')) {",
      '        $path = "$base.$suffix"',
      "        if ([IO.File]::Exists($path)) { Remove-Item -LiteralPath $path -Force -ErrorAction Stop }",
      "      }",
      "      $row.removed = $true",
    ] : []),
    "    } catch { $row.error = $_.Exception.Message.Substring(0, [Math]::Min(160, $_.Exception.Message.Length)) }",
    "    $rows.Add($row)",
    `    if ($rows.Count -ge ${limit}) { break }`,
    "  }",
    "}",
    "Write-Output ('__PI_JOB_INDEX__' + (ConvertTo-Json -InputObject $rows.ToArray() -Compress -Depth 3))",
  ].join("\n");
  const response = await executeWindowsCommand({ ...target, shell: params.shell, timeout: params.timeout, script }, options);
  const marker = /^__PI_JOB_INDEX__(.*)$/m.exec(response.text);
  if (!marker) throw new Error("Invalid Windows job index response");
  const jobs = JSON.parse(marker[1]);
  const details = { jobs, ...(prune ? { removed: jobs.filter((job) => job.removed).length }
    : { next_offset: jobs.length === limit ? offset + jobs.length : null }) };
  return { text: JSON.stringify(details), details };
}

async function captureWindowsDesktop(params, { target, controlBaseDir, makeRunId, signal, ...options }) {
  if (params.script !== undefined || params.script_file !== undefined || params.cwd !== undefined) {
    throw new Error("mode 'screenshot' takes the Windows target without a script or cwd");
  }
  const timeout = validateTimeout(params.timeout, DEFAULT_WINDOWS_TIMEOUT_SECONDS, "timeout");
  const started = performance.now();
  const name = `capture-${makeRunId()}.png`;
  const profilePath = `(Join-Path ${WINDOWS_PRIVATE_DIR} ${psSingleQuote(name)})`;
  const localDir = await mkdtemp(join(controlBaseDir, "pi-win-capture-"));
  const localPath = join(localDir, "desktop.png");
  const capture = [
    "$ErrorActionPreference = 'Stop'",
    `$null = [IO.Directory]::CreateDirectory(${WINDOWS_PRIVATE_DIR})`,
    `$path = ${profilePath}`,
    "Add-Type -AssemblyName System.Windows.Forms, System.Drawing",
    "$area = [Windows.Forms.SystemInformation]::VirtualScreen",
    "if ($area.Width -lt 1 -or $area.Height -lt 1 -or [long]$area.Width * $area.Height -gt 64000000) { throw 'Unsupported desktop size.' }",
    "$screen = [Drawing.Bitmap]::new($area.Width, $area.Height, [Drawing.Imaging.PixelFormat]::Format24bppRgb)",
    "try {",
    "  $graphics = [Drawing.Graphics]::FromImage($screen)",
    "  try { $graphics.CopyFromScreen($area.Left, $area.Top, 0, 0, $area.Size) } finally { $graphics.Dispose() }",
    "  $scale = [Math]::Min(1.0, [Math]::Min(1920.0 / $area.Width, 1080.0 / $area.Height))",
    "  $scaled = [Drawing.Bitmap]::new($screen, [Math]::Max(1,[int]($area.Width * $scale)), [Math]::Max(1,[int]($area.Height * $scale)))",
    "  try { $scaled.Save($path, [Drawing.Imaging.ImageFormat]::Png) } finally { $scaled.Dispose() }",
    "} finally { $screen.Dispose() }",
    "Write-Output ('__PI_WIN_SCREENSHOT__' + $path)",
  ].join("\n");
  const execution = { ...options, controlBaseDir, signal };
  const shell = params.shell;
  let remotePath;
  try {
    const captured = await executeWindowsCommand({ ...target, shell, mode: "desktop", script: capture,
      timeout, idle_timeout: params.idle_timeout }, execution);
    const path = /^__PI_WIN_SCREENSHOT__([^\r\n]+)$/m.exec(captured.text)?.[1];
    if (!path || !/^[a-z]:\\/i.test(path) || !path.endsWith(`\\PiWindowsTools\\${name}`)) {
      throw new Error("Windows desktop capture did not report its output file");
    }
    remotePath = path;
    const remaining = timeout && timeout - (performance.now() - started) / 1000;
    if (timeout && remaining <= 0) throw new Error("Windows desktop capture timed out");
    await executeWindowsCopy({ ...target, direction: "download", remote_path: remotePath, local_path: localPath,
      timeout: remaining }, { ...options, signal });
    if ((await stat(localPath)).size > 9 * 1024 * 1024) throw new Error("Windows desktop capture exceeded the image size limit");
    const png = await readFile(localPath, { signal });
    if (png.subarray(0, 8).toString("hex") !== "89504e470d0a1a0a") {
      throw new Error("Windows desktop capture did not produce a PNG image");
    }
    return {
      text: "Captured the active Windows desktop.",
      image: { mimeType: "image/png", data: png.toString("base64") },
      details: { ...captured.details, windowsSsh: { ...captured.details.windowsSsh, mode: "screenshot" } },
    };
  } finally {
    const script = `Remove-Item -LiteralPath ${remotePath ? psSingleQuote(remotePath) : profilePath} -Force -EA SilentlyContinue`;
    await executeWindowsCommand({ ...target, shell, script, timeout: CLEANUP_TIMEOUT_SECONDS },
      { ...options, controlBaseDir, onUpdate: undefined }).catch(() => {});
    await rm(localDir, { recursive: true, force: true });
  }
}

function windowsSessionWorker() {
  return [
    "$ErrorActionPreference = 'Stop'",
    "$__idleLimit = " + SESSION_IDLE_MS,
    "$__encoding = [Text.UTF8Encoding]::new($false)",
    "$__scriptEncoding = [Text.UTF8Encoding]::new($true)",
    `$__stage = ${psSingleQuote(DEFAULT_WINDOWS_STAGE_DIR)}`,
    `$__mailbox = ${WINDOWS_PRIVATE_DIR}`,
    "$null = [IO.Directory]::CreateDirectory($__mailbox)",
    '$__filter = "bg-$env:PI_WIN_RUN_ID.session-*.request"',
    "$__runspace = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace()",
    "$__runspace.Open()",
    "$__ps = [System.Management.Automation.PowerShell]::Create(); $__ps.Runspace = $__runspace",
    "try {",
    "  $null = $__ps.AddCommand('Set-Location').AddParameter('LiteralPath', $__stage).AddParameter('ErrorAction', 'Stop').Invoke()",
    "  $__deadline = [DateTime]::UtcNow.AddMilliseconds($__idleLimit)",
    "  while ([DateTime]::UtcNow -lt $__deadline) {",
    "    $__file = Get-ChildItem -LiteralPath $__mailbox -File -Filter $__filter | Sort-Object CreationTimeUtc, Name | Select-Object -First 1",
    "    if (-not $__file) { Start-Sleep -Milliseconds 100; continue }",
    "    $__base = $__file.FullName.Substring(0, $__file.FullName.Length - '.request'.Length)",
    '    $__script = "$__base.ps1"',
    "    $__code = 0; $__stdout = ''; $__stderr = ''",
    "    try {",
    "      $__request = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($__file.FullName)) -ErrorAction Stop",
    "      $__ps.Commands.Clear(); $__ps.Streams.ClearStreams()",
    "      $__runspace.SessionStateProxy.SetVariable('LASTEXITCODE', 0)",
    "      if ($__request.cwd) {",
    "        $null = $__ps.AddCommand('Set-Location').AddParameter('LiteralPath', $__request.cwd).AddParameter('ErrorAction', 'Stop').AddStatement()",
    "      }",
    // Invoke a file in the persistent scope so an explicit `exit` sets LASTEXITCODE.
    "      [IO.File]::WriteAllText($__script, $__request.script, $__scriptEncoding)",
    "      $null = $__ps.AddCommand($__script, $false)",
    "      $__stdout = $__ps.Invoke() | Out-String -Width 4096",
    "      $__stderr = $__ps.Streams.Error | Out-String -Width 4096",
    "      $__code = [int]$__runspace.SessionStateProxy.GetVariable('LASTEXITCODE')",
    "    } catch { $__stderr += ($_ | Out-String); $__code = 1 }",
    "    finally { Remove-Item -LiteralPath $__script -Force -ErrorAction SilentlyContinue }",
    "    if ($__stdout.Length -gt 51200) { $__stdout = $__stdout.Substring($__stdout.Length - 51200) }",
    "    if ($__stderr.Length -gt 51200) { $__stderr = $__stderr.Substring($__stderr.Length - 51200) }",
    '    [IO.File]::WriteAllText("$__base.out", $__stdout, $__encoding)',
    '    [IO.File]::WriteAllText("$__base.err", $__stderr, $__encoding)',
    "    Remove-Item -LiteralPath $__file.FullName -Force",
    '    [IO.File]::WriteAllText("$__base.rc.tmp", [string]$__code); [IO.File]::Move("$__base.rc.tmp", "$__base.rc")',
    "    $__deadline = [DateTime]::UtcNow.AddMilliseconds($__idleLimit)",
    "  }",
    "} finally { $__ps.Dispose(); $__runspace.Dispose() }",
  ].join("\n");
}

export async function closeWindowsSessions(sessions) {
  await Promise.allSettled([...sessions.values()].map((session) => session.close()));
}

function windowsSessionKey(target, shell) {
  return JSON.stringify([target.host, target.user, target.port, shell ?? "powershell"]);
}

async function executeInWindowsSession({ target, shell, script, remoteCwd, settings, sessionStore, runId, reusedUser,
  hostDefaults, createOutput, onUpdate, spawnProcess, controlBaseDir, resolveShell }) {
  const key = windowsSessionKey(target, shell);
  const instant = performance.now();
  const remaining = () => {
    if (!settings.timeoutSeconds) return 0;
    const seconds = settings.timeoutSeconds - (performance.now() - instant) / 1000;
    if (seconds <= 0) throw new Error("Stateful Windows command timed out");
    return seconds;
  };
  const options = { hostDefaults, createOutput, spawnProcess, controlBaseDir, resolveShell };
  const run = (params, extra = {}) => executeWindowsCommand({ ...target, shell, ...params }, { ...options, ...extra });
  let session = sessionStore.get(key);
  if (session?.busy) throw new Error("This Windows session is busy. Send stateful commands in sequence.");
  if (!session) {
    session = { id: runId, started: false };
    session.close = async () => {
      if (sessionStore.get(key) === session) sessionStore.delete(key);
      try {
        await run({ job_id: session.id, job_action: "cancel", timeout: CLEANUP_TIMEOUT_SECONDS });
      } catch (error) {
        if (!error.message.includes("identity is still being published")) throw error;
        await run({ job_id: session.id, job_action: "wait", wait_timeout: 3, timeout: CLEANUP_TIMEOUT_SECONDS });
        await run({ job_id: session.id, job_action: "cancel", timeout: CLEANUP_TIMEOUT_SECONDS });
      }
    };
    sessionStore.set(key, session);
  }
  session.busy = true;
  let reused = session.started;
  let requestPathExpression;
  try {
    if (reused) {
      const status = await run({ job_id: session.id, job_action: "status", timeout: remaining() }, { signal: settings.signal });
      if (!["starting", "running"].includes(status.details.status)) {
        session.id = runId;
        session.started = false;
        reused = false;
      }
    }
    if (!session.started) {
      const launcher = await run({ job_id: session.id, mode: "daemon", script: windowsSessionWorker(), timeout: remaining() },
        { signal: settings.signal, waitForDaemonChildren: false });
      if (!["starting", "running"].includes(launcher.details.status)) throw new Error(launcher.text);
      session.shell = launcher.details.windowsSsh.shell;
      session.started = true;
    }

    const base = `${DEFAULT_WINDOWS_STAGE_DIR}\\bg-${session.id}`;
    const requestName = `bg-${session.id}.session-${runId}`;
    requestPathExpression = `Join-Path ${WINDOWS_PRIVATE_DIR} ${psSingleQuote(requestName)}`;
    const request = JSON.stringify({ script: withPowerShellExitStatus(script), cwd: remoteCwd });
    const waiter = [
      "$ErrorActionPreference = 'Stop'",
      `$base = ${psSingleQuote(base)}`,
      JOB_STATE,
      `$null = [IO.Directory]::CreateDirectory(${WINDOWS_PRIVATE_DIR})`,
      `$request = ${requestPathExpression}`,
      `[IO.File]::WriteAllText("$request.tmp", ${psSingleQuote(request)})`,
      '[IO.File]::Move("$request.tmp", "$request.request")',
      'while (-not [IO.File]::Exists("$request.rc")) {',
      "  $state = Read-JobState",
      "  if ($state.process) { $state.process.Dispose() }",
      "  if ($state.state -notin @('starting','running')) { throw 'The Windows runspace stopped.' }",
      "  Start-Sleep -Milliseconds 150",
      "}",
      '[Console]::Out.Write([IO.File]::ReadAllText("$request.out"))',
      '[Console]::Error.Write([IO.File]::ReadAllText("$request.err"))',
      '$code = [int][IO.File]::ReadAllText("$request.rc")',
      'Remove-Item -LiteralPath "$request.out", "$request.err", "$request.rc" -Force -ErrorAction SilentlyContinue',
      'exit $code',
    ].join("\n");
    try {
      const result = await run({ script: waiter, timeout: remaining(), idle_timeout: settings.idleTimeoutSeconds },
        { signal: settings.signal, onUpdate });
      result.details.windowsSsh.session_id = session.id;
      result.details.windowsSsh.reusedSession = reused;
      result.details.windowsSsh.reusedUser = reusedUser;
      result.details.windowsSsh.shell = session.shell;
      return result;
    } catch (error) {
      if (error.resultDetails?.shellExit?.outcome === "exited" && error.resultDetails.windowsSsh?.sshExit?.code === 0 &&
          Number.isInteger(error.resultDetails.shellExit.code) &&
          !error.message.includes("The Windows runspace stopped.")) {
        error.resultDetails.windowsSsh.session_id = session.id;
        error.resultDetails.windowsSsh.reusedSession = reused;
        error.resultDetails.windowsSsh.reusedUser = reusedUser;
        error.resultDetails.windowsSsh.shell = session.shell;
        throw error;
      }
      await session.close().catch(() => {});
      throw error;
    }
  } finally {
    session.busy = false;
    if (!session.started && sessionStore.get(key) === session) sessionStore.delete(key);
    if (requestPathExpression && !sessionStore.has(key)) {
      const paths = ["tmp", "request", "ps1", "out", "err", "rc", "rc.tmp"].map(ext => `"$request.${ext}"`);
      await run({ script: `$request = ${requestPathExpression}\nRemove-Item -LiteralPath ${paths.join(",")} -Force -EA SilentlyContinue`,
        timeout: CLEANUP_TIMEOUT_SECONDS }).catch(() => {});
    }
  }
}

export async function executeWindowsCommand(params, {
  cwd = process.cwd(),
  signal,
  onUpdate,
  spawnProcess = defaultSpawnProcess,
  createOutput = createWindowsOutput,
  readLocalFile = readFile,
  writeTempFile = writeFile,
  unlinkTempFile = unlink,
  controlBaseDir = tmpdir(),
  hostDefaults,
  resolveShell = discoverWindowsShell,
  sessionStore = windowsSessions,
  waitForDaemonChildren = true,
  makeRunId = () => `pi-${randomBytes(6).toString("hex")}`,
} = {}) {
  const { host, user, port, reusedUser } = resolveTargetConnection(params, hostDefaults);
  if (signal?.aborted) throw new Error("Windows command aborted");
  const stateful = params?.session ?? false;
  if (typeof stateful !== "boolean") throw new Error("session must be a boolean");
  if (params?.job_action !== undefined) {
    if (stateful || params.session_action !== undefined) throw new Error("Session options cannot be combined with job_action");
    return windowsJobAction(params, { host, user, port, hostDefaults, signal, spawnProcess, resolveShell });
  }
  if ([params?.stdout_offset, params?.stderr_offset, params?.max_bytes, params?.wait_timeout,
    params?.job_limit, params?.job_offset, params?.older_than].some((value) => value !== undefined)) {
    throw new Error("Stream offsets, max_bytes and wait_timeout require a job_action");
  }

  const mode = validateMode(params?.mode);
  if (stateful && mode !== "headless") throw new Error("session requires headless mode");
  const detached = mode === "background" || mode === "daemon";
  const requestedJob = params?.job_id;
  if (requestedJob !== undefined && (!detached || typeof requestedJob !== "string" ||
      !/^pi-[a-f0-9]{12}$/.test(requestedJob))) {
    throw new Error("To supply job_id without job_action, use mode 'background' or 'daemon' and a pi- identifier with 12 lowercase hex digits");
  }
  const preference = validateShellPreference(params?.shell);
  if (params?.session_action !== undefined) {
    if (!stateful || params.session_action !== "close" || params.script !== undefined || params.script_file !== undefined) {
      throw new Error("To close a Windows session, use session true and session_action 'close' without a script");
    }
    const session = sessionStore.get(windowsSessionKey({ host, user, port }, params.shell));
    await session?.close();
    return { text: session ? "Closed the Windows session." : "There is no open Windows session for this target.",
      details: { session_id: session?.id, status: "closed" } };
  }
  if (mode === "screenshot") {
    return captureWindowsDesktop(params, { target: { host, user, port }, controlBaseDir, makeRunId,
      signal, hostDefaults, spawnProcess, createOutput, onUpdate, writeTempFile, unlinkTempFile, resolveShell });
  }
  const remoteCwd = params?.cwd === undefined
    ? DEFAULT_WINDOWS_STAGE_DIR
    : validateNonEmptyLine(params.cwd, "cwd", { allowSpaces: true });
  const timeoutSeconds = validateTimeout(params?.timeout, DEFAULT_WINDOWS_TIMEOUT_SECONDS, "timeout");
  const idleTimeoutSeconds = resolveIdleTimeoutSeconds(params?.timeout, params?.idle_timeout);

  const startedAt = Date.now();
  const deadline = timeoutSeconds > 0 ? performance.now() + timeoutSeconds * 1000 : Infinity;
  const wallSignal = timeoutSeconds > 0 ? AbortSignal.timeout(Math.ceil(timeoutSeconds * 1000)) : undefined;
  const fileSignal = wallSignal && signal ? AbortSignal.any([wallSignal, signal]) : wallSignal ?? signal;
  const localIo = async (operation) => {
    try { return await operation(); }
    catch (error) {
      if (signal?.aborted) throw new Error("Windows command aborted", { cause: error });
      if (wallSignal?.aborted) throw new Error(`Windows command timed out after ${timeoutSeconds} seconds`, { cause: error });
      throw error;
    }
  };
  const remainingTime = (phaseLimit = Infinity) => {
    if (signal?.aborted) throw new Error("Windows command aborted");
    const remaining = Math.min(phaseLimit, (deadline - performance.now()) / 1000);
    if (remaining <= 0) throw new Error(`Windows command timed out after ${timeoutSeconds} seconds`);
    return Number.isFinite(remaining) ? remaining : 0;
  };

  const checkStageInterruption = (result) => {
    if (result.outcome === "aborted" || signal?.aborted) throw new Error("Windows command aborted");
    if (result.outcome === "timeout") throw new Error("Windows command timed out during staging");
    remainingTime();
  };
  const hasScript = typeof params?.script === "string" && params.script.trim().length > 0;
  const hasFile = typeof params?.script_file === "string" && params.script_file.trim().length > 0;
  if (hasScript === hasFile) {
    throw new Error("Provide exactly one of 'script' or 'script_file'");
  }

  let scriptContent;
  if (hasFile) {
    const localScriptPath = resolve(cwd, validateNonEmptyLine(params.script_file, "script_file", { allowSpaces: true }));
    scriptContent = await localIo(() => readLocalFile(localScriptPath, { encoding: "utf8", signal: fileSignal }));
    if (!scriptContent.trim()) throw new Error(`Script file is empty: ${localScriptPath}`);
  } else {
    scriptContent = params.script;
  }

  if (!detached && hasLongWindowsSleep(scriptContent)) {
    throw new Error(WINDOWS_LONG_SLEEP_ERROR);
  }
  if (isBulkKillSshShell(scriptContent)) {
    throw new Error(WINDOWS_BULK_KILL_SHELL_ERROR);
  }
  if (isCmdSubshellUsage(scriptContent)) {
    throw new Error(WINDOWS_CMD_SUBSHELL_ERROR);
  }

  const runId = requestedJob ?? makeRunId();
  const stageDir = DEFAULT_WINDOWS_STAGE_DIR;
  if (stateful) {
    return executeInWindowsSession({ target: { host, user, port }, shell: params.shell, script: scriptContent,
      remoteCwd: params.cwd === undefined ? undefined : remoteCwd, sessionStore, runId, reusedUser,
      settings: { signal, timeoutSeconds: remainingTime(), idleTimeoutSeconds }, hostDefaults, createOutput,
      onUpdate, spawnProcess, controlBaseDir, resolveShell });
  }

  // Inline via -EncodedCommand for short headless scripts; stage the full wrapper .ps1
  // via scp whenever encoded length exceeds the safe Windows cmd.exe CLI limit (or desktop mode).
  let wrapRemotePath;
  let remoteCommand;
  const inlineWrapper = mode === "headless"
    ? buildHeadlessWrapper({ runId, script: scriptContent, cwd: remoteCwd, stageDir })
    : null;
  const inlineEncoded = inlineWrapper ? encodePowerShellCommand(inlineWrapper) : null;
  const transport = {
    kind: "staged",
    ...(inlineEncoded !== null ? { encodedCommandChars: inlineEncoded.length } : {}),
  };
  const windowsSsh = { host, user, port, mode, runId, reusedUser, transport, ...(detached ? { job_id: runId } : {}) };
  const launchReceipt = (status) => ({ job_id: runId, status, exit_code: null, host, user, port });
  if (detached) {
    const receipt = launchReceipt("starting");
    try { onUpdate?.({ text: JSON.stringify(receipt), details: { ...receipt, windowsSsh } }); }
    catch { /* Progress observers do not participate in the launch. */ }
  }
  const runTransport = async (phase, operation) => {
    const start = performance.now();
    try {
      return await operation();
    } catch (error) {
      if (error instanceof Error) {
        error.resultDetails = { ...error.resultDetails, windowsSsh: { ...windowsSsh, ...error.resultDetails?.windowsSsh } };
        if (detached && phase !== "cleanupMs" && !error.resultDetails.job_id) {
          const receipt = launchReceipt(phase === "executionMs" ? "unknown" : "not_launched");
          error.resultDetails = { ...error.resultDetails, ...receipt };
          error.message = JSON.stringify(receipt) + "\n" + error.message;
        }
      }
      throw error;
    } finally {
      transport[phase] = performance.now() - start;
    }
  };

  const shell = await runTransport("resolveShellMs", () =>
    resolveShell({ host, user, port }, preference, { spawnProcess, hostDefaults, signal, remainingTime }));
  windowsSsh.shell = shell;
  const shellExe = shell.executable;
  const shellCommand = windowsExecutable(shellExe);
  const inlineCommand = inlineEncoded === null ? null
    : `${shellCommand} -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ${inlineEncoded}`;
  const useInline = inlineCommand !== null && inlineCommand.length <= INLINE_COMMAND_CHAR_LIMIT;
  if (useInline) transport.kind = "inline";

  const discardStagedWrapper = async () => {
    if (!wrapRemotePath) return;
    const cleanup = encodePowerShellCommand(`Remove-Item -LiteralPath ${psSingleQuote(wrapRemotePath)} -Force -EA 0`);
    const args = buildSshArgs({ host, user, port,
      remoteCommand: `${shellCommand} -NoProfile -NonInteractive -EncodedCommand ${cleanup}` });
    // Cleanup has its own short budget even when the caller cancelled the upload.
    await runTransport("cleanupMs", () => runSimpleSubprocess(spawnProcess, "ssh", args, CLEANUP_TIMEOUT_SECONDS)).catch(() => {});
  };

  if (useInline) {
    remoteCommand = inlineCommand;
  } else {
    const stagedWrapper = mode === "desktop"
      ? buildDesktopWrapper({ runId, script: scriptContent, cwd: remoteCwd, stageDir, timeoutSeconds, shellExe, selfDelete: true })
      : detached
        ? buildBackgroundWrapper({ runId, script: scriptContent, cwd: remoteCwd, stageDir, shellExe,
          selfDelete: true, daemon: mode === "daemon", waitForDaemonChildren })
        : buildHeadlessWrapper({ runId, script: scriptContent, cwd: remoteCwd, stageDir, selfDelete: true });

    const wrapperId = requestedJob === undefined ? runId : "pi-" + randomBytes(6).toString("hex");
    wrapRemotePath = `${stageDir}\\wrap-${wrapperId}.ps1`;
    const mkdirEncoded = encodePowerShellCommand(
      `$null=New-Item -ItemType Directory -Force -Path ${psSingleQuote(stageDir)}`,
    );
    const mkdirArgs = buildSshArgs({
      host, user, port,
      remoteCommand: `${shellCommand} -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ${mkdirEncoded}`,
    });
    await runTransport("mkdirMs", async () => {
      const mkdirRes = await runSimpleSubprocess(spawnProcess, "ssh", mkdirArgs, remainingTime(SSH_CONNECT_TIMEOUT_SECONDS + 5), signal);
      checkStageInterruption(mkdirRes);
      if (mkdirRes.outcome !== "exited" || mkdirRes.exitCode !== 0) {
        throw new Error(`Failed to prepare remote staging directory ${stageDir}: ${mkdirRes.stderr || `ssh exit ${mkdirRes.exitCode}`}`);
      }
    });
    const localDir = await runTransport("localStageMs", () => mkdtemp(join(controlBaseDir, "pi-win-stage-")));
    const localTemp = join(localDir, "wrapper.ps1");
    let uploadAttempted = false;
    try {
      remainingTime();
      await runTransport("localWriteMs", () => localIo(() =>
        writeTempFile(localTemp, "\uFEFF" + stagedWrapper, { encoding: "utf8", mode: 0o600, flag: "wx", signal: fileSignal })));
      const scpArgs = buildScpArgs({
        host, user, port,
        direction: "upload",
        localPath: localTemp,
        remotePath: wrapRemotePath,
      });
      await runTransport("uploadMs", async () => {
        const uploadBudget = remainingTime(DEFAULT_WINDOWS_COPY_TIMEOUT_SECONDS);
        uploadAttempted = true;
        const scpRes = await runSimpleSubprocess(spawnProcess, "scp", scpArgs, uploadBudget, signal);
        checkStageInterruption(scpRes);
        if (scpRes.outcome !== "exited" || scpRes.exitCode !== 0) {
          throw new Error(`Failed to stage remote script to ${wrapRemotePath}: ${scpRes.stderr || `scp exit ${scpRes.exitCode}`}`);
        }
      });
    } catch (error) {
      if (uploadAttempted) await discardStagedWrapper();
      throw error;
    } finally {
      await unlinkTempFile(localTemp).catch(() => {});
      await rm(localDir, { recursive: true, force: true });
    }
    remoteCommand = `${shellCommand} -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ${wrapRemotePath}`;
  }
  const sshArgs = buildSshArgs({ host, user, port, remoteCommand });

  let output;
  let hadOutput = false;
  let timer;
  let lastUpdate = -Infinity;
  let lastOutputAt = Date.now();

  const publish = () => {
    timer = undefined;
    lastUpdate = performance.now();
    try {
      const update = output.snapshot();
      if (detached) {
        const receipt = launchReceipt("starting");
        onUpdate?.({ text: [JSON.stringify(receipt), update.text].filter(Boolean).join("\n"),
          details: { ...update.details, ...receipt, windowsSsh } });
      } else onUpdate?.(update);
    } catch {
      // Ignore errors from progress observers.
    }
  };

  const receive = (chunk, stream) => {
    if (chunk?.length) {
      hadOutput = true;
      lastOutputAt = Date.now();
    }
    output.append(stream, chunk);
    if (!onUpdate || timer) return;
    const remaining = 100 - (performance.now() - lastUpdate);
    if (remaining <= 0) publish();
    else timer = setTimeout(publish, remaining);
  };
  const scriptResult = detached ? null : readExitReceipt(runId, (chunk) => receive(chunk, "stderr"));

  let result;
  let snapshot;
  try {
    output = createOutput();
    if (!detached) onUpdate?.();
    result = await runTransport("executionMs", () => runAuthenticatedProcess(spawnProcess, "ssh", sshArgs, {
      signal,
      timeoutSeconds: remainingTime(),
      idleTimeoutSeconds,
      onData: (chunk, stream) => {
        if (stream === "stderr" && scriptResult) scriptResult.push(chunk);
        else receive(chunk, stream);
      },
    }));
  } catch (error) {
    await discardStagedWrapper();
    throw error;
  } finally {
    scriptResult?.finish();
    if (timer) clearTimeout(timer);
    if (output) snapshot = await (output.finishAsync?.() ?? output.finish());
  }

  const { exitCode: code, exitSignal, outcome } = result;
  let diagnosis = "";
  if (detached && (outcome !== "exited" || code !== 0)) {
    // Leave any launched job reachable by the ID issued before dispatch.
    await discardStagedWrapper();
  } else if (outcome === "timeout" || outcome === "idle_timeout" || outcome === "aborted") {
    // Run bounded diagnostic + cleanup pass to prevent orphaned remote processes.
    try {
      const cleanupEncoded = encodePowerShellCommand(buildCleanupScript({ runId, stageDir, wrapRemotePath }));
      const cleanupArgs = buildSshArgs({
        host, user, port,
        remoteCommand: `${shellCommand} -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ${cleanupEncoded}`,
      });
      const cleanupRes = await runTransport("cleanupMs", () =>
        runSimpleSubprocess(spawnProcess, "ssh", cleanupArgs, CLEANUP_TIMEOUT_SECONDS));
      const report = parseCleanupReport(cleanupRes.stdout);
      const now = Date.now();
      const elapsedSeconds = (now - startedAt) / 1000;
      const idleSeconds = (now - lastOutputAt) / 1000;
      diagnosis = formatTimeoutDiagnosis(report, { hadOutput, elapsedSeconds, idleSeconds });
    } catch {
      // Best-effort cleanup; never mask the primary timeout/abort error.
    }
  }

  windowsSsh.sshExit = shellExitDetails(result);
  const shellExit = scriptResult
    ? { ...windowsSsh.sshExit, code: scriptResult.code ?? null }
    : windowsSsh.sshExit;
  const details = { ...snapshot.details, shellExit, windowsSsh };

  if (outcome === "exited" && code === 0 && (detached || scriptResult.code === 0)) {
    rememberTargetConnection(hostDefaults, { host, user, port });
    if (detached) {
      details.job_id = runId;
      const marker = /^__PI_WINDOWS_JOB__(.*)$/m.exec(snapshot.text);
      let receipt = { status: "unknown", exit_code: null };
      if (marker) {
        try {
          const candidate = JSON.parse(marker[1]);
          if (candidate && ["starting", "running", "existing", "completed", "failed", "cancelled", "lost"].includes(candidate.status) &&
              (["completed", "failed"].includes(candidate.status) ? Number.isSafeInteger(candidate.exit_code) : candidate.exit_code === null)) {
            receipt = { status: candidate.status, exit_code: candidate.exit_code };
          }
        } catch { /* The job remains addressable by ID. */ }
      }
      details.status = receipt.status;
      details.exit_code = receipt.exit_code;
      const text = marker ? snapshot.text.replace(marker[0], "").trim() : snapshot.text;
      return { text: [JSON.stringify({ job_id: runId, ...receipt }), text].filter(Boolean).join("\n"), details };
    }
    return { text: snapshot.text || "(no output)", details };
  }

  let status;
  if (outcome === "aborted") {
    status = "Windows command aborted";
  } else if (outcome === "timeout") {
    status = `Windows command timed out after ${timeoutSeconds} seconds`;
  } else if (outcome === "idle_timeout") {
    status = `Windows command timed out after ${idleTimeoutSeconds} seconds without output`;
  } else if (outcome === "signaled") {
    status = `SSH terminated by signal ${exitSignal}`;
  } else if (code === 255) {
    status = sshFailureHint(user);
  } else {
    rememberTargetConnection(hostDefaults, { host, user, port });
    if (code !== 0) status = `Windows execution wrapper exited with code ${code}`;
    else if (scriptResult.code === undefined) status = "Windows execution wrapper returned without a script exit status";
    else status = `Windows command exited with code ${scriptResult.code}`;
  }

  let receiptText;
  if (detached) {
    const receipt = launchReceipt("unknown");
    Object.assign(details, receipt);
    receiptText = JSON.stringify(receipt);
  }
  const text = [receiptText, snapshot.text, diagnosis, status].filter(Boolean).join("\n\n");
  throw Object.assign(new Error(text), { resultDetails: details });
}
