# Pi Windows Tools

Run PowerShell and move files between a Linux Pi session and a Windows machine you manage. The Pi extension exposes two tools. This repository provides the Node.js library behind them and uses your existing OpenSSH configuration and key authentication.

| Pi tool | What it does | Use it for |
| --- | --- | --- |
| `run_remote_windows_command` | Runs inline PowerShell or uploads and executes a local `.ps1` file. Returns command output and exit status. | Checking services, reading event logs, running a build, or starting a job you can return to later. |
| `copy_windows_file` | Uploads or downloads files and directories using `scp`. Takes separate local and Windows paths. | Sending a script to Windows or retrieving a log, screenshot, or build artifact. |

## Why use these tools instead of shelling out to SSH?

`run_shell_command` runs a shell command on the Linux side. With `ssh` inside that command, the caller has to carry a PowerShell script through Linux shell quoting, SSH, and the Windows remote shell. It also has to decide how to capture output, recover from a timeout, or reconnect to a long-running job. The Windows tools handle those steps consistently and give Pi structured results.

| Task | What the Windows tool handles |
| --- | --- |
| Run multiline PowerShell | Takes the script as an argument, handles the remote wrapper, and accepts usernames and paths containing spaces. |
| Diagnose a failure | Captures stdout and stderr separately as UTF-8, preserves the command exit code, and distinguishes command failures from transport failures. On timeout or cancellation it attempts remote cleanup and reports available diagnostics. |
| Come back to a long job | Starts the job independently of the SSH connection and returns a `job_id`. You can check its state, read only new output, wait, or cancel over a later connection. |
| Retrieve a file safely | Transfers text or binary data directly. Downloads stage locally before publication, and a failed publication attempts to restore any entries already replaced. |

Use `run_shell_command` for local Linux work or Unix remote hosts. Use raw SSH in a terminal to diagnose a connection with `ssh -v`, open an interactive shell, or use a feature such as port forwarding. The Windows tools add quoting, job control, and consistent reporting on top of the same OpenSSH transport and credentials.

## Using the tools in Pi

Use `/tools` to check that the Windows SSH extension is loaded. The examples use `win-dev` as an SSH config alias. You can also pass a hostname and provide `user` or `port` explicitly.

**Run a multiline PowerShell script with `run_remote_windows_command`**

This script shows the size of a log file and prints its last five lines.

```powershell
$logPath = 'C:\Temp\build.log'
Get-Item -LiteralPath $logPath | Select-Object Name, Length
Get-Content -LiteralPath $logPath -Tail 5
```

Send the whole script in one tool call. In JSON, `\n` encodes a line break and `\\` encodes a Windows path separator.

```json
{
  "host": "win-dev",
  "script": "$logPath = 'C:\\Temp\\build.log'\nGet-Item -LiteralPath $logPath | Select-Object Name, Length\nGet-Content -LiteralPath $logPath -Tail 5"
}
```

**Download that file with `copy_windows_file`**

```json
{
  "host": "win-dev",
  "direction": "download",
  "remote_path": "C:/Temp/build.log",
  "local_path": "./build.log"
}
```

`local_path` is relative to the Pi session’s working directory or an absolute path on the Linux machine. Downloads create any missing local parent directories. `remote_path` is on Windows. Use `direction: "upload"` to send a file the other way and `recursive: true` for a directory.

### Command modes

| `mode` | Where the script runs | When to use it |
| --- | --- | --- |
| `headless` | In the SSH session. This is the default. | Checks and commands that finish within the request. |
| `desktop` | In the active logged-in Windows session. | Automation that needs the interactive desktop. The Windows account needs permission to launch the scheduled task in that session. |
| `background` | In a detached Windows process under the SSH account, launched through WMI. | Builds and other long jobs whose output you want to retrieve after SSH disconnects. |
| `daemon` | In a detached Windows process with its native descendants tracked in a Windows job object. | Launchers that return while the process they started keeps running. The job stays running until its tracked children exit or you cancel it. |
| `screenshot` | In the active logged-in Windows session. | Capture that desktop as a PNG. Pass the target with `mode: "screenshot"` and omit the script. |

Pass exactly one of `script` or `script_file` when starting a command. Use `cwd` for its working directory on Windows. The default is `C:\Temp\pi`. The default shell is Windows PowerShell. Set `shell: "pwsh"` to require PowerShell 7, or `shell: "auto"` to prefer PowerShell 7 and fall back to Windows PowerShell. Discovery checks the target's `PATH` and standard installation directories. The result reports the executable and version in `details.windowsSsh.shell`.

Start a long task with `mode: "background"` or a daemon with `mode: "daemon"`. Both return a `job_id`. Daemon mode starts on demand. Configure a Windows startup task separately if you need the process to relaunch after a reboot. Call `run_remote_windows_command` with the same `host` and one of these `job_action` values.

- `status` returns the current state and a final exit code when available. A new job can report `starting` while PowerShell initializes.
- `output` returns a page of stdout and stderr. Pass the returned `next_stdout_offset` and `next_stderr_offset` as `stdout_offset` and `stderr_offset` on the next call.
- `wait` waits up to `wait_timeout` seconds and returns the current state.
- `cancel` stops the tracked process tree.
- `list` enumerates jobs on the host, including completed jobs. Omit `job_id` and pass the returned `next_offset` as `job_offset` for the next page. `job_limit` defaults to 50 and caps at 100.
- `prune` removes terminal job records and their files after seven days by default. Set `older_than` in seconds to change the cutoff, or pass `job_id` to limit cleanup to one job. Cleanup runs on demand.

`timeout` limits the elapsed run time of a tool call. `idle_timeout` limits how long a foreground command may go without output. Both use seconds. Use a job ID and later polling when the work should outlive the call that started it.

When a script reaches its end, a successful last statement exits with 0. A final native command invoked by name, literal path, or a variable holding its name preserves its exit code. Other failures exit with 1. Explicit PowerShell `exit N` preserves `N`, including 255. A native command can write progress to stderr and still succeed. Foreground results report the script status in `details.shellExit` and the SSH status in `details.windowsSsh.sshExit`. Detached jobs report the script code as `exit_code` when polled.

Pass `session: true` on sequential headless calls to keep the PowerShell working directory, variables and functions for the same target and shell. Session output arrives when the script finishes. The runspace closes after two idle minutes or when you call `session_action: "close"` with `session: true` and no script.

## Installation and library API

The Linux client needs Node.js 22 or later and `ssh` and `scp` on `PATH`. The Windows target needs OpenSSH Server, PowerShell, and an account with permission to use `C:\Temp\pi` for staging and to access the files and commands you use. Configure key authentication and verify the host key before using the tools. The library uses noninteractive SSH connections.

The Windows tool adapter in Pi Desktop and Opsec supplies tool registration and passes output to Pi’s renderer. If you use a source build of either client, it looks for `~/Dev/pi-windows-tools` or an absolute `PI_WINDOWS_SSH_TOOLS_ROOT` override. To use the library directly, clone it and run `npm install` from your Node project.

```bash
git clone https://github.com/Terrydaktal/pi-windows-tools.git ~/Dev/pi-windows-tools
npm install ~/Dev/pi-windows-tools
```

```js
import { executeWindowsCommand, executeWindowsCopy } from "pi-windows-tools";

const { text, details } = await executeWindowsCommand({
  host: "win-dev",
  script: "Get-Date",
});
console.log(text, details);

await executeWindowsCopy({
  host: "win-dev",
  direction: "download",
  remote_path: "C:/Temp/build.log",
  local_path: "./build.log",
});
```

Both functions accept a second options object with `signal` for cancellation, `cwd` for local paths, and `onUpdate` for progress. Share a `hostDefaults` map to reuse successful connection settings. Transient SSH authentication denials can retry twice within the original time budget. Both functions return `{ text, details }`. Screenshot results also include `image` with `mimeType` and base64 `data`. Errors can carry command or transport information in `error.resultDetails`. Default capture keeps the latest 50 KiB per stream. A custom `createOutput` can supply `append(stream, chunk)`, `snapshot()`, and `finish()` or `finishAsync()`.

## Project layout and tests

```text
.
├── index.mjs                 # SSH/SCP transport, PowerShell wrappers, and job control
├── package.json              # Package exports, Node requirement, and test command
├── LICENSE                   # License notice
└── test/
    └── windows-ssh.test.mjs  # Fake transport fixtures and opt-in Windows integration tests
```

Run `npm test` for the offline suite. Set `PI_WINDOWS_TEST_HOST` and optionally `PI_WINDOWS_TEST_USER` to test against a Windows OpenSSH host. Set `PI_WINDOWS_TEST_EXIT_MATRIX=1` to run the exit and syntax cases across all execution paths with Windows PowerShell 5.1 and PowerShell 7. The matrix needs an active desktop session. For a portable PowerShell 7 fixture, set `PI_WINDOWS_TEST_PWSH_HOME` to the directory on the target containing `PowerShell\7\pwsh.exe`.
