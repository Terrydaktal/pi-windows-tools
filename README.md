# Pi Windows Tools

Node.js functions for running PowerShell commands and transferring files through Windows OpenSSH. They use local `ssh` and `scp` with the user's SSH configuration and key authentication. The package requires Node.js 22 or later and has no npm dependencies.

```text
.
├── index.mjs              # Command, job and transfer implementation
├── package.json           # Package entry point and test command
└── test
    └── windows-ssh.test.mjs # Transport and Windows job regression tests
```

Install the local package with `npm install ~/Dev/pi-windows-tools`, or import `index.mjs` directly.

```js
import { executeWindowsCommand, executeWindowsCopy } from "pi-windows-tools";

const target = { host: "windows-example", user: "example user" };
const options = { hostDefaults: new Map(), signal: AbortSignal.timeout(60_000) };

const result = await executeWindowsCommand({
  ...target,
  script: "Get-Date",
}, options);
console.log(result.text);

await executeWindowsCopy({
  ...target,
  direction: "download",
  remote_path: "C:/Temp/example.txt",
  local_path: "./example.txt",
}, options);
```

Commands take exactly one of `script` and `script_file`. Set `mode` to `headless` (default), `desktop` for the active interactive session, or `background` for a detached job. Use the returned `job_id` with `job_action` set to `status`, `output`, `wait` or `cancel`. Output pages provide separate byte cursors for stdout and stderr. Set `shell` to `pwsh` to use PowerShell 7. The default remote working directory and staging directory are `C:\Temp\pi`.

Background jobs run under the SSH account through the local Windows WMI service, so they can continue after SSH disconnects. A launch can report `starting` while PowerShell initializes. To keep a daemon under the job ID, run it in the foreground of the background script so `cancel` can stop the process tree. SSH and SCP use a fresh connection for each subprocess to release the handles held by Windows OpenSSH when the connection closes.

Transfers accept `upload` or `download`, with `recursive` for directories. A nonrecursive download stages the received file locally before replacing the destination. Both functions accept `timeout`, and commands accept `idle_timeout`. Values are in seconds. Options can pass an `AbortSignal`, a local `cwd` and a shared `hostDefaults` map that remembers successful connection settings.

Both functions resolve to `{ text, details }`. Command execution failures include transport or exit information in `error.resultDetails` when available. The default capture retains the latest 50 KiB per stream and labels stderr. For custom capture, pass `createOutput` to supply an object with `append(stream, chunk)`, `snapshot()`, and `finish()`. Snapshots and the final capture return `{ text, details }`. Command `onUpdate` receives an initial `undefined` event and subsequent snapshots.

Run `npm test` to exercise the package with fake transports and local temporary files. Set `PI_WINDOWS_TEST_HOST` and, if needed, `PI_WINDOWS_TEST_USER` to run the background job regression against a Windows OpenSSH target with a verified host key.
