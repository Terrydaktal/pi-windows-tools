import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { defaultSpawnProcess, encodePowerShellCommand, executeWindowsCommand, executeWindowsCopy, psSingleQuote } from "pi-windows-tools";

const host = "fixture.invalid";
const success = { outcome: "exited", exitCode: 0 };

function sendExitReceipt(args, onData, code = 0) {
  const command = args.at(-1);
  const encoded = / -EncodedCommand (\S+)$/.exec(command)?.[1];
  const runId = encoded
    ? /\x1ePI_EXIT_([^=]+)=/.exec(Buffer.from(encoded, "base64").toString("utf16le"))?.[1]
    : /\\wrap-([a-z0-9-]+)\.ps1\b/.exec(command)?.[1];
  assert.ok(runId);
  onData(Buffer.from(`\x1ePI_EXIT_${runId}=${code}\x1f`), "stderr");
}

async function fixture(t) {
  const path = await mkdtemp(join(tmpdir(), "winssh-test-"));
  t.after(() => rm(path, { recursive: true, force: true }));
  return {
    controlBaseDir: path, cwd: path,
    resolveShell: async () => ({ executable: "powershell.exe", version: "5.1.0" }),
  };
}

test("headless execution reports byte streams, progress, and exit details", async (t) => {
  const options = await fixture(t);
  const controller = new AbortController();
  const updates = [];
  const result = await executeWindowsCommand({ host, user: "example user", port: 2222, script: "Get-Date" }, {
    ...options,
    signal: controller.signal,
    onUpdate: (update) => updates.push(update),
    spawnProcess: async (command, args, options) => {
      assert.equal(command, "ssh");
      assert.ok(args.includes("example user"));
      assert.ok(args.includes("2222"));
      assert.match(args.at(-1), /-EncodedCommand /);
      assert.equal(options.signal, controller.signal);
      const bytes = Buffer.from("date 🍀\n");
      options.onData(bytes.subarray(0, 7), "stdout");
      options.onData(bytes.subarray(7), "stdout");
      options.onData(Buffer.from("warning\n"), "stderr");
      sendExitReceipt(args, options.onData);
      return success;
    },
  });
  assert.equal(result.text, "[stdout]\ndate 🍀\n[stderr]\nwarning\n");
  assert.deepEqual(result.details.shellExit, { code: 0, outcome: "exited" });
  assert.equal(result.details.windowsSsh.transport.kind, "inline");
  assert.equal(updates[0], undefined);
  assert.deepEqual(updates[1], { text: "date ", details: {} });
});

test("a split script exit receipt distinguishes exit 255 from an SSH failure", async (t) => {
  const options = await fixture(t);
  const runId = "pi-0123456789ab";
  await assert.rejects(executeWindowsCommand({ host, script: "exit 255" }, {
    ...options,
    makeRunId: () => runId,
    spawnProcess: async (_command, _args, { onData }) => {
      for (const piece of ["progress\n\x1ePI_", `EXIT_${runId}=25`, "5\x1f"]) {
        onData(Buffer.from(piece), "stderr");
      }
      return success;
    },
  }), (error) => {
    assert.match(error.message, /progress[\s\S]*Windows command exited with code 255/);
    assert.doesNotMatch(error.message, /PI_EXIT_|SSH transport failed/);
    assert.equal(error.resultDetails.shellExit.code, 255);
    assert.deepEqual(error.resultDetails.windowsSsh.sshExit, { code: 0, outcome: "exited" });
    return true;
  });
  await assert.rejects(executeWindowsCommand({ host, script: "exit 255" }, {
    ...options, spawnProcess: async () => ({ outcome: "exited", exitCode: 255 }),
  }), (error) => {
    assert.match(error.message, /SSH transport failed/);
    assert.equal(error.resultDetails.shellExit.code, null);
    assert.equal(error.resultDetails.windowsSsh.sshExit.code, 255);
    return true;
  });
});

function inheritedPipeArgs(count) {
  const writer = `
let index = 0;
const timer = setInterval(writeChunk, 35);
function writeChunk() {
  (index % 2 ? process.stderr : process.stdout).write(index + "\\n");
  if (++index === 1) { process.send("ready"); process.disconnect(); }
  if (index === ${count}) clearInterval(timer);
}
writeChunk();`;
  return ["-e", `
const {spawn} = require("node:child_process");
const writer = spawn(process.execPath, ["-e", ${JSON.stringify(writer)}], {
  detached: true, stdio: ["ignore", "inherit", "inherit", "ipc"]
});
writer.once("message", () => process.exit(0));`];
}

test("active inherited output drains after exit while the wall deadline still applies", async () => {
  const collect = async (count, timeoutSeconds) => {
    const chunks = [];
    const result = await defaultSpawnProcess(process.execPath, inheritedPipeArgs(count), {
      timeoutSeconds, onData: (chunk) => chunks.push(chunk),
    });
    const lines = Buffer.concat(chunks).toString().trim().split("\n").filter(Boolean).map(Number).sort((a, b) => a - b);
    return { result, lines };
  };
  const complete = await collect(8, 4);
  assert.equal(complete.result.outcome, "exited");
  assert.deepEqual(complete.lines, [0, 1, 2, 3, 4, 5, 6, 7]);

  const bounded = await collect(28, 0.4);
  assert.equal(bounded.result.outcome, "timeout");
  assert.equal(bounded.result.exitCode, 0, "the launcher must exit before the deadline");
  assert.ok(bounded.lines.length > 0 && bounded.lines.length < 28);
});

test("auto discovers a quoted PowerShell path through the system bootstrap and reuses it", async (t) => {
  const options = await fixture(t);
  const exe = "C:\\Program Files\\PowerShell\\7\\pwsh.exe";
  const calls = [];
  const spawnProcess = async (_command, args, { onData }) => {
    const remote = args.at(-1);
    calls.push(remote);
    if (calls.length <= 2) {
      assert.match(remote, /-EncodedCommand /);
      const probe = Buffer.from(remote.split(" ").at(-1), "base64").toString("utf16le");
      assert.match(probe, /Get-Command -Name/);
      assert.match(probe, /'pwsh\.exe' \$env:ProgramFiles/);
      if (calls.length === 1) return { exitCode: 1, outcome: "exited" };
      assert.match(remote, /^%SystemRoot%\\System32\\WindowsPowerShell\\/);
      onData(Buffer.from("__PI_WIN_SHELL__" + JSON.stringify({ executable: exe, version: "7.6.10" }) + "\n"), "stdout");
      return success;
    }
    assert.ok(remote.startsWith(`"${exe}" -NoProfile`));
    sendExitReceipt(args, onData);
    return success;
  };
  const context = { ...options, resolveShell: undefined, spawnProcess, hostDefaults: new Map() };
  for (let i = 0; i < 2; i++) {
    const result = await executeWindowsCommand({ host, shell: "auto", script: "Get-Date" }, context);
    assert.deepEqual(result.details.windowsSsh.shell, { executable: exe, version: "7.6.10" });
  }
  assert.equal(calls.length, 4);
});

test("default capture retains a bounded Unicode tail", async (t) => {
  const result = await executeWindowsCommand({ host, script: "Get-Date" }, {
    ...await fixture(t),
    spawnProcess: async (_command, args, { onData }) => {
      onData(Buffer.from("older output\n"), "stdout");
      onData(Buffer.from("🍀".repeat(20_000)), "stdout");
      onData(Buffer.from("!\n"), "stdout");
      sendExitReceipt(args, onData);
      return success;
    },
  });
  assert.equal(result.text, "[... output truncated ...]\n" + "🍀".repeat(12_799) + "!\n");
});

test("SSH retries the client login denial and never retries the same text from a script", async (t) => {
  const options = await fixture(t);
  const params = { host, user: "example user", script: "Get-Date" };
  const denied = `example user@${host}: Permission denied (publickey,password,keyboard-interactive).\n`;
  let attempts = 0;
  const result = await executeWindowsCommand(params, {
    ...options,
    spawnProcess: async (_command, args, { onData }) => {
      if (++attempts === 1) {
        await writeFile(args[args.indexOf("-E") + 1], denied);
        return { outcome: "exited", exitCode: 255 };
      }
      onData(Buffer.from("recovered\n"), "stdout");
      sendExitReceipt(args, onData);
      return success;
    },
  });
  assert.equal(attempts, 2);
  assert.equal(result.text, "recovered\n");

  attempts = 0;
  await assert.rejects(executeWindowsCommand(params, {
    ...options,
    spawnProcess: async (_command, _args, { onData }) => {
      attempts++;
      onData(Buffer.from(denied), "stderr");
      return { outcome: "exited", exitCode: 255 };
    },
  }), /SSH transport failed/);
  assert.equal(attempts, 1);
});

test("desktop capture returns a PNG after the interactive task and cleans up its file", async (t) => {
  const options = await fixture(t);
  const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j3foAAAAASUVORK5CYII=";
  const remotePath = "C:\\Users\\Fixture User\\AppData\\Local\\PiWindowsTools\\capture-pi-0123456789ab.png";
  const calls = [];
  const result = await executeWindowsCommand({ host, mode: "screenshot" }, {
    ...options,
    makeRunId: () => "pi-0123456789ab",
    spawnProcess: async (command, args, { onData }) => {
      calls.push(command);
      if (calls.length === 3) {
        onData(Buffer.from(`__PI_WIN_SCREENSHOT__${remotePath}\r\n`), "stdout");
        sendExitReceipt(args, onData);
      }
      if (command === "scp" && args.at(-2).includes("capture-")) {
        assert.ok(args.at(-2).includes(remotePath.replaceAll("\\", "/")));
        await writeFile(args.at(-1), Buffer.from(png, "base64"));
      }
      if (calls.length === 5) {
        const cleanup = Buffer.from(args.at(-1).split(" ").at(-1), "base64").toString("utf16le");
        assert.ok(cleanup.includes(`Remove-Item -LiteralPath ${psSingleQuote(remotePath)}`));
        sendExitReceipt(args, onData);
      }
      return success;
    },
  });
  assert.deepEqual(calls, ["ssh", "scp", "ssh", "scp", "ssh"]);
  assert.deepEqual(result.image, { mimeType: "image/png", data: png });
  assert.equal(result.details.windowsSsh.mode, "screenshot");
});

test("idle timeout keeps injected capture details and runs cleanup with its own budget", async (t) => {
  const options = await fixture(t);
  const signal = new AbortController().signal;
  const captureDetails = { fixtureCapture: true };
  const appended = [];
  let calls = 0;
  let finishes = 0;
  await assert.rejects(executeWindowsCommand({ host, script: "Get-Date", idle_timeout: 4 }, {
    ...options,
    signal,
    createOutput: () => ({
      append(stream, chunk) { appended.push([stream, chunk.toString()]); },
      snapshot: () => ({ text: "fixture diagnostic", details: captureDetails }),
      finish() {
        finishes++;
        return this.snapshot();
      },
    }),
    spawnProcess: async (command, args, options) => {
      calls++;
      assert.equal(command, "ssh");
      if (calls === 1) {
        assert.equal(options.signal, signal);
        assert.equal(options.idleTimeoutSeconds, 4);
        options.onData(Buffer.from("message from stderr"), "stderr");
        return { outcome: "idle_timeout", exitCode: null, exitSignal: "SIGTERM" };
      }
      assert.equal(options.signal, undefined);
      assert.equal(options.timeoutSeconds, 10);
      const cleanup = Buffer.from(args.at(-1).split(" ").at(-1), "base64").toString("utf16le");
      assert.match(cleanup, /__PI_WIN_CLEANUP_JSON_START__/);
      return success;
    },
  }), (error) => {
    assert.match(error.message, /fixture diagnostic\n\nWindows command timed out after 4 seconds without output/);
    assert.equal(error.resultDetails.fixtureCapture, true);
    assert.deepEqual(error.resultDetails.shellExit, {
      code: null, outcome: "timeout", signal: "SIGTERM", timeoutKind: "idle",
    });
    assert.ok(error.resultDetails.windowsSsh.transport.cleanupMs >= 0);
    return true;
  });
  assert.deepEqual(appended, [["stderr", "message from stderr"]]);
  assert.equal(finishes, 1);
  assert.equal(calls, 2);
});

test("failed scp preserves the prior download and reports the omission of an SSH username", async (t) => {
  const options = await fixture(t);
  const localPath = join(options.cwd, "artifact.bin");
  const oldData = Buffer.from([0, 255, 16]);
  const newData = Buffer.from([255, 0, 128]);
  await writeFile(localPath, oldData, { mode: 0o640 });
  const copy = (transferResult) => executeWindowsCopy({
    host, direction: "download", remote_path: "C:\\Temp\\artifact.bin", local_path: "artifact.bin",
  }, {
    ...options,
    spawnProcess: async (command, args, { onData }) => {
      assert.equal(command, "scp");
      assert.equal(args.at(-2), `${host}:C:/Temp/artifact.bin`);
      assert.notEqual(args.at(-1), localPath);
      await writeFile(args.at(-1), newData);
      assert.deepEqual(await readFile(localPath), oldData);
      if (transferResult.exitCode) onData(Buffer.from("Permission denied"), "stderr");
      return transferResult;
    },
  });
  await assert.rejects(copy({ outcome: "exited", exitCode: 1 }), /scp used your local Linux username/);
  await assert.rejects(copy({ outcome: "aborted", exitCode: null }), /File transfer aborted/);
  assert.deepEqual(await readFile(localPath), oldData);
  assert.equal((await copy(success)).details.bytes, 3);
  assert.deepEqual(await readFile(localPath), newData);
  assert.equal((await stat(localPath)).mode & 0o777, 0o640);
  assert.ok(!(await readdir(options.cwd)).some((name) => name.startsWith(".pi-download-")));
});

test("downloads create missing destination parents before staging", async (t) => {
  const options = await fixture(t);
  const localPath = join(options.cwd, "reports", "today", "artifact.txt");
  const result = await executeWindowsCopy({
    host, direction: "download", remote_path: "C:\\Temp\\artifact.txt", local_path: localPath,
  }, {
    ...options,
    spawnProcess: async (command, args) => {
      assert.equal(command, "scp");
      await writeFile(args.at(-1), "fixture");
      return success;
    },
  });
  assert.equal(result.details.bytes, 7);
  assert.equal(await readFile(localPath, "utf8"), "fixture");
  assert.deepEqual(await readdir(join(options.cwd, "reports", "today")), ["artifact.txt"]);
});

test("recursive downloads privately stage whole trees and validate all wildcard entries", async (t) => {
  const options = await fixture(t);
  const target = join(options.cwd, "incoming");
  await mkdir(join(target, "data"), { recursive: true });
  await writeFile(join(target, "data", "old.txt"), "keep this");
  await writeFile(join(target, "first.bin"), "original");
  const progress = [];
  const transfer = (result, conflictingEntry = false) => executeWindowsCopy({
    host, direction: "download", remote_path: "C:\\Temp\\*", local_path: target, recursive: true,
  }, {
    ...options,
    onUpdate: (update) => progress.push(update),
    spawnProcess: async (command, args, { onData }) => {
      assert.equal(command, "scp");
      assert.ok(args.includes("-r"));
      const staging = args.at(-1);
      assert.notEqual(staging, target);
      await mkdir(join(staging, "data"));
      await writeFile(join(staging, "data", "new.txt"), "new data");
      await writeFile(join(staging, "first.bin"), "replacement");
      if (conflictingEntry) {
        await mkdir(join(staging, "last"));
        await writeFile(join(target, "last"), "blocks directory publication");
      }
      onData(Buffer.from("remote transfer progress"), "stderr");
      return result;
    },
  });
  await assert.rejects(transfer({ outcome: "exited", exitCode: 2 }), (error) => {
    assert.deepEqual(error.resultDetails.shellExit, { code: 2, outcome: "exited" });
    return true;
  });
  assert.deepEqual(await readdir(join(target, "data")), ["old.txt"]);
  assert.equal(await readFile(join(target, "first.bin"), "utf8"), "original");
  await assert.rejects(transfer(success, true), /Expected a directory/);
  assert.deepEqual(await readdir(join(target, "data")), ["old.txt"]);
  assert.equal(await readFile(join(target, "first.bin"), "utf8"), "original");
  assert.deepEqual((await transfer(success)).details.shellExit, { code: 0, outcome: "exited" });
  assert.deepEqual((await readdir(join(target, "data"))).sort(), ["new.txt", "old.txt"]);
  assert.equal(await readFile(join(target, "first.bin"), "utf8"), "replacement");
  assert.ok(!(await readdir(target)).some((name) => name.startsWith(".pi-download-")));
  assert.ok(progress.some((update) => update.text.includes("remote transfer progress")));
  assert.equal(progress.at(-1).details.windowsCopy.phase, "publish");
});

test("failed publication rolls back entries already delivered from the same wildcard transfer", {
  skip: process.getuid?.() === 0 ? "requires ordinary directory permissions" : false,
}, async (t) => {
  const options = await fixture(t);
  const target = join(options.cwd, "incoming");
  const later = join(target, "later");
  await mkdir(later, { recursive: true });
  await writeFile(join(target, "first"), "original");
  await writeFile(join(later, "blocked"), "previous");
  await chmod(later, 0o500);
  try {
    await assert.rejects(executeWindowsCopy({
      host, direction: "download", remote_path: "C:\\Temp\\*", local_path: target, recursive: true,
    }, {
      ...options,
      spawnProcess: async (_command, args) => {
        const staging = args.at(-1);
        await mkdir(join(staging, "later"));
        await writeFile(join(staging, "first"), "replacement");
        await writeFile(join(staging, "later", "blocked"), "replacement");
        return success;
      },
    }), { code: "EACCES" });
  } finally {
    await chmod(later, 0o700);
  }
  assert.equal(await readFile(join(target, "first"), "utf8"), "original");
  assert.equal(await readFile(join(later, "blocked"), "utf8"), "previous");
  assert.deepEqual((await readdir(target)).sort(), ["first", "later"]);
});

test("background execution stages the wrapper and returns a job receipt", async (t) => {
  const options = await fixture(t);
  const jobId = "pi-0123456789ab";
  const commands = [];
  const result = await executeWindowsCommand({ host, mode: "background", script: "Get-Date" }, {
    ...options,
    makeRunId: () => jobId,
    spawnProcess: async (command, args, { onData }) => {
      commands.push(command);
      assert.ok(args.includes("ControlMaster=no"));
      assert.ok(args.includes("ControlPath=none"));
      if (command === "scp") {
        assert.equal(args.at(-1), `${host}:C:/Temp/pi/wrap-${jobId}.ps1`);
        const wrapper = await readFile(args.at(-2), "utf8");
        assert.ok(wrapper.startsWith("\uFEFF"));
        assert.ok(wrapper.includes(`bg-${jobId}.control.ps1`));
        assert.ok(wrapper.includes(`Use run_remote_windows_command with job_id=${jobId}`));
      } else if (commands.length === 3) {
        assert.match(args.at(-1), /-File /);
        onData(Buffer.from('__PI_WINDOWS_JOB__{"status":"running","exit_code":null}\r\n'), "stdout");
      }
      return success;
    },
  });
  assert.deepEqual(commands, ["ssh", "scp", "ssh"]);
  assert.equal(result.details.windowsSsh.transport.kind, "staged");
  assert.equal(result.details.job_id, jobId);
  assert.deepEqual(JSON.parse(result.text), { job_id: jobId, status: "running", exit_code: null });
});

test("an interrupted background launch exposes the caller-issued handle for reconnecting", async (t) => {
  const options = await fixture(t);
  const jobId = "pi-0123456789ab";
  const updates = [];
  let stagedPath;
  let dispatchCount = 0;
  const deps = {
    ...options,
    onUpdate: (result) => updates.push(result),
    spawnProcess: async (command, args, { onData }) => {
      assert.equal(updates[0].details.job_id, jobId);
      const target = args.at(-1);
      if (command === "scp") {
        stagedPath = target;
        assert.doesNotMatch(stagedPath, new RegExp(jobId));
        const wrapper = await readFile(args.at(-2), "utf8");
        assert.match(wrapper, /Open\(\$__claim, 'CreateNew', 'Write', 'None'\)/);
        assert.match(wrapper, /status='existing'/);
        assert.ok(wrapper.includes("bg-" + jobId + ".control.ps1"));
      } else if (target.includes("-File") && target.includes("wrap-")) {
        dispatchCount++;
        return { outcome: "exited", exitCode: 255 };
      } else if (target.includes(".control.ps1 status")) {
        onData(Buffer.from(JSON.stringify({
          state: "running", exit_code: null,
          stdout: { length: 0, data: "" }, stderr: { length: 0, data: "" },
        })), "stdout");
      }
      return success;
    },
  };
  await assert.rejects(executeWindowsCommand({ host, mode: "background", job_id: jobId, script: "Get-Date" }, deps), (error) => {
    assert.equal(error.resultDetails.job_id, jobId);
    assert.equal(error.resultDetails.status, "unknown");
    assert.deepEqual(error.resultDetails.shellExit, { code: 255, outcome: "exited" });
    assert.equal(JSON.parse(error.message.split("\n")[0]).job_id, jobId);
    return true;
  });
  const recovered = await executeWindowsCommand({ host, job_id: jobId, job_action: "status" }, deps);
  assert.equal(recovered.details.status, "running");
  assert.equal(dispatchCount, 1);
});

test("background output reports byte cursors at the last complete Unicode character", async (t) => {
  const options = await fixture(t);
  const result = await executeWindowsCommand({
    host, job_id: "pi-0123456789ab", job_action: "output", max_bytes: 4,
  }, {
    ...options,
    spawnProcess: async (command, args, { onData }) => {
      assert.equal(command, "ssh");
      assert.match(args.at(-1), /\.control\.ps1 output 0 0 4 0$/);
      const stdout = Buffer.from("abc🍀");
      onData(Buffer.from(JSON.stringify({
        state: "running",
        exit_code: null,
        stdout: { length: stdout.length, data: stdout.subarray(0, 4).toString("base64") },
        stderr: { length: 0, data: "" },
      })), "stdout");
      return success;
    },
  });
  assert.equal(result.details.next_stdout_offset, 3);
  assert.equal(result.details.has_more, true);
  assert.match(result.text, /\[stdout\]\nabc$/);
});

const liveHost = process.env.PI_WINDOWS_TEST_HOST;

async function liveOptions(t) {
  return {
    ...await fixture(t),
    resolveShell: undefined,
    hostDefaults: new Map(),
    spawnProcess: (command, args, settings) =>
      defaultSpawnProcess(command, ["-o", "StrictHostKeyChecking=yes", ...args], settings),
  };
}

test("a Windows background job finishes after its launch connection closes", {
  skip: liveHost ? false : "Set PI_WINDOWS_TEST_HOST to run against Windows OpenSSH",
  timeout: 90_000,
}, async (t) => {
  const user = process.env.PI_WINDOWS_TEST_USER;
  const target = { host: liveHost, ...(user ? { user } : {}) };
  const jobId = `pi-${randomBytes(6).toString("hex")}`;
  const job = { host: liveHost, job_id: jobId };
  const filter = psSingleQuote(`bg-${jobId}.*`);
  const gate = psSingleQuote(`C:\\Temp\\pi\\bg-${jobId}.gate`);
  const options = await liveOptions(t);
  t.after(async () => {
    await executeWindowsCommand({ ...target, job_id: jobId, job_action: "cancel" }, options).catch(() => {});
    await executeWindowsCommand({
      ...target,
      script: `Get-ChildItem -LiteralPath 'C:\\Temp\\pi' -Filter ${filter} -File | Remove-Item -Force`,
    }, options);
  });

  const receipt = await executeWindowsCommand({
    ...target, job_id: jobId, mode: "background",
    script: [
      'Write-Output "before gate"',
      "$deadline = [DateTime]::UtcNow.AddSeconds(30)",
      `while (-not (Test-Path -LiteralPath ${gate})) {`,
      "  if ([DateTime]::UtcNow -ge $deadline) { exit 19 }",
      "  Start-Sleep -Milliseconds 100",
      "}",
      'Write-Output "after gate"',
      'Write-Error "expected stderr"',
      "exit 7",
    ].join("\n"),
  }, options);
  assert.equal(receipt.details.job_id, jobId);
  assert.ok(["starting", "running"].includes(receipt.details.status), receipt.text);
  const status = await executeWindowsCommand({ ...job, job_action: "status" }, options);
  assert.ok(["starting", "running"].includes(status.details.status), status.text);

  const release = await executeWindowsCommand({ host: liveHost, script: `Set-Content -LiteralPath ${gate} -Value go` }, options);
  if (user) assert.equal(release.details.windowsSsh.reusedUser, true);
  const done = await executeWindowsCommand({ ...job, job_action: "wait", wait_timeout: 15 }, options);
  assert.equal(done.details.status, "failed", done.text);
  assert.equal(done.details.exit_code, 7, done.text);
  const output = await executeWindowsCommand({ ...job, job_action: "output" }, options);
  assert.match(output.text, /\[stdout\]\nbefore gate\r?\nafter gate/);
  assert.match(output.text, /\[stderr\][\s\S]*expected stderr/);
  const index = await executeWindowsCommand({ host: liveHost, job_action: "list" }, options);
  assert.equal(index.details.jobs.find((item) => item.job_id === jobId)?.status, "failed", index.text);
  const prune = await executeWindowsCommand({ ...job, job_action: "prune", older_than: 0 }, options);
  assert.equal(prune.details.removed, 1, prune.text);
});

test("a Windows daemon stays tracked after its script returns and cancel stops the child", {
  skip: liveHost ? false : "Set PI_WINDOWS_TEST_HOST to run against Windows OpenSSH",
  timeout: 45_000,
}, async (t) => {
  const user = process.env.PI_WINDOWS_TEST_USER;
  const target = { host: liveHost, ...(user ? { user } : {}) };
  const jobId = `pi-${randomBytes(6).toString("hex")}`;
  const job = { ...target, job_id: jobId };
  const options = await liveOptions(t);
  const sleeper = psSingleQuote(encodePowerShellCommand("Start-Sleep -Seconds 30"));
  t.after(async () => {
    await executeWindowsCommand({ ...job, job_action: "cancel" }, options).catch(() => {});
    await executeWindowsCommand({ ...job, job_action: "prune", older_than: 0 }, options);
  });
  const script = [
    '$exe = (Get-Process -Id $PID).Path',
    `$child = Start-Process -FilePath $exe -WindowStyle Hidden -PassThru -ArgumentList @('-NoProfile','-NonInteractive','-EncodedCommand',${sleeper})`,
    'Write-Output ("child=" + $child.Id)',
  ].join("\n");
  const receipt = await executeWindowsCommand({ ...job, mode: "daemon", script }, options);
  assert.ok(["starting", "running"].includes(receipt.details.status), receipt.text);
  const status = await executeWindowsCommand({ ...job, job_action: "wait", wait_timeout: 2 }, options);
  assert.equal(status.details.status, "running", status.text);
  const output = await executeWindowsCommand({ ...job, job_action: "output" }, options);
  const childId = output.text.match(/child=(\d+)/)?.[1];
  assert.ok(childId, output.text);
  const stopped = await executeWindowsCommand({ ...job, job_action: "cancel" }, options);
  assert.equal(stopped.details.status, "cancelled", stopped.text);
  const check = await executeWindowsCommand({ ...target,
    script: `Write-Output ([bool](Get-Process -Id ${childId} -EA SilentlyContinue))` }, options);
  assert.equal(check.text.trim(), "False");
});

test("an opt-in Windows session retains the PowerShell function, environment and cwd until closed", {
  skip: liveHost ? false : "Set PI_WINDOWS_TEST_HOST to run against Windows OpenSSH",
  timeout: 45_000,
}, async (t) => {
  const user = process.env.PI_WINDOWS_TEST_USER;
  const target = { host: liveHost, ...(user ? { user } : {}) };
  const options = { ...await liveOptions(t), sessionStore: new Map() };
  const close = () => executeWindowsCommand({ ...target, session: true, session_action: "close" }, options);
  let id;
  t.after(async () => {
    await close();
    if (id) await executeWindowsCommand({ ...target, job_action: "prune", job_id: id, older_than: 0 }, options);
  });
  const first = await executeWindowsCommand({ ...target, session: true,
    script: '$env:PI_TEST_STATE="abc"; function Get-PiFixture { "fixture-function" }; Set-Location C:\\Windows; $PID' }, options);
  id = first.details.windowsSsh.session_id;
  await assert.rejects(executeWindowsCommand({ host: liveHost, session: true, script: "Write-Output before-exit; exit 7" }, options),
    (error) => error.resultDetails?.shellExit?.code === 7 && error.message.includes("before-exit"));
  const followup = await executeWindowsCommand({ host: liveHost, session: true, shell: "powershell",
    script: '$PID; $env:PI_TEST_STATE; Get-PiFixture; (Get-Location).Path' }, options);
  assert.equal(followup.details.windowsSsh.session_id, id);
  assert.deepEqual(followup.text.trim().split(/\r?\n/), [first.text.trim(), "abc", "fixture-function", "C:\\Windows"]);
  assert.equal((await close()).details.status, "closed");
  const fresh = await executeWindowsCommand({ host: liveHost,
    script: `Write-Output ([bool]$env:PI_TEST_STATE); Write-Output ([bool](Get-Process -Id ${Number(first.text.trim())} -EA SilentlyContinue))` }, options);
  assert.deepEqual(fresh.text.trim().split(/\r?\n/), ["False", "False"]);
});

function powershellStatusCases(nativePath) {
  const native = (code) => `& ${psSingleQuote(nativePath)} ${code}`;
  const missing = `Get-Item ${psSingleQuote(nativePath + ".missing")}`;
  return [
    ["pipe redirected native stderr", `${native(0)} 2>&1 | Select-Object -Last 3`, 0, /pi-native-progress/],
    ["merge native stderr", `${native(0)} 2>&1`, 0, /pi-native-progress/],
    ["discard native stderr", `${native(0)} 2>$null`, 0],
    ["assign merged native stderr", `$output = ${native(0)} 2>&1`, 0],
    ["native stderr with success", native(0), 0, /pi-native-progress/],
    ["native success after a cmdlet error", `${missing}; ${native(0)} 2>&1`, 0],
    ["pipe failed native output", `${native(7)} 2>&1 | Select-Object -Last 3`, 1, /pi-native-progress/],
    ["failed native command with stderr", native(7), 7, /pi-native-progress/],
    ["failed native command with suppressed stderr", `${native(3)} 2>$null`, 3],
    ["failed native command after stdout", `Write-Output lead; ${native(3)}`, 3, /(?=[\s\S]*\blead\b)[\s\S]*pi-native-progress/],
    ["failed native command invoked through a variable", `$cmd = ${psSingleQuote(nativePath)}; & $cmd 3`, 3, /pi-native-progress/],
    ["failed cmdlet", missing, 1],
    ["failed cmdlet after native success", `${native(0)} 2>&1; ${missing}`, 1],
    ["Write-Error", "Write-Error 'fixture failure'", 1, /fixture failure/],
    ["Write-Error after a failed native command", `${native(3)}; Write-Error 'final error'`, 1, /final error/],
    ["throw", "throw 'fixture failure'", 1, /fixture failure/],
    ["success after a failed native command", `${native(7)}; Write-Output done`, 0, /done/],
    ["success followed by a comment", "Write-Output done # comment", 0, /done/],
    ["UTF-8 and process execution policy", "Write-Output 'héllo €'; Get-ExecutionPolicy -Scope Process", 0, /héllo €[\s\S]*Bypass/],
    ["explicit exit", "exit 5", 5],
    ["explicit exit 255", "Write-Output before-exit; exit 255", 255, /before-exit/],
    ...[
      ["trailing backtick", "Write-Output done " + String.fromCharCode(96)],
      ["open pipeline", "Get-ChildItem |"],
      ["unfinished boolean expression", "$true -and"],
      ["open array", "Write-Output a,"],
      ["unfinished assignment", "$x ="],
      ["open arithmetic expression", "Write-Output (1 +"],
      ["unclosed string", 'Write-Output "unclosed'],
      ["unclosed block", "if ($true) {"],
    ].map(([name, script]) => [name, `Write-Output ('pi-' + 'ran'); ${script}`, 1, null, /pi-ran/]),
    ["strict mode and native stderr", `Set-StrictMode -Version Latest; ${native(0)} 2>&1`, 0, /pi-native-progress/],
  ];
}

test("PowerShell 5.1 and 7 agree on exit status over real Windows SSH", {
  skip: liveHost && process.env.PI_WINDOWS_TEST_EXIT_MATRIX === "1" ? false
    : "Set PI_WINDOWS_TEST_HOST and PI_WINDOWS_TEST_EXIT_MATRIX=1 to exercise both Windows engines",
  timeout: 600_000,
  concurrency: 3,
}, async (t) => {
  const target = { host: liveHost, user: process.env.PI_WINDOWS_TEST_USER };
  const options = await liveOptions(t);
  const portable = process.env.PI_WINDOWS_TEST_PWSH_HOME;
  if (portable) {
    const launch = options.spawnProcess;
    // Use a portable install in the test account without changing the host's PATH.
    options.spawnProcess = (command, args, settings) => {
      const remote = args.at(-1);
      const match = command === "ssh" && / -EncodedCommand (\S+)$/.exec(remote);
      const script = match && Buffer.from(match[1], "base64").toString("utf16le");
      if (script && script.includes("__PI_WIN_SHELL__")) {
        const encoded = encodePowerShellCommand(`$env:ProgramFiles=${psSingleQuote(portable)}\n${script}`);
        args = [...args.slice(0, -1), remote.slice(0, -match[1].length) + encoded];
      }
      return launch(command, args, settings);
    };
  }
  const fixtureName = `status-${randomBytes(6).toString("hex")}.cmd`;
  const fixturePath = `$path=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) ${psSingleQuote("PiWindowsTools\\" + fixtureName)}`;
  const batch = psSingleQuote("@echo off\r\necho pi-native-progress 1>&2\r\nexit /b %1\r\n");
  const prep = await executeWindowsCommand({ ...target,
    script: `${fixturePath}\n[IO.File]::WriteAllText($path,${batch},[Text.Encoding]::ASCII)\nWrite-Output $path` }, options);
  const nativePath = prep.text.trim();
  assert.ok(nativePath.endsWith("\\PiWindowsTools\\" + fixtureName), prep.text);
  t.after(() => executeWindowsCommand({ ...target,
    script: `${fixturePath}\nRemove-Item -LiteralPath $path -Force -ErrorAction Stop` }, options));

  const cases = powershellStatusCases(nativePath);
  const modes = ["inline", "staged", "desktop", "background", "session"];
  await Promise.all(["powershell", "pwsh"].flatMap(shell => modes.map(mode =>
    t.test(`${shell} / ${mode}`, { timeout: 240_000 }, async (group) => {
      const context = { ...options, sessionStore: new Map() };
      const call = (params) => executeWindowsCommand({ ...target, shell, ...params }, context);
      let sessionId;
      if (mode === "session") group.after(async () => {
        await call({ session: true, session_action: "close" });
        if (sessionId) await call({ job_action: "prune", job_id: sessionId, older_than: 0 });
      });
      for (const [label, command, status, textMatch, textAbsent] of cases) {
        await group.test(label, async () => {
          const script = mode === "staged" ? "# " + "staged ".repeat(300) + "\n" + command : command;
          let result;
          if (mode === "background") {
            const job_id = `pi-${randomBytes(6).toString("hex")}`;
            try {
              const launch = await call({ script, job_id, mode: "background" });
              assert.match(launch.details.windowsSsh.shell.version, shell === "pwsh" ? /^7\./ : /^5\.1\./);
              const finished = await call({ job_id, job_action: "wait", wait_timeout: 12 });
              assert.equal(finished.details.status, status ? "failed" : "completed", finished.text);
              assert.equal(finished.details.exit_code, status);
              if (textMatch || textAbsent) result = await call({ job_id, job_action: "output", max_bytes: 4096 });
            } finally {
              const pruned = await call({ job_id, job_action: "prune", older_than: 0 }).catch(() => null);
              if (!pruned?.details.removed) {
                await call({ job_id, job_action: "cancel" }).catch(() => {});
                await call({ job_id, job_action: "prune", older_than: 0 });
              }
            }
          } else {
            try {
              result = await call({ script, ...(mode === "desktop" ? { mode } : mode === "session" ? { session: true } : {}) });
            } catch (error) {
              if (!error.resultDetails?.shellExit) throw error;
              result = { text: error.message, details: error.resultDetails };
            }
            const ssh = result.details.windowsSsh;
            sessionId ??= ssh?.session_id;
            assert.equal(ssh?.sshExit?.code, 0, result.text);
            assert.equal(result.details.shellExit.code, status, result.text);
            assert.match(ssh.shell.version, shell === "pwsh" ? /^7\./ : /^5\.1\./);
            if (mode === "inline" || mode === "staged") assert.equal(ssh.transport.kind, mode);
          }
          if (textMatch) assert.match(result.text, textMatch);
          if (textAbsent) assert.doesNotMatch(result.text, textAbsent);
        });
      }
    }),
  )));
});
