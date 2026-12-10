import assert from "node:assert/strict";
import path from "node:path";

const root = process.cwd();
const pluginModule = await import("../../.mimocode/plugin/finite-pgroups-bridge.ts");
const plugin = pluginModule.default;

assert.equal(plugin.id, "finite-pgroups-bridge");
assert.equal(typeof plugin.server, "function");

const hook = await plugin.server({ directory: root, worktree: root });

const expected = [
  "experimental.chat.system.transform",
  "session.pre",
  "session.userQuery.pre",
  "session.userQuery.post",
  "session.post",
  "actor.postStop",
  "actor.preStop",
];
assert.deepEqual(Object.keys(hook), expected);

// actor.preStop may be a bare function or a matcher object (MiMoCode Plugin API).
const preStop = hook["actor.preStop"];
const preStopRun = typeof preStop === "function" ? preStop : preStop?.run;
assert.equal(typeof preStopRun, "function");
if (preStop && typeof preStop === "object" && preStop.matcher) {
  assert.ok(preStop.matcher, "preStop matcher missing");
}

const commonInput = {
  workspaceRoot: root,
  sessionId: "mimo-hook-contract-session",
  conversationId: "mimo-hook-contract-conversation",
  actorId: "main",
  turnId: "mimo-hook-contract-turn",
};

const systemOutput = {};
await hook["experimental.chat.system.transform"](commonInput, systemOutput);
assert.ok(Array.isArray(systemOutput.system));
assert.match(systemOutput.system[0], /finite-p-groups agent bridge/);

for (const eventName of ["session.pre", "session.userQuery.pre"]) {
  const output = {};
  await hook[eventName](commonInput, output);
  assert.equal(output.cancel, undefined, `${eventName} unexpectedly cancelled`);
}

await hook["session.userQuery.post"](commonInput, {});
await hook["session.post"]({ ...commonInput, outcome: "completed" });
const earlyPostStop = hook["actor.postStop"];
const earlyPostStopRun =
  typeof earlyPostStop === "function" ? earlyPostStop : earlyPostStop?.run;
await earlyPostStopRun({ ...commonInput, agentType: "general", mode: "subagent", outcome: "success" }, {});

const stopOutput = {};
await preStopRun(
  {
    ...commonInput,
    actorId: "general-17",
    agentType: "general",
    mode: "subagent",
  },
  stopOutput,
);
// Subagent delivery must NOT be force-continued by default (Main reclaims).
// Cancelled outcomes must never force-continue. FAIL_CLOSED is also stop.
assert.notEqual(stopOutput.continue, true, "subagent was unexpectedly force-continued");
assert.equal(stopOutput.continue, false, "subagent preStop must set continue=false");
assert.ok(stopOutput.reason, "valid root stop missing reason");
assert.ok(!/project root markers/.test(stopOutput.reason));
assert.match(stopOutput.reason, /Subagent delivery accepted|Host abort|WAIT_EXTERNAL|STOP|never force-continue/i);

// allow_force_continue=true may CONTINUE when the project is actionable.
const forcedOutput = {};
await preStopRun(
  {
    ...commonInput,
    actorId: "general-17",
    agentType: "general",
    mode: "subagent",
    allowForceContinue: true,
  },
  forcedOutput,
);
if (forcedOutput.continue === true) {
  assert.match(forcedOutput.reason, /AGENT_BRIDGE CONTINUE/);
} else {
  assert.match(forcedOutput.reason, /WAIT_EXTERNAL|progress signature|Pause automatic retries|STOP|Subagent delivery/i);
}

// Host-cancelled postStop must never continue.
const postStop = hook["actor.postStop"];
const postStopRun = typeof postStop === "function" ? postStop : postStop?.run;
assert.equal(typeof postStopRun, "function");
const cancelledOutput = {};
await postStopRun(
  {
    ...commonInput,
    actorId: "general-51",
    agentType: "general",
    mode: "subagent",
    outcome: "cancelled",
    error: "parent turn ended",
  },
  cancelledOutput,
);
assert.equal(cancelledOutput.continue, false);
assert.match(cancelledOutput.reason, /cancel|abort|never force-continue/i);

const cancelledSessionOutput = {};
await hook["session.userQuery.pre"](
  { ...commonInput, outcome: "cancelled" },
  cancelledSessionOutput,
);
assert.equal(cancelledSessionOutput.cancel, true);
assert.match(cancelledSessionOutput.cancelReason, /cancellation/i);

const invalidRoot = "C:\\Windows\\System32";
const invalidHook = await plugin.server({ directory: invalidRoot, worktree: invalidRoot });
const invalidSessionOutput = {};
await invalidHook["session.pre"]({ workspaceRoot: invalidRoot }, invalidSessionOutput);
assert.equal(invalidSessionOutput.cancel, true);
assert.match(invalidSessionOutput.cancelReason, /project root markers/);

const invalidPreStop = invalidHook["actor.preStop"];
const invalidPreStopRun =
  typeof invalidPreStop === "function" ? invalidPreStop : invalidPreStop?.run;
const invalidStopOutput = {};
await invalidPreStopRun({ workspaceRoot: invalidRoot }, invalidStopOutput);
assert.equal(invalidStopOutput.continue, false);
assert.match(invalidStopOutput.reason, /project root markers/);

// Exported helper must forward real outcomes and cancel flags.
const payloadHelper = pluginModule.resolveStopPayload;
assert.equal(typeof payloadHelper, "function");
const cancelledPayload = payloadHelper(
  { agentType: "general", mode: "subagent", outcome: "cancelled" },
  { status: "completed" },
);
assert.equal(cancelledPayload.user_abort, true);
assert.equal(cancelledPayload.status, "cancelled");
assert.equal(cancelledPayload.allow_force_continue, false);

const completedPayload = payloadHelper(
  { agentType: "general", mode: "subagent", outcome: "success" },
  { status: "completed" },
);
assert.equal(completedPayload.user_abort, false);
assert.equal(completedPayload.terminationReason, "success");

console.log(
  "MIMO PLUGIN CONTRACT VALIDATION PASSED (server plugin, 7 events, valid/invalid root, cancel-never-continue, subagent stop-after-delivery)",
);
