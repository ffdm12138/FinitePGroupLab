import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import * as path from "node:path";

// MiMo Desktop file-hooks under .mimocode/hooks/* require Bun.build, which is
// unavailable in the Electron engine ("Bun.build is not a function"). This
// server plugin is discovered via .mimocode/plugin/* and loaded with plain
// import(), which works in Desktop. The project bridge remains the only owner
// of completion/continuation semantics; this module only adapts MiMoCode's
// in-process hook objects to the bridge's JSON wire contract.
//
// Actor lifecycle contract (@mimo-ai/plugin 0.1.15):
// - actor.preStop fires when an actor is ABOUT TO DELIVER finalText.
//   Input has NO outcome field; only ActorPostStopInput carries
//   outcome: success | failure | cancelled.
// - Default matcher excludes BUILT_IN_AGENTS (including main/general/explore).
//   We must explicitly include worker agent types.
// - output.continue=true injects another turn BEFORE delivery (preStop) or
//   after delivery without re-delivering finalText (postStop).
// Policy:
// - cancelled/aborted outcomes NEVER force continue.
// - Subagents (THUNDER children / Recovery hops) stop after delivery unless
//   allow_force_continue=true. Main auto-resume is the session cron loop.
const PROVIDER = "mimo";
const PLUGIN_ID = "finite-pgroups-bridge";
const DEFAULT_TIMEOUT_MS = 30_000;

// Built-in bookkeeping agents that must never be trapped in force-continue.
const NEVER_FORCE_CONTINUE_TYPES = new Set([
  "main",
  "compaction",
  "summary",
  "title",
  "checkpoint-writer",
  "dream",
  "distill",
]);

// Worker-like agent types we intentionally match on actor.preStop/postStop.
const WORKER_AGENT_TYPES = ["general", "explore", "build", "worker", "child"];

const CANCELLED_OUTCOMES = new Set([
  "cancelled",
  "canceled",
  "cancel",
  "aborted",
  "abort",
  "killed",
  "interrupted",
]);

function text(value, fallback = "") {
  const result = String(value ?? "").trim();
  return result || fallback;
}

function first(...values) {
  for (const value of values) {
    const result = text(value);
    if (result) return result;
  }
  return "";
}

function truthy(value) {
  if (typeof value === "boolean") return value;
  const token = text(value).toLowerCase();
  return token === "1" || token === "true" || token === "yes" || token === "y" || token === "on";
}

function projectMarker(root) {
  return (
    existsSync(path.join(root, "tools", "coordinator", "agent_bridge.py")) &&
    existsSync(path.join(root, "campaign", "CURRENT_GOAL.md"))
  );
}

function findProjectRoot(input = {}, fallbackRoot = "") {
  const hint = first(
    input.workspaceRoot,
    input.workspace_root,
    input.projectDir,
    input.project_dir,
    input.cwd,
    fallbackRoot,
    process.cwd(),
  );
  let current = path.resolve(hint || process.cwd());
  for (let index = 0; index < 32; index += 1) {
    if (projectMarker(current)) return current;
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return "";
}

function isSessionScopedEvent(eventName) {
  return String(eventName || "").toLowerCase().startsWith("session");
}

function resolveAgentType(input = {}, eventName = "") {
  const explicit = first(input.agentType, input.agent_type, input.agentKind, input.agent_kind);
  if (explicit) return explicit.toLowerCase();
  // session.* is the goal/main plane. Defaulting it to "general"/"subagent"
  // made every SessionEnd look like a child delivery and forced WAIT_EXTERNAL,
  // which is exactly how a hang used to also kill the goal process.
  return isSessionScopedEvent(eventName) ? "main" : "general";
}

function resolveMode(input = {}, eventName = "") {
  const explicit = first(input.mode, input.actorMode, input.actor_mode);
  if (explicit) return explicit.toLowerCase();
  return isSessionScopedEvent(eventName) ? "session" : "subagent";
}

function resolveOutcome(input = {}, fallback = "") {
  return first(input.outcome, input.status, input.finalStatus, input.final_status, fallback).toLowerCase();
}

function isCancelledOutcome(outcome, input = {}) {
  if (CANCELLED_OUTCOMES.has(text(outcome).toLowerCase())) return true;
  if (truthy(input.userAbort ?? input.user_abort)) return true;
  const reason = first(input.terminationReason, input.stopReason, input.reason).toLowerCase();
  return CANCELLED_OUTCOMES.has(reason);
}

function resolveAllowForceContinue(input = {}, eventName = "") {
  if (
    truthy(input.allowForceContinue) ||
    truthy(input.allow_force_continue) ||
    truthy(input.forceSubagentContinue) ||
    truthy(input.force_subagent_continue)
  ) {
    return true;
  }
  // Never force-continue bookkeeping agents or the goal/session plane.
  const agentType = resolveAgentType(input, eventName);
  if (NEVER_FORCE_CONTINUE_TYPES.has(agentType)) return false;
  if (isSessionScopedEvent(eventName)) return false;
  return false;
}

/**
 * Build the normalized stop payload for agent_bridge.py.
 * Always forwards the real host outcome when the host provides one.
 */
const HANG_TELEMETRY_TOKENS = new Set([
  "killed",
  "kill",
  "timeout",
  "timeout_resource",
  "timed_out",
  "aborted",
  "abort",
  "interrupted",
  "interrupt",
  "etimedout",
  "epipe",
  "econnreset",
  "abortederror",
]);

function isHangTelemetry(reason, error) {
  const tokens = [
    first(reason),
    first(error),
    first(error?.message),
    first(error?.name),
  ]
    .join(" ")
    .toLowerCase();
  if (!tokens.trim()) return false;
  return tokens
    .split(/[^a-z0-9_]+/)
    .filter(Boolean)
    .some((token) => HANG_TELEMETRY_TOKENS.has(token));
}

function isExplicitUserAbort(input = {}) {
  return truthy(input.userAbort ?? input.user_abort) || truthy(input.cancelledByUser ?? input.cancelled_by_user);
}

export function resolveStopPayload(input = {}, fallback = {}, eventName = "") {
  const agentType = resolveAgentType(input, eventName);
  const mode = resolveMode(input, eventName);
  const outcome = resolveOutcome(input, first(fallback.outcome, fallback.status, ""));
  const sessionScoped = isSessionScopedEvent(eventName) || mode === "session";
  const explicitAbort = isExplicitUserAbort(input);
  // A hung worker being killed/timeout-swept must not be relabeled as a
  // user abort of the goal session. Only explicit user/host cancellation
  // on the goal plane may set user_abort.
  const hangTelemetry = isHangTelemetry(
    first(input.terminationReason, input.stopReason, input.reason, outcome),
    input.error,
  );
  const cancelled = sessionScoped
    ? explicitAbort || isCancelledOutcome(outcome, input) && !hangTelemetry
    : isCancelledOutcome(outcome, input) || explicitAbort;
  const status = cancelled
    ? "cancelled"
    : first(fallback.status, outcome, input.status, "completed");
  const terminationReason = cancelled
    ? first(input.terminationReason, input.stopReason, input.reason, outcome, "cancelled")
    : first(input.terminationReason, input.stopReason, input.reason, fallback.terminationReason, outcome, "agent_done");

  return {
    // Host identity / lifecycle
    status,
    terminationReason,
    outcome: outcome || status,
    error: first(input.error, fallback.error),
    user_abort: cancelled,
    agentType,
    mode,
    lifecycle: first(input.lifecycle, fallback.lifecycle),
    task_id: first(input.task_id, input.taskId, input.taskID),
    iteration: Number(input.iteration ?? fallback.iteration ?? 0) || 0,
    // Bridge policy knobs
    subagent: !sessionScoped && (mode === "subagent" || !NEVER_FORCE_CONTINUE_TYPES.has(agentType)),
    allow_force_continue: resolveAllowForceContinue(input, eventName),
  };
}

function slimPayload(eventName, input = {}, extra = {}, root) {
  return {
    hook_event_name: eventName,
    provider: PROVIDER,
    cwd: root,
    workspaceRoot: root,
    session_id: first(input.sessionID, input.sessionId, input.session_id, "mimo-session"),
    conversation_id: first(
      input.parentSessionID,
      input.parentSessionId,
      input.conversationID,
      input.conversationId,
      input.conversation_id,
      input.sessionID,
      input.sessionId,
    ),
    agent_id: first(
      input.actorID,
      input.actorId,
      input.agentID,
      input.agentId,
      input.agent_id,
      isSessionScopedEvent(eventName) ? "main" : "general",
    ),
    agent_type: resolveAgentType(input, eventName),
    mode: resolveMode(input, eventName),
    turn_id: first(input.turnID, input.turnId, input.turn_id, input.generationID, input.generationId),
    loop_count: Number(input.loopCount ?? input.loop_count ?? input.step ?? input.iteration ?? 0) || 0,
    stop_hook_active: Boolean(input.stopHookActive ?? input.stop_hook_active),
    user_abort:
      Boolean(input.userAbort ?? input.user_abort) ||
      isExplicitUserAbort(input) ||
      (!isSessionScopedEvent(eventName) &&
        isCancelledOutcome(extra.outcome || extra.status || "", input)),
    ...extra,
  };
}

function bridgeFailure(reason) {
  return { decision: "FAIL_CLOSED", continue: false, reason: `[MiMo bridge] ${reason}` };
}

function windowsPython() {
  const candidates = [
    process.env.CAMPAIGN_PYTHON,
    "C:\\ProgramData\\miniconda3\\python.exe",
    process.env.CONDA_PREFIX ? path.join(process.env.CONDA_PREFIX, "python.exe") : "",
    process.env.LOCALAPPDATA
      ? path.join(process.env.LOCALAPPDATA, "Programs", "Python", "Python313", "python.exe")
      : "",
    process.env.LOCALAPPDATA
      ? path.join(process.env.LOCALAPPDATA, "Programs", "Python", "Python312", "python.exe")
      : "",
    process.env.LOCALAPPDATA
      ? path.join(process.env.LOCALAPPDATA, "Programs", "Python", "Python311", "python.exe")
      : "",
  ].filter(Boolean);
  return candidates.find((candidate) => existsSync(candidate)) || "python";
}

async function runBridge(eventName, input = {}, extra = {}, fallbackRoot = "") {
  const root = findProjectRoot(input, fallbackRoot);
  if (!root) {
    return bridgeFailure("project root markers were not found; refusing to fall back to another checkout");
  }

  const bridgeScript = path.join(root, "tools", "coordinator", "agent_bridge.py");
  if (!existsSync(bridgeScript)) return bridgeFailure(`bridge script is missing: ${bridgeScript}`);

  const payload = slimPayload(eventName, input, extra, root);
  const timeoutValue = Number(process.env.MIMO_BRIDGE_TIMEOUT_MS || DEFAULT_TIMEOUT_MS);
  const timeoutMs = Number.isFinite(timeoutValue)
    ? Math.min(Math.max(timeoutValue, 5_000), 60_000)
    : DEFAULT_TIMEOUT_MS;

  return await new Promise((resolve) => {
    let stdout = "";
    let stderr = "";
    let settled = false;
    let timer;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolve(result);
    };

    const command = process.platform === "win32" ? windowsPython() : "python3";
    const args = [bridgeScript, "--provider", PROVIDER];
    let child;
    try {
      child = spawn(command, args, {
        cwd: root,
        windowsHide: true,
        stdio: ["pipe", "pipe", "pipe"],
      });
    } catch (error) {
      finish(bridgeFailure(`could not start bridge: ${error?.message || error}`));
      return;
    }

    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", (error) => {
      finish(bridgeFailure(`bridge process error: ${error?.message || error}`));
    });
    child.on("close", (code) => {
      if (settled) return;
      const lines = stdout
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean);
      const lastLine = lines.at(-1) || "";
      if (!lastLine) {
        finish(bridgeFailure(`bridge returned no JSON (exit=${code}; stderr=${stderr.trim().slice(-240)})`));
        return;
      }
      try {
        const parsed = JSON.parse(lastLine);
        if (!parsed || typeof parsed !== "object") throw new Error("response is not an object");
        const decision = text(parsed.decision, "FAIL_CLOSED");
        finish({
          decision,
          reason: text(parsed.reason, "MiMo bridge returned no reason"),
          continue: parsed.continue === true,
        });
      } catch (error) {
        finish(bridgeFailure(`bridge returned invalid JSON: ${error?.message || error}`));
      }
    });
    timer = setTimeout(() => {
      try {
        child.kill();
      } catch {
        // The fail-closed result is more important than a platform-specific
        // kill error after the timeout has already fired.
      }
      finish(bridgeFailure(`bridge timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    child.stdin.end(JSON.stringify(payload));
  });
}

function applyStopDecision(result, output) {
  if (!output) return;
  output.reason = result.reason;
  if (result.decision === "CONTINUE" && result.continue === true) {
    output.continue = true;
    return;
  }
  // WAIT_EXTERNAL / STOP / FAIL_CLOSED: never force another turn.
  output.continue = false;
}

export function createBridgeHooks(fallbackRoot = "") {
  async function appendSystemContext(input, output) {
    const result = await runBridge("SessionStart", input, {}, fallbackRoot);
    if (!Array.isArray(output.system)) output.system = [];
    if (result.reason) {
      output.system.push(result.reason);
      // Redundant with the bridge text, but keeps the mandate visible even
      // if the host truncates the long frontier list from system context.
      if (/completion=CONTINUE/.test(result.reason)) {
        output.system.push(
          "[agent bridge mandate] completion=CONTINUE: do not stop after a single card; start the next frontier item now.",
        );
      }
    }
  }

  async function guardSession(eventName, input, output) {
    // A host-cancelled session/query must not be revived by fail-closed noise.
    const outcome = resolveOutcome(input, "completed");
    if (isCancelledOutcome(outcome, input)) {
      if (output) {
        output.cancel = true;
        output.cancelReason = `Host cancellation '${outcome}' is honored; session/query not revived.`;
      }
      return;
    }
    const result = await runBridge(eventName, input, {}, fallbackRoot);
    if (result.decision === "FAIL_CLOSED") {
      output.cancel = true;
      output.cancelReason = result.reason;
    }
  }

  async function observe(eventName, input, extra = {}) {
    await runBridge(eventName, input, extra, fallbackRoot);
  }

  const actorMatcher = {
    // Default matcher excludes BUILT_IN_AGENTS (including general/explore).
    // Explicitly include worker types AND allow custom child-* agent types
    // while never matching main/compaction bookkeeping agents.
    mode: "subagent",
    agentType: {
      include: WORKER_AGENT_TYPES,
      exclude: [...NEVER_FORCE_CONTINUE_TYPES],
    },
  };

  return {
    "experimental.chat.system.transform": appendSystemContext,

    // A missing/unreadable project state must prevent a session from silently
    // continuing with an untrusted completion context.
    "session.pre": async (input, output) => guardSession("SessionStart", input, output),
    "session.userQuery.pre": async (input, output) => guardSession("BeforeAgent", input, output),

    // Observation points; they cannot manufacture a task or change coordinator
    // state.  The actual stop decision is made at actor.preStop / session.post.
    "session.userQuery.post": async (input) => {
      const extra = resolveStopPayload(input, { status: "completed" }, "session.userQuery.post");
      await observe("Context", input, extra);
    },

    "session.post": async (input, output) => {
      const extra = resolveStopPayload(
        input,
        {
          status: resolveOutcome(input, "completed"),
          terminationReason: resolveOutcome(input, "completed"),
        },
        "session.post",
      );
      // Hang/timeout of children must not cancel the goal session. Only an
      // explicit user abort or FAIL_CLOSED project-state error may stop it.
      const result = await runBridge("SessionEnd", input, extra, fallbackRoot);
      const continueReason = /RENEW_CRON_LOOP|session cron loop/i.test(result.reason || "")
        ? result.reason
        : `${result.reason || ""}\nRENEW_CRON_LOOP: MiMo Desktop has no host-side main continue after SessionEnd. Re-subscribe the session cron loop (~90s idle fire) this turn, then resume the frontier without waiting for the user.`.trim();
      if (
        result.decision === "CONTINUE" &&
        result.continue === true &&
        output &&
        !extra.user_abort
      ) {
        output.continue = true;
        output.reason = continueReason;
      } else if (result.decision === "FAIL_CLOSED" && output && !extra.user_abort) {
        // A bridge timeout/crash during a hang sweep must not look like a
        // user stop: keep the goal process alive and ask for a clean retry.
        output.continue = true;
        output.reason =
          "[MiMo bridge] goal keep-alive: bridge failed closed during SessionEnd, but this is not a user abort. " +
          `${result.reason || ""} RENEW_CRON_LOOP and retry the next frontier action.`;
      } else if (output) {
        output.continue = false;
        if (result.reason) output.reason = result.reason;
      }
    },

    "actor.postStop": {
      matcher: actorMatcher,
      run: async (input, output) => {
        // postStop is the only actor hook that carries outcome
        // (success | failure | cancelled).  Observe always; force-continue
        // only for non-cancelled, explicitly opted-in children.
        const extra = resolveStopPayload(
          input,
          {
            status: resolveOutcome(input, "completed"),
            terminationReason: resolveOutcome(input, "agent_done"),
          },
          "actor.postStop",
        );
        const result = await runBridge("actor.postStop", input, extra, fallbackRoot);
        if (extra.user_abort || isCancelledOutcome(extra.outcome, input)) {
          if (output) {
            output.continue = false;
            output.reason =
              result.reason ||
              `Host cancelled this actor ('${extra.outcome || extra.status}'); no force-continue.`;
          }
          return;
        }
        if (
          result.decision === "CONTINUE" &&
          result.continue === true &&
          extra.allow_force_continue &&
          output
        ) {
          output.continue = true;
          output.reason = result.reason;
          return;
        }
        if (output) {
          output.continue = false;
          if (result.reason) output.reason = result.reason;
        }
      },
    },

    // Fires when the actor is about to deliver finalText (no outcome field).
    // Subagents stop after delivery so Main can reclaim; cancelled actors are
    // filtered above via user_abort / outcome when the host provides them.
    "actor.preStop": {
      matcher: actorMatcher,
      run: async (input, output) => {
        const extra = resolveStopPayload(
          input,
          {
            status: "completed",
            terminationReason: "agent_done",
          },
          "actor.preStop",
        );
        // preStop has no outcome; if the host already marked this turn as a
        // user/host abort, never continue.
        if (extra.user_abort) {
          applyStopDecision(
            { decision: "STOP", reason: "Host abort on actor.preStop; never force-continue." },
            output,
          );
          return;
        }
        const result = await runBridge("actor.preStop", input, extra, fallbackRoot);
        applyStopDecision(result, output);
      },
    },
  };
}

export default {
  id: PLUGIN_ID,
  server: async (input = {}) => {
    const fallbackRoot = first(
      input.directory,
      input.worktree,
      input.project?.root,
      input.project?.path,
      process.cwd(),
    );
    return createBridgeHooks(fallbackRoot);
  },
};
