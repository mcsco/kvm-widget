// Pure state-transition helpers shared by BarWidget.qml and automated tests.
// Intentionally dependency-free ES5/ES6 compatible with both QML JS and Node.

var SHUTDOWN_DEADLINE_MS = 30000
var REBOOT_COOLDOWN_MS = 8000
var HARDWARE_CONVERGENCE_DEADLINE_MS = 15000

function createInitialState() {
  return {
    connectionState: "loading", // loading | rw | ro | unavailable | mock
    connectionUri: "qemu:///system",
    connectionError: "",
    libvirtVersion: "",
    inLibvirtGroup: true,
    toolsMap: {},
    toolsLoaded: false,
    primaryNetwork: null,
    runningCount: 0,
    totalCount: 0,
    domains: [],
    hasInventory: false,
    inventoryStale: false,
    requestPending: false,
    refreshQueued: false,
    requestTimedOut: false,
    lastError: "",
    actionBusy: false,
    pendingActions: {},
    reconcilingActions: {}, // uuid -> { action, name, phase, startedAtMs, deadlineMs }
    hardwareReconciling: {}, // uuid -> true while awaiting fresh details after timeout/partial hw edit
    statusNotice: "",
    statusNoticeKind: "info" // info | warning | error
  }
}

function _formatTemplate(tpl, arg1) {
  return String(tpl || "").replace("%1", String(arg1 || ""))
}

function _cloneMap(obj) {
  var copy = {}
  if (!obj) return copy
  for (var k in obj) copy[k] = obj[k]
  return copy
}

function beginRefresh(state) {
  if (state.requestPending) {
    state.refreshQueued = true
    return false
  }
  state.requestPending = true
  state.refreshQueued = false
  state.requestTimedOut = false
  return true
}

function handleTimeout(state, timeoutMessage, nowMs, reconcileMessages) {
  // Keep requestPending true until the terminated process exits so no
  // overlapping request can start during teardown.
  state.requestTimedOut = true
  state.lastError = timeoutMessage
  if (state.hasInventory) {
    state.inventoryStale = true
  }
  reconcileAsyncActions(state, nowMs || Date.now(), reconcileMessages)
  return state
}

function applyResponseText(state, rawText, invalidJsonMessage, nowMs, reconcileMessages) {
  var parsed = null
  try {
    parsed = JSON.parse(String(rawText || "").trim())
  } catch (e) {
    state.lastError = invalidJsonMessage
    if (state.hasInventory) state.inventoryStale = true
    reconcileAsyncActions(state, nowMs || Date.now(), reconcileMessages)
    return state
  }

  if (!parsed || typeof parsed !== "object") {
    state.lastError = invalidJsonMessage
    if (state.hasInventory) state.inventoryStale = true
    reconcileAsyncActions(state, nowMs || Date.now(), reconcileMessages)
    return state
  }

  if (parsed.ok !== true) {
    var errMsg = (parsed.error && parsed.error.message)
      ? String(parsed.error.message)
      : invalidJsonMessage
    state.lastError = errMsg
    if (state.hasInventory) state.inventoryStale = true
    reconcileAsyncActions(state, nowMs || Date.now(), reconcileMessages)
    return state
  }

  var data = parsed.data || {}
  var conn = data.connection || {}

  state.connectionUri = String(conn.uri || state.connectionUri || "qemu:///system")
  state.libvirtVersion = conn.libvirtVersion ? String(conn.libvirtVersion) : ""
  state.connectionError = conn.error ? String(conn.error) : ""

  if (data.mock === true) {
    state.connectionState = "mock"
    state.inLibvirtGroup = true
    if (!state.toolsLoaded) {
      state.toolsMap = { "virt-manager": true, "virt-viewer": true }
    }
  } else {
    state.connectionState = String(conn.state || "unavailable")
    if (data.diagnostics) {
      state.inLibvirtGroup = data.diagnostics.inLibvirtGroup === true
    }
    if (data.tools && typeof data.tools === "object") {
      state.toolsMap = data.tools
      state.toolsLoaded = true
    }
  }

  if (data.primaryNetwork !== undefined) {
    state.primaryNetwork = data.primaryNetwork
  }

  var list = Array.isArray(data.domains) ? data.domains : data.domainIdentities
  var summary = data.summary
  var hasValidInventory = data.inventoryValid === true
    && Array.isArray(list)
    && summary !== null
    && typeof summary === "object"

  if (hasValidInventory) {
    state.domains = list
    state.runningCount = Number(summary.running || 0)
    state.totalCount = Number(summary.total || 0)
    state.hasInventory = true
    state.inventoryStale = false
    state.lastError = ""
  } else {
    // Preserve last-known inventory on connection loss; never overwrite with 0 VMs.
    if (state.hasInventory) {
      state.inventoryStale = true
    }
    if (state.connectionError !== "") {
      state.lastError = state.connectionError
    }
  }

  reconcileAsyncActions(state, nowMs || Date.now(), reconcileMessages)
  return state
}

function handleProcessExit(state, exitCode, stdoutText, stderrText, invalidJsonMessage, nowMs, reconcileMessages) {
  state.requestPending = false
  var shouldRetry = state.refreshQueued
  state.refreshQueued = false

  if (state.requestTimedOut) {
    // Preserve timeout error instead of overwriting with malformed JSON from killed process.
    state.requestTimedOut = false
    return { shouldRetry: shouldRetry }
  }

  var out = String(stdoutText || "")
  var err = String(stderrText || "").trim()
  if (exitCode !== 0 && out.trim() === "") {
    state.lastError = err || invalidJsonMessage
    if (state.hasInventory) state.inventoryStale = true
    reconcileAsyncActions(state, nowMs || Date.now(), reconcileMessages)
    return { shouldRetry: shouldRetry }
  }

  applyResponseText(state, out, invalidJsonMessage, nowMs, reconcileMessages)
  return { shouldRetry: shouldRetry }
}

function mutationsAllowed(state) {
  return state.connectionState === "rw" && state.hasInventory && !state.inventoryStale
}

function consoleAllowed(state) {
  return (state.connectionState === "rw" || state.connectionState === "ro")
    && state.hasInventory
    && !state.inventoryStale
}

function badgeText(state) {
  if (!state.hasInventory) return "—"
  return String(state.runningCount) + "/" + String(state.totalCount)
}

function beginDomainAction(state, uuid, action, noticeText) {
  var key = String(uuid || "")
  if (key === "") return false
  if (state.actionBusy) return false

  if (action === "console") {
    if (!consoleAllowed(state)) return false
  } else {
    if (!mutationsAllowed(state)) return false
  }

  if (state.pendingActions && state.pendingActions[key]) return false

  var existing = state.reconcilingActions ? state.reconcilingActions[key] : null
  if (existing && action !== "force_off" && action !== "console") {
    // Prevent duplicate shutdown/reboot submissions while reconciliation is active or disconnected,
    // while still permitting Console inspection and confirmed Force off.
    if (existing.phase === "awaiting" || existing.phase === "connection_lost") {
      return false
    }
    if (existing.phase === "stalled" && existing.action === action) {
      return false
    }
  }

  var nextPending = _cloneMap(state.pendingActions)
  nextPending[key] = action
  state.pendingActions = nextPending
  state.actionBusy = true
  if (noticeText) {
    state.statusNotice = noticeText
    state.statusNoticeKind = "info"
  }
  return true
}

function acceptAsyncAction(state, uuid, name, action, nowMs, deadlineMs, noticeText) {
  var key = String(uuid || "")
  var nextPending = _cloneMap(state.pendingActions)
  delete nextPending[key]
  state.pendingActions = nextPending
  state.actionBusy = false

  var started = typeof nowMs === "number" ? nowMs : Date.now()
  var defaultWindow = action === "reboot" ? REBOOT_COOLDOWN_MS : SHUTDOWN_DEADLINE_MS
  var deadline = typeof deadlineMs === "number" ? deadlineMs : (started + defaultWindow)

  var nextRec = _cloneMap(state.reconcilingActions)
  nextRec[key] = {
    action: action,
    name: String(name || key),
    phase: "awaiting",
    startedAtMs: started,
    deadlineMs: deadline
  }
  state.reconcilingActions = nextRec

  if (noticeText !== undefined && noticeText !== null) {
    state.statusNotice = String(noticeText)
    state.statusNoticeKind = "info"
  }
  return state
}

function finishDomainAction(state, uuid, noticeText, noticeKind, clearReconciling) {
  var key = String(uuid || "")
  var nextPending = _cloneMap(state.pendingActions)
  delete nextPending[key]
  state.pendingActions = nextPending
  state.actionBusy = false

  if (clearReconciling && state.reconcilingActions && state.reconcilingActions[key]) {
    var nextRec = _cloneMap(state.reconcilingActions)
    delete nextRec[key]
    state.reconcilingActions = nextRec
  }

  if (noticeText !== undefined && noticeText !== null) {
    state.statusNotice = String(noticeText)
    state.statusNoticeKind = noticeKind || "info"
  }
  return state
}

function reconcileAsyncActions(state, nowMs, messages) {
  var rec = state.reconcilingActions
  if (!rec) return state
  var keys = Object.keys(rec)
  if (keys.length === 0) return state

  var msgs = messages || {}
  var t = typeof nowMs === "number" ? nowMs : Date.now()
  var nextRec = _cloneMap(rec)
  var changed = false

  if (state.inventoryStale || state.connectionState === "unavailable") {
    for (var i = 0; i < keys.length; i++) {
      var k = keys[i]
      var entry = nextRec[k]
      if (entry.phase !== "connection_lost") {
        nextRec[k] = {
          action: entry.action,
          name: entry.name,
          phase: "connection_lost",
          startedAtMs: entry.startedAtMs,
          deadlineMs: entry.deadlineMs
        }
        changed = true
        if (msgs.connectionLost) {
          state.statusNotice = _formatTemplate(msgs.connectionLost, entry.name)
          state.statusNoticeKind = "warning"
        }
      }
    }
    if (changed) state.reconcilingActions = nextRec
    return state
  }

  if (!state.hasInventory) return state

  var byUuid = {}
  var domList = Array.isArray(state.domains) ? state.domains : []
  for (var j = 0; j < domList.length; j++) {
    byUuid[String(domList[j].uuid || "")] = domList[j]
  }

  for (var idx = 0; idx < keys.length; idx++) {
    var uuid = keys[idx]
    var item = nextRec[uuid]
    var dom = byUuid[uuid]
    var domState = dom ? String(dom.state || "nostate") : "missing"

    if (item.action === "shutdown") {
      if (domState === "crashed") {
        delete nextRec[uuid]
        changed = true
        if (msgs.shutdownCrashed) {
          state.statusNotice = _formatTemplate(msgs.shutdownCrashed, item.name)
          state.statusNoticeKind = "warning"
        }
      } else if (!dom || domState === "shutoff") {
        delete nextRec[uuid]
        changed = true
        if (msgs.shutdownComplete) {
          state.statusNotice = _formatTemplate(msgs.shutdownComplete, item.name)
          state.statusNoticeKind = "info"
        }
      } else if (t >= item.deadlineMs) {
        if (item.phase !== "stalled") {
          nextRec[uuid] = {
            action: item.action,
            name: item.name,
            phase: "stalled",
            startedAtMs: item.startedAtMs,
            deadlineMs: item.deadlineMs
          }
          changed = true
          if (msgs.shutdownStalled) {
            state.statusNotice = _formatTemplate(msgs.shutdownStalled, item.name)
            state.statusNoticeKind = "warning"
          }
        }
      } else if (item.phase === "connection_lost") {
        nextRec[uuid] = {
          action: item.action,
          name: item.name,
          phase: "awaiting",
          startedAtMs: item.startedAtMs,
          deadlineMs: item.deadlineMs
        }
        changed = true
        if (msgs.shutdownAwaiting) {
          state.statusNotice = _formatTemplate(msgs.shutdownAwaiting, item.name)
          state.statusNoticeKind = "info"
        }
      }
    } else if (item.action === "reboot") {
      // Do not assume reboot completed merely because the domain is still running.
      // Clear cleanly if it powered off, or once the short anti-duplicate cooldown elapses.
      if (!dom || domState === "shutoff" || domState === "crashed" || t >= item.deadlineMs) {
        delete nextRec[uuid]
        changed = true
        if (domState === "crashed" && msgs.shutdownCrashed) {
          state.statusNotice = _formatTemplate(msgs.shutdownCrashed, item.name)
          state.statusNoticeKind = "warning"
        } else if (msgs.rebootSent) {
          state.statusNotice = _formatTemplate(msgs.rebootSent, item.name)
          state.statusNoticeKind = "info"
        }
      } else if (item.phase === "connection_lost") {
        nextRec[uuid] = {
          action: item.action,
          name: item.name,
          phase: "awaiting",
          startedAtMs: item.startedAtMs,
          deadlineMs: item.deadlineMs
        }
        changed = true
        if (msgs.rebootRequested) {
          state.statusNotice = _formatTemplate(msgs.rebootRequested, item.name)
          state.statusNoticeKind = "info"
        }
      }
    }
  }

  if (changed) {
    state.reconcilingActions = nextRec
  }
  return state
}

function expandedDomainSignature(domains, expandedUuid) {
  var target = String(expandedUuid || "")
  if (target === "") return ""
  var list = Array.isArray(domains) ? domains : []
  for (var i = 0; i < list.length; i++) {
    var d = list[i]
    if (String(d.uuid || "") === target) {
      return [
        String(d.state || ""),
        String(d.persistent === true),
        String(d.autostart === true),
        String(d.vcpus || 0),
        String(d.memoryMiB || 0),
        String(d.firmware || ""),
        String(d.title || ""),
        String(d.osName || "")
      ].join("|")
    }
  }
  return "__missing__"
}

function markHardwareReconciling(state, domainUuid, activeOrSpec, nowMs) {
  var key = String(domainUuid || "")
  if (!key) return
  var next = _cloneMap(state.hardwareReconciling)
  if (!activeOrSpec) {
    delete next[key]
    state.hardwareReconciling = next
    return
  }
  var now = (typeof nowMs === "number" && isFinite(nowMs)) ? nowMs : Date.now()
  if (activeOrSpec === true) {
    next[key] = {
      mode: "refresh",
      phase: "pending",
      name: "",
      pendingLiveVcpus: null,
      pendingLiveMemKiB: null,
      startedAtMs: now,
      deadlineMs: now + HARDWARE_CONVERGENCE_DEADLINE_MS
    }
  } else {
    var pendingV = (activeOrSpec.pendingLiveVcpus !== undefined && activeOrSpec.pendingLiveVcpus !== null)
      ? Number(activeOrSpec.pendingLiveVcpus)
      : null
    var pendingM = (activeOrSpec.pendingLiveMemKiB !== undefined && activeOrSpec.pendingLiveMemKiB !== null)
      ? Number(activeOrSpec.pendingLiveMemKiB)
      : null
    var mode = (pendingV !== null || pendingM !== null) ? "convergence" : (String(activeOrSpec.mode || "refresh"))
    var deadline = (typeof activeOrSpec.deadlineMs === "number" && isFinite(activeOrSpec.deadlineMs))
      ? activeOrSpec.deadlineMs
      : (now + HARDWARE_CONVERGENCE_DEADLINE_MS)
    next[key] = {
      mode: mode,
      phase: "pending",
      name: String(activeOrSpec.name || ""),
      pendingLiveVcpus: pendingV,
      pendingLiveMemKiB: pendingM,
      startedAtMs: now,
      deadlineMs: deadline
    }
  }
  state.hardwareReconciling = next
}

function hardwareReconcileSpecFromResponse(name, data) {
  var d = data || {}
  var live = d.live || {}
  var req = d.requestedResources || {}
  var pendingV = null
  var pendingM = null
  if ((live.vcpus === "pending" || live.vcpus === "unverified") && Number(req.vcpus) > 0) {
    pendingV = Number(req.vcpus)
  }
  if ((live.memory === "pending" || live.memory === "unverified") && Number(req.memoryMiB) > 0) {
    pendingM = Number(req.memoryMiB) * 1024
  }
  if (pendingV !== null || pendingM !== null) {
    return {
      mode: "convergence",
      name: String(name || ""),
      pendingLiveVcpus: pendingV,
      pendingLiveMemKiB: pendingM
    }
  }
  if (d.reconciliationRequired === true || d.outcome === "partial" || d.outcome === "unverified") {
    return {
      mode: "refresh",
      name: String(name || ""),
      pendingLiveVcpus: null,
      pendingLiveMemKiB: null
    }
  }
  return null
}

function reconcileHardwareDetails(state, domainUuid, detailsData, nowMs, messages) {
  var key = String(domainUuid || "")
  var recMap = state.hardwareReconciling || {}
  if (!key || !recMap[key]) {
    return { locked: false, phase: "", converged: false, unresolved: false, leftState: false, unlockedByReload: false }
  }
  var entry = recMap[key]
  var msgs = messages || {}
  var displayName = String((detailsData && detailsData.name) || entry.name || key)

  // Reload-verified unlock: clear lock ONLY once a fresh details fetch actually succeeded.
  if (entry.pendingUnlock === true) {
    markHardwareReconciling(state, key, false)
    return { locked: false, phase: "", converged: false, unresolved: false, leftState: false, unlockedByReload: true }
  }

  if (entry.mode !== "convergence") {
    markHardwareReconciling(state, key, false)
    return { locked: false, phase: "", converged: false, unresolved: false, leftState: false, unlockedByReload: false }
  }

  var domState = String((detailsData && detailsData.state) || "")
  if (domState !== "running") {
    markHardwareReconciling(state, key, false)
    if (msgs.leftState) {
      state.statusNotice = _formatTemplate(msgs.leftState, displayName)
      state.statusNoticeKind = "warning"
    }
    return { locked: false, phase: "", converged: false, unresolved: false, leftState: true, unlockedByReload: false }
  }

  var lhw = (detailsData && detailsData.liveHardware) ? detailsData.liveHardware : null
  var vcpuDone = entry.pendingLiveVcpus === null
    || (lhw !== null && Number(lhw.vcpusLiveCurrent) === entry.pendingLiveVcpus)
  var memDone = entry.pendingLiveMemKiB === null || (
    lhw !== null && (
      (lhw.memoryLiveCurrentKiB !== undefined && lhw.memoryLiveCurrentKiB !== null)
        ? Number(lhw.memoryLiveCurrentKiB) === entry.pendingLiveMemKiB
        : Number(lhw.memoryLiveCurrentMiB) * 1024 === entry.pendingLiveMemKiB
    )
  )

  if (vcpuDone && memDone) {
    markHardwareReconciling(state, key, false)
    if (msgs.converged) {
      state.statusNotice = _formatTemplate(msgs.converged, displayName)
      state.statusNoticeKind = "info"
    }
    return { locked: false, phase: "", converged: true, unresolved: false, leftState: false, unlockedByReload: false }
  }

  var now = (typeof nowMs === "number" && isFinite(nowMs)) ? nowMs : Date.now()
  if (now >= entry.deadlineMs) {
    var next = _cloneMap(recMap)
    next[key] = Object.assign({}, entry, { phase: "unresolved" })
    state.hardwareReconciling = next
    if (msgs.unresolved) {
      state.statusNotice = _formatTemplate(msgs.unresolved, displayName)
      state.statusNoticeKind = "warning"
    }
    return { locked: true, phase: "unresolved", converged: false, unresolved: true, leftState: false, unlockedByReload: false }
  }

  return { locked: true, phase: "pending", converged: false, unresolved: false, leftState: false, unlockedByReload: false }
}

function evaluateHardwareReconcileDeadlines(state, nowMs, messages) {
  var recMap = state.hardwareReconciling || {}
  var keys = Object.keys(recMap)
  if (keys.length === 0) return false
  var now = (typeof nowMs === "number" && isFinite(nowMs)) ? nowMs : Date.now()
  var msgs = messages || {}
  var next = null
  var lastNoticeName = ""
  for (var i = 0; i < keys.length; i++) {
    var key = keys[i]
    var entry = recMap[key]
    if (entry && entry.mode === "convergence" && entry.phase === "pending" && now >= entry.deadlineMs) {
      if (next === null) next = _cloneMap(recMap)
      next[key] = Object.assign({}, entry, { phase: "unresolved" })
      lastNoticeName = String(entry.name || key)
    }
  }
  if (next === null) return false
  state.hardwareReconciling = next
  if (msgs.unresolved && lastNoticeName !== "") {
    state.statusNotice = _formatTemplate(msgs.unresolved, lastNoticeName)
    state.statusNoticeKind = "warning"
  }
  return true
}

function requestHardwareReconcileReload(state, domainUuid) {
  var key = String(domainUuid || "")
  var recMap = state.hardwareReconciling || {}
  if (!key || !recMap[key]) return false
  var next = _cloneMap(recMap)
  next[key] = Object.assign({}, recMap[key], { pendingUnlock: true })
  state.hardwareReconciling = next
  return true
}

function handleHardwareReconcileReloadFailed(state, domainUuid, errorMessage) {
  var key = String(domainUuid || "")
  var recMap = state.hardwareReconciling || {}
  if (!key || !recMap[key]) return false
  var entry = recMap[key]
  if (entry.pendingUnlock !== true) return false
  var next = _cloneMap(recMap)
  next[key] = Object.assign({}, entry, { pendingUnlock: false, phase: "unresolved" })
  state.hardwareReconciling = next
  if (errorMessage) {
    state.statusNotice = String(errorMessage)
    state.statusNoticeKind = "warning"
  }
  return true
}

function dismissHardwareReconciliation(state, domainUuid) {
  markHardwareReconciling(state, domainUuid, false)
}

function shouldLockHardwareReconciliation(actionKind, errorCode, errorDetails) {
  if (String(actionKind || "").indexOf("hw_") !== 0) return false
  if (errorDetails && errorDetails.reconciliationRequired === true) return true
  var code = String(errorCode || "")
  return code === "OPERATION_TIMEOUT" || code === "TIMEOUT" || code === "INVALID_JSON"
    || code === "CONFIG_APPLIED_UNVERIFIED" || code === "ROLLBACK_SKIPPED_EXTERNAL_CHANGE"
    || code === "LIVE_VERIFICATION_FAILED" || code === "LIVE_VERIFICATION_UNAVAILABLE"
    || code === "LIVE_CONVERGENCE_PENDING" || code === "LIVE_STATE_LOST"
}

function formatHardwareBreakdown(data) {
  var parts = []
  function fmtScope(label, obj) {
    if (!obj) return
    var sub = []
    if (obj.vcpus && obj.vcpus !== "skipped") sub.push("vCPU: " + obj.vcpus)
    if (obj.memory && obj.memory !== "skipped") sub.push("RAM: " + obj.memory)
    if (sub.length > 0) parts.push(label + " [" + sub.join(", ") + "]")
  }
  fmtScope("Persistent", data ? data.persistent : null)
  fmtScope("Live", data ? data.live : null)
  return parts.join("; ")
}

function formatHardwareOutcomeNotice(name, data, templates) {
  var t = templates || {}
  var d = data || {}
  var outcome = String(d.outcome || (d.changed === false ? "unchanged" : "applied"))
  if (outcome === "partial") {
    return {
      text: String(t.partial || "Partial hardware update for '%1' (%2).")
        .replace("%1", String(name))
        .replace("%2", formatHardwareBreakdown(d)),
      kind: "warning"
    }
  }
  if (outcome === "unverified") {
    return {
      text: String(t.unverified || "Hardware update submitted for '%1' (%2). Reconciling.")
        .replace("%1", String(name))
        .replace("%2", formatHardwareBreakdown(d)),
      kind: "warning"
    }
  }
  if (outcome === "unchanged" || d.changed === false) {
    return {
      text: String(t.unchanged || "Hardware configuration for '%1' is already up to date.")
        .replace("%1", String(name)),
      kind: "info"
    }
  }

  // Describe ONLY resources explicitly changed (or separate persistent/live values if they differ)
  var pObj = d.persistent || {}
  var lObj = d.live || {}
  var req = d.requestedResources || {}
  var actual = d.actual || {}
  var pAct = actual.persistent || null
  var lAct = actual.live || null

  var vcpuApplied = pObj.vcpus === "applied" || lObj.vcpus === "applied"
  var memApplied = pObj.memory === "applied" || lObj.memory === "applied"
  var changedParts = []

  if (vcpuApplied) {
    var pV = pAct ? pAct.vcpusCurrent : null
    var lV = lAct ? lAct.vcpusCurrent : null
    if (d.appliedScope === "live_and_persistent" && pV !== null && lV !== null && pV !== lV) {
      changedParts.push("Persistent: " + pV + " vCPU, Live: " + lV + " vCPU")
    } else {
      var shownV = req.vcpus || (d.appliedScope === "live" ? lV : pV) || d.vcpus
      if (shownV) changedParts.push(String(shownV) + " vCPU")
    }
  }
  if (memApplied) {
    var pM = pAct ? pAct.memoryCurrentMiB : null
    var lM = lAct ? lAct.memoryCurrentMiB : null
    if (d.appliedScope === "live_and_persistent" && pM !== null && lM !== null && pM !== lM) {
      changedParts.push("Persistent: " + pM + " MiB, Live: " + lM + " MiB")
    } else {
      var shownM = req.memoryMiB || (d.appliedScope === "live" ? lM : pM) || d.memoryMiB
      if (shownM) changedParts.push(String(shownM) + " MiB")
    }
  }
  if (changedParts.length === 0) {
    if (d.vcpus) changedParts.push(String(d.vcpus) + " vCPU")
    if (d.memoryMiB) changedParts.push(String(d.memoryMiB) + " MiB")
  }
  var summary = changedParts.join(", ")

  var tpl = t.persistentSaved || "Updated persistent hardware for '%1' (%2)."
  if (d.appliedScope === "live") {
    tpl = t.liveSaved || "Updated live hardware for '%1' (%2)."
  } else if (d.appliedScope === "live_and_persistent") {
    tpl = t.bothSaved || "Updated live and persistent hardware for '%1' (%2)."
  } else if (d.effectiveOnNextBoot === true) {
    tpl = t.persistentNextBoot || "Saved persistent hardware for '%1' (%2; applies on next boot)."
  }
  return {
    text: String(tpl).replace("%1", String(name)).replace("%2", summary),
    kind: "info"
  }
}

function shouldRefreshExpandedAfterError(actionKind, errorCode) {
  var code = String(errorCode || "")
  if (code === "SNAPSHOT_CHANGED" || code === "SNAPSHOT_NOT_FOUND" || code === "SNAPSHOT_VERIFICATION_FAILED"
    || code === "SNAPSHOT_DISK_MISMATCH" || code === "SNAPSHOT_CONFLICT" || code === "PLAN_CHANGED"
    || code === "CONFIG_CHANGED" || code === "CONFIG_APPLIED_UNVERIFIED"
    || code === "ROLLBACK_SKIPPED_EXTERNAL_CHANGE" || code === "OPERATION_TIMEOUT" || code === "TIMEOUT"
    || code === "INVALID_JSON" || code === "LIVE_VERIFICATION_FAILED"
    || code === "LIVE_VERIFICATION_UNAVAILABLE" || code === "LIVE_CONVERGENCE_PENDING") {
    return true
  }
  var kind = String(actionKind || "")
  return kind.indexOf("snapshot_") === 0 || kind.indexOf("hw_") === 0 || kind.indexOf("disk_") === 0 || kind.indexOf("net_") === 0
}

function formatNetworkBreakdown(data) {
  var parts = []
  var d = data || {}
  if (d.persistent && d.persistent !== "skipped") parts.push("Persistent: " + d.persistent)
  if (d.live && d.live !== "skipped") parts.push("Live: " + d.live)
  return parts.join("; ")
}

function formatNetworkOutcomeNotice(name, data, templates) {
  var t = templates || {}
  var d = data || {}
  var outcome = String(d.outcome || (d.changed === false ? "unchanged" : "applied"))
  var mac = String(d.mac || "")
  var targetDesc = String(d.requestedType || "") + ":" + String(d.requestedSource || "")
  if (outcome === "partial") {
    return {
      text: String(t.partial || "Partial network update for '%1' (%2).")
        .replace("%1", String(name))
        .replace("%2", formatNetworkBreakdown(d)),
      kind: "warning"
    }
  }
  if (outcome === "unverified") {
    return {
      text: String(t.unverified || "Network update submitted for '%1' (%2). Reconciling.")
        .replace("%1", String(name))
        .replace("%2", formatNetworkBreakdown(d)),
      kind: "warning"
    }
  }
  if (outcome === "unchanged" || d.changed === false) {
    return {
      text: String(t.unchanged || "Network interface '%2' on '%1' already uses that attachment.")
        .replace("%1", String(name))
        .replace("%2", mac),
      kind: "info"
    }
  }
  var tpl = t.persistentSaved || "Updated persistent network for '%1' (%2 → %3)."
  if (d.appliedScope === "live") {
    tpl = t.liveSaved || "Updated live network for '%1' (%2 → %3; persistent XML unchanged)."
  } else if (d.appliedScope === "live_and_persistent") {
    tpl = t.bothSaved || "Updated live and persistent network for '%1' (%2 → %3)."
  } else if (d.effectiveOnNextBoot === true) {
    tpl = t.persistentNextBoot || "Saved persistent network for '%1' (%2 → %3; applies on next boot)."
  }
  return {
    text: String(tpl).replace("%1", String(name)).replace("%2", mac).replace("%3", targetDesc),
    kind: "info"
  }
}

function _normalizePosixPath(path) {
  if (typeof path !== "string" || path.length === 0) return ""
  var isAbs = path.charAt(0) === "/"
  var parts = path.split("/")
  var out = []
  for (var i = 0; i < parts.length; i++) {
    var seg = parts[i]
    if (seg === "" || seg === ".") continue
    out.push(seg)
  }
  if (isAbs) {
    return "/" + out.join("/")
  }
  return out.length > 0 ? out.join("/") : "."
}

// Local paths retain whitespace and never resolve parent traversal or symlinks.
function sameLocalPath(left, right) {
  if (typeof left !== "string" || typeof right !== "string") return false
  if (left.charAt(0) !== "/" || right.charAt(0) !== "/") return false
  if (left.split("/").indexOf("..") >= 0 || right.split("/").indexOf("..") >= 0) return false
  return _normalizePosixPath(left) === _normalizePosixPath(right)
}

function isMatchingRelinkPlan(pendingConfirm, plan) {
  if (!pendingConfirm || !plan) return false
  if (String(pendingConfirm.action || "") !== "disk_relink") return false
  var reqId = String(pendingConfirm.planRequestId || "")
  var planReqId = String(plan.requestId || "")
  if (reqId === "" || planReqId !== reqId) return false
  if (String(plan.uuid || "") !== String(pendingConfirm.uuid || "")) return false
  if (String(plan.target || "") !== String(pendingConfirm.target || "")) return false
  var pendingPath = _normalizePosixPath(pendingConfirm.newPath)
  var planPath = _normalizePosixPath(plan.newPath)
  var planReqPath = _normalizePosixPath(plan.requestedNewPath)
  if (pendingPath === "") return false
  if (planPath !== pendingPath && planReqPath !== pendingPath) return false
  return true
}

function canCommitRelinkPlan(pendingConfirm, plan, loading, errorText) {
  if (loading === true || String(errorText || "") !== "") return false
  if (!isMatchingRelinkPlan(pendingConfirm, plan)) return false
  return plan.canProceed === true
    && String(plan.planFingerprint || "") !== ""
    && String(plan.configFingerprint || "") !== ""
}

function parseRelinkPlanResponse(activeReq, timedOut, stdoutText, stderrText, timeoutMsg, invalidJsonMsg) {
  if (!activeReq || !activeReq.id) {
    return { ignored: true, plan: null, error: "" }
  }
  if (timedOut === true) {
    return { ignored: false, plan: null, error: String(timeoutMsg || "Operation timed out.") }
  }
  var parsed = null
  try {
    parsed = JSON.parse(String(stdoutText || "").trim())
  } catch (e) {
    var fallback = String(stderrText || "").trim()
    return { ignored: false, plan: null, error: fallback !== "" ? fallback : String(invalidJsonMsg || "Invalid JSON response.") }
  }
  if (!parsed || typeof parsed !== "object") {
    return { ignored: false, plan: null, error: String(invalidJsonMsg || "Invalid JSON response.") }
  }
  // Require an explicit response ID on every inspection reply:
  // - Different non-empty ID => stale response from a cancelled request (ignore safely).
  // - Missing/empty ID => invalid response for the active request (terminate loading with error).
  var hasId = parsed.id !== undefined && parsed.id !== null && String(parsed.id) !== ""
  if (!hasId) {
    return { ignored: false, plan: null, error: String(invalidJsonMsg || "Invalid JSON response.") }
  }
  if (String(parsed.id) !== String(activeReq.id)) {
    return { ignored: true, plan: null, error: "" }
  }
  if (parsed.ok === true && parsed.data && typeof parsed.data === "object") {
    var data = parsed.data
    var expectedPath = _normalizePosixPath(activeReq.newPath)
    var returnedPath = _normalizePosixPath(data.newPath)
    if (String(data.uuid || "") !== String(activeReq.uuid || "")
      || String(data.target || "") !== String(activeReq.target || "")
      || (expectedPath !== "" && returnedPath !== expectedPath)) {
      return { ignored: false, plan: null, error: String(invalidJsonMsg || "Invalid JSON response.") }
    }
    var stamped = Object.assign({}, data, {
      requestId: String(activeReq.id),
      requestedNewPath: String(activeReq.newPath || "")
    })
    return { ignored: false, plan: stamped, error: "" }
  }
  var errMsg = (parsed.error && parsed.error.message)
    ? String(parsed.error.message)
    : String(invalidJsonMsg || "Invalid JSON response.")
  return { ignored: false, plan: null, error: errMsg }
}

// ---- Phase 3.5: Asynchronous Clone Plan Validation & Streaming Job State ----

function isMatchingClonePlan(pendingConfirm, plan) {
  if (!pendingConfirm || !plan) return false
  if (String(pendingConfirm.action || "") !== "clone_vm") return false
  var reqId = String(pendingConfirm.planRequestId || "")
  var planReqId = String(plan.requestId || "")
  if (reqId === "" || planReqId !== reqId) return false
  if (String(plan.sourceUuid || "") !== String(pendingConfirm.uuid || "")) return false
  if (String(plan.newName || "") !== String(pendingConfirm.newName || "")) return false
  return true
}

function canCommitClonePlan(pendingConfirm, plan, loading, errorText) {
  if (loading === true || String(errorText || "") !== "") return false
  if (!isMatchingClonePlan(pendingConfirm, plan)) return false
  return plan.canProceed === true
    && String(plan.planFingerprint || "") !== ""
    && String(plan.configFingerprint || "") !== ""
}

function parseClonePlanResponse(activeReq, timedOut, stdoutText, stderrText, timeoutMsg, invalidJsonMsg) {
  if (!activeReq || !activeReq.id) {
    return { ignored: true, plan: null, error: "" }
  }
  if (timedOut === true) {
    return { ignored: false, plan: null, error: String(timeoutMsg || "Operation timed out.") }
  }
  var parsed = null
  try {
    parsed = JSON.parse(String(stdoutText || "").trim())
  } catch (e) {
    var fallback = String(stderrText || "").trim()
    return { ignored: false, plan: null, error: fallback !== "" ? fallback : String(invalidJsonMsg || "Invalid JSON response.") }
  }
  if (!parsed || typeof parsed !== "object") {
    return { ignored: false, plan: null, error: String(invalidJsonMsg || "Invalid JSON response.") }
  }
  var hasId = parsed.id !== undefined && parsed.id !== null && String(parsed.id) !== ""
  if (!hasId) {
    return { ignored: false, plan: null, error: String(invalidJsonMsg || "Invalid JSON response.") }
  }
  if (String(parsed.id) !== String(activeReq.id)) {
    return { ignored: true, plan: null, error: "" }
  }
  if (parsed.ok === true && parsed.data && typeof parsed.data === "object") {
    var data = parsed.data
    if (String(data.sourceUuid || "") !== String(activeReq.uuid || "")
      || String(data.newName || "") !== String(activeReq.newName || "")) {
      return { ignored: false, plan: null, error: String(invalidJsonMsg || "Invalid JSON response.") }
    }
    return {
      ignored: false,
      plan: Object.assign({}, data, { requestId: String(activeReq.id) }),
      error: ""
    }
  }
  var errMsg = (parsed.error && parsed.error.message)
    ? String(parsed.error.message)
    : String(invalidJsonMsg || "Invalid JSON response.")
  return { ignored: false, plan: null, error: errMsg }
}

var CLONE_LOG_MAX_LINES = 200

function createIdleCloneJob() {
  return {
    state: "idle", // idle | running | verifying | succeeded | failed | cancelled
    stage: "",
    stageMessage: "",
    sourceUuid: "",
    sourceName: "",
    newName: "",
    logLines: [],
    partialArtifacts: [],
    errorMessage: "",
    errorCode: "",
    cloneUuid: ""
  }
}

function startCloneJobState(sourceUuid, sourceName, newName) {
  return {
    state: "running",
    stage: "validating",
    stageMessage: "Starting clone…",
    sourceUuid: String(sourceUuid || ""),
    sourceName: String(sourceName || ""),
    newName: String(newName || ""),
    logLines: [],
    partialArtifacts: [],
    errorMessage: "",
    errorCode: "",
    cloneUuid: ""
  }
}

function applyCloneStreamLine(job, rawLine) {
  var next = Object.assign({}, job || createIdleCloneJob(), {
    logLines: Array.isArray(job && job.logLines) ? job.logLines.slice() : [],
    partialArtifacts: Array.isArray(job && job.partialArtifacts) ? job.partialArtifacts.slice() : []
  })
  var trimmed = String(rawLine || "").trim()
  if (trimmed === "") return next

  var parsed = null
  try {
    parsed = JSON.parse(trimmed)
  } catch (e) {
    next.logLines.push(trimmed)
    if (next.logLines.length > CLONE_LOG_MAX_LINES) {
      next.logLines = next.logLines.slice(next.logLines.length - CLONE_LOG_MAX_LINES)
    }
    return next
  }
  if (!parsed || typeof parsed !== "object") return next

  var ev = String(parsed.event || "")
  if (ev === "log") {
    var line = String(parsed.line || "")
    if (line !== "") {
      next.logLines.push(line)
      if (next.logLines.length > CLONE_LOG_MAX_LINES) {
        next.logLines = next.logLines.slice(next.logLines.length - CLONE_LOG_MAX_LINES)
      }
    }
    return next
  }
  if (ev === "stage") {
    next.stage = String(parsed.stage || "")
    next.stageMessage = String(parsed.message || "")
    if (next.stage === "verifying") next.state = "verifying"
    else if (next.state === "idle") next.state = "running"
    return next
  }
  if (ev === "done") {
    if (parsed.ok === true && parsed.data) {
      next.state = "succeeded"
      next.stage = "done"
      next.cloneUuid = String(parsed.data.cloneUuid || "")
      next.errorMessage = ""
      next.errorCode = ""
      next.partialArtifacts = []
      return next
    }
    var err = parsed.error || {}
    var code = String(err.code || "CLONE_FAILED")
    next.state = (code === "CLONE_CANCELLED") ? "cancelled" : "failed"
    next.stage = next.state
    next.errorCode = code
    next.errorMessage = String(err.message || "Clone failed.")
    var details = err.details || {}
    next.partialArtifacts = Array.isArray(details.partialArtifacts) ? details.partialArtifacts.slice() : []
    return next
  }
  return next
}

function finalizeCloneProcessExit(job, exitCode, cancelRequested) {
  var next = Object.assign({}, job || createIdleCloneJob(), {
    logLines: Array.isArray(job && job.logLines) ? job.logLines.slice() : [],
    partialArtifacts: Array.isArray(job && job.partialArtifacts) ? job.partialArtifacts.slice() : []
  })
  if (next.state === "succeeded" || next.state === "failed" || next.state === "cancelled") {
    return next
  }
  if (cancelRequested === true) {
    next.state = "cancelled"
    next.stage = "cancelled"
    next.errorCode = "CLONE_CANCELLED"
    if (!next.errorMessage) next.errorMessage = "Clone job was cancelled."
    return next
  }
  next.state = "failed"
  next.stage = "failed"
  next.errorCode = "CLONE_PROCESS_EXITED"
  next.errorMessage = "Clone process exited unexpectedly (status " + String(exitCode) + ")."
  return next
}

function isDomainLockedByClone(cloneJob, domainUuid, domainName) {
  if (!cloneJob) return false
  var st = String(cloneJob.state || "idle")
  if (st !== "running" && st !== "verifying") return false
  var u = String(domainUuid || "")
  var n = String(domainName || "")
  if (u !== "" && u === String(cloneJob.sourceUuid || "")) return true
  if (n !== "" && n === String(cloneJob.newName || "")) return true
  return false
}

// ---- Phase 5: New VM Wizard Plan Validation & Streaming Create Job State ----

var CREATE_LOG_MAX_LINES = 200

function isMatchingCreatePlan(activeReqId, draftSpec, plan) {
  if (!draftSpec || !plan) return false
  var reqId = String(activeReqId || "")
  var planReqId = String(plan.requestId || "")
  if (reqId === "" || planReqId !== reqId) return false
  if (String(plan.name || "") !== String(draftSpec.name || "")) return false
  if (String(plan.osVariant || "") !== String(draftSpec.osVariant || "")) return false
  if (Number(plan.vcpus) !== Number(draftSpec.vcpus)) return false
  if (Number(plan.memoryMiB) !== Number(draftSpec.memoryMiB)) return false
  if (String(plan.firmware || "") !== String(draftSpec.firmware || "")) return false
  if (Boolean(plan.tpm) !== Boolean(draftSpec.tpm)) return false
  if (Number(plan.diskSizeGiB) !== Number(draftSpec.diskSizeGiB)) return false
  if (String(plan.diskBus || "") !== String(draftSpec.diskBus || "")) return false
  if (String(plan.poolUuid || "").toLowerCase() !== String(draftSpec.poolUuid || "").toLowerCase()) return false
  if (!sameLocalPath(plan.isoPath, draftSpec.isoPath)) return false
  if (String(plan.networkType || "") !== String(draftSpec.networkType || "")) return false
  if (String(plan.networkSource || "") !== String(draftSpec.networkSource || "")) return false
  if (String(plan.nicModel || "") !== String(draftSpec.nicModel || "")) return false
  return true
}

function canCommitCreatePlan(activeReqId, draftSpec, plan, loading, errorText) {
  if (loading === true || String(errorText || "") !== "") return false
  if (!isMatchingCreatePlan(activeReqId, draftSpec, plan)) return false
  return plan.canProceed === true && String(plan.planFingerprint || "") !== ""
}

function parseCreatePlanResponse(activeReq, timedOut, stdoutText, stderrText, timeoutMsg, invalidJsonMsg) {
  if (!activeReq || !activeReq.id) {
    return { ignored: true, plan: null, error: "" }
  }
  if (timedOut === true) {
    return { ignored: false, plan: null, error: String(timeoutMsg || "Operation timed out.") }
  }
  var parsed = null
  try {
    parsed = JSON.parse(String(stdoutText || "").trim())
  } catch (e) {
    var fallback = String(stderrText || "").trim()
    return { ignored: false, plan: null, error: fallback !== "" ? fallback : String(invalidJsonMsg || "Invalid JSON response.") }
  }
  if (!parsed || typeof parsed !== "object") {
    return { ignored: false, plan: null, error: String(invalidJsonMsg || "Invalid JSON response.") }
  }
  var hasId = parsed.id !== undefined && parsed.id !== null && String(parsed.id) !== ""
  if (!hasId) {
    return { ignored: false, plan: null, error: String(invalidJsonMsg || "Invalid JSON response.") }
  }
  if (String(parsed.id) !== String(activeReq.id)) {
    return { ignored: true, plan: null, error: "" }
  }
  if (parsed.ok === true && parsed.data && typeof parsed.data === "object") {
    return {
      ignored: false,
      plan: Object.assign({}, parsed.data, { requestId: String(activeReq.id) }),
      error: ""
    }
  }
  var errMsg = (parsed.error && parsed.error.message)
    ? String(parsed.error.message)
    : String(invalidJsonMsg || "Invalid JSON response.")
  return { ignored: false, plan: null, error: errMsg }
}

function createIdleCreateVmJob() {
  return {
    state: "idle", // idle | running | verifying | succeeded | failed | cancelled
    stage: "",
    stageMessage: "",
    vmName: "",
    destDiskPath: "",
    createdUuid: "",
    logLines: [],
    partialArtifacts: [],
    errorMessage: "",
    errorCode: ""
  }
}

function startCreateVmJobState(vmName, destDiskPath) {
  return {
    state: "running",
    stage: "validating",
    stageMessage: "Starting VM creation…",
    vmName: String(vmName || ""),
    destDiskPath: String(destDiskPath || ""),
    createdUuid: "",
    logLines: [],
    partialArtifacts: [],
    errorMessage: "",
    errorCode: ""
  }
}

function applyCreateVmStreamLine(job, rawLine) {
  var next = Object.assign({}, job || createIdleCreateVmJob(), {
    logLines: Array.isArray(job && job.logLines) ? job.logLines.slice() : [],
    partialArtifacts: Array.isArray(job && job.partialArtifacts) ? job.partialArtifacts.slice() : []
  })
  var trimmed = String(rawLine || "").trim()
  if (trimmed === "") return next

  var parsed = null
  try {
    parsed = JSON.parse(trimmed)
  } catch (e) {
    next.logLines.push(trimmed)
    if (next.logLines.length > CREATE_LOG_MAX_LINES) {
      next.logLines = next.logLines.slice(next.logLines.length - CREATE_LOG_MAX_LINES)
    }
    return next
  }
  if (!parsed || typeof parsed !== "object") return next

  var ev = String(parsed.event || "")
  if (ev === "log") {
    var line = String(parsed.line || "")
    if (line !== "") {
      next.logLines.push(line)
      if (next.logLines.length > CREATE_LOG_MAX_LINES) {
        next.logLines = next.logLines.slice(next.logLines.length - CREATE_LOG_MAX_LINES)
      }
    }
    return next
  }
  if (ev === "stage") {
    next.stage = String(parsed.stage || "")
    next.stageMessage = String(parsed.message || "")
    if (next.stage === "verifying") next.state = "verifying"
    else if (next.state === "idle") next.state = "running"
    return next
  }
  if (ev === "done") {
    if (parsed.ok === true && parsed.data) {
      next.state = "succeeded"
      next.stage = "done"
      next.createdUuid = String(parsed.data.uuid || "")
      if (parsed.data.diskPath) next.destDiskPath = String(parsed.data.diskPath)
      next.errorMessage = ""
      next.errorCode = ""
      next.partialArtifacts = []
      return next
    }
    var err = parsed.error || {}
    var code = String(err.code || "CREATE_FAILED")
    next.state = (code === "CREATE_CANCELLED") ? "cancelled" : "failed"
    next.stage = next.state
    next.errorCode = code
    next.errorMessage = String(err.message || "VM creation failed.")
    var details = err.details || {}
    next.partialArtifacts = Array.isArray(details.partialArtifacts) ? details.partialArtifacts.slice() : []
    return next
  }
  return next
}

function finalizeCreateVmProcessExit(job, exitCode, cancelRequested) {
  var next = Object.assign({}, job || createIdleCreateVmJob(), {
    logLines: Array.isArray(job && job.logLines) ? job.logLines.slice() : [],
    partialArtifacts: Array.isArray(job && job.partialArtifacts) ? job.partialArtifacts.slice() : []
  })
  if (next.state === "succeeded" || next.state === "failed" || next.state === "cancelled") {
    return next
  }
  if (cancelRequested === true) {
    next.state = "cancelled"
    next.stage = "cancelled"
    next.errorCode = "CREATE_CANCELLED"
    if (!next.errorMessage) next.errorMessage = "VM creation job was cancelled."
    return next
  }
  next.state = "failed"
  next.stage = "failed"
  next.errorCode = "CREATE_PROCESS_EXITED"
  next.errorMessage = "VM creation process exited unexpectedly (status " + String(exitCode) + ")."
  return next
}

function isCreateVmJobActive(job) {
  if (!job) return false
  var st = String(job.state || "idle")
  return st === "running" || st === "verifying"
}

// ---- Phase 6: OVA/VMDK Importer Plan Validation & Streaming Job State ----

var IMPORT_LOG_MAX_LINES = 250

function isMatchingImportPlan(activeReqId, draftSpec, plan) {
  if (!draftSpec || !plan) return false
  var reqId = String(activeReqId || "")
  var planReqId = String(plan.requestId || "")
  if (reqId === "" || planReqId !== reqId) return false
  if (Boolean(plan.convertOnly) !== Boolean(draftSpec.convertOnly)) return false
  if (String(plan.name || "") !== String(draftSpec.name || "")) return false
  if (!sameLocalPath(plan.sourcePath, draftSpec.sourcePath)) return false
  if (String(plan.poolUuid || "").toLowerCase() !== String(draftSpec.poolUuid || "").toLowerCase()) return false
  if (!draftSpec.convertOnly) {
    if (String(plan.osVariant || "") !== String(draftSpec.osVariant || "")) return false
    if (Number(plan.vcpus) !== Number(draftSpec.vcpus)) return false
    if (Number(plan.memoryMiB) !== Number(draftSpec.memoryMiB)) return false
    if (String(plan.firmware || "") !== String(draftSpec.firmware || "")) return false
    if (Boolean(plan.tpm) !== Boolean(draftSpec.tpm)) return false
    if (String(plan.diskBus || "") !== String(draftSpec.diskBus || "")) return false
    if (String(plan.networkType || "") !== String(draftSpec.networkType || "")) return false
    if (String(plan.networkSource || "") !== String(draftSpec.networkSource || "")) return false
    if (String(plan.nicModel || "") !== String(draftSpec.nicModel || "")) return false
  }
  return true
}

function canCommitImportPlan(activeReqId, draftSpec, plan, loading, errorText) {
  if (loading === true || String(errorText || "") !== "") return false
  if (!isMatchingImportPlan(activeReqId, draftSpec, plan)) return false
  return plan.canProceed === true && String(plan.planFingerprint || "") !== ""
}

function parseImportPlanResponse(activeReq, timedOut, stdoutText, stderrText, timeoutMsg, invalidJsonMsg) {
  if (!activeReq || !activeReq.id) {
    return { ignored: true, plan: null, error: "" }
  }
  if (timedOut === true) {
    return { ignored: false, plan: null, error: String(timeoutMsg || "Operation timed out.") }
  }
  var parsed = null
  try {
    parsed = JSON.parse(String(stdoutText || "").trim())
  } catch (e) {
    var fallback = String(stderrText || "").trim()
    return { ignored: false, plan: null, error: fallback !== "" ? fallback : String(invalidJsonMsg || "Invalid JSON response.") }
  }
  if (!parsed || typeof parsed !== "object") {
    return { ignored: false, plan: null, error: String(invalidJsonMsg || "Invalid JSON response.") }
  }
  var hasId = parsed.id !== undefined && parsed.id !== null && String(parsed.id) !== ""
  if (!hasId) {
    return { ignored: false, plan: null, error: String(invalidJsonMsg || "Invalid JSON response.") }
  }
  if (String(parsed.id) !== String(activeReq.id)) {
    return { ignored: true, plan: null, error: "" }
  }
  if (parsed.ok === true && parsed.data && typeof parsed.data === "object") {
    return {
      ignored: false,
      plan: Object.assign({}, parsed.data, { requestId: String(activeReq.id) }),
      error: ""
    }
  }
  var errMsg = (parsed.error && parsed.error.message)
    ? String(parsed.error.message)
    : String(invalidJsonMsg || "Invalid JSON response.")
  return { ignored: false, plan: null, error: errMsg }
}

function createIdleImportJob() {
  return {
    state: "idle", // idle | running | verifying | succeeded | failed | cancelled
    stage: "",
    stageMessage: "",
    vmName: "",
    convertOnly: false,
    destDiskPath: "",
    importedUuid: "",
    logLines: [],
    partialArtifacts: [],
    errorMessage: "",
    errorCode: ""
  }
}

function startImportJobState(vmName, destDiskPath, convertOnly) {
  return {
    state: "running",
    stage: "validating",
    stageMessage: "Starting OVA/VMDK import…",
    vmName: String(vmName || ""),
    convertOnly: convertOnly === true,
    destDiskPath: String(destDiskPath || ""),
    importedUuid: "",
    logLines: [],
    partialArtifacts: [],
    errorMessage: "",
    errorCode: ""
  }
}

function applyImportStreamLine(job, rawLine) {
  var next = Object.assign({}, job || createIdleImportJob(), {
    logLines: Array.isArray(job && job.logLines) ? job.logLines.slice() : [],
    partialArtifacts: Array.isArray(job && job.partialArtifacts) ? job.partialArtifacts.slice() : []
  })
  var trimmed = String(rawLine || "").trim()
  if (trimmed === "") return next

  var parsed = null
  try {
    parsed = JSON.parse(trimmed)
  } catch (e) {
    next.logLines.push(trimmed)
    if (next.logLines.length > IMPORT_LOG_MAX_LINES) {
      next.logLines = next.logLines.slice(next.logLines.length - IMPORT_LOG_MAX_LINES)
    }
    return next
  }
  if (!parsed || typeof parsed !== "object") return next

  var ev = String(parsed.event || "")
  if (ev === "log") {
    var line = String(parsed.line || "")
    if (line !== "") {
      next.logLines.push(line)
      if (next.logLines.length > IMPORT_LOG_MAX_LINES) {
        next.logLines = next.logLines.slice(next.logLines.length - IMPORT_LOG_MAX_LINES)
      }
    }
    return next
  }
  if (ev === "stage") {
    next.stage = String(parsed.stage || "")
    next.stageMessage = String(parsed.message || "")
    if (next.stage === "verifying" || next.stage === "verifying_disk") next.state = "verifying"
    else if (next.state === "idle") next.state = "running"
    return next
  }
  if (ev === "done") {
    if (parsed.ok === true && parsed.data) {
      next.state = "succeeded"
      next.stage = "done"
      next.importedUuid = String(parsed.data.uuid || "")
      if (parsed.data.diskPath) next.destDiskPath = String(parsed.data.diskPath)
      next.errorMessage = ""
      next.errorCode = ""
      next.partialArtifacts = []
      return next
    }
    var err = parsed.error || {}
    var code = String(err.code || "IMPORT_FAILED")
    next.state = (code === "IMPORT_CANCELLED") ? "cancelled" : "failed"
    next.stage = next.state
    next.errorCode = code
    next.errorMessage = String(err.message || "Import failed.")
    var details = err.details || {}
    next.partialArtifacts = Array.isArray(details.partialArtifacts) ? details.partialArtifacts.slice() : []
    return next
  }
  return next
}

function clearImportJobLogs(job) {
  if (!job) return createIdleImportJob()
  return Object.assign({}, job, { logLines: [] })
}

function finalizeImportProcessExit(job, exitCode, cancelRequested) {
  var next = Object.assign({}, job || createIdleImportJob(), {
    logLines: Array.isArray(job && job.logLines) ? job.logLines.slice() : [],
    partialArtifacts: Array.isArray(job && job.partialArtifacts) ? job.partialArtifacts.slice() : []
  })
  if (next.state === "succeeded" || next.state === "failed" || next.state === "cancelled") {
    return next
  }
  if (cancelRequested === true) {
    next.state = "cancelled"
    next.stage = "cancelled"
    next.errorCode = "IMPORT_CANCELLED"
    if (!next.errorMessage) next.errorMessage = "Import job was cancelled."
    return next
  }
  next.state = "failed"
  next.stage = "failed"
  next.errorCode = "IMPORT_PROCESS_EXITED"
  next.errorMessage = "Import process exited unexpectedly (status " + String(exitCode) + ")."
  return next
}

function isImportJobActive(job) {
  if (!job) return false
  var st = String(job.state || "idle")
  return st === "running" || st === "verifying"
}
