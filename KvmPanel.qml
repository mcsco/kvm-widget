import QtQuick
import QtQuick.Layouts
import Quickshell
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "BackendState.js" as BackendState
import "components" as Components

Panel {
  id: root
  moduleName: "net.cloudadrift.kvm-widget"
  ipcTarget: "net.cloudadrift.kvm-widget"
  manageIpc: false

  property var anchorItem: null
  property var hostWidget: null
  readonly property var barIdentity: hostWidget || root

  // Set true while an external file picker or dialog is open so KeyboardPanel
  // relinquishes focus cleanly without dismissing the panel.
  property bool yieldingFocus: false

  property string searchQuery: ""
  property string activeFilter: "all" // all | running | off | paused
  property bool envExpanded: false
  property string openOverflowUuid: ""
  property bool editingSnapshotInput: false
  property bool wizardOpen: false
  property bool importerOpen: false
  property var pendingConfirm: null // { uuid, name, action, persistent, snapName } | null
  property real _savedListY: 0

  readonly property color foreground: bar ? bar.foreground : Commons.Color.foreground
  // Higher-contrast secondary text derived from foreground for legibility across themes.
  readonly property color secondaryColor: Qt.rgba(foreground.r, foreground.g, foreground.b, 0.72)
  readonly property color accentColor: Commons.Color.accent
  readonly property color warningColor: Commons.Color.warning
  readonly property color urgentColor: Commons.Color.urgent
  readonly property string fontFamily: bar ? bar.fontFamily : Style.font.family

  readonly property string connectionState: hostWidget ? hostWidget.connectionState : "loading"
  readonly property string connectionUri: hostWidget ? hostWidget.connectionUri : "qemu:///system"
  readonly property string connectionError: hostWidget ? hostWidget.connectionError : ""
  readonly property string libvirtVersion: hostWidget ? hostWidget.libvirtVersion : ""
  readonly property bool inLibvirtGroup: hostWidget ? hostWidget.inLibvirtGroup : true
  readonly property var toolsMap: hostWidget ? hostWidget.toolsMap : ({})
  readonly property var primaryNetwork: hostWidget ? hostWidget.primaryNetwork : null
  readonly property int runningCount: hostWidget ? hostWidget.runningCount : 0
  readonly property int totalCount: hostWidget ? hostWidget.totalCount : 0
  readonly property var domains: hostWidget ? hostWidget.domains : []
  readonly property bool hasInventory: hostWidget ? hostWidget.hasInventory : false
  readonly property bool inventoryStale: hostWidget ? hostWidget.inventoryStale : false
  readonly property bool mutationsAllowed: hostWidget ? hostWidget.mutationsAllowed : false
  readonly property bool consoleAllowed: hostWidget ? hostWidget.consoleAllowed : false
  readonly property bool actionBusy: hostWidget ? hostWidget.actionBusy : false
  readonly property var pendingActions: hostWidget ? hostWidget.pendingActions : ({})
  readonly property var reconcilingActions: hostWidget ? hostWidget.reconcilingActions : ({})
  readonly property var hardwareReconciling: hostWidget ? hostWidget.hardwareReconciling : ({})
  readonly property string lastError: hostWidget ? hostWidget.lastError : ""
  readonly property string statusNotice: hostWidget ? hostWidget.statusNotice : ""
  readonly property string statusNoticeKind: hostWidget ? hostWidget.statusNoticeKind : "info"

  readonly property bool planLoading: hostWidget ? hostWidget.planLoading : false
  readonly property var undefinePlan: {
    var plan = hostWidget ? hostWidget.undefinePlan : null
    if (!pendingConfirm || !confirmRequiresPlan || !pendingConfirm.planRequestId || !plan) return null
    return plan.requestId === pendingConfirm.planRequestId && plan.uuid === pendingConfirm.uuid
      && plan.deleteStorage === false ? plan : null
  }
  readonly property string undefinePlanError: hostWidget ? hostWidget.undefinePlanError : ""
  readonly property bool relinkPlanLoading: hostWidget ? hostWidget.relinkPlanLoading : false
  readonly property var relinkPlan: hostWidget ? hostWidget.relinkPlan : null
  readonly property string relinkPlanError: hostWidget ? hostWidget.relinkPlanError : ""
  readonly property bool clonePlanLoading: hostWidget ? hostWidget.clonePlanLoading : false
  readonly property var clonePlan: hostWidget ? hostWidget.clonePlan : null
  readonly property string clonePlanError: hostWidget ? hostWidget.clonePlanError : ""
  readonly property var cloneJob: hostWidget ? hostWidget.cloneJob : null
  readonly property bool cloneActive: hostWidget ? hostWidget.cloneActive === true : false
  readonly property bool filePickerAvailable: hostWidget ? hostWidget.filePickerAvailable === true : false
  readonly property bool filePickerActive: hostWidget ? hostWidget.filePickerActive === true : false
  readonly property var pickedDiskSelection: hostWidget ? hostWidget.pickedDiskSelection : null
  readonly property var lastAppliedNetworkResult: hostWidget ? hostWidget.lastAppliedNetworkResult : null
  property int _lastHandledPickerSeq: 0
  property int _undefineConfirmSeq: 0
  property int _relinkConfirmSeq: 0
  property int _cloneConfirmSeq: 0

  onPickedDiskSelectionChanged: {
    if (!pickedDiskSelection) return
    var seq = Number(pickedDiskSelection.seq || 0)
    if (seq <= 0 || seq === _lastHandledPickerSeq) return
    _lastHandledPickerSeq = seq
    requestDiskRelinkConfirm(
      String(pickedDiskSelection.uuid || ""),
      String(pickedDiskSelection.name || ""),
      String(pickedDiskSelection.target || ""),
      String(pickedDiskSelection.path || "")
    )
  }

  readonly property string expandedUuid: hostWidget ? hostWidget.expandedUuid : ""
  readonly property var expandedDetails: hostWidget ? hostWidget.expandedDetails : null
  readonly property var expandedStats: hostWidget ? hostWidget.expandedStats : null
  readonly property var expandedSnapshots: hostWidget ? hostWidget.expandedSnapshots : null
  readonly property var snapshotCounts: (hostWidget && hostWidget.snapshotCounts) || ({})
  readonly property bool detailsLoading: hostWidget ? hostWidget.detailsLoading : false
  readonly property string detailsError: hostWidget ? hostWidget.detailsError : ""

  readonly property var hostNetworks: hostWidget ? hostWidget.hostNetworks : []
  readonly property var hostBridges: hostWidget ? hostWidget.hostBridges : []
  readonly property var hostPrimaryNetwork: (hostWidget && hostWidget.hostPrimaryNetwork) ? hostWidget.hostPrimaryNetwork : primaryNetwork
  readonly property var storagePools: hostWidget ? hostWidget.storagePools : []
  readonly property var preferredPool: hostWidget ? hostWidget.preferredPool : null
  readonly property var qemuIdentity: hostWidget ? hostWidget.qemuIdentity : null
  readonly property var poolVolumesByUuid: hostWidget ? hostWidget.poolVolumesByUuid : ({})
  readonly property string poolVolumesLoadingUuid: hostWidget ? hostWidget.poolVolumesLoadingUuid : ""
  readonly property var pathDiagnostics: hostWidget ? hostWidget.pathDiagnostics : null
  readonly property var pickedStorageDir: hostWidget ? hostWidget.pickedStorageDir : null
  readonly property bool networkStopPlanLoading: hostWidget ? hostWidget.networkStopPlanLoading : false
  readonly property var networkStopPlan: hostWidget ? hostWidget.networkStopPlan : null
  readonly property string networkStopPlanError: hostWidget ? hostWidget.networkStopPlanError : ""

  // Phase 5: New VM Wizard properties
  readonly property bool isMockMode: hostWidget ? hostWidget.isMockMode === true : false
  readonly property var wizardCapabilities: (hostWidget && hostWidget.wizardCapabilities) ? hostWidget.wizardCapabilities : null
  readonly property bool wizardCapabilitiesLoading: hostWidget ? hostWidget.wizardCapabilitiesLoading === true : false
  readonly property string wizardCapabilitiesError: (hostWidget && hostWidget.wizardCapabilitiesError) ? String(hostWidget.wizardCapabilitiesError) : ""
  readonly property var wizardOsVariants: (hostWidget && Array.isArray(hostWidget.wizardOsVariants)) ? hostWidget.wizardOsVariants : null
  readonly property var isoDiagnostics: (hostWidget && hostWidget.isoDiagnostics) ? hostWidget.isoDiagnostics : null
  readonly property bool isoDiagLoading: hostWidget ? hostWidget.isoDiagLoading === true : false
  readonly property var pickedIsoFile: (hostWidget && hostWidget.pickedIsoFile) ? hostWidget.pickedIsoFile : null
  readonly property var createPlan: (hostWidget && hostWidget.createPlan) ? hostWidget.createPlan : null
  readonly property string createPlanReqId: (hostWidget && hostWidget.createPlanReqId) ? String(hostWidget.createPlanReqId) : ""
  readonly property bool createPlanLoading: hostWidget ? hostWidget.createPlanLoading === true : false
  readonly property string createPlanError: (hostWidget && hostWidget.createPlanError) ? String(hostWidget.createPlanError) : ""
  readonly property var createJob: (hostWidget && hostWidget.createJob) ? hostWidget.createJob : null
  readonly property bool createActive: hostWidget ? hostWidget.createActive === true : false

  // Phase 6: OVA/VMDK Importer properties
  readonly property var pickedImportFile: (hostWidget && hostWidget.pickedImportFile) ? hostWidget.pickedImportFile : null
  readonly property var importPlan: (hostWidget && hostWidget.importPlan) ? hostWidget.importPlan : null
  readonly property string importPlanReqId: (hostWidget && hostWidget.importPlanReqId) ? String(hostWidget.importPlanReqId) : ""
  readonly property bool importPlanLoading: hostWidget ? hostWidget.importPlanLoading === true : false
  readonly property string importPlanError: (hostWidget && hostWidget.importPlanError) ? String(hostWidget.importPlanError) : ""
  readonly property var importJob: (hostWidget && hostWidget.importJob) ? hostWidget.importJob : null
  readonly property bool importActive: hostWidget ? hostWidget.importActive === true : false

  readonly property bool virtManagerAvailable: toolsMap && toolsMap["virt-manager"] === true

  readonly property bool confirmRequiresPlan: pendingConfirm !== null
    && pendingConfirm.action === "undefine"
  readonly property bool confirmRequiresRelinkPlan: pendingConfirm !== null
    && pendingConfirm.action === "disk_relink"
  readonly property bool confirmRequiresClonePlan: pendingConfirm !== null
    && pendingConfirm.action === "clone_vm"
  readonly property bool confirmRequiresNetStopPlan: pendingConfirm !== null
    && pendingConfirm.action === "host_net_stop"
  readonly property bool relinkPlanMatchesPending: BackendState.isMatchingRelinkPlan(pendingConfirm, relinkPlan)
  readonly property bool clonePlanMatchesPending: BackendState.isMatchingClonePlan(pendingConfirm, clonePlan)
  readonly property bool netStopPlanMatchesPending: confirmRequiresNetStopPlan
    && networkStopPlan !== null
    && String(networkStopPlan.uuid || "") === String(pendingConfirm.uuid || "")

  readonly property bool confirmCanCommit: {
    if (!pendingConfirm || actionBusy) return false
    if (confirmRequiresPlan) {
      if (!mutationsAllowed || planLoading || undefinePlanError !== "" || !undefinePlan) return false
      return undefinePlan.canProceed === true
    }
    if (confirmRequiresRelinkPlan) {
      return BackendState.canCommitRelinkPlan(pendingConfirm, relinkPlan, relinkPlanLoading, relinkPlanError)
    }
    if (confirmRequiresClonePlan) {
      if (cloneActive) return false
      return BackendState.canCommitClonePlan(pendingConfirm, clonePlan, clonePlanLoading, clonePlanError)
    }
    if (confirmRequiresNetStopPlan) {
      if (networkStopPlanLoading || networkStopPlanError !== "" || !netStopPlanMatchesPending) return false
      return networkStopPlan.active === true
    }
    return true
  }

  readonly property int toolsTotalCount: Object.keys(toolsMap || ({})).length
  readonly property int toolsReadyCount: {
    var m = toolsMap || ({})
    var ready = 0
    for (var k in m) {
      if (m[k] === true) ready += 1
    }
    return ready
  }

  readonly property string statusSummaryText: {
    if (connectionState === "mock") return i18n.t("connection.mock").arg(totalCount)
    if (primaryNetwork && primaryNetwork.name) {
      var netLabel = primaryNetwork.bridge || primaryNetwork.name
      return i18n.t(primaryNetwork.active ? "network.active" : "network.inactive").arg(netLabel)
    }
    if (connectionState === "rw") return i18n.t("connection.rw")
    if (connectionState === "ro") return i18n.t("connection.ro")
    if (connectionState === "unavailable") return i18n.t("connection.unavailable")
    return i18n.t("connection.loading")
  }

  readonly property string headerSubtitleText: {
    if (!hasInventory) return lastError !== "" ? i18n.t("connection.unavailable") : statusSummaryText
    if (inventoryStale) {
      return i18n.t("header.subtitleStale")
        .arg(runningCount)
        .arg(totalCount)
        .arg(statusSummaryText)
    }
    return i18n.t("header.subtitle")
      .arg(runningCount)
      .arg(totalCount)
      .arg(statusSummaryText)
  }

  readonly property string bannerMessage: {
    if (inventoryStale) {
      var prefix = lastError !== "" ? (lastError + " — ") : ""
      return prefix + i18n.t("connection.staleNotice")
    }
    if (lastError !== "") return lastError
    if (connectionState === "ro") return i18n.t("connection.roHint")
    if (connectionState === "unavailable") return connectionError || i18n.t("connection.unavailable")
    return ""
  }

  readonly property var filteredDomains: {
    var src = Array.isArray(domains) ? domains : []
    var q = searchQuery.trim().toLowerCase()
    var out = []
    for (var i = 0; i < src.length; i++) {
      var d = src[i]
      var st = String(d.state || "nostate")
      if (activeFilter === "running" && st !== "running") continue
      if (activeFilter === "off" && st !== "shutoff") continue
      if (activeFilter === "paused" && st !== "paused" && st !== "pmsuspended") continue

      if (q !== "") {
        var hay = (String(d.name || "") + " " + String(d.title || "") + " " + String(d.uuid || "")).toLowerCase()
        if (hay.indexOf(q) === -1) continue
      }
      out.push(d)
    }
    return out
  }

  function confirmTitle() {
    if (!pendingConfirm) return ""
    var n = String(pendingConfirm.name || pendingConfirm.uuid)
    var sn = String(pendingConfirm.snapName || "")
    if (pendingConfirm.action === "force_off") return i18n.t("confirm.forceOffTitle").arg(n)
    if (pendingConfirm.action === "undefine") return i18n.t("confirm.undefineTitle").arg(n)
    if (pendingConfirm.action === "snapshot_revert") return i18n.t("confirm.snapshotRevertTitle").arg(n).arg(sn)
    if (pendingConfirm.action === "snapshot_delete") return i18n.t("confirm.snapshotDeleteTitle").arg(n).arg(sn)
    if (pendingConfirm.action === "disk_relink") {
      return i18n.t("confirm.diskRelinkTitle").arg(n).arg(String(pendingConfirm.target || ""))
    }
    if (pendingConfirm.action === "net_change") {
      return i18n.t("confirm.netChangeTitle").arg(n).arg(String(pendingConfirm.mac || ""))
    }
    if (pendingConfirm.action === "clone_vm") {
      return i18n.t("confirm.cloneTitle").arg(n).arg(String(pendingConfirm.newName || ""))
    }
    if (pendingConfirm.action === "host_net_stop") {
      return i18n.t("confirm.netStopTitle").arg(n)
    }
    return ""
  }

  function confirmBody() {
    if (!pendingConfirm) return ""
    var n = String(pendingConfirm.name || pendingConfirm.uuid)
    var sn = String(pendingConfirm.snapName || "")
    if (pendingConfirm.action === "force_off") {
      return pendingConfirm.persistent === false
        ? i18n.t("confirm.forceOffTransientBody").arg(n)
        : i18n.t("confirm.forceOffBody")
    }
    if (pendingConfirm.action === "undefine") return i18n.t("confirm.undefineBody")
    if (pendingConfirm.action === "snapshot_revert") return i18n.t("confirm.snapshotRevertBody").arg(sn)
    if (pendingConfirm.action === "snapshot_delete") return i18n.t("confirm.snapshotDeleteBody").arg(n).arg(sn)
    if (pendingConfirm.action === "disk_relink") {
      return i18n.t("confirm.diskRelinkBody").arg(String(pendingConfirm.target || ""))
    }
    if (pendingConfirm.action === "net_change") {
      var scLbl = pendingConfirm.scope === "live_and_persistent"
        ? i18n.t("details.scopeBoth")
        : i18n.t("details.scopeLive")
      var newDesc = String(pendingConfirm.newType || "") + ":" + String(pendingConfirm.newSource || "")
      return i18n.t("confirm.netChangeBody")
        .arg(String(pendingConfirm.mac || ""))
        .arg(String(pendingConfirm.currentDesc || "—"))
        .arg(newDesc)
        .arg(scLbl)
    }
    if (pendingConfirm.action === "clone_vm") {
      return i18n.t("confirm.cloneBody")
    }
    if (pendingConfirm.action === "host_net_stop") {
      return i18n.t("confirm.netStopBody")
    }
    return ""
  }

  function formatConfirmBytes(num) {
    if (num === null || num === undefined || isNaN(Number(num))) return "—"
    var val = Number(num)
    var units = ["B", "KiB", "MiB", "GiB", "TiB"]
    var u = 0
    while (val >= 1024 && u < units.length - 1) {
      val /= 1024
      u += 1
    }
    return u === 0 ? (Math.round(val) + " B") : ((Math.round(val * 10) / 10) + " " + units[u])
  }

  function cancelConfirm() {
    pendingConfirm = null
    if (hostWidget && typeof hostWidget.clearUndefinePlan === "function") {
      hostWidget.clearUndefinePlan()
    }
    if (hostWidget && typeof hostWidget.clearRelinkPlan === "function") {
      hostWidget.clearRelinkPlan()
    }
    if (hostWidget && typeof hostWidget.clearClonePlan === "function") {
      hostWidget.clearClonePlan()
    }
    if (hostWidget && typeof hostWidget.clearNetworkStopPlan === "function") {
      hostWidget.clearNetworkStopPlan()
    }
  }

  function requestHostNetworkStop(netUuid, netName) {
    openOverflowUuid = ""
    if (hostWidget && typeof hostWidget.clearUndefinePlan === "function") hostWidget.clearUndefinePlan()
    if (hostWidget && typeof hostWidget.clearRelinkPlan === "function") hostWidget.clearRelinkPlan()
    if (hostWidget && typeof hostWidget.clearClonePlan === "function") hostWidget.clearClonePlan()
    if (hostWidget && typeof hostWidget.clearNetworkStopPlan === "function") hostWidget.clearNetworkStopPlan()
    pendingConfirm = {
      uuid: String(netUuid || ""),
      name: String(netName || ""),
      action: "host_net_stop",
      persistent: true,
      snapName: ""
    }
    if (hostWidget && typeof hostWidget.fetchNetworkStopPlan === "function") {
      hostWidget.fetchNetworkStopPlan(netUuid)
    }
  }

  function requestDomainAction(uuid, name, action) {
    openOverflowUuid = ""
    if (hostWidget && typeof hostWidget.runDomainAction === "function") {
      hostWidget.runDomainAction(uuid, name, action)
    }
  }

  function requestDestructiveConfirm(uuid, name, action, persistent) {
    openOverflowUuid = ""
    var reqId = action === "undefine" ? "plan-undefine-" + (++_undefineConfirmSeq) : ""
    pendingConfirm = {
      uuid: uuid, name: name, action: action, persistent: persistent !== false,
      snapName: "", planRequestId: reqId
    }
    if (action === "undefine" && hostWidget && typeof hostWidget.fetchUndefinePlan === "function") {
      hostWidget.fetchUndefinePlan(uuid, reqId)
    } else if (hostWidget && typeof hostWidget.clearUndefinePlan === "function") {
      hostWidget.clearUndefinePlan()
    }
  }

  function requestSnapshotConfirm(uuid, name, op, snapName, fingerprint) {
    openOverflowUuid = ""
    if (hostWidget && typeof hostWidget.clearUndefinePlan === "function") {
      hostWidget.clearUndefinePlan()
    }
    pendingConfirm = {
      uuid: uuid,
      name: name,
      action: "snapshot_" + op,
      persistent: true,
      snapName: snapName,
      snapFingerprint: String(fingerprint || "")
    }
  }

  function requestDiskRelinkConfirm(uuid, name, targetDev, newPath) {
    openOverflowUuid = ""
    if (hostWidget && typeof hostWidget.clearUndefinePlan === "function") {
      hostWidget.clearUndefinePlan()
    }
    if (hostWidget && typeof hostWidget.clearRelinkPlan === "function") {
      hostWidget.clearRelinkPlan()
    }
    _relinkConfirmSeq += 1
    var reqId = "relink-plan-" + _relinkConfirmSeq
    var cleanTarget = String(targetDev || "").trim()
    var cleanPath = String(newPath || "")
    pendingConfirm = {
      uuid: String(uuid || ""),
      name: String(name || ""),
      action: "disk_relink",
      persistent: true,
      target: cleanTarget,
      newPath: cleanPath,
      planRequestId: reqId,
      snapName: ""
    }
    if (hostWidget && typeof hostWidget.fetchDiskRelinkPlan === "function") {
      hostWidget.fetchDiskRelinkPlan(uuid, cleanTarget, cleanPath, reqId)
    }
  }

  function requestCloneConfirm(uuid, name, newName, storageDir) {
    openOverflowUuid = ""
    if (hostWidget && typeof hostWidget.clearUndefinePlan === "function") hostWidget.clearUndefinePlan()
    if (hostWidget && typeof hostWidget.clearRelinkPlan === "function") hostWidget.clearRelinkPlan()
    if (hostWidget && typeof hostWidget.clearClonePlan === "function") hostWidget.clearClonePlan()
    _cloneConfirmSeq += 1
    var reqId = "clone-plan-" + _cloneConfirmSeq
    var cleanNewName = String(newName || "").trim()
    var cleanDir = String(storageDir || "")
    pendingConfirm = {
      uuid: String(uuid || ""),
      name: String(name || ""),
      action: "clone_vm",
      persistent: true,
      newName: cleanNewName,
      storageDir: cleanDir,
      planRequestId: reqId,
      snapName: ""
    }
    if (hostWidget && typeof hostWidget.fetchClonePlan === "function") {
      hostWidget.fetchClonePlan(uuid, cleanNewName, cleanDir, reqId)
    }
  }

  function requestInterfaceNetworkApply(uuid, name, mac, scope, newType, newSource, configFp, liveFp, currentDesc, interruptsConnectivity) {
    openOverflowUuid = ""
    if (interruptsConnectivity === true) {
      if (hostWidget && typeof hostWidget.clearUndefinePlan === "function") hostWidget.clearUndefinePlan()
      if (hostWidget && typeof hostWidget.clearRelinkPlan === "function") hostWidget.clearRelinkPlan()
      pendingConfirm = {
        uuid: String(uuid || ""),
        name: String(name || ""),
        action: "net_change",
        persistent: true,
        mac: String(mac || ""),
        scope: String(scope || "live"),
        newType: String(newType || "network"),
        newSource: String(newSource || ""),
        configFingerprint: String(configFp || ""),
        liveFingerprint: String(liveFp || ""),
        currentDesc: String(currentDesc || ""),
        snapName: ""
      }
      return
    }
    if (hostWidget && typeof hostWidget.applyInterfaceNetwork === "function") {
      hostWidget.applyInterfaceNetwork(uuid, name, mac, scope, newType, newSource, configFp, liveFp)
    }
  }

  function commitDestructiveConfirm() {
    if (!confirmCanCommit) return
    var target = pendingConfirm
    var activeRelink = relinkPlan
    var activeClone = clonePlan
    var activeNetStop = networkStopPlan
    if (target.action === "disk_relink") {
      if (!BackendState.canCommitRelinkPlan(target, activeRelink, relinkPlanLoading, relinkPlanError)) {
        return
      }
    }
    if (target.action === "clone_vm") {
      if (cloneActive || !BackendState.canCommitClonePlan(target, activeClone, clonePlanLoading, clonePlanError)) {
        return
      }
    }
    if (target.action === "host_net_stop") {
      if (networkStopPlanLoading || networkStopPlanError !== "" || !activeNetStop || String(activeNetStop.uuid || "") !== String(target.uuid || "")) {
        return
      }
    }
    cancelConfirm()
    if (target.action === "host_net_stop") {
      if (activeNetStop && hostWidget && typeof hostWidget.stopHostNetwork === "function") {
        hostWidget.stopHostNetwork(
          target.uuid,
          target.name,
          true,
          String(activeNetStop.planFingerprint || "")
        )
      }
      return
    }
    if (target.action === "clone_vm") {
      if (activeClone && hostWidget && typeof hostWidget.startCloneJob === "function") {
        hostWidget.startCloneJob(
          target.uuid,
          target.name,
          String(activeClone.newName || target.newName || ""),
          String(activeClone.configFingerprint || ""),
          String(activeClone.planFingerprint || ""),
          String(activeClone.storageDir || target.storageDir || "")
        )
      }
      return
    }
    if (target.action === "net_change") {
      if (hostWidget && typeof hostWidget.applyInterfaceNetwork === "function") {
        hostWidget.applyInterfaceNetwork(
          target.uuid,
          target.name,
          target.mac,
          target.scope,
          target.newType,
          target.newSource,
          target.configFingerprint,
          target.liveFingerprint
        )
      }
      return
    }
    if (target.action === "disk_relink") {
      if (activeRelink && hostWidget && typeof hostWidget.confirmDiskRelink === "function") {
        hostWidget.confirmDiskRelink(
          target.uuid,
          target.name,
          String(activeRelink.target || target.target || ""),
          String(activeRelink.newPathCanonical || activeRelink.newPath || target.newPath || ""),
          String(activeRelink.originalSource || ""),
          String(activeRelink.configFingerprint || ""),
          String(activeRelink.planFingerprint || "")
        )
      }
      return
    }
    if (target.action === "snapshot_revert" || target.action === "snapshot_delete") {
      var op = target.action === "snapshot_revert" ? "revert" : "delete"
      if (hostWidget && typeof hostWidget.runSnapshotAction === "function") {
        hostWidget.runSnapshotAction(target.uuid, target.name, op, target.snapName, "", target.snapFingerprint)
      }
      return
    }
    requestDomainAction(target.uuid, target.name, target.action)
  }

  function toggleExpand(uuid) {
    editingSnapshotInput = false
    if (!hostWidget || typeof hostWidget.setExpandedDomain !== "function") return
    hostWidget.setExpandedDomain(expandedUuid === uuid ? "" : uuid)
  }

  function openVirtManager() {
    if (!virtManagerAvailable) return
    Quickshell.execDetached(["virt-manager"])
    close()
  }

  function open() {
    openOverflowUuid = ""
    cancelConfirm()
    if (hostWidget && typeof hostWidget.refresh === "function") hostWidget.refresh()
    root.controller.show()
  }

  function close() {
    root.yieldingFocus = false
    root.openOverflowUuid = ""
    cancelConfirm()
    if (hostWidget && typeof hostWidget.setExpandedDomain === "function") {
      hostWidget.setExpandedDomain("")
    }
    root.controller.hide()
  }

  function toggle() {
    if (root.opened) root.close()
    else root.open()
  }

  function switchPanel(direction) {
    if (root.bar && typeof root.bar.switchPanelFrom === "function")
      return root.bar.switchPanelFrom(root.barIdentity, direction)
    return false
  }

  Commons.Translations {
    id: i18n
    directory: Qt.resolvedUrl("i18n")
  }

  KeyboardPanel {
    id: panel
    anchorItem: root.anchorItem
    owner: root.barIdentity
    bar: root.bar
    open: root.opened
    yielding: root.yieldingFocus || root.filePickerActive
    centerOnBar: false
    focusTarget: panel.loadedContent ? panel.loadedContent.searchInput : null
    padding: Style.space(20)
    contentWidth: panel.fittedContentWidth(Style.space(488))
    contentHeight: panel.fittedContentHeight(panel.loadedContentHeight)

    content: PanelKeyCatcher {
      id: keyCatcher
      property alias searchInput: searchField
      property alias panelScroll: panelScroll
      property alias storageCard: storageCard
      property alias poolsNetsCard: poolsNetsCard
      property alias vmWizard: vmWizard
      property alias vmImporter: vmImporter
      anchors.fill: parent
      implicitHeight: mainColumn.implicitHeight
      // Block panel shortcut interception while typing in search, snapshot, storage, wizard, or importer fields.
      blocked: searchField.activeFocus || root.editingSnapshotInput || storageCard.editingInput || (root.wizardOpen && vmWizard.editingInput) || (root.importerOpen && vmImporter.editingInput)

      onCloseRequested: {
        if (root.pendingConfirm !== null) root.cancelConfirm()
        else if (root.wizardOpen) root.wizardOpen = false
        else if (root.importerOpen) root.importerOpen = false
        else if (root.openOverflowUuid !== "") root.openOverflowUuid = ""
        else root.close()
      }
      onTabRequested: function(direction) { root.switchPanel(direction) }

      Flickable {
        id: panelScroll
        anchors.fill: parent
        contentWidth: width
        contentHeight: mainColumn.implicitHeight
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        interactive: contentHeight > height + 1

        ColumnLayout {
          id: mainColumn
          width: panelScroll.width - (panelScroll.contentHeight > panelScroll.height + 1 ? Style.spacing.xl : 0)
          spacing: Style.spacing.xxl

        // ---- Header
        RowLayout {
          Layout.fillWidth: true
          spacing: Style.spacing.xl

          Text {
            text: "\uf233"
            textFormat: Text.PlainText
            font.family: root.fontFamily
            font.pixelSize: Style.font.display
            color: root.accentColor
          }

          ColumnLayout {
            Layout.fillWidth: true
            spacing: Style.spacing.xs

            Text {
              text: i18n.t("widget.title")
              textFormat: Text.PlainText
              font.family: root.fontFamily
              font.pixelSize: Style.font.heading
              font.bold: true
              color: root.foreground
              elide: Text.ElideRight
              Layout.fillWidth: true
            }

            Text {
              text: root.headerSubtitleText
              textFormat: Text.PlainText
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              color: (root.connectionState === "unavailable" || root.inventoryStale)
                ? root.warningColor
                : root.secondaryColor
              elide: Text.ElideRight
              Layout.fillWidth: true
            }
          }

          Rectangle {
            id: virtManagerBtn
            implicitWidth: vmBtnRow.implicitWidth + 2 * Style.spacing.controlPaddingX
            implicitHeight: Style.space(32)
            radius: Style.cornerRadius
            opacity: root.virtManagerAvailable ? 1.0 : 0.45
            color: (vmBtnMouse.containsMouse && root.virtManagerAvailable) ? Style.hoverFill : Style.normalFill
            border.width: Style.normalBorderWidth
            border.color: (vmBtnMouse.containsMouse && root.virtManagerAvailable) ? Style.hoverBorderColor : Style.normalBorderColor

            RowLayout {
              id: vmBtnRow
              anchors.centerIn: parent
              spacing: Style.spacing.md

              Text {
                text: "\uf08e"
                textFormat: Text.PlainText
                font.family: root.fontFamily
                font.pixelSize: Style.font.body
                color: root.foreground
              }

              Text {
                text: "virt-manager"
                textFormat: Text.PlainText
                font.family: root.fontFamily
                font.pixelSize: Style.font.bodySmall
                color: root.foreground
              }
            }

            MouseArea {
              id: vmBtnMouse
              anchors.fill: parent
              enabled: root.virtManagerAvailable
              hoverEnabled: true
              cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
              onClicked: root.openVirtManager()
            }

            PanelToolTip {
              visible: vmBtnMouse.containsMouse
              text: root.virtManagerAvailable
                ? i18n.t("header.openVirtManager")
                : i18n.t("header.virtManagerUnavailable")
            }
          }
        }

        // ---- Single Search Input (KeyboardPanel-friendly FilterInput)
        Rectangle {
          Layout.fillWidth: true
          implicitHeight: Style.space(38)
          radius: Style.cornerRadius
          color: Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: searchField.activeFocus ? Style.focusBorderColor : Style.normalBorderColor

          RowLayout {
            anchors.fill: parent
            anchors.leftMargin: Style.spacing.rowPaddingX
            anchors.rightMargin: Style.spacing.rowPaddingX
            spacing: Style.spacing.xl

            Text {
              text: "\uf002"
              textFormat: Text.PlainText
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              color: root.secondaryColor
            }

            Item {
              Layout.fillWidth: true
              Layout.fillHeight: true

              FilterInput {
                id: searchField
                anchors.fill: parent
                verticalAlignment: TextInput.AlignVCenter
                font.family: root.fontFamily
                font.pixelSize: Style.font.title
                color: root.foreground
                text: root.searchQuery
                onTextChanged: root.searchQuery = text
                Keys.onEscapePressed: {
                  if (root.pendingConfirm !== null) {
                    root.cancelConfirm()
                  } else if (root.wizardOpen) {
                    root.wizardOpen = false
                  } else if (root.importerOpen) {
                    root.importerOpen = false
                  } else if (root.openOverflowUuid !== "") {
                    root.openOverflowUuid = ""
                  } else if (root.searchQuery !== "") {
                    root.searchQuery = ""
                    searchField.text = ""
                  } else {
                    root.close()
                  }
                }
              }

              Text {
                anchors.fill: parent
                verticalAlignment: Text.AlignVCenter
                visible: searchField.text === ""
                text: i18n.t("search.placeholder")
                textFormat: Text.PlainText
                font.family: root.fontFamily
                font.pixelSize: Style.font.title
                color: root.secondaryColor
                elide: Text.ElideRight
              }
            }
          }
        }

        // ---- State Filter Tabs
        RowLayout {
          Layout.fillWidth: true
          spacing: Style.spacing.lg

          Repeater {
            model: [
              { id: "all", label: i18n.t("filter.all") },
              { id: "running", label: i18n.t("filter.running") },
              { id: "off", label: i18n.t("filter.off") },
              { id: "paused", label: i18n.t("filter.paused") }
            ]

            Rectangle {
              required property var modelData
              readonly property bool selected: root.activeFilter === modelData.id
              Layout.fillWidth: true
              implicitHeight: Style.space(32)
              radius: Style.cornerRadius
              color: selected ? Style.selectedFill : (tabMouse.containsMouse ? Style.hoverFill : "transparent")
              border.width: selected ? Style.selectedBorderWidth : 0
              border.color: Style.selectedBorderColor

              Text {
                anchors.centerIn: parent
                text: modelData.label
                textFormat: Text.PlainText
                font.family: root.fontFamily
                font.pixelSize: Style.font.body
                font.bold: selected
                color: selected ? root.accentColor : root.foreground
              }

              MouseArea {
                id: tabMouse
                anchors.fill: parent
                hoverEnabled: true
                cursorShape: Qt.PointingHandCursor
                onClicked: root.activeFilter = modelData.id
              }
            }
          }
        }

        // ---- Persistent Background Clone Job Card (survives panel close!)
        Rectangle {
          visible: root.cloneJob !== null && String(root.cloneJob.state || "idle") !== "idle"
          Layout.fillWidth: true
          implicitHeight: cloneJobCol.implicitHeight + 2 * Style.spacing.xl
          radius: Style.cornerRadius
          color: Style.hoverFill
          border.width: Math.max(1, Style.normalBorderWidth)
          border.color: {
            var st = root.cloneJob ? String(root.cloneJob.state || "") : ""
            if (st === "failed") return root.urgentColor
            if (st === "cancelled") return root.warningColor
            return root.accentColor
          }

          ColumnLayout {
            id: cloneJobCol
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            anchors.leftMargin: Style.spacing.rowPaddingX
            anchors.rightMargin: Style.spacing.rowPaddingX
            spacing: Style.spacing.md

            RowLayout {
              Layout.fillWidth: true
              spacing: Style.spacing.lg

              Text {
                readonly property string hdrText: {
                  if (!root.cloneJob) return ""
                  var st = String(root.cloneJob.state || "")
                  var sn = String(root.cloneJob.sourceName || "")
                  var nn = String(root.cloneJob.newName || "")
                  if (st === "succeeded") return i18n.t("clone.doneHeader").arg(sn).arg(nn)
                  if (st === "failed") return i18n.t("clone.failedHeader").arg(sn).arg(nn)
                  if (st === "cancelled") return i18n.t("clone.cancelledHeader").arg(sn).arg(nn)
                  return i18n.t("clone.runningHeader").arg(sn).arg(nn)
                }
                text: hdrText
                textFormat: Text.PlainText
                font.family: root.fontFamily
                font.pixelSize: Style.font.subtitle
                font.bold: true
                color: {
                  var st = root.cloneJob ? String(root.cloneJob.state || "") : ""
                  if (st === "failed") return root.urgentColor
                  if (st === "cancelled") return root.warningColor
                  return root.accentColor
                }
                elide: Text.ElideRight
                Layout.fillWidth: true
              }

              Rectangle {
                visible: root.cloneActive
                implicitWidth: cancelCloneTxt.implicitWidth + Style.space(12)
                implicitHeight: Style.space(24)
                radius: Style.cornerRadius
                color: cancelCloneMouse.containsMouse ? Style.selectedFill : Style.normalFill
                border.width: Style.normalBorderWidth
                border.color: root.urgentColor

                Text {
                  id: cancelCloneTxt
                  anchors.centerIn: parent
                  text: i18n.t("clone.cancel")
                  textFormat: Text.PlainText
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  font.bold: true
                  color: root.urgentColor
                }
                MouseArea {
                  id: cancelCloneMouse
                  anchors.fill: parent
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onClicked: {
                    if (hostWidget && typeof hostWidget.cancelCloneJob === "function") hostWidget.cancelCloneJob()
                  }
                }
              }

              Rectangle {
                visible: root.cloneJob !== null && Array.isArray(root.cloneJob.logLines) && root.cloneJob.logLines.length > 0
                implicitWidth: copyCloneTxt.implicitWidth + Style.space(10)
                implicitHeight: Style.space(24)
                radius: Style.cornerRadius
                color: copyCloneMouse.containsMouse ? Style.selectedFill : Style.normalFill
                border.width: Style.normalBorderWidth
                border.color: Style.normalBorderColor

                Text {
                  id: copyCloneTxt
                  anchors.centerIn: parent
                  text: i18n.t("clone.copyLog")
                  textFormat: Text.PlainText
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: root.foreground
                }
                MouseArea {
                  id: copyCloneMouse
                  anchors.fill: parent
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onClicked: {
                    if (hostWidget && typeof hostWidget.copyCloneLog === "function") hostWidget.copyCloneLog()
                  }
                }
              }

              Rectangle {
                visible: !root.cloneActive
                implicitWidth: dismissCloneTxt.implicitWidth + Style.space(10)
                implicitHeight: Style.space(24)
                radius: Style.cornerRadius
                color: dismissCloneMouse.containsMouse ? Style.selectedFill : Style.normalFill
                border.width: Style.normalBorderWidth
                border.color: Style.normalBorderColor

                Text {
                  id: dismissCloneTxt
                  anchors.centerIn: parent
                  text: i18n.t("clone.dismiss")
                  textFormat: Text.PlainText
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: root.foreground
                }
                MouseArea {
                  id: dismissCloneMouse
                  anchors.fill: parent
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onClicked: {
                    if (hostWidget && typeof hostWidget.dismissCloneJob === "function") hostWidget.dismissCloneJob()
                  }
                }
              }
            }

            Text {
              visible: root.cloneJob !== null && (String(root.cloneJob.stageMessage || "") !== "" || String(root.cloneJob.errorMessage || "") !== "")
              text: (root.cloneJob && String(root.cloneJob.errorMessage || "") !== "")
                ? String(root.cloneJob.errorMessage)
                : (root.cloneJob ? String(root.cloneJob.stageMessage || "") : "")
              textFormat: Text.PlainText
              wrapMode: Text.Wrap
              font.family: root.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: (root.cloneJob && root.cloneJob.state === "failed") ? root.urgentColor : root.secondaryColor
              Layout.fillWidth: true
            }

            Rectangle {
              visible: root.cloneJob !== null && Array.isArray(root.cloneJob.logLines) && root.cloneJob.logLines.length > 0
              Layout.fillWidth: true
              implicitHeight: Math.min(Style.space(100), cloneLogText.implicitHeight + Style.space(8))
              radius: Style.cornerRadius
              color: Style.normalFill
              border.width: Style.normalBorderWidth
              border.color: Style.normalBorderColor

              Flickable {
                id: cloneLogFlick
                anchors.fill: parent
                anchors.margins: Style.space(4)
                contentWidth: width
                contentHeight: cloneLogText.implicitHeight
                clip: true
                boundsBehavior: Flickable.StopAtBounds
                onContentHeightChanged: {
                  if (contentHeight > height) contentY = contentHeight - height
                }

                Text {
                  id: cloneLogText
                  width: cloneLogFlick.width
                  text: (root.cloneJob && Array.isArray(root.cloneJob.logLines)) ? root.cloneJob.logLines.join("\n") : ""
                  textFormat: Text.PlainText
                  wrapMode: Text.WrapAnywhere
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: root.secondaryColor
                }
              }
            }

            ColumnLayout {
              visible: root.cloneJob !== null && Array.isArray(root.cloneJob.partialArtifacts) && root.cloneJob.partialArtifacts.length > 0
              Layout.fillWidth: true
              spacing: Style.spacing.xs

              Text {
                text: i18n.t("clone.partialArtifacts")
                textFormat: Text.PlainText
                font.family: root.fontFamily
                font.pixelSize: Style.font.bodySmall
                font.bold: true
                color: root.warningColor
                Layout.fillWidth: true
              }

              Repeater {
                model: (root.cloneJob && Array.isArray(root.cloneJob.partialArtifacts)) ? root.cloneJob.partialArtifacts : []
                Text {
                  required property string modelData
                  text: "• " + modelData
                  textFormat: Text.PlainText
                  wrapMode: Text.WrapAnywhere
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: root.warningColor
                  Layout.fillWidth: true
                }
              }
            }
          }
        }

        // ---- Persistent Background Create VM Job Card (survives panel close!)
        Rectangle {
          visible: root.createJob !== null && String(root.createJob.state || "idle") !== "idle"
          Layout.fillWidth: true
          implicitHeight: createJobCol.implicitHeight + 2 * Style.spacing.xl
          radius: Style.cornerRadius
          color: Style.hoverFill
          border.width: Math.max(1, Style.normalBorderWidth)
          border.color: {
            var st = root.createJob ? String(root.createJob.state || "") : ""
            if (st === "failed") return root.urgentColor
            if (st === "cancelled") return root.warningColor
            return root.accentColor
          }

          ColumnLayout {
            id: createJobCol
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            anchors.leftMargin: Style.spacing.rowPaddingX
            anchors.rightMargin: Style.spacing.rowPaddingX
            spacing: Style.spacing.md

            RowLayout {
              Layout.fillWidth: true
              spacing: Style.spacing.lg

              Text {
                readonly property string hdrText: {
                  if (!root.createJob) return ""
                  var st = String(root.createJob.state || "")
                  var vn = String(root.createJob.vmName || "")
                  if (st === "succeeded") return i18n.t("wizard.succeededTitle").arg(vn)
                  if (st === "failed") return i18n.t("wizard.failedTitle").arg(vn)
                  if (st === "cancelled") return i18n.t("wizard.cancelledTitle").arg(vn)
                  if (st === "verifying") return i18n.t("wizard.verifyingTitle").arg(vn)
                  return i18n.t("wizard.creatingTitle").arg(vn)
                }
                text: hdrText
                textFormat: Text.PlainText
                font.family: root.fontFamily
                font.pixelSize: Style.font.subtitle
                font.bold: true
                color: {
                  var st = root.createJob ? String(root.createJob.state || "") : ""
                  if (st === "failed") return root.urgentColor
                  if (st === "cancelled") return root.warningColor
                  return root.accentColor
                }
                elide: Text.ElideRight
                Layout.fillWidth: true
              }

              Rectangle {
                visible: root.createActive
                implicitWidth: cancelCreateTxt.implicitWidth + Style.space(12)
                implicitHeight: Style.space(24)
                radius: Style.cornerRadius
                color: cancelCreateMouse.containsMouse ? Style.selectedFill : Style.normalFill
                border.width: Style.normalBorderWidth
                border.color: root.urgentColor

                Text {
                  id: cancelCreateTxt
                  anchors.centerIn: parent
                  text: i18n.t("wizard.cancelJob")
                  textFormat: Text.PlainText
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  font.bold: true
                  color: root.urgentColor
                }
                MouseArea {
                  id: cancelCreateMouse
                  anchors.fill: parent
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onClicked: {
                    if (hostWidget && typeof hostWidget.cancelCreateVmJob === "function") hostWidget.cancelCreateVmJob()
                  }
                }
              }

              Rectangle {
                visible: root.createJob !== null && Array.isArray(root.createJob.logLines) && root.createJob.logLines.length > 0
                implicitWidth: copyCreateTxt.implicitWidth + Style.space(10)
                implicitHeight: Style.space(24)
                radius: Style.cornerRadius
                color: copyCreateMouse.containsMouse ? Style.selectedFill : Style.normalFill
                border.width: Style.normalBorderWidth
                border.color: Style.normalBorderColor

                Text {
                  id: copyCreateTxt
                  anchors.centerIn: parent
                  text: i18n.t("wizard.copyLog")
                  textFormat: Text.PlainText
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: root.foreground
                }
                MouseArea {
                  id: copyCreateMouse
                  anchors.fill: parent
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onClicked: {
                    if (hostWidget && typeof hostWidget.copyCreateVmLog === "function") hostWidget.copyCreateVmLog()
                  }
                }
              }

              Rectangle {
                visible: !root.createActive
                implicitWidth: dismissCreateTxt.implicitWidth + Style.space(10)
                implicitHeight: Style.space(24)
                radius: Style.cornerRadius
                color: dismissCreateMouse.containsMouse ? Style.selectedFill : Style.normalFill
                border.width: Style.normalBorderWidth
                border.color: Style.normalBorderColor

                Text {
                  id: dismissCreateTxt
                  anchors.centerIn: parent
                  text: i18n.t("wizard.dismiss")
                  textFormat: Text.PlainText
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: root.foreground
                }
                MouseArea {
                  id: dismissCreateMouse
                  anchors.fill: parent
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onClicked: {
                    if (hostWidget && typeof hostWidget.dismissCreateVmJob === "function") hostWidget.dismissCreateVmJob()
                  }
                }
              }
            }

            Text {
              visible: root.createActive
              text: i18n.t("wizard.jobRunningNote")
              textFormat: Text.PlainText
              wrapMode: Text.Wrap
              font.family: root.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: root.secondaryColor
              Layout.fillWidth: true
            }

            Text {
              visible: root.createJob !== null && (String(root.createJob.stageMessage || "") !== "" || String(root.createJob.errorMessage || "") !== "")
              text: (root.createJob && String(root.createJob.errorMessage || "") !== "")
                ? String(root.createJob.errorMessage)
                : (root.createJob ? String(root.createJob.stageMessage || "") : "")
              textFormat: Text.PlainText
              wrapMode: Text.Wrap
              font.family: root.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: (root.createJob && root.createJob.state === "failed") ? root.urgentColor : root.secondaryColor
              Layout.fillWidth: true
            }

            Rectangle {
              visible: root.createJob !== null && Array.isArray(root.createJob.logLines) && root.createJob.logLines.length > 0
              Layout.fillWidth: true
              implicitHeight: Math.min(Style.space(100), createLogText.implicitHeight + Style.space(8))
              radius: Style.cornerRadius
              color: Style.normalFill
              border.width: Style.normalBorderWidth
              border.color: Style.normalBorderColor

              Flickable {
                id: createLogFlick
                anchors.fill: parent
                anchors.margins: Style.space(4)
                contentWidth: width
                contentHeight: createLogText.implicitHeight
                clip: true
                boundsBehavior: Flickable.StopAtBounds
                onContentHeightChanged: {
                  if (contentHeight > height) contentY = contentHeight - height
                }

                Text {
                  id: createLogText
                  width: createLogFlick.width
                  text: (root.createJob && Array.isArray(root.createJob.logLines)) ? root.createJob.logLines.join("\n") : ""
                  textFormat: Text.PlainText
                  wrapMode: Text.WrapAnywhere
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: root.secondaryColor
                }
              }
            }

            ColumnLayout {
              visible: root.createJob !== null && Array.isArray(root.createJob.partialArtifacts) && root.createJob.partialArtifacts.length > 0
              Layout.fillWidth: true
              spacing: Style.spacing.xs

              Text {
                text: i18n.t("wizard.partialArtifactsHeader")
                textFormat: Text.PlainText
                font.family: root.fontFamily
                font.pixelSize: Style.font.bodySmall
                font.bold: true
                color: root.warningColor
                Layout.fillWidth: true
              }

              Repeater {
                model: (root.createJob && Array.isArray(root.createJob.partialArtifacts)) ? root.createJob.partialArtifacts : []
                Text {
                  required property string modelData
                  text: "• " + modelData
                  textFormat: Text.PlainText
                  wrapMode: Text.WrapAnywhere
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: root.warningColor
                  Layout.fillWidth: true
                }
              }
            }
          }
        }

        // ---- Persistent Background OVA/VMDK Import Job Card (survives panel close!)
        Rectangle {
          visible: root.importJob !== null && String(root.importJob.state || "idle") !== "idle"
          Layout.fillWidth: true
          implicitHeight: importJobCol.implicitHeight + 2 * Style.spacing.xl
          radius: Style.cornerRadius
          color: Style.hoverFill
          border.width: Math.max(1, Style.normalBorderWidth)
          border.color: {
            var st = root.importJob ? String(root.importJob.state || "") : ""
            if (st === "failed") return root.urgentColor
            if (st === "cancelled") return root.warningColor
            return root.accentColor
          }

          ColumnLayout {
            id: importJobCol
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            anchors.leftMargin: Style.spacing.rowPaddingX
            anchors.rightMargin: Style.spacing.rowPaddingX
            spacing: Style.spacing.md

            RowLayout {
              Layout.fillWidth: true
              spacing: Style.spacing.lg

              Text {
                readonly property string hdrText: {
                  if (!root.importJob) return ""
                  var st = String(root.importJob.state || "")
                  var vn = String(root.importJob.vmName || "")
                  if (st === "succeeded") {
                    return root.importJob.convertOnly
                      ? i18n.t("importer.convertedTitle").arg(vn)
                      : i18n.t("importer.succeededTitle").arg(vn)
                  }
                  if (st === "failed") return i18n.t("importer.failedTitle").arg(vn)
                  if (st === "cancelled") return i18n.t("importer.cancelledTitle").arg(vn)
                  if (st === "verifying") return i18n.t("importer.verifyingTitle").arg(vn)
                  return i18n.t("importer.runningTitle").arg(vn)
                }
                text: hdrText
                textFormat: Text.PlainText
                font.family: root.fontFamily
                font.pixelSize: Style.font.subtitle
                font.bold: true
                color: {
                  var st = root.importJob ? String(root.importJob.state || "") : ""
                  if (st === "failed") return root.urgentColor
                  if (st === "cancelled") return root.warningColor
                  return root.accentColor
                }
                elide: Text.ElideRight
                Layout.fillWidth: true
              }

              Rectangle {
                visible: root.importActive
                implicitWidth: cancelImpTxt.implicitWidth + Style.space(12)
                implicitHeight: Style.space(24)
                radius: Style.cornerRadius
                color: cancelImpMouse.containsMouse ? Style.selectedFill : Style.normalFill
                border.width: Style.normalBorderWidth
                border.color: root.urgentColor

                Text {
                  id: cancelImpTxt
                  anchors.centerIn: parent
                  text: i18n.t("importer.cancelJob")
                  textFormat: Text.PlainText
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  font.bold: true
                  color: root.urgentColor
                }
                MouseArea {
                  id: cancelImpMouse
                  anchors.fill: parent
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onClicked: {
                    if (hostWidget && typeof hostWidget.cancelImportJob === "function") hostWidget.cancelImportJob()
                  }
                }
              }

              Rectangle {
                visible: root.importJob !== null && Array.isArray(root.importJob.logLines) && root.importJob.logLines.length > 0
                implicitWidth: copyImpTxt.implicitWidth + Style.space(10)
                implicitHeight: Style.space(24)
                radius: Style.cornerRadius
                color: copyImpMouse.containsMouse ? Style.selectedFill : Style.normalFill
                border.width: Style.normalBorderWidth
                border.color: Style.normalBorderColor

                Text {
                  id: copyImpTxt
                  anchors.centerIn: parent
                  text: i18n.t("importer.copyLog")
                  textFormat: Text.PlainText
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: root.foreground
                }
                MouseArea {
                  id: copyImpMouse
                  anchors.fill: parent
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onClicked: {
                    if (hostWidget && typeof hostWidget.copyImportLog === "function") hostWidget.copyImportLog()
                  }
                }
              }

              Rectangle {
                visible: root.importJob !== null && Array.isArray(root.importJob.logLines) && root.importJob.logLines.length > 0
                implicitWidth: clearImpTxt.implicitWidth + Style.space(10)
                implicitHeight: Style.space(24)
                radius: Style.cornerRadius
                color: clearImpMouse.containsMouse ? Style.selectedFill : Style.normalFill
                border.width: Style.normalBorderWidth
                border.color: Style.normalBorderColor

                Text {
                  id: clearImpTxt
                  anchors.centerIn: parent
                  text: i18n.t("importer.clearLog")
                  textFormat: Text.PlainText
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: root.foreground
                }
                MouseArea {
                  id: clearImpMouse
                  anchors.fill: parent
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onClicked: {
                    if (hostWidget && typeof hostWidget.clearImportLog === "function") hostWidget.clearImportLog()
                  }
                }
              }

              Rectangle {
                visible: !root.importActive
                implicitWidth: dismissImpTxt.implicitWidth + Style.space(10)
                implicitHeight: Style.space(24)
                radius: Style.cornerRadius
                color: dismissImpMouse.containsMouse ? Style.selectedFill : Style.normalFill
                border.width: Style.normalBorderWidth
                border.color: Style.normalBorderColor

                Text {
                  id: dismissImpTxt
                  anchors.centerIn: parent
                  text: i18n.t("importer.dismiss")
                  textFormat: Text.PlainText
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: root.foreground
                }
                MouseArea {
                  id: dismissImpMouse
                  anchors.fill: parent
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onClicked: {
                    if (hostWidget && typeof hostWidget.dismissImportJob === "function") hostWidget.dismissImportJob()
                  }
                }
              }
            }

            Text {
              visible: root.importActive
              text: i18n.t("importer.jobRunningNote")
              textFormat: Text.PlainText
              wrapMode: Text.Wrap
              font.family: root.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: root.secondaryColor
              Layout.fillWidth: true
            }

            Text {
              visible: root.importJob !== null && (String(root.importJob.stageMessage || "") !== "" || String(root.importJob.errorMessage || "") !== "")
              text: (root.importJob && String(root.importJob.errorMessage || "") !== "")
                ? String(root.importJob.errorMessage)
                : (root.importJob ? String(root.importJob.stageMessage || "") : "")
              textFormat: Text.PlainText
              wrapMode: Text.Wrap
              font.family: root.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: (root.importJob && root.importJob.state === "failed") ? root.urgentColor : root.secondaryColor
              Layout.fillWidth: true
            }

            Rectangle {
              visible: root.importJob !== null && Array.isArray(root.importJob.logLines) && root.importJob.logLines.length > 0
              Layout.fillWidth: true
              implicitHeight: Math.min(Style.space(110), importLogText.implicitHeight + Style.space(8))
              radius: Style.cornerRadius
              color: Style.normalFill
              border.width: Style.normalBorderWidth
              border.color: Style.normalBorderColor

              Flickable {
                id: importLogFlick
                anchors.fill: parent
                anchors.margins: Style.space(4)
                contentWidth: width
                contentHeight: importLogText.implicitHeight
                clip: true
                boundsBehavior: Flickable.StopAtBounds
                onContentHeightChanged: {
                  if (contentHeight > height) contentY = contentHeight - height
                }

                Text {
                  id: importLogText
                  width: importLogFlick.width
                  text: (root.importJob && Array.isArray(root.importJob.logLines)) ? root.importJob.logLines.join("\n") : ""
                  textFormat: Text.PlainText
                  wrapMode: Text.WrapAnywhere
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: root.secondaryColor
                }
              }
            }

            ColumnLayout {
              visible: root.importJob !== null && Array.isArray(root.importJob.partialArtifacts) && root.importJob.partialArtifacts.length > 0
              Layout.fillWidth: true
              spacing: Style.spacing.xs

              Text {
                text: i18n.t("wizard.partialArtifactsHeader")
                textFormat: Text.PlainText
                font.family: root.fontFamily
                font.pixelSize: Style.font.bodySmall
                font.bold: true
                color: root.warningColor
                Layout.fillWidth: true
              }

              Repeater {
                model: (root.importJob && Array.isArray(root.importJob.partialArtifacts)) ? root.importJob.partialArtifacts : []
                Text {
                  required property string modelData
                  text: "• " + modelData
                  textFormat: Text.PlainText
                  wrapMode: Text.WrapAnywhere
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: root.warningColor
                  Layout.fillWidth: true
                }
              }
            }
          }
        }

        // ---- Inline Action Feedback Line
        Text {
          visible: root.statusNotice !== ""
          Layout.fillWidth: true
          text: root.statusNotice
          textFormat: Text.PlainText
          wrapMode: Text.Wrap
          font.family: root.fontFamily
          font.pixelSize: Style.font.body
          color: root.statusNoticeKind === "error"
            ? root.urgentColor
            : (root.statusNoticeKind === "warning" ? root.warningColor : root.accentColor)
        }

        // ---- Inline Connection / Stale / Error Banner
        Rectangle {
          visible: root.bannerMessage !== ""
          Layout.fillWidth: true
          implicitHeight: bannerText.implicitHeight + 2 * Style.spacing.xl
          radius: Style.cornerRadius
          color: Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: (root.connectionState === "ro" || root.inventoryStale)
            ? root.warningColor
            : root.urgentColor

          Text {
            id: bannerText
            anchors.fill: parent
            anchors.margins: Style.spacing.xl
            text: root.bannerMessage
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            font.family: root.fontFamily
            font.pixelSize: Style.font.body
            color: (root.connectionState === "ro" || root.inventoryStale)
              ? root.warningColor
              : root.urgentColor
          }
        }

        // ---- Destructive Action Confirmation Card (complete wrapped paths, never elided)
        Rectangle {
          visible: root.pendingConfirm !== null
          Layout.fillWidth: true
          implicitHeight: confirmCol.implicitHeight + 2 * Style.spacing.xl
          radius: Style.cornerRadius
          color: Style.hoverFill
          border.width: Math.max(1, Style.normalBorderWidth)
          border.color: (root.pendingConfirm && (root.pendingConfirm.action === "undefine" || root.pendingConfirm.action === "snapshot_revert" || root.pendingConfirm.action === "disk_relink" || root.pendingConfirm.action === "net_change" || root.pendingConfirm.action === "clone_vm") && root.confirmCanCommit)
            ? root.warningColor
            : root.urgentColor

          ColumnLayout {
            id: confirmCol
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            anchors.leftMargin: Style.spacing.rowPaddingX
            anchors.rightMargin: Style.spacing.rowPaddingX
            spacing: Style.spacing.lg

            Text {
              text: root.confirmTitle()
              textFormat: Text.PlainText
              wrapMode: Text.Wrap
              font.family: root.fontFamily
              font.pixelSize: Style.font.title
              font.bold: true
              color: (root.pendingConfirm && (root.pendingConfirm.action === "undefine" || root.pendingConfirm.action === "snapshot_revert" || root.pendingConfirm.action === "disk_relink" || root.pendingConfirm.action === "net_change" || root.pendingConfirm.action === "clone_vm") && root.confirmCanCommit)
                ? root.warningColor
                : root.urgentColor
              Layout.fillWidth: true
            }

            Text {
              text: root.confirmBody()
              textFormat: Text.PlainText
              wrapMode: Text.Wrap
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              color: root.foreground
              Layout.fillWidth: true
            }

            Text {
              visible: root.confirmRequiresPlan && root.planLoading
              text: i18n.t("confirm.loadingPlan")
              textFormat: Text.PlainText
              font.family: root.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: root.accentColor
              Layout.fillWidth: true
            }

            Text {
              visible: root.confirmRequiresPlan && !root.planLoading && root.undefinePlanError !== ""
              text: root.undefinePlanError
              textFormat: Text.PlainText
              wrapMode: Text.Wrap
              font.family: root.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: root.urgentColor
              Layout.fillWidth: true
            }

            // ---- Scrollable Plan Details (keeps Cancel/Confirm buttons visible for long paths & backing chains)
            Flickable {
              id: confirmPlanFlick
              visible: (root.confirmRequiresPlan && !root.planLoading && root.undefinePlan !== null)
                || (root.confirmRequiresRelinkPlan && !root.relinkPlanLoading && root.relinkPlanMatchesPending)
                || (root.confirmRequiresClonePlan && !root.clonePlanLoading && root.clonePlanMatchesPending)
                || (root.confirmRequiresNetStopPlan && !root.networkStopPlanLoading && root.netStopPlanMatchesPending)
              Layout.fillWidth: true
              Layout.preferredHeight: Math.min(Style.space(220), confirmPlanBody.implicitHeight)
              contentWidth: width
              contentHeight: confirmPlanBody.implicitHeight
              clip: true
              boundsBehavior: Flickable.StopAtBounds
              interactive: contentHeight > height

              ColumnLayout {
                id: confirmPlanBody
                width: confirmPlanFlick.width - (confirmPlanFlick.contentHeight > confirmPlanFlick.height ? Style.space(6) : 0)
                spacing: Style.spacing.sm

                ColumnLayout {
                  visible: root.confirmRequiresPlan && !root.planLoading && root.undefinePlan !== null
                  Layout.fillWidth: true
                  spacing: Style.spacing.sm

                  Text {
                    visible: root.undefinePlan && root.undefinePlan.nvramAction && root.undefinePlan.nvramAction !== "none"
                    text: (root.undefinePlan && root.undefinePlan.nvramAction === "delete")
                      ? i18n.t("confirm.nvramDelete")
                      : i18n.t("confirm.nvramPreserve")
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    color: root.secondaryColor
                    Layout.fillWidth: true
                  }

                  Text {
                    visible: root.undefinePlan && Array.isArray(root.undefinePlan.storagePreserved) && root.undefinePlan.storagePreserved.length > 0
                    text: i18n.t("confirm.targetsPreserve")
                    textFormat: Text.PlainText
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                    color: root.secondaryColor
                  }

                  Repeater {
                    model: (root.undefinePlan && Array.isArray(root.undefinePlan.storagePreserved))
                      ? root.undefinePlan.storagePreserved
                      : []
                    Text {
                      required property string modelData
                      text: "• " + modelData
                      textFormat: Text.PlainText
                      wrapMode: Text.WrapAnywhere
                      font.family: root.fontFamily
                      font.pixelSize: Style.font.bodySmall
                      color: root.secondaryColor
                      Layout.fillWidth: true
                    }
                  }

                  Text {
                    visible: root.undefinePlan && Array.isArray(root.undefinePlan.blockers) && root.undefinePlan.blockers.length > 0
                    text: i18n.t("confirm.blockedHeader")
                    textFormat: Text.PlainText
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                    color: root.urgentColor
                  }

                  Repeater {
                    model: (root.undefinePlan && Array.isArray(root.undefinePlan.blockers))
                      ? root.undefinePlan.blockers
                      : []
                    Text {
                      required property var modelData
                      text: "• " + String(modelData.message || modelData.code || "")
                      textFormat: Text.PlainText
                      wrapMode: Text.Wrap
                      font.family: root.fontFamily
                      font.pixelSize: Style.font.bodySmall
                      color: root.urgentColor
                      Layout.fillWidth: true
                    }
                  }
                }

                ColumnLayout {
                  visible: root.confirmRequiresRelinkPlan && !root.relinkPlanLoading && root.relinkPlanMatchesPending
                  Layout.fillWidth: true
                  spacing: Style.spacing.sm

                  Text {
                    text: (root.relinkPlan && root.relinkPlan.originalExists === false)
                      ? i18n.t("confirm.relinkOriginalMissing")
                      : i18n.t("confirm.relinkOriginal")
                    textFormat: Text.PlainText
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                    color: (root.relinkPlan && root.relinkPlan.originalExists === false)
                      ? root.warningColor
                      : root.secondaryColor
                  }

                  Text {
                    text: root.relinkPlan ? String(root.relinkPlan.originalSource || "—") : ""
                    textFormat: Text.PlainText
                    wrapMode: Text.WrapAnywhere
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    color: root.secondaryColor
                    Layout.fillWidth: true
                  }

                  Text {
                    text: i18n.t("confirm.relinkReplacement")
                    textFormat: Text.PlainText
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                    color: root.foreground
                  }

                  Text {
                    text: root.relinkPlan ? String(root.relinkPlan.newPathCanonical || root.relinkPlan.newPath || "") : ""
                    textFormat: Text.PlainText
                    wrapMode: Text.WrapAnywhere
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    color: root.accentColor
                    Layout.fillWidth: true
                  }

                  Text {
                    visible: root.relinkPlan !== null && !!root.relinkPlan.detectedFormat
                    text: root.relinkPlan
                      ? i18n.t("confirm.relinkFormat")
                          .arg(String(root.relinkPlan.detectedFormat || ""))
                          .arg(root.formatConfirmBytes(root.relinkPlan.virtualSizeBytes))
                      : ""
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    color: root.secondaryColor
                    Layout.fillWidth: true
                  }

                  Text {
                    visible: root.relinkPlan && Array.isArray(root.relinkPlan.backingChain) && root.relinkPlan.backingChain.length > 0
                    text: i18n.t("confirm.relinkBacking")
                    textFormat: Text.PlainText
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                    color: root.warningColor
                  }

                  Repeater {
                    model: (root.relinkPlan && Array.isArray(root.relinkPlan.backingChain))
                      ? root.relinkPlan.backingChain
                      : []
                    Text {
                      required property string modelData
                      text: "• " + modelData
                      textFormat: Text.PlainText
                      wrapMode: Text.WrapAnywhere
                      font.family: root.fontFamily
                      font.pixelSize: Style.font.bodySmall
                      color: root.warningColor
                      Layout.fillWidth: true
                    }
                  }

                  Text {
                    visible: root.relinkPlan && Array.isArray(root.relinkPlan.warnings) && root.relinkPlan.warnings.length > 0
                    text: i18n.t("confirm.relinkWarnings")
                    textFormat: Text.PlainText
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                    color: root.warningColor
                  }

                  Repeater {
                    model: (root.relinkPlan && Array.isArray(root.relinkPlan.warnings))
                      ? root.relinkPlan.warnings
                      : []
                    Text {
                      required property string modelData
                      text: "• " + modelData
                      textFormat: Text.PlainText
                      wrapMode: Text.Wrap
                      font.family: root.fontFamily
                      font.pixelSize: Style.font.bodySmall
                      color: root.warningColor
                      Layout.fillWidth: true
                    }
                  }

                  Text {
                    visible: root.relinkPlan && Array.isArray(root.relinkPlan.blockers) && root.relinkPlan.blockers.length > 0
                    text: i18n.t("confirm.blockedHeader")
                    textFormat: Text.PlainText
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                    color: root.urgentColor
                  }

                  Repeater {
                    model: (root.relinkPlan && Array.isArray(root.relinkPlan.blockers))
                      ? root.relinkPlan.blockers
                      : []
                    Text {
                      required property string modelData
                      text: "• " + modelData
                      textFormat: Text.PlainText
                      wrapMode: Text.Wrap
                      font.family: root.fontFamily
                      font.pixelSize: Style.font.bodySmall
                      color: root.urgentColor
                      Layout.fillWidth: true
                    }
                  }
                }

                ColumnLayout {
                  visible: root.confirmRequiresClonePlan && !root.clonePlanLoading && root.clonePlanMatchesPending
                  Layout.fillWidth: true
                  spacing: Style.spacing.sm

                  Text {
                    visible: root.clonePlan && root.clonePlan.spaceSummary
                    text: (root.clonePlan && root.clonePlan.spaceSummary)
                      ? i18n.t("confirm.cloneSpace")
                          .arg(root.formatConfirmBytes(root.clonePlan.spaceSummary.requiredBytes))
                          .arg(root.formatConfirmBytes(root.clonePlan.spaceSummary.availableBytes))
                      : ""
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    color: root.secondaryColor
                    Layout.fillWidth: true
                  }

                  Text {
                    visible: root.clonePlan && Array.isArray(root.clonePlan.disks) && root.clonePlan.disks.length > 0
                    text: i18n.t("confirm.cloneDisksHeader")
                    textFormat: Text.PlainText
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                    color: root.foreground
                  }

                  Repeater {
                    model: (root.clonePlan && Array.isArray(root.clonePlan.disks)) ? root.clonePlan.disks : []
                    Text {
                      required property var modelData
                      text: modelData.action === "clone"
                        ? ("• " + String(modelData.target || "") + " → " + String(modelData.destPath || ""))
                        : ("• " + String(modelData.target || "") + " (shared read-only)")
                      textFormat: Text.PlainText
                      wrapMode: Text.WrapAnywhere
                      font.family: root.fontFamily
                      font.pixelSize: Style.font.bodySmall
                      color: modelData.action === "clone" ? root.accentColor : root.secondaryColor
                      Layout.fillWidth: true
                    }
                  }

                  Text {
                    visible: root.clonePlan && root.clonePlan.nvram !== null && root.clonePlan.nvram !== undefined
                    text: (root.clonePlan && root.clonePlan.nvram)
                      ? i18n.t("confirm.cloneNvram").arg(String(root.clonePlan.nvram.destPath || ""))
                      : ""
                    textFormat: Text.PlainText
                    wrapMode: Text.WrapAnywhere
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    color: root.secondaryColor
                    Layout.fillWidth: true
                  }

                  Text {
                    visible: root.clonePlan && Array.isArray(root.clonePlan.warnings) && root.clonePlan.warnings.length > 0
                    text: i18n.t("confirm.relinkWarnings")
                    textFormat: Text.PlainText
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                    color: root.warningColor
                  }

                  Repeater {
                    model: (root.clonePlan && Array.isArray(root.clonePlan.warnings)) ? root.clonePlan.warnings : []
                    Text {
                      required property string modelData
                      text: "• " + modelData
                      textFormat: Text.PlainText
                      wrapMode: Text.Wrap
                      font.family: root.fontFamily
                      font.pixelSize: Style.font.bodySmall
                      color: root.warningColor
                      Layout.fillWidth: true
                    }
                  }

                  Text {
                    visible: root.clonePlan && Array.isArray(root.clonePlan.blockers) && root.clonePlan.blockers.length > 0
                    text: i18n.t("confirm.blockedHeader")
                    textFormat: Text.PlainText
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                    color: root.urgentColor
                  }

                  Repeater {
                    model: (root.clonePlan && Array.isArray(root.clonePlan.blockers)) ? root.clonePlan.blockers : []
                    Text {
                      required property string modelData
                      text: "• " + modelData
                      textFormat: Text.PlainText
                      wrapMode: Text.Wrap
                      font.family: root.fontFamily
                      font.pixelSize: Style.font.bodySmall
                      color: root.urgentColor
                      Layout.fillWidth: true
                    }
                  }
                }

                // ---- Host Network Stop Plan Details (inside bounded scrollable confirmPlanFlick)
                ColumnLayout {
                  visible: root.confirmRequiresNetStopPlan && !root.networkStopPlanLoading && root.netStopPlanMatchesPending
                  Layout.fillWidth: true
                  spacing: Style.spacing.sm

                  Text {
                    visible: root.networkStopPlan && root.networkStopPlan.transientWarning === true
                    text: i18n.t("confirm.netStopTransientWarn")
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                    color: root.warningColor
                    Layout.fillWidth: true
                  }

                  Text {
                    visible: root.networkStopPlan && Array.isArray(root.networkStopPlan.affectedRunningDomains) && root.networkStopPlan.affectedRunningDomains.length > 0
                    text: i18n.t("confirm.netStopAffectedHeader").arg(
                      (root.networkStopPlan && Array.isArray(root.networkStopPlan.affectedRunningDomains))
                        ? root.networkStopPlan.affectedRunningDomains.length
                        : 0
                    )
                    textFormat: Text.PlainText
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                    color: root.urgentColor
                    Layout.fillWidth: true
                  }

                  Repeater {
                    model: (root.networkStopPlan && Array.isArray(root.networkStopPlan.affectedRunningDomains))
                      ? root.networkStopPlan.affectedRunningDomains
                      : []
                    Text {
                      required property var modelData
                      text: "• " + String(modelData.name || modelData.uuid || "")
                      textFormat: Text.PlainText
                      font.family: root.fontFamily
                      font.pixelSize: Style.font.bodySmall
                      color: root.foreground
                      elide: Text.ElideRight
                      Layout.fillWidth: true
                    }
                  }
                }
              }

              Rectangle {
                visible: confirmPlanFlick.contentHeight > confirmPlanFlick.height
                anchors.right: parent.right
                anchors.rightMargin: 1
                y: confirmPlanFlick.visibleArea.yPosition * confirmPlanFlick.height
                width: Style.space(3)
                height: Math.max(Style.space(18), confirmPlanFlick.visibleArea.heightRatio * confirmPlanFlick.height)
                radius: Style.space(2)
                color: root.secondaryColor
                opacity: 0.55
              }
            }

            // ---- Disk Relink Loading / Error Status
            Text {
              visible: root.confirmRequiresRelinkPlan && root.relinkPlanLoading
              text: i18n.t("confirm.loadingRelinkPlan")
              textFormat: Text.PlainText
              font.family: root.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: root.accentColor
              Layout.fillWidth: true
            }

            Text {
              visible: root.confirmRequiresRelinkPlan && !root.relinkPlanLoading && root.relinkPlanError !== ""
              text: root.relinkPlanError
              textFormat: Text.PlainText
              wrapMode: Text.Wrap
              font.family: root.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: root.urgentColor
              Layout.fillWidth: true
            }

            // ---- Clone Plan Loading / Error Status
            Text {
              visible: root.confirmRequiresClonePlan && root.clonePlanLoading
              text: i18n.t("confirm.loadingClonePlan")
              textFormat: Text.PlainText
              font.family: root.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: root.accentColor
              Layout.fillWidth: true
            }

            Text {
              visible: root.confirmRequiresClonePlan && !root.clonePlanLoading && root.clonePlanError !== ""
              text: root.clonePlanError
              textFormat: Text.PlainText
              wrapMode: Text.Wrap
              font.family: root.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: root.urgentColor
              Layout.fillWidth: true
            }

            // ---- Host Network Stop Plan Loading / Error Status
            Text {
              visible: root.confirmRequiresNetStopPlan && root.networkStopPlanLoading
              text: i18n.t("confirm.netStopInspecting")
              textFormat: Text.PlainText
              font.family: root.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: root.accentColor
              Layout.fillWidth: true
            }

            Text {
              visible: root.confirmRequiresNetStopPlan && !root.networkStopPlanLoading && root.networkStopPlanError !== ""
              text: root.networkStopPlanError
              textFormat: Text.PlainText
              wrapMode: Text.Wrap
              font.family: root.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: root.urgentColor
              Layout.fillWidth: true
            }

            RowLayout {
              Layout.fillWidth: true
              spacing: Style.spacing.lg

              Item { Layout.fillWidth: true }

              Rectangle {
                implicitWidth: cancelTxt.implicitWidth + Style.space(18)
                implicitHeight: Style.space(32)
                radius: Style.cornerRadius
                color: cancelMouse.containsMouse ? Style.selectedFill : Style.normalFill
                border.width: Style.normalBorderWidth
                border.color: Style.normalBorderColor

                Text {
                  id: cancelTxt
                  anchors.centerIn: parent
                  text: i18n.t("action.cancel")
                  textFormat: Text.PlainText
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.body
                  color: root.foreground
                }

                MouseArea {
                  id: cancelMouse
                  anchors.fill: parent
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onClicked: root.cancelConfirm()
                }
              }

              Rectangle {
                implicitWidth: confirmTxt.implicitWidth + Style.space(18)
                implicitHeight: Style.space(32)
                radius: Style.cornerRadius
                opacity: root.confirmCanCommit ? 1.0 : 0.4
                color: (confirmMouse.containsMouse && root.confirmCanCommit) ? Style.selectedFill : Style.normalFill
                border.width: Style.normalBorderWidth
                border.color: (root.pendingConfirm && (root.pendingConfirm.action === "undefine" || root.pendingConfirm.action === "snapshot_revert" || root.pendingConfirm.action === "disk_relink" || root.pendingConfirm.action === "net_change" || root.pendingConfirm.action === "clone_vm") && root.confirmCanCommit)
                  ? root.warningColor
                  : root.urgentColor

                Text {
                  id: confirmTxt
                  anchors.centerIn: parent
                  text: i18n.t("action.confirm")
                  textFormat: Text.PlainText
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.subtitle
                  font.bold: true
                  color: (root.pendingConfirm && (root.pendingConfirm.action === "undefine" || root.pendingConfirm.action === "snapshot_revert" || root.pendingConfirm.action === "disk_relink" || root.pendingConfirm.action === "net_change" || root.pendingConfirm.action === "clone_vm") && root.confirmCanCommit)
                    ? root.warningColor
                    : root.urgentColor
                }

                MouseArea {
                  id: confirmMouse
                  anchors.fill: parent
                  enabled: root.confirmCanCommit
                  hoverEnabled: true
                  cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
                  onClicked: root.commitDestructiveConfirm()
                }
              }
            }
          }
        }

        // ---- Phase 5: New VM Wizard Trigger & Collapsible 5-Step Wizard
        Rectangle {
          id: newVmTriggerBtn
          Layout.fillWidth: true
          implicitHeight: Style.space(36)
          radius: Style.cornerRadius
          color: root.wizardOpen
            ? Qt.rgba(root.accentColor.r, root.accentColor.g, root.accentColor.b, 0.16)
            : (newVmMouse.containsMouse ? Style.hoverFill : Style.normalFill)
          border.width: Style.normalBorderWidth
          border.color: root.wizardOpen ? root.accentColor : (newVmMouse.containsMouse ? Style.hoverBorderColor : Style.normalBorderColor)

          Text {
            anchors.centerIn: parent
            text: i18n.t("wizard.openBtn")
            textFormat: Text.PlainText
            font.family: root.fontFamily
            font.pixelSize: Style.font.subtitle
            font.weight: Font.DemiBold
            color: root.wizardOpen ? root.accentColor : root.foreground
          }

          MouseArea {
            id: newVmMouse
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: {
              root.wizardOpen = !root.wizardOpen
              if (root.wizardOpen) {
                root.importerOpen = false
                if (hostWidget && typeof hostWidget.fetchWizardCapabilities === "function") {
                  hostWidget.fetchWizardCapabilities()
                }
              }
            }
          }
        }

        Components.VmWizard {
          id: vmWizard
          visible: root.wizardOpen
          capabilities: root.wizardCapabilities
          capabilitiesLoading: root.wizardCapabilitiesLoading
          capabilitiesError: root.wizardCapabilitiesError
          osVariants: root.wizardOsVariants
          osSearchLoading: !!(root.hostWidget && root.hostWidget.wizardOsSearchLoading)
          isoDiagnostics: root.isoDiagnostics
          isoDiagLoading: root.isoDiagLoading
          pickedIsoFile: root.pickedIsoFile
          createPlan: root.createPlan
          createPlanReqId: root.createPlanReqId
          createPlanLoading: root.createPlanLoading
          createPlanError: root.createPlanError
          createJob: root.createJob
          mutationsAllowed: root.mutationsAllowed
          mockMode: root.isMockMode
          filePickerAvailable: root.filePickerAvailable
          strings: i18n
          fontFamily: root.fontFamily
          foreground: root.foreground
          secondaryColor: root.secondaryColor
          accentColor: root.accentColor
          warningColor: root.warningColor
          urgentColor: root.urgentColor

          onCloseRequested: {
            root.wizardOpen = false
            if (hostWidget && typeof hostWidget.clearCreatePlan === "function") hostWidget.clearCreatePlan()
          }
          onSearchOsVariantsRequested: function(q) {
            if (hostWidget && typeof hostWidget.searchWizardOsVariants === "function") {
              hostWidget.searchWizardOsVariants(q)
            }
          }
          onBrowseIsoRequested: function(initialPath) {
            if (hostWidget && typeof hostWidget.openIsoFilePicker === "function") {
              hostWidget.openIsoFilePicker(initialPath)
            }
          }
          onDiagnoseIsoRequested: function(isoPath) {
            if (hostWidget && typeof hostWidget.diagnoseIsoPath === "function") {
              hostWidget.diagnoseIsoPath(isoPath)
            }
          }
          onInspectPlanRequested: function(spec) {
            if (hostWidget && typeof hostWidget.fetchCreateVmPlan === "function") {
              hostWidget.fetchCreateVmPlan(spec)
            }
          }
          onStartCreateRequested: function(spec, fp) {
            if (hostWidget && typeof hostWidget.startCreateVmJob === "function") {
              hostWidget.startCreateVmJob(spec, fp)
              root.wizardOpen = false
            }
          }
          onCancelCreateRequested: {
            if (hostWidget && typeof hostWidget.cancelCreateVmJob === "function") {
              hostWidget.cancelCreateVmJob()
            }
          }
          onDismissCreateJobRequested: {
            if (hostWidget && typeof hostWidget.dismissCreateVmJob === "function") {
              hostWidget.dismissCreateVmJob()
            }
          }
          onCopyRequested: function(txt) {
            if (hostWidget && typeof hostWidget.copyText === "function") {
              hostWidget.copyText(txt)
            }
          }
        }

        // ---- Phase 6: OVA/VMDK Importer Trigger & Collapsible Importer
        Rectangle {
          id: importTriggerBtn
          Layout.fillWidth: true
          implicitHeight: Style.space(36)
          radius: Style.cornerRadius
          color: root.importerOpen
            ? Qt.rgba(root.accentColor.r, root.accentColor.g, root.accentColor.b, 0.16)
            : (importBtnMouse.containsMouse ? Style.hoverFill : Style.normalFill)
          border.width: Style.normalBorderWidth
          border.color: root.importerOpen ? root.accentColor : (importBtnMouse.containsMouse ? Style.hoverBorderColor : Style.normalBorderColor)

          Text {
            anchors.centerIn: parent
            text: i18n.t("importer.openBtn")
            textFormat: Text.PlainText
            font.family: root.fontFamily
            font.pixelSize: Style.font.subtitle
            font.weight: Font.DemiBold
            color: root.importerOpen ? root.accentColor : root.foreground
          }

          MouseArea {
            id: importBtnMouse
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: {
              root.importerOpen = !root.importerOpen
              if (root.importerOpen) {
                root.wizardOpen = false
                if (hostWidget && typeof hostWidget.fetchWizardCapabilities === "function") {
                  hostWidget.fetchWizardCapabilities()
                }
              }
            }
          }
        }

        Components.VmImporter {
          id: vmImporter
          visible: root.importerOpen
          capabilities: root.wizardCapabilities
          capabilitiesLoading: root.wizardCapabilitiesLoading
          capabilitiesError: root.wizardCapabilitiesError
          pickedImportFile: root.pickedImportFile
          importPlan: root.importPlan
          importPlanReqId: root.importPlanReqId
          importPlanLoading: root.importPlanLoading
          importPlanError: root.importPlanError
          importJob: root.importJob
          mutationsAllowed: root.mutationsAllowed
          mockMode: root.isMockMode
          filePickerAvailable: root.filePickerAvailable
          strings: i18n
          fontFamily: root.fontFamily
          foreground: root.foreground
          secondaryColor: root.secondaryColor
          accentColor: root.accentColor
          warningColor: root.warningColor
          urgentColor: root.urgentColor

          onCloseRequested: {
            root.importerOpen = false
            if (hostWidget && typeof hostWidget.clearImportPlan === "function") hostWidget.clearImportPlan()
          }
          onBrowseSourceRequested: function(initialPath) {
            if (hostWidget && typeof hostWidget.openImportFilePicker === "function") {
              hostWidget.openImportFilePicker(initialPath)
            }
          }
          onInspectPlanRequested: function(spec) {
            if (hostWidget && typeof hostWidget.fetchImportPlan === "function") {
              hostWidget.fetchImportPlan(spec)
            }
          }
          onStartImportRequested: function(spec, fp) {
            if (hostWidget && typeof hostWidget.startImportJob === "function") {
              hostWidget.startImportJob(spec, fp)
              root.importerOpen = false
            }
          }
        }

        // ---- Virtual Machines List (height-capped, scrollable, preserves scroll & expand state)
        ColumnLayout {
          Layout.fillWidth: true
          spacing: Style.spacing.lg

          Text {
            text: !root.hasInventory
              ? i18n.t("section.vmsUnavailable")
              : i18n.t("section.vms").arg(root.filteredDomains.length)
            textFormat: Text.PlainText
            font.family: root.fontFamily
            font.pixelSize: Style.font.subtitle
            font.bold: true
            color: root.foreground
          }

          Rectangle {
            visible: !root.hasInventory || root.filteredDomains.length === 0
            Layout.fillWidth: true
            implicitHeight: Style.space(56)
            radius: Style.cornerRadius
            color: Style.normalFill
            border.width: Style.normalBorderWidth
            border.color: Style.normalBorderColor

            Text {
              anchors.centerIn: parent
              width: parent.width - Style.space(16)
              horizontalAlignment: Text.AlignHCenter
              text: !root.hasInventory
                ? (root.connectionState === "loading" && root.lastError === ""
                  ? i18n.t("connection.loading")
                  : i18n.t("vm.unavailable"))
                : (root.domains.length === 0 ? i18n.t("vm.empty") : i18n.t("vm.emptyFiltered"))
              textFormat: Text.PlainText
              wrapMode: Text.Wrap
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              color: root.secondaryColor
            }
          }

          Item {
            visible: root.hasInventory && root.filteredDomains.length > 0
            Layout.fillWidth: true
            readonly property int maxListHeight: Math.max(Style.space(180), Math.min(Style.space(420), Math.round((Screen.height || 900) * 0.45)))
            Layout.preferredHeight: {
              // Fit whole cards while rows are uniform. Drawers can use the full viewport.
              if (vmList.contentHeight <= maxListHeight || root.expandedUuid || root.openOverflowUuid || !vmList.currentItem)
                return Math.min(vmList.contentHeight, maxListHeight)
              const stride = vmList.currentItem.implicitHeight + vmList.spacing
              const rows = Math.floor((maxListHeight + vmList.spacing) / stride)
              return rows > 0 ? rows * stride - vmList.spacing : maxListHeight
            }

            ListView {
              id: vmList
              anchors.fill: parent
              anchors.rightMargin: scrollTrack.visible ? Style.spacing.xxl : 0
              opacity: root.inventoryStale ? 0.72 : 1.0
              clip: true
              spacing: Style.spacing.xl
              boundsBehavior: Flickable.StopAtBounds
              model: root.filteredDomains

              onContentYChanged: {
                if (contentY > 0 || contentHeight <= height) root._savedListY = contentY
              }
              onModelChanged: {
                var targetY = root._savedListY
                Qt.callLater(function() {
                  var maxY = Math.max(0, vmList.contentHeight - vmList.height)
                  vmList.contentY = Math.max(0, Math.min(targetY, maxY))
                })
              }

              delegate: Components.VmCard {
                required property var modelData
                readonly property string itemUuid: String(modelData.uuid || "")
                readonly property bool isThisExpanded: root.expandedUuid === itemUuid
                width: vmList.width
                domain: modelData
                strings: i18n
                fontFamily: root.fontFamily
                foreground: root.foreground
                secondaryColor: root.secondaryColor
                accentColor: root.accentColor
                warningColor: root.warningColor
                urgentColor: root.urgentColor
                mutationsAllowed: root.mutationsAllowed
                consoleAllowed: root.consoleAllowed
                actionBusy: root.actionBusy
                pendingAction: String((root.pendingActions && root.pendingActions[itemUuid]) || "")
                reconcileInfo: (root.reconcilingActions && root.reconcilingActions[itemUuid]) || null
                overflowOpen: root.openOverflowUuid === itemUuid
                expanded: isThisExpanded
                detailsData: isThisExpanded ? root.expandedDetails : null
                statsData: isThisExpanded ? root.expandedStats : null
                snapshotData: isThisExpanded ? root.expandedSnapshots : null
                snapshotCount: root.snapshotCounts[itemUuid] !== undefined
                  ? root.snapshotCounts[itemUuid] : modelData.snapshotCount
                detailsLoading: isThisExpanded ? root.detailsLoading : false
                detailsError: isThisExpanded ? root.detailsError : ""
                hardwareReconcileInfo: (root.hardwareReconciling && root.hardwareReconciling[itemUuid]) || null
                filePickerAvailable: root.filePickerAvailable
                pickedDiskSelection: (root.pickedDiskSelection && root.pickedDiskSelection.uuid === itemUuid)
                  ? root.pickedDiskSelection
                  : null
                lastAppliedNetworkResult: (root.lastAppliedNetworkResult && root.lastAppliedNetworkResult.uuid === itemUuid)
                  ? root.lastAppliedNetworkResult
                  : null
                cloneActive: root.cloneActive
                cloneLocked: BackendState.isDomainLockedByClone(root.cloneJob, itemUuid, String(modelData.name || ""))
                onEditingInputChanged: {
                  if (isThisExpanded) root.editingSnapshotInput = editingInput
                }
                onActionRequested: function(uuid, name, action) {
                  root.requestDomainAction(uuid, name, action)
                }
                onDestructiveRequested: function(uuid, name, action, persistent) {
                  root.requestDestructiveConfirm(uuid, name, action, persistent)
                }
                onOverflowToggled: function(uuid) {
                  root.openOverflowUuid = (root.openOverflowUuid === uuid) ? "" : uuid
                }
                onExpandToggled: function(uuid) {
                  root.toggleExpand(uuid)
                }
                onAutostartToggled: function(uuid, name, enabled) {
                  if (hostWidget && typeof hostWidget.setDomainAutostart === "function") {
                    hostWidget.setDomainAutostart(uuid, name, enabled)
                  }
                }
                onHardwareRequested: function(uuid, name, scope, vcpus, memoryMiB, configFingerprint, liveFingerprint) {
                  if (hostWidget && typeof hostWidget.setHardware === "function") {
                    hostWidget.setHardware(uuid, name, scope, vcpus, memoryMiB, configFingerprint, liveFingerprint)
                  }
                }
                onHardwareReconcileDismissed: function(uuid) {
                  if (hostWidget && typeof hostWidget.dismissHardwareReconciliation === "function") {
                    hostWidget.dismissHardwareReconciliation(uuid)
                  }
                }
                onDiskPickerRequested: function(uuid, name, targetDev, initialPath) {
                  if (hostWidget && typeof hostWidget.openDiskFilePicker === "function") {
                    hostWidget.openDiskFilePicker(uuid, name, targetDev, initialPath)
                  }
                }
                onDiskRelinkInspectRequested: function(uuid, name, targetDev, newPath) {
                  root.requestDiskRelinkConfirm(uuid, name, targetDev, newPath)
                }
                onInterfaceNetworkApplyRequested: function(uuid, name, mac, scope, newType, newSource, cfgFp, liveFp, curDesc, interrupts) {
                  root.requestInterfaceNetworkApply(uuid, name, mac, scope, newType, newSource, cfgFp, liveFp, curDesc, interrupts)
                }
                onCloneInspectRequested: function(uuid, name, newName, storageDir) {
                  root.requestCloneConfirm(uuid, name, newName, storageDir)
                }
                onSnapshotCreateRequested: function(uuid, name, snapName, description) {
                  if (hostWidget && typeof hostWidget.runSnapshotAction === "function") {
                    hostWidget.runSnapshotAction(uuid, name, "create", snapName, description, "")
                  }
                }
                onSnapshotRevertRequested: function(uuid, name, snapName, fingerprint) {
                  root.requestSnapshotConfirm(uuid, name, "revert", snapName, fingerprint)
                }
                onSnapshotDeleteRequested: function(uuid, name, snapName, fingerprint) {
                  root.requestSnapshotConfirm(uuid, name, "delete", snapName, fingerprint)
                }
              }
            }

            // Subtle scroll indicator shown only when the list exceeds the viewport cap.
            Rectangle {
              id: scrollTrack
              visible: vmList.contentHeight > vmList.height + 1
              anchors.top: parent.top
              anchors.bottom: parent.bottom
              anchors.right: parent.right
              width: Style.space(3)
              radius: width / 2
              color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.12)

              Rectangle {
                width: parent.width
                radius: width / 2
                color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.45)
                y: Math.max(0, Math.min(parent.height - height, Math.round(vmList.visibleArea.yPosition * parent.height)))
                height: Math.max(Style.space(20), Math.round(vmList.visibleArea.heightRatio * parent.height))
              }
            }
          }
        }

        // ---- Phase 4: Global Primary Virtual Network Card
        Components.NetworkCard {
          network: root.hostPrimaryNetwork
          strings: i18n
          fontFamily: root.fontFamily
          foreground: root.foreground
          secondaryColor: root.secondaryColor
          accentColor: root.accentColor
          warningColor: root.warningColor
          urgentColor: root.urgentColor
          mutationsAllowed: root.mutationsAllowed
          actionBusy: root.actionBusy
          onStartRequested: function(uuid, name) {
            if (hostWidget && typeof hostWidget.startHostNetwork === "function") hostWidget.startHostNetwork(uuid, name)
          }
          onStopRequested: function(uuid, name) {
            root.requestHostNetworkStop(uuid, name)
          }
          onAutostartToggled: function(uuid, name, enabled) {
            if (hostWidget && typeof hostWidget.setHostNetworkAutostart === "function") hostWidget.setHostNetworkAutostart(uuid, name, enabled)
          }
        }

        // ---- Phase 4: Collapsible Image Storage Card (Preferred Pool, QEMU Diagnostics, Create Pool)
        Components.StorageCard {
          id: storageCard
          pools: root.storagePools
          preferredPool: root.preferredPool
          qemuIdentity: root.qemuIdentity
          pathDiagnostics: root.pathDiagnostics
          pickedStorageDir: root.pickedStorageDir
          strings: i18n
          fontFamily: root.fontFamily
          foreground: root.foreground
          secondaryColor: root.secondaryColor
          accentColor: root.accentColor
          warningColor: root.warningColor
          urgentColor: root.urgentColor
          mutationsAllowed: root.mutationsAllowed
          actionBusy: root.actionBusy
          filePickerAvailable: root.filePickerAvailable
          onCopyRequested: function(txt) {
            if (hostWidget && typeof hostWidget.copyText === "function") hostWidget.copyText(txt)
          }
          onPreferredPoolSelected: function(uuid, name) {
            if (hostWidget && typeof hostWidget.setPreferredStoragePool === "function") hostWidget.setPreferredStoragePool(uuid, name)
          }
          onBrowseDirectoryRequested: function(initPath) {
            if (hostWidget && typeof hostWidget.openStorageDirPicker === "function") hostWidget.openStorageDirPicker(initPath)
          }
          onDiagnosePathRequested: function(p) {
            if (hostWidget && typeof hostWidget.diagnoseStoragePath === "function") hostWidget.diagnoseStoragePath(p)
          }
          onCreatePoolRequested: function(name, path, autostart, createDir, setPref) {
            if (hostWidget && typeof hostWidget.createStoragePool === "function") {
              hostWidget.createStoragePool(name, path, autostart, createDir, setPref)
            }
          }
        }

        // ---- Phase 4: Collapsible Pools & Networks Card
        Components.PoolsNetworksCard {
          id: poolsNetsCard
          pools: root.storagePools
          networks: root.hostNetworks
          bridges: root.hostBridges
          poolVolumesByUuid: root.poolVolumesByUuid
          poolVolumesLoadingUuid: root.poolVolumesLoadingUuid
          strings: i18n
          fontFamily: root.fontFamily
          foreground: root.foreground
          secondaryColor: root.secondaryColor
          accentColor: root.accentColor
          warningColor: root.warningColor
          urgentColor: root.urgentColor
          mutationsAllowed: root.mutationsAllowed
          actionBusy: root.actionBusy
          onPoolRefreshRequested: function(uuid, name) {
            if (hostWidget && typeof hostWidget.refreshStoragePool === "function") hostWidget.refreshStoragePool(uuid, name)
          }
          onPoolStartRequested: function(uuid, name) {
            if (hostWidget && typeof hostWidget.startStoragePool === "function") hostWidget.startStoragePool(uuid, name)
          }
          onPoolStopRequested: function(uuid, name) {
            if (hostWidget && typeof hostWidget.stopStoragePool === "function") hostWidget.stopStoragePool(uuid, name)
          }
          onPoolAutostartToggled: function(uuid, name, enabled) {
            if (hostWidget && typeof hostWidget.setStoragePoolAutostart === "function") hostWidget.setStoragePoolAutostart(uuid, name, enabled)
          }
          onPoolPreferredRequested: function(uuid, name) {
            if (hostWidget && typeof hostWidget.setPreferredStoragePool === "function") hostWidget.setPreferredStoragePool(uuid, name)
          }
          onPoolVolumesRequested: function(uuid) {
            if (hostWidget && typeof hostWidget.fetchPoolVolumes === "function") hostWidget.fetchPoolVolumes(uuid)
          }
          onNetworkStartRequested: function(uuid, name) {
            if (hostWidget && typeof hostWidget.startHostNetwork === "function") hostWidget.startHostNetwork(uuid, name)
          }
          onNetworkStopRequested: function(uuid, name) {
            root.requestHostNetworkStop(uuid, name)
          }
          onNetworkAutostartToggled: function(uuid, name, enabled) {
            if (hostWidget && typeof hostWidget.setHostNetworkAutostart === "function") hostWidget.setHostNetworkAutostart(uuid, name, enabled)
          }
          onCopyRequested: function(txt) {
            if (hostWidget && typeof hostWidget.copyText === "function") hostWidget.copyText(txt)
          }
        }

        // ---- Collapsible Environment & Connection Diagnostic Card
        Rectangle {
          Layout.fillWidth: true
          implicitHeight: envCol.implicitHeight + 2 * Style.spacing.xl
          radius: Style.cornerRadius
          color: Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: Style.normalBorderColor

          ColumnLayout {
            id: envCol
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            anchors.leftMargin: Style.spacing.rowPaddingX
            anchors.rightMargin: Style.spacing.rowPaddingX
            spacing: Style.spacing.lg

            Item {
              Layout.fillWidth: true
              implicitHeight: Math.max(Style.space(24), envHeaderRow.implicitHeight)

              RowLayout {
                id: envHeaderRow
                anchors.fill: parent
                spacing: Style.spacing.lg

                Text {
                  text: root.envExpanded ? "▾" : "▸"
                  textFormat: Text.PlainText
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.body
                  color: root.secondaryColor
                }

                Text {
                  text: i18n.t("section.environment")
                  textFormat: Text.PlainText
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.subtitle
                  font.bold: true
                  color: root.foreground
                  Layout.fillWidth: true
                }

                Text {
                  visible: root.toolsTotalCount > 0
                  text: i18n.t("env.toolsReady").arg(root.toolsReadyCount).arg(root.toolsTotalCount)
                  textFormat: Text.PlainText
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: root.secondaryColor
                }
              }

              MouseArea {
                anchors.fill: parent
                cursorShape: Qt.PointingHandCursor
                onClicked: root.envExpanded = !root.envExpanded
              }
            }

            ColumnLayout {
              visible: root.envExpanded
              Layout.fillWidth: true
              spacing: Style.spacing.sm

              Text {
                text: i18n.t("env.uri").arg(root.connectionUri)
                textFormat: Text.PlainText
                font.family: root.fontFamily
                font.pixelSize: Style.font.bodySmall
                color: root.secondaryColor
                elide: Text.ElideMiddle
                Layout.fillWidth: true
              }

              Text {
                visible: root.libvirtVersion !== ""
                text: i18n.t("env.version").arg(root.libvirtVersion)
                textFormat: Text.PlainText
                font.family: root.fontFamily
                font.pixelSize: Style.font.bodySmall
                color: root.secondaryColor
              }

              Text {
                visible: !root.inLibvirtGroup
                text: i18n.t("connection.groupHint")
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                font.family: root.fontFamily
                font.pixelSize: Style.font.bodySmall
                color: root.warningColor
                Layout.fillWidth: true
              }
            }
          }
        }
        }
      }

      Rectangle {
        id: panelScrollTrack
        visible: panelScroll.contentHeight > panelScroll.height + 1
        anchors.top: parent.top
        anchors.bottom: parent.bottom
        anchors.right: parent.right
        width: Style.space(3)
        radius: width / 2
        color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.12)

        Rectangle {
          width: parent.width
          radius: width / 2
          color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.45)
          y: Math.max(0, Math.min(parent.height - height, Math.round(panelScroll.visibleArea.yPosition * parent.height)))
          height: Math.max(Style.space(20), Math.round(panelScroll.visibleArea.heightRatio * parent.height))
        }
      }
    }
  }
}
