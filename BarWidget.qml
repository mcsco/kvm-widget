import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "BackendState.js" as BackendState

BarWidget {
  id: root
  moduleName: "net.cloudadrift.kvm-widget"

  // Overrideable for `omarchy agent look plugin . --set mockCount=5` testing.
  // -1 uses settings.mockDomainCount (which itself defaults to -1 for live qemu:///system).
  property int mockCount: -1

  readonly property int effectiveMockCount: {
    if (mockCount >= 0) return mockCount
    var configured = Number(setting("mockDomainCount", -1))
    return (isFinite(configured) && configured >= 0) ? Math.round(configured) : -1
  }

  readonly property string pluginDir: String(Qt.resolvedUrl(".")).replace(/^file:\/\//, "").replace(/\/+$/, "")
  readonly property string backendScript: pluginDir + "/backend/main.py"

  // Shared backend state injected into KvmPanel.qml
  property var _state: BackendState.createInitialState()
  property string _domainsSignature: ""
  property string connectionState: "loading"   // loading | rw | ro | unavailable | mock
  property string connectionUri: "qemu:///system"
  property string connectionError: ""
  property string libvirtVersion: ""
  property bool inLibvirtGroup: true
  property var toolsMap: ({})
  property bool toolsLoaded: false
  property var primaryNetwork: null
  property int runningCount: 0
  property int totalCount: 0
  property var domains: []
  property bool hasInventory: false
  property bool inventoryStale: false
  property bool requestPending: false
  property string lastError: ""
  property bool actionBusy: false
  property var pendingActions: ({})
  property var reconcilingActions: ({})
  property var hardwareReconciling: ({})
  property string statusNotice: ""
  property string statusNoticeKind: "info"

  // Pre-confirmation undefine & disk-relink inspection results
  property bool planLoading: false
  property var undefinePlan: null
  property string undefinePlanError: ""
  property bool relinkPlanLoading: false
  property var relinkPlan: null
  property string relinkPlanError: ""
  property bool filePickerActive: false
  property var pickedDiskSelection: null // { uuid, name, target, path, seq } | null
  property int _pickerSeq: 0
  property var lastAppliedNetworkResult: null // { uuid, mac, outcome, configFingerprint, liveFingerprint, seq } | null
  property int _netAppliedSeq: 0

  // Phase 3.5: Pre-confirmation clone inspection + persistent background streaming clone job
  // Hosted on BarWidget (never KvmPanel) so cloning continues uninterrupted if the popup closes!
  property bool clonePlanLoading: false
  property var clonePlan: null
  property string clonePlanError: ""
  property string _clonePlanStdout: ""
  property string _clonePlanStderr: ""
  property bool _clonePlanTimedOut: false
  property int _clonePlanSeq: 0
  property var _cloneActiveReq: null
  property var _cloneQueuedReq: null

  property var cloneJob: BackendState.createIdleCloneJob()
  readonly property bool cloneActive: cloneJob && (cloneJob.state === "running" || cloneJob.state === "verifying")
  property bool _cloneCancelRequested: false
  property string _pickerMode: "disk" // disk | storage_dir | iso
  property string _pickerUuid: ""
  property string _pickerName: ""
  property string _pickerTarget: ""
  property string _pickerStdout: ""
  property var pickedStorageDir: null // { path, seq } | null
  property int _storageDirPickerSeq: 0

  // Phase 5: New VM Wizard capabilities, ISO diagnostics, preflight plan, and persistent background create job
  property var wizardCapabilities: null
  property bool wizardCapabilitiesLoading: false
  property string wizardCapabilitiesError: ""
  property var wizardOsVariants: []
  property var isoDiagnostics: null
  property bool isoDiagLoading: false
  property var pickedIsoFile: null // { path, seq } | null
  property int _isoPickerSeq: 0
  property bool createPlanLoading: false
  property var createPlan: null
  property string createPlanError: ""
  property string createPlanReqId: ""
  property string _createPlanStdout: ""
  property string _createPlanStderr: ""
  property bool _createPlanTimedOut: false
  property int _createPlanSeq: 0
  property var _createActiveReq: null
  property var _createQueuedReq: null
  property var createJob: BackendState.createIdleCreateVmJob()
  readonly property bool createActive: BackendState.isCreateVmJobActive(createJob)
  property bool _createCancelRequested: false
  property string _wizardAuxKind: "" // caps | os_variants | iso_diag
  property string _wizardAuxStdout: ""
  property string _wizardAuxStderr: ""
  property bool _wizardAuxTimedOut: false

  // Phase 6: OVA/VMDK importer plan & persistent background streaming import job
  property var pickedImportFile: null // { path, seq } | null
  property int _importPickerSeq: 0
  property bool importPlanLoading: false
  property var importPlan: null
  property string importPlanError: ""
  property string importPlanReqId: ""
  property string _importPlanStdout: ""
  property string _importPlanStderr: ""
  property bool _importPlanTimedOut: false
  property int _importPlanSeq: 0
  property var _importActiveReq: null
  property var _importQueuedReq: null
  property var importJob: BackendState.createIdleImportJob()
  readonly property bool importActive: BackendState.isImportJobActive(importJob)
  property bool _importCancelRequested: false

  // Phase 4: Host virtual networks, storage pools, volumes, preferred pool & permission diagnostics
  property var hostNetworks: []
  property var hostBridges: []
  property var hostPrimaryNetwork: null
  property var storagePools: []
  property var preferredPool: null
  property var qemuIdentity: null
  property bool hostResourcesLoading: false
  property string _hostResStep: "" // mock | networks | storage
  property string _hostResStdout: ""
  property string _hostResStderr: ""
  property bool _hostResTimedOut: false

  property var poolVolumesByUuid: ({})
  property string poolVolumesLoadingUuid: ""
  property var pathDiagnostics: null
  property bool networkStopPlanLoading: false
  property var networkStopPlan: null
  property string networkStopPlanError: ""
  property string _hostAuxKind: "" // volumes | diagnose | net_stop_plan
  property string _hostAuxTarget: ""
  property string _hostAuxStdout: ""
  property string _hostAuxStderr: ""
  property bool _hostAuxTimedOut: false
  property string _relinkPlanStdout: ""
  property string _relinkPlanStderr: ""
  property bool _relinkPlanTimedOut: false
  property int _relinkPlanSeq: 0
  property var _relinkActiveReq: null
  property var _relinkQueuedReq: null

  readonly property bool filePickerAvailable: !!(toolsMap && (toolsMap["zenity"] === true || toolsMap["kdialog"] === true))

  // On-expand VM details, stats (2.5s while expanded), and snapshots
  property string expandedUuid: ""
  property string _expandedDomSig: ""
  property var expandedDetails: null
  property var expandedStats: null
  property var expandedSnapshots: null
  property bool detailsLoading: false
  property string detailsError: ""

  readonly property bool isMockMode: effectiveMockCount >= 0
  // Bind to reactive QML properties on `root` (never the in-place mutated JS object `_state`)
  // so Qt 6 property notifications update bindings whenever state transitions occur.
  readonly property bool mutationsAllowed: BackendState.mutationsAllowed(root)
  readonly property bool consoleAllowed: BackendState.consoleAllowed(root)
  readonly property string badgeText: BackendState.badgeText(root)

  readonly property string tooltipText: {
    var base
    if (!hasInventory) {
      base = connectionState === "loading" && lastError === ""
        ? strings.t("connection.loading")
        : strings.t("widget.tooltipUnavailable")
    } else if (inventoryStale) {
      base = strings.t("widget.tooltipStale").arg(runningCount).arg(totalCount)
    } else {
      base = strings.t("widget.tooltip").arg(runningCount).arg(totalCount)
    }
    if (cloneActive && cloneJob && cloneJob.newName) {
      return base + " · " + strings.t("clone.runningHeader").arg(cloneJob.sourceName).arg(cloneJob.newName)
    }
    if (createActive && createJob && createJob.vmName) {
      return base + " · " + strings.t("wizard.creatingTitle").arg(createJob.vmName)
    }
    if (importActive && importJob && importJob.vmName) {
      return base + " · " + strings.t("importer.runningTitle").arg(importJob.vmName)
    }
    return base
  }

  // Panel popout identity contract for Omarchy Bar
  readonly property bool opened: panelLoader.item ? panelLoader.item.opened === true : false
  readonly property bool popoutSwitchClosing: panelLoader.item ? panelLoader.item.popoutSwitchClosing === true : false

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  function _reconcileMessages() {
    return {
      shutdownComplete: strings.t("status.shutdownComplete"),
      shutdownCrashed: strings.t("status.shutdownCrashed"),
      shutdownStalled: strings.t("status.shutdownStalled"),
      shutdownAwaiting: strings.t("status.shutdownRequested"),
      rebootSent: strings.t("status.rebootSent"),
      rebootRequested: strings.t("status.rebootRequested"),
      connectionLost: strings.t("status.reconcileLost")
    }
  }

  function syncStateProperties() {
    connectionState = _state.connectionState
    connectionUri = _state.connectionUri
    connectionError = _state.connectionError
    libvirtVersion = _state.libvirtVersion
    inLibvirtGroup = _state.inLibvirtGroup
    toolsMap = _state.toolsMap
    toolsLoaded = _state.toolsLoaded
    primaryNetwork = _state.primaryNetwork
    runningCount = _state.runningCount
    totalCount = _state.totalCount
    // Only reassign `domains` when inventory contents actually changed so unchanged
    // 3s polls preserve ListView scroll position, expanded drawers, and open inputs.
    var nextSig = JSON.stringify(_state.domains || [])
    if (nextSig !== _domainsSignature) {
      _domainsSignature = nextSig
      domains = _state.domains
    }
    hasInventory = _state.hasInventory
    inventoryStale = _state.inventoryStale
    requestPending = _state.requestPending
    lastError = _state.lastError
    actionBusy = _state.actionBusy
    pendingActions = _state.pendingActions
    reconcilingActions = _state.reconcilingActions
    hardwareReconciling = _state.hardwareReconciling
    statusNotice = _state.statusNotice
    statusNoticeKind = _state.statusNoticeKind

    // Keep expanded drawer synchronized when the selected VM's state or metadata changes,
    // clear it if its UUID disappears, and avoid refreshing unchanged drawers.
    if (expandedUuid !== "" && hasInventory && !inventoryStale) {
      var nextExpSig = BackendState.expandedDomainSignature(_state.domains, expandedUuid)
      if (nextExpSig === "__missing__") {
        setExpandedDomain("")
      } else if (nextExpSig !== _expandedDomSig) {
        _expandedDomSig = nextExpSig
        Qt.callLater(refreshExpandedDetails)
      }
    }
  }

  function open() {
    if (panelLoader.item) panelLoader.item.open()
  }

  function close() {
    if (panelLoader.item) panelLoader.item.close()
  }

  function togglePanel() {
    if (panelLoader.item) panelLoader.item.toggle()
  }

  function closeForPopoutSwitch() {
    if (panelLoader.item) panelLoader.item.closeForPopoutSwitch()
  }

  function injectPanel() {
    var target = panelLoader.item
    if (!target) return
    if ("bar" in target) target.bar = root.bar
    if ("settings" in target) target.settings = root.settings
    if ("anchorItem" in target) target.anchorItem = button
    if ("hostWidget" in target) target.hostWidget = root
  }

  property string _activePollAction: ""
  property string backendStdout: ""
  property string backendStderr: ""

  function refresh() {
    if (!BackendState.beginRefresh(_state)) return
    syncStateProperties()
    backendStdout = ""
    backendStderr = ""

    var req
    if (isMockMode) {
      _activePollAction = "mock_domains"
      req = { id: "poll-mock", action: "mock_domains", params: { count: effectiveMockCount }, timeout: 10 }
    } else if (!toolsLoaded) {
      _activePollAction = "capabilities"
      req = { id: "poll-cap", action: "capabilities", params: {}, timeout: 10 }
    } else {
      _activePollAction = "list_domains"
      req = { id: "poll-list", action: "list_domains", params: {}, timeout: 10 }
    }

    backendProc.command = ["python3", root.backendScript]
    backendProc.payload = JSON.stringify(req) + "\n"
    backendProc.stdinEnabled = true
    backendTimeout.restart()
    backendProc.running = true
  }

  // ---- On-expand VM Details, Snapshots & 2.5s Live Stats
  property string _detailsTargetUuid: ""
  property string _detailsStep: "" // details | snapshots | mock_all
  property string _detailsStdout: ""
  property string _detailsStderr: ""
  property bool _detailsTimedOut: false

  property string _statsStdout: ""
  property bool _statsBusy: false

  function _findDomainByUuid(uuid) {
    var list = Array.isArray(domains) ? domains : []
    for (var i = 0; i < list.length; i++) {
      if (String(list[i].uuid || "") === String(uuid || "")) return list[i]
    }
    return null
  }

  function setExpandedDomain(uuid) {
    var nextUuid = String(uuid || "")
    if (nextUuid === "") {
      expandedUuid = ""
      _expandedDomSig = ""
      expandedDetails = null
      expandedStats = null
      expandedSnapshots = null
      detailsLoading = false
      detailsError = ""
      if (detailsProc.running) detailsProc.running = false
      if (statsProc.running) statsProc.running = false
      _statsBusy = false
      return
    }
    expandedUuid = nextUuid
    _expandedDomSig = BackendState.expandedDomainSignature(domains, nextUuid)
    expandedDetails = null
    expandedStats = null
    expandedSnapshots = null
    detailsError = ""
    refreshExpandedDetails()
  }

  function refreshExpandedDetails() {
    if (expandedUuid === "") return
    if (detailsProc.running) detailsProc.running = false
    detailsLoading = true
    detailsError = ""
    _detailsTargetUuid = expandedUuid
    _detailsStdout = ""
    _detailsStderr = ""
    _detailsTimedOut = false

    var req
    if (isMockMode) {
      var dom = _findDomainByUuid(expandedUuid)
      _detailsStep = "mock_all"
      req = {
        id: "mock-details",
        action: "mock_domain_details",
        params: {
          uuid: expandedUuid,
          name: dom ? String(dom.name || "mock-vm") : "mock-vm",
          state: dom ? String(dom.state || "running") : "running"
        },
        timeout: 10
      }
    } else {
      _detailsStep = "details"
      req = { id: "dom-details", action: "domain_details", params: { uuid: expandedUuid }, timeout: 10 }
    }

    detailsProc.command = ["python3", root.backendScript]
    detailsProc.payload = JSON.stringify(req) + "\n"
    detailsProc.stdinEnabled = true
    detailsTimeout.restart()
    detailsProc.running = true
  }

  function _fetchExpandedSnapshots() {
    if (expandedUuid === "" || expandedUuid !== _detailsTargetUuid || isMockMode) {
      detailsLoading = false
      return
    }
    _detailsStep = "snapshots"
    _detailsStdout = ""
    _detailsStderr = ""
    _detailsTimedOut = false
    var req = { id: "snap-list", action: "snapshot_list", params: { uuid: expandedUuid }, timeout: 10 }
    detailsProc.command = ["python3", root.backendScript]
    detailsProc.payload = JSON.stringify(req) + "\n"
    detailsProc.stdinEnabled = true
    detailsTimeout.restart()
    detailsProc.running = true
  }

  function refreshExpandedStats() {
    if (isMockMode || !root.opened || expandedUuid === "" || _statsBusy) return
    _statsBusy = true
    _statsStdout = ""
    var req = { id: "dom-stats", action: "domain_stats", params: { uuid: expandedUuid }, timeout: 5 }
    statsProc.command = ["python3", root.backendScript]
    statsProc.payload = JSON.stringify(req) + "\n"
    statsProc.stdinEnabled = true
    statsTimeout.restart()
    statsProc.running = true
  }

  // ---- Pre-confirmation undefine inspection (exact storage targets & blockers)
  property string _planStdout: ""
  property string _planStderr: ""
  property bool _planTimedOut: false

  function clearUndefinePlan() {
    planLoading = false
    undefinePlan = null
    undefinePlanError = ""
  }

  function fetchUndefinePlan(domainUuid, deleteStorage) {
    if (isMockMode) return
    if (planProc.running) planProc.running = false
    planLoading = true
    undefinePlan = null
    undefinePlanError = ""
    _planStdout = ""
    _planStderr = ""
    _planTimedOut = false

    var req = {
      id: "plan-undefine",
      action: "domain_undefine_plan",
      params: { uuid: String(domainUuid), deleteStorage: deleteStorage === true },
      timeout: 10
    }
    planProc.command = ["python3", root.backendScript]
    planProc.payload = JSON.stringify(req) + "\n"
    planProc.stdinEnabled = true
    planTimeout.restart()
    planProc.running = true
  }

  function clearRelinkPlan() {
    _relinkActiveReq = null
    _relinkQueuedReq = null
    relinkPlanTimeout.stop()
    if (relinkPlanProc.running) relinkPlanProc.running = false
    relinkPlanLoading = false
    relinkPlan = null
    relinkPlanError = ""
  }

  function _startRelinkPlanRequest(reqSpec) {
    _relinkActiveReq = reqSpec
    _relinkPlanStdout = ""
    _relinkPlanStderr = ""
    _relinkPlanTimedOut = false
    relinkPlanLoading = true
    relinkPlan = null
    relinkPlanError = ""

    var req = {
      id: reqSpec.id,
      action: "domain_disk_relink_inspect",
      params: {
        uuid: reqSpec.uuid,
        target: reqSpec.target,
        newPath: reqSpec.newPath
      },
      timeout: 12
    }
    relinkPlanProc.command = ["python3", root.backendScript]
    relinkPlanProc.payload = JSON.stringify(req) + "\n"
    relinkPlanProc.stdinEnabled = true
    relinkPlanTimeout.restart()
    relinkPlanProc.running = true
  }

  function fetchDiskRelinkPlan(domainUuid, targetDev, newPath, requestId) {
    if (isMockMode) return
    _relinkPlanSeq += 1
    var reqId = String(requestId || ("plan-disk-relink-" + _relinkPlanSeq))
    var spec = {
      id: reqId,
      uuid: String(domainUuid || ""),
      target: String(targetDev || "").trim(),
      newPath: String(newPath || "")
    }
    relinkPlan = null
    relinkPlanError = ""
    relinkPlanLoading = true
    if (relinkPlanProc.running) {
      // Wait for the previous inspection process to exit before launching the new one
      // so stale stdout from the cancelled request cannot clobber the active request.
      _relinkActiveReq = null
      _relinkQueuedReq = spec
      relinkPlanTimeout.stop()
      relinkPlanProc.running = false
      return
    }
    _relinkQueuedReq = null
    _startRelinkPlanRequest(spec)
  }

  function clearClonePlan() {
    _cloneActiveReq = null
    _cloneQueuedReq = null
    clonePlanTimeout.stop()
    if (clonePlanProc.running) clonePlanProc.running = false
    clonePlanLoading = false
    clonePlan = null
    clonePlanError = ""
  }

  function _startClonePlanRequest(reqSpec) {
    _cloneActiveReq = reqSpec
    _clonePlanStdout = ""
    _clonePlanStderr = ""
    _clonePlanTimedOut = false
    clonePlanLoading = true
    clonePlan = null
    clonePlanError = ""

    var params = {
      uuid: reqSpec.uuid,
      newName: reqSpec.newName
    }
    if (reqSpec.storageDir !== "") params.storageDir = reqSpec.storageDir
    var req = {
      id: reqSpec.id,
      action: "domain_clone_inspect",
      params: params,
      timeout: 12
    }
    clonePlanProc.command = ["python3", root.backendScript]
    clonePlanProc.payload = JSON.stringify(req) + "\n"
    clonePlanProc.stdinEnabled = true
    clonePlanTimeout.restart()
    clonePlanProc.running = true
  }

  function fetchClonePlan(domainUuid, newName, storageDir, requestId) {
    if (isMockMode) return
    _clonePlanSeq += 1
    var reqId = String(requestId || ("plan-clone-" + _clonePlanSeq))
    var spec = {
      id: reqId,
      uuid: String(domainUuid || ""),
      newName: String(newName || ""),
      storageDir: String(storageDir || "")
    }
    clonePlan = null
    clonePlanError = ""
    clonePlanLoading = true
    if (clonePlanProc.running) {
      _cloneActiveReq = null
      _cloneQueuedReq = spec
      clonePlanTimeout.stop()
      clonePlanProc.running = false
      return
    }
    _cloneQueuedReq = null
    _startClonePlanRequest(spec)
  }

  function startCloneJob(domainUuid, sourceName, newName, configFingerprint, planFingerprint, storageDir) {
    if (isMockMode || cloneProc.running || cloneActive) return
    clearClonePlan()
    _cloneCancelRequested = false
    cloneJob = BackendState.startCloneJobState(domainUuid, sourceName, newName)
    _state.statusNotice = strings.t("status.cloneStarted").arg(String(sourceName || domainUuid)).arg(String(newName || ""))
    _state.statusNoticeKind = "info"
    syncStateProperties()

    var params = {
      uuid: String(domainUuid || ""),
      newName: String(newName || ""),
      configFingerprint: String(configFingerprint || ""),
      planFingerprint: String(planFingerprint || "")
    }
    if (storageDir && String(storageDir) !== "") {
      params.storageDir = String(storageDir)
    }
    var req = {
      id: "stream-clone-" + Date.now(),
      action: "domain_clone_stream",
      params: params
    }
    cloneProc.command = ["python3", root.backendScript, "--stream-clone"]
    cloneProc.payload = JSON.stringify(req) + "\n"
    cloneProc.stdinEnabled = true
    cloneProc.running = true
  }

  function cancelCloneJob() {
    if (!cloneProc.running) return
    _cloneCancelRequested = true
    if (typeof cloneProc.signal === "function") {
      cloneProc.signal(15) // SIGTERM for clean Python cleanup handler
    } else {
      cloneProc.running = false
    }
  }

  function dismissCloneJob() {
    if (cloneActive) return
    cloneJob = BackendState.createIdleCloneJob()
  }

  function copyCloneLog() {
    if (!cloneJob || !Array.isArray(cloneJob.logLines) || cloneJob.logLines.length === 0) return
    var txt = cloneJob.logLines.join("\n")
    Quickshell.execDetached(["wl-copy", "--", txt])
  }

  function copyText(txt) {
    var s = String(txt || "")
    if (s === "") return
    Quickshell.execDetached(["wl-copy", "--", s])
    _state.statusNotice = strings.t("status.copied")
    _state.statusNoticeKind = "info"
    syncStateProperties()
  }

  function refreshHostResources() {
    if (hostResProc.running) return
    hostResourcesLoading = true
    _hostResStdout = ""
    _hostResStderr = ""
    _hostResTimedOut = false
    var req
    if (isMockMode) {
      _hostResStep = "mock"
      req = { id: "host-mock", action: "mock_host_resources", params: {}, timeout: 10 }
    } else {
      _hostResStep = "networks"
      req = { id: "host-nets", action: "host_networks_list", params: {}, timeout: 10 }
    }
    hostResProc.command = ["python3", root.backendScript]
    hostResProc.payload = JSON.stringify(req) + "\n"
    hostResProc.stdinEnabled = true
    hostResTimeout.restart()
    hostResProc.running = true
  }

  function _fetchHostStoragePools() {
    _hostResStep = "storage"
    _hostResStdout = ""
    _hostResStderr = ""
    _hostResTimedOut = false
    var req = { id: "host-pools", action: "storage_pools_list", params: {}, timeout: 10 }
    hostResProc.command = ["python3", root.backendScript]
    hostResProc.payload = JSON.stringify(req) + "\n"
    hostResProc.stdinEnabled = true
    hostResTimeout.restart()
    hostResProc.running = true
  }

  function _runHostAux(kind, target, backendAction, paramsObj) {
    if (hostAuxProc.running) {
      hostAuxTimeout.stop()
      hostAuxProc.running = false
    }
    _hostAuxKind = String(kind)
    _hostAuxTarget = String(target || "")
    _hostAuxStdout = ""
    _hostAuxStderr = ""
    _hostAuxTimedOut = false
    var req = {
      id: "aux-" + kind,
      action: backendAction,
      params: paramsObj || ({}),
      timeout: 12
    }
    hostAuxProc.command = ["python3", root.backendScript]
    hostAuxProc.payload = JSON.stringify(req) + "\n"
    hostAuxProc.stdinEnabled = true
    hostAuxTimeout.restart()
    hostAuxProc.running = true
  }

  function fetchPoolVolumes(poolUuid) {
    var u = String(poolUuid || "")
    if (u === "") return
    poolVolumesLoadingUuid = u
    if (isMockMode) {
      _runHostAux("volumes", u, "mock_pool_volumes", { uuid: u })
    } else {
      _runHostAux("volumes", u, "storage_pool_volumes", { uuid: u })
    }
  }

  function diagnoseStoragePath(pathStr) {
    var p = String(pathStr || "")
    if (p === "" || isMockMode) return
    _runHostAux("diagnose", p, "storage_diagnose_path", { path: p, requireWrite: true })
  }

  function clearNetworkStopPlan() {
    networkStopPlanLoading = false
    networkStopPlan = null
    networkStopPlanError = ""
  }

  function fetchNetworkStopPlan(netUuid) {
    var u = String(netUuid || "")
    if (u === "" || isMockMode) return
    networkStopPlanLoading = true
    networkStopPlan = null
    networkStopPlanError = ""
    _runHostAux("net_stop_plan", u, "network_stop_inspect", { uuid: u })
  }

  function startHostNetwork(netUuid, netName) {
    _dispatchAction(netUuid, netName, "net_start", "network_start", { uuid: String(netUuid) }, "")
  }

  function stopHostNetwork(netUuid, netName, confirmAffected, planFingerprint) {
    var params = { uuid: String(netUuid), confirmAffected: confirmAffected === true }
    if (planFingerprint && String(planFingerprint) !== "") {
      params.planFingerprint = String(planFingerprint)
    }
    _dispatchAction(netUuid, netName, "net_stop", "network_stop", params, "")
  }

  function setHostNetworkAutostart(netUuid, netName, enabled) {
    _dispatchAction(netUuid, netName, "net_autostart", "network_set_autostart", { uuid: String(netUuid), enabled: enabled === true }, "")
  }

  function refreshStoragePool(poolUuid, poolName) {
    _dispatchAction(poolUuid, poolName, "pool_refresh", "storage_pool_refresh", { uuid: String(poolUuid) }, "")
  }

  function startStoragePool(poolUuid, poolName) {
    _dispatchAction(poolUuid, poolName, "pool_start", "storage_pool_start", { uuid: String(poolUuid) }, "")
  }

  function stopStoragePool(poolUuid, poolName) {
    _dispatchAction(poolUuid, poolName, "pool_stop", "storage_pool_stop", { uuid: String(poolUuid) }, "")
  }

  function setStoragePoolAutostart(poolUuid, poolName, enabled) {
    _dispatchAction(poolUuid, poolName, "pool_autostart", "storage_pool_set_autostart", { uuid: String(poolUuid), enabled: enabled === true }, "")
  }

  function setPreferredStoragePool(poolUuid, poolName) {
    if (isMockMode) {
      var list = Array.isArray(storagePools) ? storagePools.slice() : []
      var sel = null
      for (var i = 0; i < list.length; i++) {
        var copy = Object.assign({}, list[i], { isPreferred: String(list[i].uuid) === String(poolUuid) })
        if (copy.isPreferred) sel = copy
        list[i] = copy
      }
      storagePools = list
      if (sel) preferredPool = sel
      _state.statusNotice = strings.t("status.poolPreferredSet").arg(String(poolName || poolUuid))
      _state.statusNoticeKind = "info"
      syncStateProperties()
      return
    }
    _dispatchAction(poolUuid, poolName, "pool_preferred", "storage_pool_set_preferred", { uuid: String(poolUuid) }, "")
  }

  function createStoragePool(name, path, autostart, createDir, setPreferred) {
    _dispatchAction(
      "pool-create",
      String(name || ""),
      "pool_create",
      "storage_pool_create",
      {
        name: String(name || ""),
        path: String(path || ""),
        autostart: autostart === true,
        start: true,
        createDirectory: createDir === true,
        setAsPreferred: setPreferred === true
      },
      ""
    )
  }

  function openStorageDirPicker(initialPath) {
    if (pickerProc.running) return
    var useZenity = !!(toolsMap && toolsMap["zenity"] === true)
    var useKdialog = !useZenity && !!(toolsMap && toolsMap["kdialog"] === true)
    if (!useZenity && !useKdialog) return

    var startDir = String(initialPath || "")
    var cmd = []
    if (useZenity) {
      cmd = [
        "zenity",
        "--file-selection",
        "--directory",
        "--title", strings.t("storage.title")
      ]
      if (startDir !== "") {
        cmd.push("--filename")
        cmd.push(startDir.charAt(startDir.length - 1) === "/" ? startDir : (startDir + "/"))
      }
    } else {
      cmd = [
        "kdialog",
        "--getexistingdirectory",
        startDir !== "" ? startDir : "/"
      ]
    }

    _pickerMode = "storage_dir"
    _pickerStdout = ""
    filePickerActive = true
    pickerProc.command = cmd
    pickerProc.running = true
  }

  // ---- Phase 5: New VM Wizard helpers ----

  function _runWizardAux(kind, backendAction, paramsObj) {
    if (wizardAuxProc.running) {
      wizardAuxTimeout.stop()
      wizardAuxProc.running = false
    }
    _wizardAuxKind = String(kind)
    _wizardAuxStdout = ""
    _wizardAuxStderr = ""
    _wizardAuxTimedOut = false
    var req = {
      id: "wiz-" + kind + "-" + Date.now(),
      action: backendAction,
      params: paramsObj || ({}),
      timeout: 12
    }
    wizardAuxProc.command = ["python3", root.backendScript]
    wizardAuxProc.payload = JSON.stringify(req) + "\n"
    wizardAuxProc.stdinEnabled = true
    wizardAuxTimeout.restart()
    wizardAuxProc.running = true
  }

  function fetchWizardCapabilities() {
    wizardCapabilitiesLoading = true
    wizardCapabilitiesError = ""
    if (isMockMode) {
      _runWizardAux("caps", "mock_wizard_capabilities", {})
    } else {
      _runWizardAux("caps", "wizard_capabilities", {})
    }
  }

  function searchWizardOsVariants(queryStr) {
    var q = String(queryStr || "")
    if (isMockMode) {
      var src = (wizardCapabilities && Array.isArray(wizardCapabilities.osVariants))
        ? wizardCapabilities.osVariants
        : []
      var ql = q.trim().toLowerCase()
      if (ql === "") {
        wizardOsVariants = src
        return
      }
      var filtered = []
      for (var i = 0; i < src.length; i++) {
        var it = src[i]
        var hay = (String(it.shortId || "") + " " + String(it.name || "") + " " + String(it.family || "")).toLowerCase()
        if (hay.indexOf(ql) >= 0) filtered.push(it)
      }
      wizardOsVariants = filtered
      return
    }
    _runWizardAux("os_variants", "wizard_os_variants", { query: q, limit: 80 })
  }

  function diagnoseIsoPath(isoPathStr) {
    // Preserve ISO path verbatim (no .trim()).
    var p = String(isoPathStr || "")
    if (p === "") return
    isoDiagLoading = true
    _runWizardAux("iso_diag", "wizard_diagnose_iso", { isoPath: p })
  }

  function openIsoFilePicker(initialPath) {
    if (pickerProc.running) return
    var useZenity = !!(toolsMap && toolsMap["zenity"] === true)
    var useKdialog = !useZenity && !!(toolsMap && toolsMap["kdialog"] === true)
    if (!useZenity && !useKdialog) return

    var startPath = String(initialPath || "")
    var cmd = []
    if (useZenity) {
      cmd = [
        "zenity",
        "--file-selection",
        "--title", strings.t("picker.selectIsoTitle"),
        "--file-filter", "ISO images | *.iso *.ISO",
        "--file-filter", "All files | *"
      ]
      if (startPath !== "") {
        cmd.push("--filename")
        cmd.push(startPath)
      }
    } else {
      cmd = [
        "kdialog",
        "--getopenfilename",
        startPath !== "" ? startPath : "/",
        "*.iso *.ISO|ISO images"
      ]
    }

    _pickerMode = "iso"
    _pickerStdout = ""
    filePickerActive = true
    pickerProc.command = cmd
    pickerProc.running = true
  }

  function clearCreatePlan() {
    createPlanLoading = false
    createPlan = null
    createPlanError = ""
    createPlanReqId = ""
    _createActiveReq = null
    _createQueuedReq = null
    if (createPlanProc.running) {
      createPlanTimeout.stop()
      createPlanProc.running = false
    }
  }

  function _startCreatePlanRequest(reqObj) {
    _createActiveReq = reqObj
    _createPlanStdout = ""
    _createPlanStderr = ""
    _createPlanTimedOut = false
    var payloadObj = {
      id: reqObj.id,
      action: "wizard_create_inspect",
      params: { spec: reqObj.spec },
      timeout: 12
    }
    createPlanProc.command = ["python3", root.backendScript]
    createPlanProc.payload = JSON.stringify(payloadObj) + "\n"
    createPlanProc.stdinEnabled = true
    createPlanTimeout.restart()
    createPlanProc.running = true
  }

  function fetchCreateVmPlan(spec) {
    if (isMockMode) {
      createPlanLoading = false
      createPlan = null
      createPlanError = ""
      createPlanReqId = ""
      return
    }
    _createPlanSeq += 1
    var reqId = "create-plan-" + _createPlanSeq
    createPlanReqId = reqId
    createPlan = null
    createPlanError = ""
    createPlanLoading = true
    var reqObj = { id: reqId, spec: spec }
    if (createPlanProc.running) {
      _createActiveReq = null
      _createQueuedReq = reqObj
      createPlanTimeout.stop()
      createPlanProc.running = false
      return
    }
    _createQueuedReq = null
    _startCreatePlanRequest(reqObj)
  }

  function startCreateVmJob(spec, planFingerprint) {
    if (isMockMode || createProc.running || createActive) return
    var vmName = String((spec && spec.name) || "")
    var destDisk = (createPlan && createPlan.destDiskPath) ? String(createPlan.destDiskPath) : ""
    clearCreatePlan()
    _createCancelRequested = false
    createJob = BackendState.startCreateVmJobState(vmName, destDisk)
    _state.statusNotice = strings.t("wizard.creatingTitle").arg(vmName)
    _state.statusNoticeKind = "info"
    syncStateProperties()

    var req = {
      id: "stream-create-" + Date.now(),
      action: "wizard_create_stream",
      params: {
        spec: spec,
        planFingerprint: String(planFingerprint || "")
      }
    }
    createProc.command = ["python3", root.backendScript, "--stream-create"]
    createProc.payload = JSON.stringify(req) + "\n"
    createProc.stdinEnabled = true
    createProc.running = true
  }

  function cancelCreateVmJob() {
    if (!createProc.running) return
    _createCancelRequested = true
    if (typeof createProc.signal === "function") {
      createProc.signal(15)
    } else {
      createProc.running = false
    }
  }

  function dismissCreateVmJob() {
    if (createActive) return
    createJob = BackendState.createIdleCreateVmJob()
  }

  function copyCreateVmLog() {
    if (!createJob || !Array.isArray(createJob.logLines) || createJob.logLines.length === 0) return
    copyText(createJob.logLines.join("\n"))
  }

  // ---- Phase 6: OVA/VMDK Importer helpers ----

  function openImportFilePicker(initialPath) {
    if (pickerProc.running) return
    var useZenity = !!(toolsMap && toolsMap["zenity"] === true)
    var useKdialog = !useZenity && !!(toolsMap && toolsMap["kdialog"] === true)
    if (!useZenity && !useKdialog) return

    var startPath = String(initialPath || "")
    var cmd = []
    if (useZenity) {
      cmd = [
        "zenity",
        "--file-selection",
        "--title", strings.t("picker.selectImportTitle"),
        "--file-filter", "VM appliances & VMDK | *.ova *.OVA *.vmdk *.VMDK *.vmdk.gz *.VMDK.GZ",
        "--file-filter", "All files | *"
      ]
      if (startPath !== "") {
        cmd.push("--filename")
        cmd.push(startPath)
      }
    } else {
      cmd = [
        "kdialog",
        "--getopenfilename",
        startPath !== "" ? startPath : "/",
        "*.ova *.vmdk *.vmdk.gz|VM appliances & VMDK"
      ]
    }

    _pickerMode = "import"
    _pickerStdout = ""
    filePickerActive = true
    pickerProc.command = cmd
    pickerProc.running = true
  }

  function clearImportPlan() {
    importPlanLoading = false
    importPlan = null
    importPlanError = ""
    importPlanReqId = ""
    _importActiveReq = null
    _importQueuedReq = null
    if (importPlanProc.running) {
      importPlanTimeout.stop()
      importPlanProc.running = false
    }
  }

  function _startImportPlanRequest(reqObj) {
    _importActiveReq = reqObj
    _importPlanStdout = ""
    _importPlanStderr = ""
    _importPlanTimedOut = false
    var payloadObj = {
      id: reqObj.id,
      action: "import_inspect",
      params: { spec: reqObj.spec },
      timeout: 15
    }
    importPlanProc.command = ["python3", root.backendScript]
    importPlanProc.payload = JSON.stringify(payloadObj) + "\n"
    importPlanProc.stdinEnabled = true
    importPlanTimeout.restart()
    importPlanProc.running = true
  }

  function fetchImportPlan(spec) {
    if (isMockMode) {
      importPlanLoading = false
      importPlan = null
      importPlanError = ""
      importPlanReqId = ""
      return
    }
    _importPlanSeq += 1
    var reqId = "import-plan-" + _importPlanSeq
    importPlanReqId = reqId
    importPlan = null
    importPlanError = ""
    importPlanLoading = true
    var reqObj = { id: reqId, spec: spec }
    if (importPlanProc.running) {
      _importActiveReq = null
      _importQueuedReq = reqObj
      importPlanTimeout.stop()
      importPlanProc.running = false
      return
    }
    _importQueuedReq = null
    _startImportPlanRequest(reqObj)
  }

  function startImportJob(spec, planFingerprint) {
    if (isMockMode || importProc.running || importActive) return
    var vmName = String((spec && spec.name) || "")
    var convertOnly = !!(spec && spec.convertOnly === true)
    var destDisk = (importPlan && importPlan.destDiskPath) ? String(importPlan.destDiskPath) : ""
    clearImportPlan()
    _importCancelRequested = false
    importJob = BackendState.startImportJobState(vmName, destDisk, convertOnly)
    _state.statusNotice = strings.t("importer.runningTitle").arg(vmName)
    _state.statusNoticeKind = "info"
    syncStateProperties()

    var req = {
      id: "stream-import-" + Date.now(),
      action: "import_stream",
      params: {
        spec: spec,
        planFingerprint: String(planFingerprint || "")
      }
    }
    importProc.command = ["python3", root.backendScript, "--stream-import"]
    importProc.payload = JSON.stringify(req) + "\n"
    importProc.stdinEnabled = true
    importProc.running = true
  }

  function cancelImportJob() {
    if (!importProc.running) return
    _importCancelRequested = true
    if (typeof importProc.signal === "function") {
      importProc.signal(15)
    } else {
      importProc.running = false
    }
  }

  function dismissImportJob() {
    if (importActive) return
    importJob = BackendState.createIdleImportJob()
  }

  function clearImportLog() {
    importJob = BackendState.clearImportJobLogs(importJob)
  }

  function copyImportLog() {
    if (!importJob || !Array.isArray(importJob.logLines) || importJob.logLines.length === 0) return
    copyText(importJob.logLines.join("\n"))
  }

  function openDiskFilePicker(domainUuid, domainName, targetDev, initialPath) {
    if (pickerProc.running) return
    var useZenity = !!(toolsMap && toolsMap["zenity"] === true)
    var useKdialog = !useZenity && !!(toolsMap && toolsMap["kdialog"] === true)
    if (!useZenity && !useKdialog) return

    var initStr = String(initialPath || "")
    var startDir = ""
    var lastSlash = initStr.lastIndexOf("/")
    if (lastSlash > 0) startDir = initStr.slice(0, lastSlash + 1)

    var cmd = []
    if (useZenity) {
      cmd = [
        "zenity",
        "--file-selection",
        "--title", strings.t("disk.pickerTitle").arg(String(targetDev || "disk")),
        "--file-filter", "Disk images (*.qcow2 *.img *.raw) | *.qcow2 *.QCOW2 *.img *.IMG *.raw *.RAW",
        "--file-filter", "All files | *"
      ]
      if (startDir !== "") {
        cmd.push("--filename")
        cmd.push(startDir)
      }
    } else {
      cmd = [
        "kdialog",
        "--getopenfilename",
        startDir !== "" ? startDir : "/",
        "*.qcow2 *.img *.raw|Disk images (*.*)|All files"
      ]
    }

    _pickerMode = "disk"
    _pickerUuid = String(domainUuid || "")
    _pickerName = String(domainName || domainUuid || "")
    _pickerTarget = String(targetDev || "")
    _pickerStdout = ""
    filePickerActive = true
    pickerProc.command = cmd
    pickerProc.running = true
  }

  // ---- Per-domain lifecycle, autostart, snapshot & console action dispatch
  property bool _actionTimedOut: false
  property string _actionUuid: ""
  property string _actionName: ""
  property string _actionKind: ""
  property string _actionExtra: ""
  property string _actionStdout: ""
  property string _actionStderr: ""

  function _actionLabel(actionKind) {
    var map = {
      "start": strings.t("action.start"),
      "shutdown": strings.t("action.shutdown"),
      "reboot": strings.t("action.reboot"),
      "suspend": strings.t("action.suspend"),
      "resume": strings.t("action.resume"),
      "force_off": strings.t("action.forceOff"),
      "console": strings.t("action.console"),
      "undefine": strings.t("action.undefine"),
      "autostart": strings.t("details.autostart"),
      "hw_apply": strings.t("details.applyHw"),
      "hw_persistent": strings.t("details.applyHw"),
      "disk_relink": strings.t("details.diskRelink"),
      "net_change": strings.t("details.nicApply"),
      "snapshot_create": strings.t("snapshot.save"),
      "snapshot_revert": strings.t("snapshot.revert"),
      "snapshot_delete": strings.t("snapshot.delete"),
      "net_start": strings.t("hostNet.start"),
      "net_stop": strings.t("hostNet.stop"),
      "net_autostart": strings.t("details.autostart"),
      "pool_create": strings.t("storage.createBtn"),
      "pool_refresh": strings.t("poolsNets.refresh"),
      "pool_start": strings.t("hostNet.start"),
      "pool_stop": strings.t("hostNet.stop"),
      "pool_autostart": strings.t("details.autostart"),
      "pool_preferred": strings.t("storage.setPreferred")
    }
    return map[actionKind] || actionKind
  }

  function _dispatchAction(domainUuid, domainName, actionKind, backendAction, paramsObj, extraLabel) {
    if (isMockMode) return
    var displayName = String(domainName || domainUuid)
    if (actionKind !== "console" && BackendState.isDomainLockedByClone(root.cloneJob, domainUuid, domainName)) {
      _state.statusNotice = strings.t("status.cloneLocked").arg(displayName)
      _state.statusNoticeKind = "warning"
      syncStateProperties()
      return
    }
    var pendingMsg = strings.t("status.pending").arg(_actionLabel(actionKind)).arg(displayName)
    if (!BackendState.beginDomainAction(_state, domainUuid, actionKind, pendingMsg)) return
    syncStateProperties()

    _actionTimedOut = false
    _actionUuid = String(domainUuid)
    _actionName = displayName
    _actionKind = String(actionKind)
    _actionExtra = String(extraLabel || "")
    _actionStdout = ""
    _actionStderr = ""

    var req = {
      id: "act-" + actionKind,
      action: backendAction,
      params: paramsObj,
      timeout: 15
    }
    actionProc.command = ["python3", root.backendScript]
    actionProc.payload = JSON.stringify(req) + "\n"
    actionProc.stdinEnabled = true
    actionTimeout.restart()
    actionProc.running = true
  }

  function runDomainAction(domainUuid, domainName, actionKind) {
    var backendAction = actionKind === "console"
      ? "domain_console_command"
      : ("domain_" + actionKind)
    _dispatchAction(domainUuid, domainName, actionKind, backendAction, { uuid: String(domainUuid) }, "")
  }

  function setDomainAutostart(domainUuid, domainName, enabled) {
    _dispatchAction(
      domainUuid,
      domainName,
      "autostart",
      "domain_set_autostart",
      { uuid: String(domainUuid), enabled: enabled === true },
      enabled ? "on" : "off"
    )
  }

  function setHardware(domainUuid, domainName, scope, vcpus, memoryMiB, configFingerprint, liveFingerprint) {
    var params = {
      uuid: String(domainUuid),
      scope: String(scope || "persistent")
    }
    if (Number(vcpus) > 0) params.vcpus = Number(vcpus)
    if (Number(memoryMiB) > 0) params.memoryMiB = Number(memoryMiB)
    if (configFingerprint) params.configFingerprint = String(configFingerprint)
    if (liveFingerprint) params.liveFingerprint = String(liveFingerprint)
    _dispatchAction(
      domainUuid,
      domainName,
      "hw_apply",
      "domain_set_hardware",
      params,
      String(scope || "persistent")
    )
  }

  function _hwReconcileMessages() {
    return {
      converged: strings.t("status.hwConverged"),
      unresolved: strings.t("status.hwUnresolved"),
      leftState: strings.t("status.hwLeftState")
    }
  }

  function dismissHardwareReconciliation(domainUuid) {
    var u = String(domainUuid || "")
    if (u === "") return
    if (isMockMode) {
      BackendState.dismissHardwareReconciliation(_state, u)
      syncStateProperties()
      return
    }
    // Keep reconciliation locked until a fresh details reload actually succeeds!
    BackendState.requestHardwareReconcileReload(_state, u)
    syncStateProperties()
    if (expandedUuid === u) {
      Qt.callLater(root.refreshExpandedDetails)
    } else {
      BackendState.dismissHardwareReconciliation(_state, u)
      syncStateProperties()
    }
  }

  function _networkNoticeTemplates() {
    return {
      persistentSaved: strings.t("status.netPersistentSaved"),
      persistentNextBoot: strings.t("status.netPersistentNextBoot"),
      liveSaved: strings.t("status.netLiveSaved"),
      bothSaved: strings.t("status.netBothSaved"),
      partial: strings.t("status.netPartial"),
      unverified: strings.t("status.netUnverified"),
      unchanged: strings.t("status.netUnchanged")
    }
  }

  function applyInterfaceNetwork(domainUuid, domainName, mac, scope, newType, newSource, configFingerprint, liveFingerprint) {
    var params = {
      uuid: String(domainUuid),
      mac: String(mac || ""),
      scope: String(scope || "persistent"),
      type: String(newType || "network"),
      source: String(newSource || "")
    }
    if (configFingerprint) params.configFingerprint = String(configFingerprint)
    if (liveFingerprint) params.liveFingerprint = String(liveFingerprint)
    _dispatchAction(
      domainUuid,
      domainName,
      "net_change",
      "domain_interface_network_set",
      params,
      String(mac || "")
    )
  }

  function _hardwareNoticeTemplates() {
    return {
      persistentSaved: strings.t("status.hwPersistentSaved"),
      persistentNextBoot: strings.t("status.hwPersistentNextBoot"),
      liveSaved: strings.t("status.hwLiveSaved"),
      bothSaved: strings.t("status.hwBothSaved"),
      partial: strings.t("status.hwPartial"),
      unverified: strings.t("status.hwUnverified"),
      unchanged: strings.t("status.hwPersistentUnchanged")
    }
  }

  function confirmDiskRelink(domainUuid, domainName, targetDev, newPath, expectedOriginalSource, configFingerprint, planFingerprint) {
    _dispatchAction(
      domainUuid,
      domainName,
      "disk_relink",
      "domain_disk_relink",
      {
        uuid: String(domainUuid),
        target: String(targetDev || ""),
        newPath: String(newPath || ""),
        expectedOriginalSource: String(expectedOriginalSource || ""),
        configFingerprint: String(configFingerprint || ""),
        planFingerprint: String(planFingerprint || "")
      },
      String(targetDev || "")
    )
  }

  function runSnapshotAction(domainUuid, domainName, op, snapName, description, fingerprint) {
    var params = { uuid: String(domainUuid), name: String(snapName || "") }
    if (op === "create" && description) params.description = String(description)
    if (op === "revert" || op === "delete") params.fingerprint = String(fingerprint || "")
    _dispatchAction(domainUuid, domainName, "snapshot_" + op, "snapshot_" + op, params, String(snapName || ""))
  }

  function _handleActionResponse(exitCode) {
    var uuid = _actionUuid
    var name = _actionName
    var kind = _actionKind
    var extra = _actionExtra
    var timedOut = _actionTimedOut

    _actionTimedOut = false
    _actionUuid = ""
    _actionName = ""
    _actionKind = ""
    _actionExtra = ""

    if (timedOut) {
      if (String(kind || "").indexOf("hw_") === 0) {
        BackendState.markHardwareReconciling(_state, uuid, true)
      }
      BackendState.finishDomainAction(
        _state,
        uuid,
        strings.t("status.actionTimeout").arg(_actionLabel(kind)).arg(name),
        "error",
        false
      )
      syncStateProperties()
      // Always reconcile inventory and expanded drawer after an uncertain watchdog timeout.
      Qt.callLater(root.refresh)
      if (expandedUuid === uuid) Qt.callLater(root.refreshExpandedDetails)
      return
    }

    var parsed = null
    try {
      parsed = JSON.parse(String(_actionStdout || "").trim())
    } catch (e) {
      if (String(kind || "").indexOf("hw_") === 0) {
        BackendState.markHardwareReconciling(_state, uuid, true)
      }
      var errFallback = _actionStderr.trim() || strings.t("error.invalidJson")
      BackendState.finishDomainAction(_state, uuid, errFallback, "error", false)
      syncStateProperties()
      // Always reconcile inventory and expanded drawer after a malformed response.
      Qt.callLater(root.refresh)
      if (expandedUuid === uuid) Qt.callLater(root.refreshExpandedDetails)
      return
    }

    if (!parsed || parsed.ok !== true) {
      var errCode = (parsed && parsed.error && parsed.error.code) ? String(parsed.error.code) : ""
      var errDetails = (parsed && parsed.error && parsed.error.details) ? parsed.error.details : null
      var msg = (parsed && parsed.error && parsed.error.message)
        ? String(parsed.error.message)
        : strings.t("error.invalidJson")
      if (BackendState.shouldLockHardwareReconciliation(kind, errCode, errDetails)) {
        BackendState.markHardwareReconciling(_state, uuid, true)
      }
      BackendState.finishDomainAction(_state, uuid, msg, "error", false)
      syncStateProperties()
      Qt.callLater(root.refresh)
      if (expandedUuid === uuid && (
        (errDetails && errDetails.reconciliationRequired === true)
        || BackendState.shouldRefreshExpandedAfterError(kind, errCode)
      )) {
        Qt.callLater(root.refreshExpandedDetails)
      }
      return
    }

    var data = parsed.data || ({})
    if (kind === "console") {
      var argv = Array.isArray(data.argv) ? data.argv : []
      if (argv.length > 0) {
        Quickshell.execDetached(argv)
        BackendState.finishDomainAction(
          _state,
          uuid,
          strings.t("status.consoleOpened").arg(name).arg(String(data.viewer || "console")),
          "info",
          false
        )
        syncStateProperties()
        root.close()
        return
      }
    }

    if (data.asynchronous === true && (kind === "shutdown" || kind === "reboot")) {
      var asyncNotice = kind === "shutdown"
        ? strings.t("status.shutdownRequested").arg(name)
        : strings.t("status.rebootRequested").arg(name)
      BackendState.acceptAsyncAction(_state, uuid, name, kind, Date.now(), undefined, asyncNotice)
      syncStateProperties()
      Qt.callLater(root.refresh)
      return
    }

    var notice = ""
    var noticeKind = "info"
    var clearRec = (kind === "force_off" || kind === "start" || kind === "undefine")

    if (kind === "start") notice = strings.t("status.started").arg(name)
    else if (kind === "suspend") notice = strings.t("status.suspended").arg(name)
    else if (kind === "resume") notice = strings.t("status.resumed").arg(name)
    else if (kind === "force_off") {
      notice = data.persistent === false
        ? strings.t("status.forcedOffTransient").arg(name)
        : strings.t("status.forcedOff").arg(name)
      noticeKind = "warning"
    } else if (kind === "undefine") {
      notice = strings.t("status.undefined").arg(name)
      if (expandedUuid === uuid) setExpandedDomain("")
    } else if (kind === "autostart") {
      notice = data.autostart === true
        ? strings.t("status.autostartOn").arg(name)
        : strings.t("status.autostartOff").arg(name)
    } else if (kind === "hw_apply" || kind === "hw_persistent") {
      var recSpec = BackendState.hardwareReconcileSpecFromResponse(name, data)
      if (recSpec !== null) {
        BackendState.markHardwareReconciling(_state, uuid, recSpec, Date.now())
      }
      var hwNotice = BackendState.formatHardwareOutcomeNotice(name, data, _hardwareNoticeTemplates())
      notice = hwNotice.text
      noticeKind = hwNotice.kind
    } else if (kind === "disk_relink") {
      notice = strings.t("status.diskRelinked").arg(name).arg(extra)
      clearRelinkPlan()
    } else if (kind === "net_change") {
      var netNotice = BackendState.formatNetworkOutcomeNotice(name, data, _networkNoticeTemplates())
      notice = netNotice.text
      noticeKind = netNotice.kind
      if (data.outcome === "applied" || data.outcome === "unchanged" || data.outcome === "partial") {
        _netAppliedSeq += 1
        lastAppliedNetworkResult = {
          uuid: uuid,
          mac: String(data.mac || extra || ""),
          outcome: String(data.outcome || "applied"),
          persistentStatus: String(data.persistent || ""),
          liveStatus: String(data.live || ""),
          configFingerprint: String(data.configFingerprint || ""),
          liveFingerprint: String(data.liveFingerprint || ""),
          seq: _netAppliedSeq
        }
      }
    } else if (kind === "snapshot_create") {
      notice = strings.t("status.snapshotCreated").arg(name).arg(extra)
    } else if (kind === "snapshot_revert") {
      notice = strings.t("status.snapshotReverted").arg(name).arg(extra)
      noticeKind = "warning"
    } else if (kind === "snapshot_delete") {
      notice = strings.t("status.snapshotDeleted").arg(name).arg(extra)
    } else if (kind === "net_start") {
      notice = strings.t("status.netStarted").arg(name)
    } else if (kind === "net_stop") {
      notice = strings.t("status.netStopped").arg(name)
      clearNetworkStopPlan()
    } else if (kind === "net_autostart") {
      notice = data.autostart === true
        ? strings.t("status.netAutostartOn").arg(name)
        : strings.t("status.netAutostartOff").arg(name)
    } else if (kind === "pool_create") {
      if (data.diagnostics) pathDiagnostics = data.diagnostics
      var cWarnings = Array.isArray(data.warnings) ? data.warnings : []
      if (cWarnings.length > 0) {
        var stLbl = (data.pool && data.pool.active === true) ? strings.t("hostNet.active") : strings.t("hostNet.inactive")
        var auLbl = (data.pool && data.pool.autostart === true) ? strings.t("hostNet.yes") : strings.t("hostNet.no")
        notice = strings.t("status.poolCreatedWithWarnings").arg(name).arg(stLbl).arg(auLbl).arg(cWarnings.join(" "))
        noticeKind = "warning"
      } else {
        notice = strings.t("status.poolCreated").arg(name)
      }
    } else if (kind === "pool_refresh") {
      notice = strings.t("status.poolRefreshed").arg(name)
    } else if (kind === "pool_start") {
      notice = strings.t("status.poolStarted").arg(name)
    } else if (kind === "pool_stop") {
      notice = strings.t("status.poolStopped").arg(name)
    } else if (kind === "pool_autostart") {
      notice = (data.pool && data.pool.autostart === true)
        ? strings.t("status.poolAutostartOn").arg(name)
        : strings.t("status.poolAutostartOff").arg(name)
    } else if (kind === "pool_preferred") {
      notice = strings.t("status.poolPreferredSet").arg(name)
    }

    BackendState.finishDomainAction(_state, uuid, notice, noticeKind, clearRec)
    syncStateProperties()
    Qt.callLater(root.refresh)
    if (kind.indexOf("net_") === 0 || kind.indexOf("pool_") === 0) {
      Qt.callLater(root.refreshHostResources)
      if (kind === "pool_refresh" && uuid !== "") {
        Qt.callLater(function() { root.fetchPoolVolumes(uuid) })
      }
    }
    if (expandedUuid === uuid) {
      Qt.callLater(root.refreshExpandedDetails)
    }
  }

  onBarChanged: injectPanel()
  onSettingsChanged: {
    injectPanel()
    Qt.callLater(refresh)
  }
  onMockCountChanged: {
    setExpandedDomain("")
    Qt.callLater(refresh)
    Qt.callLater(refreshHostResources)
  }
  onOpenedChanged: {
    if (opened) {
      Qt.callLater(refreshHostResources)
    } else {
      setExpandedDomain("")
    }
  }
  Component.onCompleted: {
    Qt.callLater(refresh)
    Qt.callLater(refreshHostResources)
  }

  Commons.Translations {
    id: strings
    directory: Qt.resolvedUrl("i18n")
  }

  // Differentiated non-overlapping polling: 3s while open (or reconciling), 12s while closed.
  readonly property bool hasReconciling: Object.keys(reconcilingActions || ({})).length > 0
  Timer {
    id: pollTimer
    interval: (root.opened || root.hasReconciling) ? 3000 : 12000
    repeat: true
    running: !root.isMockMode
    onTriggered: {
      if (BackendState.evaluateHardwareReconcileDeadlines(root._state, Date.now(), root._hwReconcileMessages())) {
        root.syncStateProperties()
      }
      if (!root.requestPending) root.refresh()
    }
  }

  // On-expand live stats timer: 2.5s ONLY while a VM drawer is expanded and panel is open.
  // Also polls expanded details while a pending live hardware convergence lock is active.
  readonly property bool expandedHwConverging: {
    if (expandedUuid === "" || !hardwareReconciling) return false
    var rec = hardwareReconciling[expandedUuid]
    return !!(rec && rec.mode === "convergence" && rec.phase === "pending")
  }
  Timer {
    id: statsTimer
    interval: 2500
    repeat: true
    running: root.opened && root.expandedUuid !== "" && !root.isMockMode
    onTriggered: {
      if (BackendState.evaluateHardwareReconcileDeadlines(root._state, Date.now(), root._hwReconcileMessages())) {
        root.syncStateProperties()
      }
      if (root.expandedHwConverging && !detailsProc.running) {
        root.refreshExpandedDetails()
      }
      root.refreshExpandedStats()
    }
  }

  Timer {
    id: backendTimeout
    interval: 12000
    repeat: false
    onTriggered: {
      if (backendProc.running) {
        BackendState.handleTimeout(root._state, strings.t("error.timeout"), Date.now(), root._reconcileMessages())
        root.syncStateProperties()
        backendProc.running = false
      }
    }
  }

  Process {
    id: backendProc
    property string payload: ""

    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.backendStdout = text
    }

    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.backendStderr = text
    }

    onExited: function(exitCode) {
      backendTimeout.stop()
      var wasCap = root._activePollAction === "capabilities"
      root._activePollAction = ""
      var result = BackendState.handleProcessExit(
        root._state,
        exitCode,
        root.backendStdout,
        root.backendStderr,
        strings.t("error.invalidJson"),
        Date.now(),
        root._reconcileMessages()
      )
      root.syncStateProperties()
      if (result.shouldRetry || (wasCap && root.hasInventory && !root.isMockMode)) {
        Qt.callLater(root.refresh)
      }
    }
  }

  Timer {
    id: detailsTimeout
    interval: 12000
    repeat: false
    onTriggered: {
      if (detailsProc.running) {
        root._detailsTimedOut = true
        detailsProc.running = false
      }
    }
  }

  Process {
    id: detailsProc
    property string payload: ""

    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._detailsStdout = text
    }

    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._detailsStderr = text
    }

    onExited: function(exitCode) {
      detailsTimeout.stop()
      if (root._detailsTargetUuid !== root.expandedUuid) {
        root.detailsLoading = false
        return
      }
      if (root._detailsTimedOut) {
        root._detailsTimedOut = false
        root.detailsLoading = false
        root.detailsError = strings.t("error.timeout")
        BackendState.evaluateHardwareReconcileDeadlines(root._state, Date.now(), root._hwReconcileMessages())
        BackendState.handleHardwareReconcileReloadFailed(root._state, root._detailsTargetUuid, root.detailsError)
        root.syncStateProperties()
        return
      }
      var parsed = null
      try {
        parsed = JSON.parse(String(root._detailsStdout || "").trim())
      } catch (e) {
        root.detailsLoading = false
        root.detailsError = root._detailsStderr.trim() || strings.t("error.invalidJson")
        BackendState.evaluateHardwareReconcileDeadlines(root._state, Date.now(), root._hwReconcileMessages())
        BackendState.handleHardwareReconcileReloadFailed(root._state, root._detailsTargetUuid, root.detailsError)
        root.syncStateProperties()
        return
      }
      if (!parsed || parsed.ok !== true) {
        root.detailsLoading = false
        root.detailsError = (parsed && parsed.error && parsed.error.message)
          ? String(parsed.error.message)
          : strings.t("error.invalidJson")
        BackendState.evaluateHardwareReconcileDeadlines(root._state, Date.now(), root._hwReconcileMessages())
        BackendState.handleHardwareReconcileReloadFailed(root._state, root._detailsTargetUuid, root.detailsError)
        root.syncStateProperties()
        return
      }
      var data = parsed.data || ({})
      if (root._detailsStep === "mock_all") {
        root.expandedDetails = data.details || null
        root.expandedStats = data.stats || null
        root.expandedSnapshots = data.snapshots || null
        root.detailsLoading = false
      } else if (root._detailsStep === "details") {
        root.expandedDetails = data
        BackendState.reconcileHardwareDetails(
          root._state,
          root._detailsTargetUuid,
          data,
          Date.now(),
          root._hwReconcileMessages()
        )
        root.syncStateProperties()
        root._fetchExpandedSnapshots()
        Qt.callLater(root.refreshExpandedStats)
      } else if (root._detailsStep === "snapshots") {
        root.expandedSnapshots = data
        root.detailsLoading = false
      }
    }
  }

  Timer {
    id: statsTimeout
    interval: 6000
    repeat: false
    onTriggered: {
      if (statsProc.running) statsProc.running = false
    }
  }

  Process {
    id: statsProc
    property string payload: ""

    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._statsStdout = text
    }

    onExited: function(exitCode) {
      statsTimeout.stop()
      root._statsBusy = false
      if (root.expandedUuid === "") return
      try {
        var parsed = JSON.parse(String(root._statsStdout || "").trim())
        if (parsed && parsed.ok === true && parsed.data && parsed.data.uuid === root.expandedUuid) {
          root.expandedStats = parsed.data
        }
      } catch (e) {}
    }
  }

  Timer {
    id: planTimeout
    interval: 12000
    repeat: false
    onTriggered: {
      if (planProc.running) {
        root._planTimedOut = true
        planProc.running = false
      }
    }
  }

  Process {
    id: planProc
    property string payload: ""

    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._planStdout = text
    }

    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._planStderr = text
    }

    onExited: function(exitCode) {
      planTimeout.stop()
      root.planLoading = false
      if (root._planTimedOut) {
        root._planTimedOut = false
        root.undefinePlanError = strings.t("error.timeout")
        return
      }
      try {
        var parsed = JSON.parse(String(root._planStdout || "").trim())
        if (parsed && parsed.ok === true && parsed.data) {
          root.undefinePlan = parsed.data
          root.undefinePlanError = ""
        } else {
          root.undefinePlanError = (parsed && parsed.error && parsed.error.message)
            ? String(parsed.error.message)
            : strings.t("error.invalidJson")
        }
      } catch (e) {
        root.undefinePlanError = root._planStderr.trim() || strings.t("error.invalidJson")
      }
    }
  }

  Timer {
    id: relinkPlanTimeout
    interval: 14000
    repeat: false
    onTriggered: {
      if (relinkPlanProc.running) {
        root._relinkPlanTimedOut = true
        relinkPlanProc.running = false
      }
    }
  }

  Process {
    id: relinkPlanProc
    property string payload: ""

    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._relinkPlanStdout = text
    }

    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._relinkPlanStderr = text
    }

    onExited: function(exitCode) {
      relinkPlanTimeout.stop()
      var active = root._relinkActiveReq
      root._relinkActiveReq = null
      var stdoutText = String(root._relinkPlanStdout || "")
      var stderrText = String(root._relinkPlanStderr || "")
      var timedOut = root._relinkPlanTimedOut
      root._relinkPlanTimedOut = false

      if (root._relinkQueuedReq !== null) {
        var nextReq = root._relinkQueuedReq
        root._relinkQueuedReq = null
        root._startRelinkPlanRequest(nextReq)
        return
      }

      if (!active) {
        return
      }

      var result = BackendState.parseRelinkPlanResponse(
        active,
        timedOut,
        stdoutText,
        stderrText,
        strings.t("error.timeout"),
        strings.t("error.invalidJson")
      )
      if (result.ignored) {
        // Active process exited with an unexpected/stale request ID and no replacement is queued:
        // terminate loading with a recoverable error rather than spinning indefinitely.
        root.relinkPlanLoading = false
        root.relinkPlan = null
        root.relinkPlanError = strings.t("error.invalidJson")
        return
      }
      root.relinkPlanLoading = false
      root.relinkPlan = result.plan
      root.relinkPlanError = result.error
    }
  }

  Timer {
    id: clonePlanTimeout
    interval: 14000
    repeat: false
    onTriggered: {
      if (clonePlanProc.running) {
        root._clonePlanTimedOut = true
        clonePlanProc.running = false
      }
    }
  }

  Process {
    id: clonePlanProc
    property string payload: ""

    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._clonePlanStdout = text
    }

    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._clonePlanStderr = text
    }

    onExited: function(exitCode) {
      clonePlanTimeout.stop()
      var active = root._cloneActiveReq
      root._cloneActiveReq = null
      var stdoutText = String(root._clonePlanStdout || "")
      var stderrText = String(root._clonePlanStderr || "")
      var timedOut = root._clonePlanTimedOut
      root._clonePlanTimedOut = false

      if (root._cloneQueuedReq !== null) {
        var nextReq = root._cloneQueuedReq
        root._cloneQueuedReq = null
        root._startClonePlanRequest(nextReq)
        return
      }
      if (!active) return

      var result = BackendState.parseClonePlanResponse(
        active,
        timedOut,
        stdoutText,
        stderrText,
        strings.t("error.timeout"),
        strings.t("error.invalidJson")
      )
      if (result.ignored) {
        root.clonePlanLoading = false
        root.clonePlan = null
        root.clonePlanError = strings.t("error.invalidJson")
        return
      }
      root.clonePlanLoading = false
      root.clonePlan = result.plan
      root.clonePlanError = result.error
    }
  }

  // Persistent background streaming clone process (survives popup panel close!)
  Process {
    id: cloneProc
    property string payload: ""

    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }

    stdout: SplitParser {
      onRead: function(line) {
        root.cloneJob = BackendState.applyCloneStreamLine(root.cloneJob, line)
      }
    }

    stderr: SplitParser {
      onRead: function(line) {
        if (String(line || "").trim() !== "") {
          root.cloneJob = BackendState.applyCloneStreamLine(root.cloneJob, line)
        }
      }
    }

    onExited: function(exitCode) {
      var wasCancelled = root._cloneCancelRequested
      root._cloneCancelRequested = false
      var finalJob = BackendState.finalizeCloneProcessExit(root.cloneJob, exitCode, wasCancelled)
      root.cloneJob = finalJob
      if (finalJob.state === "succeeded") {
        _state.statusNotice = strings.t("status.cloneSucceeded").arg(finalJob.sourceName).arg(finalJob.newName)
        _state.statusNoticeKind = "info"
      } else if (finalJob.state === "cancelled") {
        _state.statusNotice = strings.t("status.cloneCancelled").arg(finalJob.sourceName).arg(finalJob.newName)
        _state.statusNoticeKind = "warning"
      } else if (finalJob.state === "failed") {
        _state.statusNotice = strings.t("status.cloneFailed")
          .arg(finalJob.sourceName)
          .arg(finalJob.newName)
          .arg(finalJob.errorMessage || "error")
        _state.statusNoticeKind = "error"
      }
      syncStateProperties()
      Qt.callLater(root.refresh)
    }
  }

  Process {
    id: pickerProc

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._pickerStdout = text
    }

    onExited: function(exitCode) {
      root.filePickerActive = false
      if (exitCode !== 0) return
      var chosen = String(root._pickerStdout || "").split(/\r?\n/)[0]
      if (chosen === "" || chosen.trim() === "") return
      if (root._pickerMode === "storage_dir") {
        root._storageDirPickerSeq += 1
        root.pickedStorageDir = {
          path: chosen,
          seq: root._storageDirPickerSeq
        }
        return
      }
      if (root._pickerMode === "iso") {
        root._isoPickerSeq += 1
        root.pickedIsoFile = {
          path: chosen,
          seq: root._isoPickerSeq
        }
        return
      }
      if (root._pickerMode === "import") {
        root._importPickerSeq += 1
        root.pickedImportFile = {
          path: chosen,
          seq: root._importPickerSeq
        }
        return
      }
      root._pickerSeq += 1
      root.pickedDiskSelection = {
        uuid: root._pickerUuid,
        name: root._pickerName,
        target: root._pickerTarget,
        path: chosen,
        seq: root._pickerSeq
      }
    }
  }

  Timer {
    id: hostResTimeout
    interval: 12000
    repeat: false
    onTriggered: {
      if (hostResProc.running) {
        root._hostResTimedOut = true
        hostResProc.running = false
      }
    }
  }

  Process {
    id: hostResProc
    property string payload: ""

    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._hostResStdout = text
    }

    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._hostResStderr = text
    }

    onExited: function(exitCode) {
      hostResTimeout.stop()
      if (root._hostResTimedOut) {
        root._hostResTimedOut = false
        root.hostResourcesLoading = false
        return
      }
      var parsed = null
      try {
        parsed = JSON.parse(String(root._hostResStdout || "").trim())
      } catch (e) {
        root.hostResourcesLoading = false
        return
      }
      if (!parsed || parsed.ok !== true || !parsed.data) {
        if (root._hostResStep === "networks") {
          Qt.callLater(root._fetchHostStoragePools)
        } else {
          root.hostResourcesLoading = false
        }
        return
      }
      var data = parsed.data
      if (root._hostResStep === "mock") {
        var netsObj = data.networks || ({})
        var storObj = data.storage || ({})
        root.hostNetworks = Array.isArray(netsObj.networks) ? netsObj.networks : []
        root.hostBridges = Array.isArray(netsObj.bridges) ? netsObj.bridges : []
        root.hostPrimaryNetwork = netsObj.primaryNetwork || null
        root.storagePools = Array.isArray(storObj.pools) ? storObj.pools : []
        root.preferredPool = storObj.preferredPool || null
        root.qemuIdentity = storObj.qemuIdentity || null
        root.hostResourcesLoading = false
      } else if (root._hostResStep === "networks") {
        root.hostNetworks = Array.isArray(data.networks) ? data.networks : []
        root.hostBridges = Array.isArray(data.bridges) ? data.bridges : []
        root.hostPrimaryNetwork = data.primaryNetwork || null
        Qt.callLater(root._fetchHostStoragePools)
      } else if (root._hostResStep === "storage") {
        root.storagePools = Array.isArray(data.pools) ? data.pools : []
        root.preferredPool = data.preferredPool || null
        root.qemuIdentity = data.qemuIdentity || null
        root.hostResourcesLoading = false
      }
    }
  }

  Timer {
    id: hostAuxTimeout
    interval: 12000
    repeat: false
    onTriggered: {
      if (hostAuxProc.running) {
        root._hostAuxTimedOut = true
        hostAuxProc.running = false
      }
    }
  }

  Process {
    id: hostAuxProc
    property string payload: ""

    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._hostAuxStdout = text
    }

    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._hostAuxStderr = text
    }

    onExited: function(exitCode) {
      hostAuxTimeout.stop()
      var kind = root._hostAuxKind
      var target = root._hostAuxTarget
      if (kind === "volumes" && root.poolVolumesLoadingUuid === target) {
        root.poolVolumesLoadingUuid = ""
      }
      if (kind === "net_stop_plan") {
        root.networkStopPlanLoading = false
      }
      if (root._hostAuxTimedOut) {
        root._hostAuxTimedOut = false
        if (kind === "net_stop_plan") root.networkStopPlanError = strings.t("error.timeout")
        return
      }
      var parsed = null
      try {
        parsed = JSON.parse(String(root._hostAuxStdout || "").trim())
      } catch (e) {
        if (kind === "net_stop_plan") root.networkStopPlanError = root._hostAuxStderr.trim() || strings.t("error.invalidJson")
        return
      }
      if (!parsed || parsed.ok !== true || !parsed.data) {
        var msg = (parsed && parsed.error && parsed.error.message) ? String(parsed.error.message) : strings.t("error.invalidJson")
        if (kind === "net_stop_plan") root.networkStopPlanError = msg
        return
      }
      if (kind === "volumes") {
        var nextMap = Object.assign({}, root.poolVolumesByUuid || ({}))
        nextMap[target] = parsed.data
        root.poolVolumesByUuid = nextMap
      } else if (kind === "diagnose") {
        root.pathDiagnostics = parsed.data
      } else if (kind === "net_stop_plan") {
        root.networkStopPlan = parsed.data
        root.networkStopPlanError = ""
      }
    }
  }

  Timer {
    id: actionTimeout
    interval: 17000
    repeat: false
    onTriggered: {
      if (actionProc.running) {
        root._actionTimedOut = true
        actionProc.running = false
      }
    }
  }

  Process {
    id: actionProc
    property string payload: ""

    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._actionStdout = text
    }

    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._actionStderr = text
    }

    onExited: function(exitCode) {
      actionTimeout.stop()
      root._handleActionResponse(exitCode)
    }
  }

  // ---- Phase 5: Wizard auxiliary, plan inspection, and persistent streaming create processes ----

  Timer {
    id: wizardAuxTimeout
    interval: 12000
    repeat: false
    onTriggered: {
      if (wizardAuxProc.running) {
        root._wizardAuxTimedOut = true
        wizardAuxProc.running = false
      }
    }
  }

  Process {
    id: wizardAuxProc
    property string payload: ""

    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._wizardAuxStdout = text
    }

    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._wizardAuxStderr = text
    }

    onExited: function(exitCode) {
      wizardAuxTimeout.stop()
      var kind = root._wizardAuxKind
      if (kind === "caps") root.wizardCapabilitiesLoading = false
      if (kind === "iso_diag") root.isoDiagLoading = false
      if (root._wizardAuxTimedOut) {
        root._wizardAuxTimedOut = false
        if (kind === "caps") root.wizardCapabilitiesError = strings.t("error.timeout")
        return
      }
      var parsed = null
      try {
        parsed = JSON.parse(String(root._wizardAuxStdout || "").trim())
      } catch (e) {
        if (kind === "caps") root.wizardCapabilitiesError = root._wizardAuxStderr.trim() || strings.t("error.invalidJson")
        return
      }
      if (!parsed || parsed.ok !== true || !parsed.data) {
        var msg = (parsed && parsed.error && parsed.error.message)
          ? String(parsed.error.message)
          : strings.t("error.invalidJson")
        if (kind === "caps") root.wizardCapabilitiesError = msg
        return
      }
      if (kind === "caps") {
        root.wizardCapabilities = parsed.data
        root.wizardOsVariants = Array.isArray(parsed.data.osVariants) ? parsed.data.osVariants : []
        root.wizardCapabilitiesError = ""
      } else if (kind === "os_variants") {
        root.wizardOsVariants = Array.isArray(parsed.data.variants) ? parsed.data.variants : []
      } else if (kind === "iso_diag") {
        root.isoDiagnostics = parsed.data
      }
    }
  }

  Timer {
    id: createPlanTimeout
    interval: 14000
    repeat: false
    onTriggered: {
      if (createPlanProc.running) {
        root._createPlanTimedOut = true
        createPlanProc.running = false
      }
    }
  }

  Process {
    id: createPlanProc
    property string payload: ""

    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._createPlanStdout = text
    }

    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._createPlanStderr = text
    }

    onExited: function(exitCode) {
      createPlanTimeout.stop()
      var active = root._createActiveReq
      root._createActiveReq = null
      var stdoutText = String(root._createPlanStdout || "")
      var stderrText = String(root._createPlanStderr || "")
      var timedOut = root._createPlanTimedOut
      root._createPlanTimedOut = false

      if (root._createQueuedReq !== null) {
        var nextReq = root._createQueuedReq
        root._createQueuedReq = null
        root._startCreatePlanRequest(nextReq)
        return
      }
      if (!active) return

      var result = BackendState.parseCreatePlanResponse(
        active,
        timedOut,
        stdoutText,
        stderrText,
        strings.t("error.timeout"),
        strings.t("error.invalidJson")
      )
      if (result.ignored) {
        root.createPlanLoading = false
        root.createPlan = null
        root.createPlanError = strings.t("error.invalidJson")
        return
      }
      root.createPlanLoading = false
      root.createPlan = result.plan
      root.createPlanError = result.error
    }
  }

  // Persistent background streaming virt-install process (survives popup panel close!)
  Process {
    id: createProc
    property string payload: ""

    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }

    stdout: SplitParser {
      onRead: function(line) {
        root.createJob = BackendState.applyCreateVmStreamLine(root.createJob, line)
      }
    }

    stderr: SplitParser {
      onRead: function(line) {
        if (String(line || "").trim() !== "") {
          root.createJob = BackendState.applyCreateVmStreamLine(root.createJob, line)
        }
      }
    }

    onExited: function(exitCode) {
      var wasCancelled = root._createCancelRequested
      root._createCancelRequested = false
      var finalJob = BackendState.finalizeCreateVmProcessExit(root.createJob, exitCode, wasCancelled)
      root.createJob = finalJob
      if (finalJob.state === "succeeded") {
        _state.statusNotice = strings.t("status.vmCreated").arg(finalJob.vmName)
        _state.statusNoticeKind = "info"
      } else if (finalJob.state === "cancelled") {
        _state.statusNotice = strings.t("status.vmCreateCancelled").arg(finalJob.vmName)
        _state.statusNoticeKind = "warning"
      } else if (finalJob.state === "failed") {
        _state.statusNotice = strings.t("status.vmCreateFailed")
          .arg(finalJob.vmName)
          .arg(finalJob.errorMessage || "error")
        _state.statusNoticeKind = "error"
      }
      syncStateProperties()
      Qt.callLater(root.refresh)
      Qt.callLater(root.refreshHostResources)
    }
  }

  // ---- Phase 6: Import plan inspection & persistent streaming import process ----

  Timer {
    id: importPlanTimeout
    interval: 17000
    repeat: false
    onTriggered: {
      if (importPlanProc.running) {
        root._importPlanTimedOut = true
        importPlanProc.running = false
      }
    }
  }

  Process {
    id: importPlanProc
    property string payload: ""

    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._importPlanStdout = text
    }

    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root._importPlanStderr = text
    }

    onExited: function(exitCode) {
      importPlanTimeout.stop()
      var active = root._importActiveReq
      root._importActiveReq = null
      var stdoutText = String(root._importPlanStdout || "")
      var stderrText = String(root._importPlanStderr || "")
      var timedOut = root._importPlanTimedOut
      root._importPlanTimedOut = false

      if (root._importQueuedReq !== null) {
        var nextReq = root._importQueuedReq
        root._importQueuedReq = null
        root._startImportPlanRequest(nextReq)
        return
      }
      if (!active) return

      var result = BackendState.parseImportPlanResponse(
        active,
        timedOut,
        stdoutText,
        stderrText,
        strings.t("error.timeout"),
        strings.t("error.invalidJson")
      )
      if (result.ignored) {
        root.importPlanLoading = false
        root.importPlan = null
        root.importPlanError = strings.t("error.invalidJson")
        return
      }
      root.importPlanLoading = false
      root.importPlan = result.plan
      root.importPlanError = result.error
    }
  }

  // Persistent background streaming OVA/VMDK import process (survives popup close!)
  Process {
    id: importProc
    property string payload: ""

    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }

    stdout: SplitParser {
      onRead: function(line) {
        root.importJob = BackendState.applyImportStreamLine(root.importJob, line)
      }
    }

    stderr: SplitParser {
      onRead: function(line) {
        if (String(line || "").trim() !== "") {
          root.importJob = BackendState.applyImportStreamLine(root.importJob, line)
        }
      }
    }

    onExited: function(exitCode) {
      var wasCancelled = root._importCancelRequested
      root._importCancelRequested = false
      var finalJob = BackendState.finalizeImportProcessExit(root.importJob, exitCode, wasCancelled)
      root.importJob = finalJob
      if (finalJob.state === "succeeded") {
        _state.statusNotice = finalJob.convertOnly
          ? strings.t("status.diskConverted").arg(finalJob.vmName).arg(finalJob.destDiskPath || "")
          : strings.t("status.vmImported").arg(finalJob.vmName)
        _state.statusNoticeKind = "info"
      } else if (finalJob.state === "cancelled") {
        _state.statusNotice = strings.t("status.importCancelled").arg(finalJob.vmName)
        _state.statusNoticeKind = "warning"
      } else if (finalJob.state === "failed") {
        _state.statusNotice = strings.t("status.importFailed")
          .arg(finalJob.vmName)
          .arg(finalJob.errorMessage || "error")
        _state.statusNoticeKind = "error"
      }
      syncStateProperties()
      Qt.callLater(root.refresh)
      Qt.callLater(root.refreshHostResources)
    }
  }

  Loader {
    id: panelLoader
    active: true
    source: Qt.resolvedUrl("KvmPanel.qml")
    visible: false
    onLoaded: {
      root.injectPanel()
      Qt.callLater(root.injectPanel)
    }
  }

  ShellIpc {
    target: "net.cloudadrift.kvm-widget"

    function open(): void { root.open() }
    function close(): void { root.close() }
    function show(): void { root.open() }
    function hide(): void { root.close() }
    function toggle(): void { root.togglePanel() }
    function refresh(): void { root.refresh() }
    function expand(uuid: string): void { root.setExpandedDomain(uuid) }
  }

  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: "\uf233"
    labelText: root.badgeText
    active: root.opened || (root.hasInventory && !root.inventoryStale && root.runningCount > 0)
    tooltipText: root.tooltipText
    onPressed: function(b) {
      if (b === Qt.LeftButton) root.togglePanel()
      else if (b === Qt.RightButton) root.refresh()
    }
  }
}
