import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Commons as Commons
import qs.Ui

ColumnLayout {
  id: detailsRoot

  required property var detailsData
  required property var statsData
  required property var snapshotData
  required property bool loading
  required property string errorText
  required property var strings
  required property string fontFamily
  required property color foreground
  required property color secondaryColor
  required property color accentColor
  required property color warningColor
  required property color urgentColor
  required property bool mutationsAllowed
  required property bool actionBusy
  property var hardwareReconcileInfo: null
  property bool filePickerAvailable: false
  property var pickedDiskSelection: null
  property var lastAppliedNetworkResult: null
  property int _lastHandledNetSeq: 0
  property bool cloneActive: false
  property bool cloneFormOpen: false
  readonly property bool hardwareReconciling: hardwareReconcileInfo !== null
  readonly property bool hardwareUnresolved: hardwareReconcileInfo !== null && String(hardwareReconcileInfo.phase || "") === "unresolved"
  readonly property bool hardwareConverging: hardwareReconcileInfo !== null && String(hardwareReconcileInfo.mode || "") === "convergence" && !hardwareUnresolved
  required property string domainUuid
  required property string domainName

  property string relinkTarget: ""
  property string relinkOriginalSource: ""

  // Per-VM Networking inline editor state (MAC-targeted, fingerprint-bound)
  property string editNetMac: ""
  property string editNetScope: "persistent" // persistent | live | live_and_persistent
  property string editNetType: "network"     // network | bridge
  property string editNetSource: ""
  property string _syncedNetFp: ""
  property string _syncedNetLiveFp: ""
  property string _syncedNetUuid: ""

  readonly property var netConfig: (detailsData && detailsData.networkConfig) ? detailsData.networkConfig : null
  readonly property var netInterfacesList: (netConfig && Array.isArray(netConfig.interfaces))
    ? netConfig.interfaces
    : ((detailsData && Array.isArray(detailsData.interfaces)) ? detailsData.interfaces : [])
  readonly property var netAvailableNetworks: (netConfig && netConfig.options && Array.isArray(netConfig.options.networks))
    ? netConfig.options.networks
    : []
  readonly property var netAvailableBridges: (netConfig && netConfig.options && Array.isArray(netConfig.options.bridges))
    ? netConfig.options.bridges
    : []
  readonly property var activeNetIface: {
    if (editNetMac === "") return null
    for (var i = 0; i < netInterfacesList.length; i++) {
      if (String(netInterfacesList[i].mac || "") === editNetMac) return netInterfacesList[i]
    }
    return null
  }
  readonly property bool netExternalDrift: {
    if (editNetMac === "" || !netConfig) return false
    var curCfgFp = String(netConfig.configFingerprint || "")
    var curLiveFp = String(netConfig.liveFingerprint || "")
    var wantP = editNetScope === "persistent" || editNetScope === "live_and_persistent"
    var wantL = editNetScope === "live" || editNetScope === "live_and_persistent"
    if (wantP && _syncedNetFp !== "" && curCfgFp !== "" && curCfgFp !== _syncedNetFp) return true
    if (wantL && _syncedNetLiveFp !== "" && curLiveFp !== "" && curLiveFp !== _syncedNetLiveFp) return true
    return false
  }

  function _openNetEditor(ifaceObj) {
    if (!ifaceObj || !ifaceObj.mac) return
    var mac = String(ifaceObj.mac)
    editNetMac = mac
    var canP = !!(netConfig && netConfig.canEditPersistent && ifaceObj.persistentEditable)
    var canL = !!(netConfig && netConfig.canEditLive && ifaceObj.liveEditable)
    editNetScope = canP ? "persistent" : (canL ? "live" : "persistent")
    var baseType = (editNetScope === "live" && ifaceObj.liveType)
      ? String(ifaceObj.liveType)
      : String(ifaceObj.persistentType || ifaceObj.type || "network")
    var baseSrc = (editNetScope === "live" && ifaceObj.liveSource)
      ? String(ifaceObj.liveSource)
      : String(ifaceObj.persistentSource || ifaceObj.source || "")
    editNetType = (baseType === "bridge") ? "bridge" : "network"
    editNetSource = baseSrc
    _syncedNetFp = netConfig ? String(netConfig.configFingerprint || "") : ""
    _syncedNetLiveFp = netConfig ? String(netConfig.liveFingerprint || "") : ""
    _syncedNetUuid = String((detailsData && detailsData.uuid) || domainUuid || "")
  }

  function _closeNetEditor() {
    editNetMac = ""
    editNetScope = "persistent"
    editNetType = "network"
    editNetSource = ""
    _syncedNetFp = ""
    _syncedNetLiveFp = ""
  }

  function _selectNetType(newType) {
    editNetType = newType
    if (newType === "network") {
      var foundN = false
      for (var i = 0; i < netAvailableNetworks.length; i++) {
        if (String(netAvailableNetworks[i].name) === editNetSource) { foundN = true; break }
      }
      if (!foundN) editNetSource = netAvailableNetworks.length > 0 ? String(netAvailableNetworks[0].name) : ""
    } else {
      var foundB = false
      for (var j = 0; j < netAvailableBridges.length; j++) {
        if (String(netAvailableBridges[j].name) === editNetSource) { foundB = true; break }
      }
      if (!foundB) editNetSource = netAvailableBridges.length > 0 ? String(netAvailableBridges[0].name) : ""
    }
  }

  readonly property bool editingInput: snapshotMgr.editingInput || vcpuInput.activeFocus || ramInput.activeFocus || relinkPathInput.activeFocus || cloneNameInput.activeFocus || cloneDirInput.activeFocus

  signal autostartToggled(string uuid, string domainName, bool enabled)
  signal hardwareRequested(string uuid, string domainName, string scope, int vcpus, int memoryMiB, string configFingerprint, string liveFingerprint)
  signal hardwareReconcileDismissed(string uuid)
  signal diskPickerRequested(string uuid, string domainName, string targetDev, string initialPath)
  signal diskRelinkInspectRequested(string uuid, string domainName, string targetDev, string newPath)
  signal interfaceNetworkApplyRequested(string uuid, string domainName, string mac, string scope, string newType, string newSource, string configFingerprint, string liveFingerprint, string currentDesc, bool interruptsConnectivity)
  signal cloneInspectRequested(string uuid, string domainName, string newName, string storageDir)
  signal snapshotCreateRequested(string uuid, string domainName, string snapName, string description)
  signal snapshotRevertRequested(string uuid, string domainName, string snapName, string fingerprint)
  signal snapshotDeleteRequested(string uuid, string domainName, string snapName, string fingerprint)

  onLastAppliedNetworkResultChanged: {
    if (!lastAppliedNetworkResult) return
    var seq = Number(lastAppliedNetworkResult.seq || 0)
    if (seq <= 0 || seq === _lastHandledNetSeq) return
    if (String(lastAppliedNetworkResult.uuid || "") !== String(domainUuid || "")) return
    _lastHandledNetSeq = seq
    var outcome = String(lastAppliedNetworkResult.outcome || "")
    if (outcome === "applied" || outcome === "unchanged") {
      // Close the NIC editor cleanly on verified success so the subsequent details refresh
      // never triggers a false external-change warning (failed/partial drafts stay preserved).
      if (editNetMac !== "" && String(lastAppliedNetworkResult.mac || "") === editNetMac) {
        _closeNetEditor()
      }
    } else if (outcome === "partial") {
      // Sync ONLY the successfully applied scope's fingerprint so refreshed details do not
      // trigger a false netExternalDrift while retaining the unsuccessful scope's draft.
      if (editNetMac !== "" && String(lastAppliedNetworkResult.mac || "") === editNetMac) {
        var pSt = String(lastAppliedNetworkResult.persistentStatus || "")
        var lSt = String(lastAppliedNetworkResult.liveStatus || "")
        var pFp = String(lastAppliedNetworkResult.configFingerprint || "")
        var lFp = String(lastAppliedNetworkResult.liveFingerprint || "")
        if ((pSt === "applied" || pSt === "unchanged") && pFp !== "") {
          _syncedNetFp = pFp
        }
        if ((lSt === "applied" || lSt === "unchanged") && lFp !== "") {
          _syncedNetLiveFp = lFp
        }
      }
    }
  }

  onPickedDiskSelectionChanged: {
    if (!pickedDiskSelection) return
    if (String(pickedDiskSelection.uuid || "") !== String(domainUuid || "")) return
    var t = String(pickedDiskSelection.target || "")
    var p = String(pickedDiskSelection.path || "")
    if (t !== "" && p !== "") {
      relinkTarget = t
      relinkPathInput.text = p
    }
  }

  onDomainUuidChanged: {
    relinkTarget = ""
    relinkOriginalSource = ""
    relinkPathInput.text = ""
    cloneFormOpen = false
    cloneNameInput.text = ""
    cloneDirInput.text = ""
    _closeNetEditor()
    _syncHardwareInputs(true)
  }

  property string hwScope: "persistent" // persistent | live | live_and_persistent
  property string _syncedHwFp: ""
  property string _syncedLiveFp: ""
  property string _syncedHwUuid: ""
  property string _syncedScope: "persistent"
  property int _baseVcpus: 0
  property int _baseRamMiB: 0

  function _normalizeScopeForData(dataObj) {
    if (!dataObj) return "persistent"
    var phw = dataObj.persistentHardware || null
    var lhw = dataObj.liveHardware || null
    var canP = phw !== null && phw.canEditPersistent === true
    var canL = lhw !== null && lhw.canEditLive === true
    if (hwScope === "live" && !canL) return "persistent"
    if (hwScope === "live_and_persistent" && (!canP || !canL)) {
      return canP ? "persistent" : (canL ? "live" : "persistent")
    }
    if (hwScope === "persistent" && !canP && canL) return "live"
    return hwScope
  }

  function _syncHardwareInputs(force) {
    if (!detailsData) return
    var phw = detailsData.persistentHardware || null
    var lhw = detailsData.liveHardware || null
    if (!phw && !lhw) return

    var curUuid = String(detailsData.uuid || domainUuid || "")
    var changedDomain = (curUuid !== _syncedHwUuid)
    if (changedDomain) {
      hwScope = "persistent"
    }
    var effectiveScope = _normalizeScopeForData(detailsData)
    if (effectiveScope !== hwScope) {
      hwScope = effectiveScope
    }

    var cfgFp = phw ? String(phw.configFingerprint || "") : ""
    var liveFp = lhw ? String(lhw.liveFingerprint || "") : ""
    var useLiveBaseline = (hwScope === "live")
    var targetV = useLiveBaseline
      ? ((lhw && lhw.vcpusLiveCurrent > 0) ? Number(lhw.vcpusLiveCurrent) : Number(detailsData.vcpus || 1))
      : ((phw && phw.vcpusCurrent > 0) ? Number(phw.vcpusCurrent) : ((phw && phw.vcpusMax > 0) ? Number(phw.vcpusMax) : Number(detailsData.vcpus || 1)))
    var targetR = useLiveBaseline
      ? ((lhw && lhw.memoryLiveCurrentMiB > 0) ? Number(lhw.memoryLiveCurrentMiB) : Number(detailsData.currentMemoryMiB || 512))
      : ((phw && phw.memoryCurrentMiB > 0) ? Number(phw.memoryCurrentMiB) : ((phw && phw.memoryMaxMiB > 0) ? Number(phw.memoryMaxMiB) : Number(detailsData.currentMemoryMiB || 512)))

    var scopeChanged = (hwScope !== _syncedScope)
    var firstSync = (_syncedHwUuid === "" || (hwScope !== "live" && _syncedHwFp === "" && cfgFp !== "") || (hwScope !== "persistent" && _syncedLiveFp === "" && liveFp !== ""))
    var hasFocus = vcpuInput.activeFocus || ramInput.activeFocus
    var curTextV = vcpuInput.text.trim()
    var curTextR = ramInput.text.trim()
    var draftDirty = (_baseVcpus > 0 && curTextV !== String(_baseVcpus)) || (_baseRamMiB > 0 && curTextR !== String(_baseRamMiB))
    var draftMatchesFresh = (curTextV === String(targetV) && curTextR === String(targetR))

    if (force || changedDomain || scopeChanged || firstSync || (!hasFocus && (!draftDirty || draftMatchesFresh))) {
      vcpuInput.text = String(targetV)
      ramInput.text = String(targetR)
      _baseVcpus = targetV
      _baseRamMiB = targetR
      _syncedHwUuid = curUuid
      _syncedScope = hwScope
      _syncedHwFp = cfgFp
      _syncedLiveFp = liveFp
    }
  }

  onDetailsDataChanged: _syncHardwareInputs(false)
  Component.onCompleted: _syncHardwareInputs(true)

  function formatBytes(num) {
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

  spacing: Style.spacing.lg

  Rectangle {
    Layout.fillWidth: true
    implicitHeight: 1
    color: Style.normalBorderColor
  }

  Text {
    visible: detailsRoot.loading && detailsRoot.detailsData === null
    text: strings.t("details.loading")
    textFormat: Text.PlainText
    font.family: detailsRoot.fontFamily
    font.pixelSize: Style.font.bodySmall
    color: detailsRoot.secondaryColor
  }

  Text {
    visible: detailsRoot.errorText !== ""
    text: detailsRoot.errorText
    textFormat: Text.PlainText
    wrapMode: Text.Wrap
    font.family: detailsRoot.fontFamily
    font.pixelSize: Style.font.bodySmall
    color: detailsRoot.urgentColor
    Layout.fillWidth: true
  }

  ColumnLayout {
    visible: detailsRoot.detailsData !== null
    Layout.fillWidth: true
    spacing: Style.spacing.lg

    // ---- Autostart Toggle & Clone VM Row
    RowLayout {
      Layout.fillWidth: true
      spacing: Style.spacing.md

      Text {
        text: strings.t("details.autostart")
        textFormat: Text.PlainText
        font.family: detailsRoot.fontFamily
        font.pixelSize: Style.font.bodySmall
        font.bold: true
        color: detailsRoot.foreground
        Layout.fillWidth: true
      }

      Rectangle {
        id: cloneToggleBtn
        readonly property bool isShutoff: detailsRoot.detailsData !== null
          && detailsRoot.detailsData.persistent === true
          && String(detailsRoot.detailsData.state || "") === "shutoff"
        readonly property bool canCloneNow: isShutoff
          && detailsRoot.mutationsAllowed
          && !detailsRoot.actionBusy
          && !detailsRoot.cloneActive

        implicitWidth: cloneToggleTxt.implicitWidth + Style.space(12)
        implicitHeight: Style.space(26)
        radius: Style.cornerRadius
        opacity: cloneToggleBtn.canCloneNow ? 1.0 : 0.45
        color: detailsRoot.cloneFormOpen
          ? Style.selectedFill
          : ((cloneToggleMouse.containsMouse && cloneToggleBtn.canCloneNow) ? Style.hoverFill : Style.normalFill)
        border.width: Style.normalBorderWidth
        border.color: detailsRoot.cloneFormOpen ? detailsRoot.accentColor : Style.normalBorderColor

        Text {
          id: cloneToggleTxt
          anchors.centerIn: parent
          text: detailsRoot.strings.t("details.cloneVm")
          textFormat: Text.PlainText
          font.family: detailsRoot.fontFamily
          font.pixelSize: Style.font.bodySmall
          font.bold: detailsRoot.cloneFormOpen
          color: detailsRoot.cloneFormOpen ? detailsRoot.accentColor : detailsRoot.foreground
        }

        MouseArea {
          id: cloneToggleMouse
          anchors.fill: parent
          hoverEnabled: true
          cursorShape: cloneToggleBtn.canCloneNow ? Qt.PointingHandCursor : Qt.ArrowCursor
          onClicked: {
            if (!cloneToggleBtn.canCloneNow) return
            if (detailsRoot.cloneFormOpen) {
              detailsRoot.cloneFormOpen = false
            } else {
              var suggested = String(detailsRoot.domainName || "vm").replace(/[^a-zA-Z0-9._-]/g, "-") + "-clone"
              if (!/^[a-zA-Z0-9]/.test(suggested)) suggested = "vm-" + suggested
              cloneNameInput.text = suggested.slice(0, 100)
              cloneDirInput.text = ""
              detailsRoot.cloneFormOpen = true
            }
          }
        }

        PanelToolTip {
          visible: cloneToggleMouse.containsMouse && !cloneToggleBtn.canCloneNow
          text: detailsRoot.cloneActive
            ? detailsRoot.strings.t("details.cloneBusyHint")
            : detailsRoot.strings.t("details.cloneOfflineHint")
        }
      }

      Rectangle {
        id: autoToggle
        readonly property bool isOn: detailsRoot.detailsData ? detailsRoot.detailsData.autostart === true : false
        readonly property bool canToggle: detailsRoot.mutationsAllowed
          && !detailsRoot.actionBusy
          && detailsRoot.detailsData !== null
          && detailsRoot.detailsData.persistent === true

        implicitWidth: autoTxt.implicitWidth + Style.space(16)
        implicitHeight: Style.space(26)
        radius: Style.cornerRadius
        opacity: autoToggle.canToggle ? 1.0 : 0.45
        color: autoToggle.isOn ? Style.selectedFill : ((autoMouse.containsMouse && autoToggle.canToggle) ? Style.hoverFill : Style.normalFill)
        border.width: Style.normalBorderWidth
        border.color: autoToggle.isOn ? detailsRoot.accentColor : Style.normalBorderColor

        Text {
          id: autoTxt
          anchors.centerIn: parent
          text: autoToggle.isOn ? detailsRoot.strings.t("details.on") : detailsRoot.strings.t("details.off")
          textFormat: Text.PlainText
          font.family: detailsRoot.fontFamily
          font.pixelSize: Style.font.bodySmall
          font.bold: autoToggle.isOn
          color: autoToggle.isOn ? detailsRoot.accentColor : detailsRoot.foreground
        }

        MouseArea {
          id: autoMouse
          anchors.fill: parent
          enabled: autoToggle.canToggle
          hoverEnabled: true
          cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
          onClicked: detailsRoot.autostartToggled(detailsRoot.domainUuid, detailsRoot.domainName, !autoToggle.isOn)
        }
      }
    }

    // ---- Inline Clone VM Editor (Phase 3.5)
    Rectangle {
      id: cloneEditorBox
      visible: detailsRoot.cloneFormOpen
      Layout.fillWidth: true
      implicitHeight: cloneEditorCol.implicitHeight + Style.space(12)
      radius: Style.cornerRadius
      color: Style.hoverFill
      border.width: Style.normalBorderWidth
      border.color: detailsRoot.accentColor

      readonly property bool nameValid: /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$/.test(cloneNameInput.text.trim())
        && cloneNameInput.text.trim() !== String(detailsRoot.domainName || "")
      readonly property bool dirValid: cloneDirInput.text === "" || cloneDirInput.text.charAt(0) === "/"
      readonly property bool canReviewClone: detailsRoot.mutationsAllowed
        && !detailsRoot.actionBusy
        && !detailsRoot.cloneActive
        && nameValid
        && dirValid

      ColumnLayout {
        id: cloneEditorCol
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.verticalCenter: parent.verticalCenter
        anchors.leftMargin: Style.spacing.sm
        anchors.rightMargin: Style.spacing.sm
        spacing: Style.spacing.md

        Text {
          text: detailsRoot.strings.t("details.cloneTitle").arg(detailsRoot.domainName)
          textFormat: Text.PlainText
          font.family: detailsRoot.fontFamily
          font.pixelSize: Style.font.bodySmall
          font.bold: true
          color: detailsRoot.foreground
          Layout.fillWidth: true
        }

        Rectangle {
          Layout.fillWidth: true
          implicitHeight: Style.space(28)
          radius: Style.cornerRadius
          color: Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: cloneNameInput.activeFocus ? detailsRoot.accentColor : Style.normalBorderColor

          TextInput {
            id: cloneNameInput
            anchors.fill: parent
            anchors.leftMargin: Style.spacing.xs
            anchors.rightMargin: Style.spacing.xs
            verticalAlignment: TextInput.AlignVCenter
            font.family: detailsRoot.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: detailsRoot.foreground
            clip: true
          }

          Text {
            anchors.fill: parent
            anchors.leftMargin: Style.spacing.xs
            anchors.rightMargin: Style.spacing.xs
            verticalAlignment: Text.AlignVCenter
            visible: cloneNameInput.text === ""
            text: detailsRoot.strings.t("details.cloneNamePlaceholder")
            textFormat: Text.PlainText
            font.family: detailsRoot.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: detailsRoot.secondaryColor
            elide: Text.ElideRight
          }
        }

        Rectangle {
          Layout.fillWidth: true
          implicitHeight: Style.space(28)
          radius: Style.cornerRadius
          color: Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: cloneDirInput.activeFocus ? detailsRoot.accentColor : Style.normalBorderColor

          TextInput {
            id: cloneDirInput
            anchors.fill: parent
            anchors.leftMargin: Style.spacing.xs
            anchors.rightMargin: Style.spacing.xs
            verticalAlignment: TextInput.AlignVCenter
            font.family: detailsRoot.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: detailsRoot.foreground
            clip: true
          }

          Text {
            anchors.fill: parent
            anchors.leftMargin: Style.spacing.xs
            anchors.rightMargin: Style.spacing.xs
            verticalAlignment: Text.AlignVCenter
            visible: cloneDirInput.text === ""
            text: detailsRoot.strings.t("details.cloneDirPlaceholder")
            textFormat: Text.PlainText
            font.family: detailsRoot.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: detailsRoot.secondaryColor
            elide: Text.ElideRight
          }
        }

        RowLayout {
          Layout.fillWidth: true
          spacing: Style.spacing.md

          Item { Layout.fillWidth: true }

          Rectangle {
            implicitWidth: cloneCancelTxt.implicitWidth + Style.space(12)
            implicitHeight: Style.space(26)
            radius: Style.cornerRadius
            color: cloneCancelMouse.containsMouse ? Style.selectedFill : Style.normalFill
            border.width: Style.normalBorderWidth
            border.color: Style.normalBorderColor

            Text {
              id: cloneCancelTxt
              anchors.centerIn: parent
              text: detailsRoot.strings.t("action.cancel")
              textFormat: Text.PlainText
              font.family: detailsRoot.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: detailsRoot.foreground
            }
            MouseArea {
              id: cloneCancelMouse
              anchors.fill: parent
              hoverEnabled: true
              cursorShape: Qt.PointingHandCursor
              onClicked: {
                cloneNameInput.focus = false
                cloneDirInput.focus = false
                detailsRoot.cloneFormOpen = false
              }
            }
          }

          Rectangle {
            id: cloneReviewBtn
            implicitWidth: cloneReviewTxt.implicitWidth + Style.space(12)
            implicitHeight: Style.space(26)
            radius: Style.cornerRadius
            opacity: cloneEditorBox.canReviewClone ? 1.0 : 0.45
            color: (cloneReviewMouse.containsMouse && cloneEditorBox.canReviewClone) ? Style.selectedFill : Style.normalFill
            border.width: Style.normalBorderWidth
            border.color: cloneEditorBox.canReviewClone ? detailsRoot.accentColor : Style.normalBorderColor

            Text {
              id: cloneReviewTxt
              anchors.centerIn: parent
              text: detailsRoot.strings.t("details.cloneReview")
              textFormat: Text.PlainText
              font.family: detailsRoot.fontFamily
              font.pixelSize: Style.font.bodySmall
              font.bold: cloneEditorBox.canReviewClone
              color: cloneEditorBox.canReviewClone ? detailsRoot.accentColor : detailsRoot.foreground
            }
            MouseArea {
              id: cloneReviewMouse
              anchors.fill: parent
              enabled: cloneEditorBox.canReviewClone
              hoverEnabled: true
              cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
              onClicked: {
                cloneNameInput.focus = false
                cloneDirInput.focus = false
                detailsRoot.cloneInspectRequested(
                  detailsRoot.domainUuid,
                  detailsRoot.domainName,
                  cloneNameInput.text.trim(),
                  cloneDirInput.text
                )
              }
            }
          }
        }
      }
    }

    // ---- Hardware (Persistent / Live / Live + Persistent) Controls (Phase 3.1 & 3.2)
    ColumnLayout {
      id: hwSection
      readonly property var phw: (detailsRoot.detailsData && detailsRoot.detailsData.persistentHardware)
        ? detailsRoot.detailsData.persistentHardware
        : null
      readonly property var lhw: (detailsRoot.detailsData && detailsRoot.detailsData.liveHardware)
        ? detailsRoot.detailsData.liveHardware
        : null
      readonly property bool hasPhw: phw !== null
      readonly property bool hasLhw: lhw !== null
      readonly property bool canScopePersistent: hasPhw && phw.canEditPersistent === true
      readonly property bool canScopeLive: hasLhw && lhw.canEditLive === true
      readonly property bool canScopeBoth: canScopePersistent && canScopeLive
      readonly property string scope: detailsRoot.hwScope
      readonly property bool wantsPersistent: scope === "persistent" || scope === "live_and_persistent"
      readonly property bool wantsLive: scope === "live" || scope === "live_and_persistent"
      readonly property bool scopeEligible: (scope === "persistent" && canScopePersistent)
        || (scope === "live" && canScopeLive)
        || (scope === "live_and_persistent" && canScopeBoth)
      readonly property bool isRunningLike: detailsRoot.detailsData !== null && String(detailsRoot.detailsData.state || "") !== "shutoff"

      readonly property int savedVcpus: (phw && phw.vcpusCurrent > 0) ? Number(phw.vcpusCurrent) : ((phw && phw.vcpusMax > 0) ? Number(phw.vcpusMax) : 0)
      readonly property int savedVcpusMax: (phw && phw.vcpusMax > 0) ? Number(phw.vcpusMax) : savedVcpus
      readonly property int savedRamMiB: (phw && phw.memoryCurrentMiB > 0) ? Number(phw.memoryCurrentMiB) : ((phw && phw.memoryMaxMiB > 0) ? Number(phw.memoryMaxMiB) : 0)
      readonly property int savedRamMaxMiB: (phw && phw.memoryMaxMiB > 0) ? Number(phw.memoryMaxMiB) : savedRamMiB
      readonly property int liveVcpusMax: (lhw && lhw.vcpusLiveMax > 0) ? Number(lhw.vcpusLiveMax) : 0
      readonly property int liveRamMaxMiB: (lhw && lhw.memoryLiveMaxMiB > 0) ? Number(lhw.memoryLiveMaxMiB) : 0

      readonly property bool hasSplitVcpus: phw !== null && phw.hasSplitVcpus === true
      readonly property bool hasSplitMemory: phw !== null && phw.hasSplitMemory === true
      readonly property bool hostVcpusKnown: (phw && phw.hostMaxVcpus > 0) || (lhw && lhw.hostMaxVcpus > 0)
      readonly property bool hostRamKnown: (phw && phw.hostTotalMemoryMiB > 0) || (lhw && lhw.hostTotalMemoryMiB > 0)
      readonly property int hostMaxVcpus: (phw && phw.hostMaxVcpus > 0) ? Number(phw.hostMaxVcpus) : ((lhw && lhw.hostMaxVcpus > 0) ? Number(lhw.hostMaxVcpus) : 0)
      readonly property int hostMaxRamMiB: (phw && phw.hostTotalMemoryMiB > 0) ? Number(phw.hostTotalMemoryMiB) : ((lhw && lhw.hostTotalMemoryMiB > 0) ? Number(lhw.hostTotalMemoryMiB) : 0)

      readonly property int parsedVcpus: (/^\d+$/.test(vcpuInput.text.trim())) ? parseInt(vcpuInput.text.trim(), 10) : -1
      readonly property int parsedRamMiB: (/^\d+$/.test(ramInput.text.trim())) ? parseInt(ramInput.text.trim(), 10) : -1
      readonly property bool vcpuChanged: detailsRoot._baseVcpus > 0 && parsedVcpus !== detailsRoot._baseVcpus
      readonly property bool ramChanged: detailsRoot._baseRamMiB > 0 && parsedRamMiB !== detailsRoot._baseRamMiB
      readonly property bool isDirty: vcpuChanged || ramChanged

      readonly property bool persistentDrifted: wantsPersistent
        && hasPhw
        && String(phw.configFingerprint || "") !== ""
        && detailsRoot._syncedHwFp !== ""
        && String(phw.configFingerprint || "") !== detailsRoot._syncedHwFp
      readonly property bool liveDrifted: wantsLive
        && hasLhw
        && String(lhw.liveFingerprint || "") !== ""
        && detailsRoot._syncedLiveFp !== ""
        && String(lhw.liveFingerprint || "") !== detailsRoot._syncedLiveFp
      readonly property bool configDrifted: persistentDrifted || liveDrifted

      readonly property bool hasRequiredFingerprints: (!wantsPersistent || detailsRoot._syncedHwFp !== "")
        && (!wantsLive || detailsRoot._syncedLiveFp !== "")

      // Resource-specific input eligibility (disables unsupported vCPU or RAM inputs individually)
      readonly property string vcpuFieldBlockedReason: {
        if (!scopeEligible) return ""
        if ((wantsPersistent && phw && phw.hasVcpusList === true) || (wantsLive && lhw && lhw.hasVcpusList === true)) {
          return detailsRoot.strings.t("details.hwVcpusListBlocked")
        }
        if (wantsLive && lhw && lhw.canEditLiveVcpus !== true) {
          return String(lhw.liveVcpusBlockedReason || detailsRoot.strings.t("details.hwVcpusListBlocked"))
        }
        if (wantsPersistent && phw && !hasSplitVcpus && phw.hasCustomTopology === true) {
          return detailsRoot.strings.t("details.hwCustomTopologyVcpu").arg(String(phw.topologySummary || "custom"))
        }
        return ""
      }
      readonly property bool canEditVcpuField: scopeEligible && vcpuFieldBlockedReason === ""

      readonly property string ramFieldBlockedReason: {
        if (!scopeEligible) return ""
        if (wantsLive && lhw && lhw.canEditLiveMemory !== true) {
          return String(lhw.liveMemoryBlockedReason || "")
        }
        return ""
      }
      readonly property bool canEditRamField: scopeEligible && ramFieldBlockedReason === ""

      readonly property string validationError: {
        if (!scopeEligible || configDrifted || detailsRoot.hardwareReconciling) return ""
        if (vcpuChanged) {
          if (parsedVcpus < 1 || parsedVcpus > 1024) {
            return detailsRoot.strings.t("details.hwInvalidVcpu").arg(String(hostVcpusKnown ? Math.max(hostMaxVcpus, detailsRoot._baseVcpus) : 1024))
          }
          if (parsedVcpus > detailsRoot._baseVcpus) {
            if (!hostVcpusKnown) return detailsRoot.strings.t("details.hwHostLimitsUnavailable")
            if (parsedVcpus > hostMaxVcpus) return detailsRoot.strings.t("details.hwInvalidVcpu").arg(String(hostMaxVcpus))
          }
          if ((wantsPersistent && phw && phw.hasVcpusList === true) || (wantsLive && lhw && lhw.hasVcpusList === true)) {
            return detailsRoot.strings.t("details.hwVcpusListBlocked")
          }
          if (wantsLive && lhw) {
            if (lhw.canEditLiveVcpus !== true) {
              return String(lhw.liveVcpusBlockedReason || detailsRoot.strings.t("details.hwVcpusListBlocked"))
            }
            if (liveVcpusMax > 0 && parsedVcpus > liveVcpusMax) {
              return detailsRoot.strings.t("details.hwLiveVcpuMax").arg(String(liveVcpusMax))
            }
            if (lhw.minVcpusPinned > 0 && parsedVcpus < Number(lhw.minVcpusPinned)) {
              return detailsRoot.strings.t("details.hwPinnedVcpuMin").arg(String(lhw.minVcpusPinned))
            }
          }
          if (wantsPersistent && phw) {
            if (hasSplitVcpus && parsedVcpus > savedVcpusMax) {
              return detailsRoot.strings.t("details.hwSplitVcpuMax").arg(String(savedVcpusMax))
            }
            if (!hasSplitVcpus && phw.hasCustomTopology === true) {
              return detailsRoot.strings.t("details.hwCustomTopologyVcpu").arg(String(phw.topologySummary || "custom"))
            }
            if (!hasSplitVcpus && phw.minVcpusPinned > 0 && parsedVcpus < Number(phw.minVcpusPinned)) {
              return detailsRoot.strings.t("details.hwPinnedVcpuMin").arg(String(phw.minVcpusPinned))
            }
          }
        }
        if (ramChanged) {
          if (parsedRamMiB < 128) {
            return detailsRoot.strings.t("details.hwInvalidRam").arg(String(hostRamKnown ? Math.max(hostMaxRamMiB, detailsRoot._baseRamMiB) : 16777216))
          }
          if (parsedRamMiB > detailsRoot._baseRamMiB) {
            if (!hostRamKnown) return detailsRoot.strings.t("details.hwHostLimitsUnavailable")
            if (parsedRamMiB > hostMaxRamMiB) return detailsRoot.strings.t("details.hwInvalidRam").arg(String(hostMaxRamMiB))
          }
          if (wantsLive && lhw) {
            if (lhw.canEditLiveMemory !== true) {
              return String(lhw.liveMemoryBlockedReason || detailsRoot.strings.t("details.hwInvalidRam").arg(String(liveRamMaxMiB)))
            }
            if (liveRamMaxMiB > 0 && parsedRamMiB > liveRamMaxMiB) {
              return detailsRoot.strings.t("details.hwLiveRamMax").arg(String(liveRamMaxMiB))
            }
          }
          if (wantsPersistent && phw) {
            if (hasSplitMemory && parsedRamMiB > savedRamMaxMiB) {
              return detailsRoot.strings.t("details.hwSplitRamMax").arg(String(savedRamMaxMiB))
            }
            if (!hasSplitMemory && phw.maxMemoryCeilingMiB > 0 && parsedRamMiB > Number(phw.maxMemoryCeilingMiB)) {
              return detailsRoot.strings.t("details.hwInvalidRam").arg(String(phw.maxMemoryCeilingMiB))
            }
          }
        }
        return ""
      }
      readonly property bool canApply: detailsRoot.mutationsAllowed
        && !detailsRoot.actionBusy
        && !detailsRoot.hardwareReconciling
        && scopeEligible
        && hasRequiredFingerprints
        && !configDrifted
        && isDirty
        && validationError === ""

      visible: hwSection.hasPhw || hwSection.hasLhw
      Layout.fillWidth: true
      spacing: Style.spacing.md

      RowLayout {
        Layout.fillWidth: true
        spacing: Style.spacing.lg

        Text {
          text: detailsRoot.strings.t("details.hardware")
          textFormat: Text.PlainText
          font.family: detailsRoot.fontFamily
          font.pixelSize: Style.font.bodySmall
          font.bold: true
          color: detailsRoot.foreground
          Layout.fillWidth: true
        }

        Text {
          visible: hwSection.hostVcpusKnown && hwSection.hostRamKnown
          text: (hwSection.hostVcpusKnown && hwSection.hostRamKnown)
            ? detailsRoot.strings.t("details.hostLimits")
                .arg(String(hwSection.hostMaxVcpus))
                .arg(String(Math.round(Number(hwSection.hostMaxRamMiB) / 1024)))
            : ""
          textFormat: Text.PlainText
          font.family: detailsRoot.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: detailsRoot.secondaryColor
        }
      }

      // ---- Explicit Scope Selector (Persistent / Live / Live + Persistent)
      RowLayout {
        Layout.fillWidth: true
        spacing: Style.spacing.md

        Repeater {
          model: [
            {
              key: "persistent",
              label: detailsRoot.strings.t("details.scopePersistent"),
              enabled: hwSection.canScopePersistent,
              tip: hwSection.canScopePersistent
                ? detailsRoot.strings.t("details.scopePersistentTip")
                : String((hwSection.phw && hwSection.phw.editBlockedReason) || detailsRoot.strings.t("details.scopePersistentTip"))
            },
            {
              key: "live",
              label: detailsRoot.strings.t("details.scopeLive"),
              enabled: hwSection.canScopeLive,
              tip: hwSection.canScopeLive
                ? detailsRoot.strings.t("details.scopeLiveTip")
                : String((hwSection.lhw && hwSection.lhw.liveBlockedReason) || detailsRoot.strings.t("details.scopeLiveTip"))
            },
            {
              key: "live_and_persistent",
              label: detailsRoot.strings.t("details.scopeBoth"),
              enabled: hwSection.canScopeBoth,
              tip: hwSection.canScopeBoth
                ? detailsRoot.strings.t("details.scopeBothTip")
                : String((hwSection.lhw && hwSection.lhw.liveBlockedReason) || (hwSection.phw && hwSection.phw.editBlockedReason) || detailsRoot.strings.t("details.scopeBothTip"))
            }
          ]

          Rectangle {
            id: scopePill
            required property var modelData
            readonly property bool selected: detailsRoot.hwScope === modelData.key
            readonly property bool allowed: modelData.enabled === true

            implicitWidth: scopeLbl.implicitWidth + Style.space(12)
            implicitHeight: Style.space(24)
            radius: Style.cornerRadius
            opacity: scopePill.allowed ? 1.0 : 0.45
            color: scopePill.selected
              ? Style.selectedFill
              : ((scopeMouse.containsMouse && scopePill.allowed) ? Style.hoverFill : Style.normalFill)
            border.width: Style.normalBorderWidth
            border.color: scopePill.selected ? detailsRoot.accentColor : Style.normalBorderColor

            Text {
              id: scopeLbl
              anchors.centerIn: parent
              text: scopePill.modelData.label
              textFormat: Text.PlainText
              font.family: detailsRoot.fontFamily
              font.pixelSize: Style.font.bodySmall
              font.bold: scopePill.selected
              color: scopePill.selected ? detailsRoot.accentColor : detailsRoot.foreground
            }

            MouseArea {
              id: scopeMouse
              anchors.fill: parent
              hoverEnabled: true
              cursorShape: scopePill.allowed ? Qt.PointingHandCursor : Qt.ArrowCursor
              onClicked: {
                if (!scopePill.allowed || detailsRoot.hwScope === scopePill.modelData.key) return
                vcpuInput.focus = false
                ramInput.focus = false
                detailsRoot.hwScope = scopePill.modelData.key
                detailsRoot._syncHardwareInputs(true)
              }
            }

            PanelToolTip {
              visible: scopeMouse.containsMouse
              text: scopePill.modelData.tip
            }
          }
        }

        Item { Layout.fillWidth: true }
      }

      RowLayout {
        Layout.fillWidth: true
        spacing: Style.spacing.lg

        Text {
          text: detailsRoot.strings.t("details.vcpu")
          textFormat: Text.PlainText
          font.family: detailsRoot.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: detailsRoot.secondaryColor
        }

        Rectangle {
          id: vcpuBox
          implicitWidth: Style.space(44)
          implicitHeight: Style.space(28)
          radius: Style.cornerRadius
          color: Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: vcpuInput.activeFocus ? detailsRoot.accentColor : Style.normalBorderColor
          opacity: (hwSection.canEditVcpuField && detailsRoot.mutationsAllowed && !detailsRoot.hardwareReconciling) ? 1.0 : 0.45

          TextInput {
            id: vcpuInput
            anchors.fill: parent
            anchors.leftMargin: Style.spacing.xs
            anchors.rightMargin: Style.spacing.xs
            verticalAlignment: Text.AlignVCenter
            horizontalAlignment: Text.AlignHCenter
            font.family: detailsRoot.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: detailsRoot.foreground
            selectionColor: detailsRoot.accentColor
            selectByMouse: true
            maximumLength: 4
            enabled: hwSection.canEditVcpuField && detailsRoot.mutationsAllowed && !detailsRoot.actionBusy && !detailsRoot.hardwareReconciling
            validator: IntValidator { bottom: 1; top: 1024 }
          }

          HoverHandler {
            id: vcpuHover
            enabled: hwSection.vcpuFieldBlockedReason !== ""
          }

          PanelToolTip {
            visible: vcpuHover.hovered && hwSection.vcpuFieldBlockedReason !== ""
            text: hwSection.vcpuFieldBlockedReason
          }
        }

        Text {
          text: detailsRoot.strings.t("details.ramMib")
          textFormat: Text.PlainText
          font.family: detailsRoot.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: detailsRoot.secondaryColor
        }

        Rectangle {
          id: ramBox
          Layout.fillWidth: true
          implicitWidth: Style.space(68)
          implicitHeight: Style.space(28)
          radius: Style.cornerRadius
          color: Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: ramInput.activeFocus ? detailsRoot.accentColor : Style.normalBorderColor
          opacity: (hwSection.canEditRamField && detailsRoot.mutationsAllowed && !detailsRoot.hardwareReconciling) ? 1.0 : 0.45

          TextInput {
            id: ramInput
            anchors.fill: parent
            anchors.leftMargin: Style.spacing.xs
            anchors.rightMargin: Style.spacing.xs
            verticalAlignment: Text.AlignVCenter
            horizontalAlignment: Text.AlignHCenter
            font.family: detailsRoot.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: detailsRoot.foreground
            selectionColor: detailsRoot.accentColor
            selectByMouse: true
            maximumLength: 8
            enabled: hwSection.canEditRamField && detailsRoot.mutationsAllowed && !detailsRoot.actionBusy && !detailsRoot.hardwareReconciling
            validator: IntValidator { bottom: 128; top: 16777216 }
          }

          HoverHandler {
            id: ramHover
            enabled: hwSection.ramFieldBlockedReason !== ""
          }

          PanelToolTip {
            visible: ramHover.hovered && hwSection.ramFieldBlockedReason !== ""
            text: hwSection.ramFieldBlockedReason
          }
        }

        Rectangle {
          id: hwApplyBtn
          implicitWidth: hwApplyTxt.implicitWidth + Style.space(16)
          implicitHeight: Style.space(28)
          radius: Style.cornerRadius
          opacity: hwSection.canApply ? 1.0 : 0.45
          color: (hwApplyMouse.containsMouse && hwSection.canApply) ? Style.selectedFill : Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: hwSection.canApply ? detailsRoot.accentColor : Style.normalBorderColor

          Text {
            id: hwApplyTxt
            anchors.centerIn: parent
            text: detailsRoot.strings.t("details.applyHw")
            textFormat: Text.PlainText
            font.family: detailsRoot.fontFamily
            font.pixelSize: Style.font.bodySmall
            font.bold: hwSection.canApply
            color: hwSection.canApply ? detailsRoot.accentColor : detailsRoot.foreground
          }

          MouseArea {
            id: hwApplyMouse
            anchors.fill: parent
            enabled: hwSection.canApply
            hoverEnabled: true
            cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
            onClicked: {
              vcpuInput.focus = false
              ramInput.focus = false
              detailsRoot.hardwareRequested(
                detailsRoot.domainUuid,
                detailsRoot.domainName,
                hwSection.scope,
                hwSection.vcpuChanged ? hwSection.parsedVcpus : -1,
                hwSection.ramChanged ? hwSection.parsedRamMiB : -1,
                hwSection.wantsPersistent ? detailsRoot._syncedHwFp : "",
                hwSection.wantsLive ? detailsRoot._syncedLiveFp : ""
              )
            }
          }
        }
      }

      // Reconciliation-in-progress / unresolved-convergence notice (blocks conflicting edits)
      RowLayout {
        visible: detailsRoot.hardwareReconciling
        Layout.fillWidth: true
        spacing: Style.spacing.lg

        Text {
          text: detailsRoot.hardwareUnresolved
            ? detailsRoot.strings.t("details.hwUnresolved")
            : (detailsRoot.hardwareConverging
                ? detailsRoot.strings.t("details.hwConverging")
                : detailsRoot.strings.t("details.hwReconciling"))
          textFormat: Text.PlainText
          wrapMode: Text.Wrap
          font.family: detailsRoot.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: detailsRoot.warningColor
          Layout.fillWidth: true
        }

        Rectangle {
          visible: detailsRoot.hardwareUnresolved
          implicitWidth: hwUnlockTxt.implicitWidth + Style.space(14)
          implicitHeight: Style.space(26)
          radius: Style.cornerRadius
          color: hwUnlockMouse.containsMouse ? Style.hoverFill : Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: detailsRoot.warningColor

          Text {
            id: hwUnlockTxt
            anchors.centerIn: parent
            text: detailsRoot.strings.t("details.hwUnlockReload")
            textFormat: Text.PlainText
            font.family: detailsRoot.fontFamily
            font.pixelSize: Style.font.bodySmall
            font.bold: true
            color: detailsRoot.warningColor
          }

          MouseArea {
            id: hwUnlockMouse
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: {
              vcpuInput.focus = false
              ramInput.focus = false
              detailsRoot.hardwareReconcileDismissed(detailsRoot.domainUuid)
              detailsRoot._syncHardwareInputs(true)
            }
          }
        }
      }

      // External drift warning with explicit Reload button (binds edits to _syncedHwFp / _syncedLiveFp)
      RowLayout {
        visible: hwSection.configDrifted
        Layout.fillWidth: true
        spacing: Style.spacing.lg

        Text {
          text: detailsRoot.strings.t("details.hwConfigChanged")
          textFormat: Text.PlainText
          wrapMode: Text.Wrap
          font.family: detailsRoot.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: detailsRoot.warningColor
          Layout.fillWidth: true
        }

        Rectangle {
          implicitWidth: hwReloadTxt.implicitWidth + Style.space(14)
          implicitHeight: Style.space(26)
          radius: Style.cornerRadius
          color: hwReloadMouse.containsMouse ? Style.hoverFill : Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: detailsRoot.warningColor

          Text {
            id: hwReloadTxt
            anchors.centerIn: parent
            text: detailsRoot.strings.t("details.hwReload")
            textFormat: Text.PlainText
            font.family: detailsRoot.fontFamily
            font.pixelSize: Style.font.bodySmall
            font.bold: true
            color: detailsRoot.warningColor
          }

          MouseArea {
            id: hwReloadMouse
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: {
              vcpuInput.focus = false
              ramInput.focus = false
              detailsRoot._syncHardwareInputs(true)
            }
          }
        }
      }

      // Unambiguous split-allocation disclosure (startup vs maximum)
      Text {
        visible: hwSection.wantsPersistent && (hwSection.hasSplitVcpus || hwSection.hasSplitMemory)
        text: detailsRoot.strings.t("details.hwSplitSummary")
          .arg(String(hwSection.savedVcpus))
          .arg(String(hwSection.savedVcpusMax))
          .arg(String(hwSection.savedRamMiB))
          .arg(String(hwSection.savedRamMaxMiB))
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        font.family: detailsRoot.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: detailsRoot.secondaryColor
        Layout.fillWidth: true
      }

      Text {
        visible: !hwSection.scopeEligible && (
          (hwSection.phw !== null && hwSection.phw.editBlockedReason !== null && String(hwSection.phw.editBlockedReason || "") !== "")
          || (hwSection.lhw !== null && hwSection.lhw.liveBlockedReason !== null && String(hwSection.lhw.liveBlockedReason || "") !== "")
        )
        text: hwSection.wantsPersistent && hwSection.phw && hwSection.phw.editBlockedReason
          ? String(hwSection.phw.editBlockedReason)
          : (hwSection.lhw && hwSection.lhw.liveBlockedReason ? String(hwSection.lhw.liveBlockedReason) : "")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        font.family: detailsRoot.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: detailsRoot.warningColor
        Layout.fillWidth: true
      }

      Text {
        visible: hwSection.validationError !== ""
        text: hwSection.validationError
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        font.family: detailsRoot.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: detailsRoot.urgentColor
        Layout.fillWidth: true
      }

      // Per-field restriction caption when one resource is disabled within an eligible scope
      Text {
        visible: hwSection.scopeEligible && hwSection.validationError === "" && (hwSection.vcpuFieldBlockedReason !== "" || hwSection.ramFieldBlockedReason !== "")
        text: {
          var parts = []
          if (hwSection.vcpuFieldBlockedReason !== "") parts.push(hwSection.vcpuFieldBlockedReason)
          if (hwSection.ramFieldBlockedReason !== "") parts.push(hwSection.ramFieldBlockedReason)
          return parts.join(" ")
        }
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        font.family: detailsRoot.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: detailsRoot.warningColor
        Layout.fillWidth: true
      }

      // Scope guidance caption (honest about next-boot vs live max ceilings)
      Text {
        readonly property bool differsFromLive: detailsRoot.detailsData !== null && hwSection.phw !== null
          && (Number(detailsRoot.detailsData.vcpus || 0) !== hwSection.savedVcpus
              || Number(detailsRoot.detailsData.currentMemoryMiB || 0) !== hwSection.savedRamMiB)
        readonly property string scopeNote: {
          if (!hwSection.scopeEligible) return ""
          if (hwSection.scope === "live") {
            return detailsRoot.strings.t("details.liveScopeHint")
              .arg(String(hwSection.liveVcpusMax))
              .arg(String(hwSection.liveRamMaxMiB))
          }
          if (hwSection.scope === "live_and_persistent") {
            return detailsRoot.strings.t("details.bothScopeHint")
              .arg(String(hwSection.liveVcpusMax))
              .arg(String(hwSection.liveRamMaxMiB))
          }
          if (hwSection.isRunningLike) {
            return differsFromLive
              ? (detailsRoot.strings.t("details.nextBootHint") + " " + detailsRoot.strings.t("details.nextBootPending").arg(String(hwSection.savedVcpus)).arg(String(hwSection.savedRamMiB)))
              : detailsRoot.strings.t("details.nextBootHint")
          }
          return ""
        }
        visible: scopeNote !== ""
        text: scopeNote
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        font.family: detailsRoot.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: detailsRoot.secondaryColor
        Layout.fillWidth: true
      }

      Text {
        readonly property string hintLine: {
          if (!hwSection.phw || !hwSection.phw.hints) return ""
          var h = hwSection.phw.hints
          var cpuTxt = h.cpuMode ? String(h.cpuMode) : "default"
          var diskTxt = (Array.isArray(h.diskBuses) && h.diskBuses.length > 0) ? h.diskBuses.join("/") : "—"
          var nicTxt = (Array.isArray(h.nicModels) && h.nicModels.length > 0) ? h.nicModels.join("/") : "—"
          return detailsRoot.strings.t("details.hwHints").arg(cpuTxt).arg(diskTxt).arg(nicTxt)
        }
        visible: hintLine !== ""
        text: hintLine
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        font.family: detailsRoot.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: detailsRoot.secondaryColor
        Layout.fillWidth: true
      }
    }

    // ---- Hardware / Firmware / TPM / Guest IP Summary
    ColumnLayout {
      Layout.fillWidth: true
      spacing: Style.spacing.sm

      Text {
        readonly property string fwLine: {
          if (!detailsRoot.detailsData) return ""
          var d = detailsRoot.detailsData
          var parts = []
          parts.push(strings.t("details.firmware") + ": " + String(d.firmware || "bios").toUpperCase())
          var tpmInfo = d.tpm && d.tpm.present
            ? (String(d.tpm.model || "TPM") + (d.tpm.version ? (" " + d.tpm.version) : ""))
            : strings.t("details.none")
          parts.push("TPM: " + tpmInfo)
          if (d.machine) parts.push(String(d.machine))
          return parts.join(" · ")
        }
        text: fwLine
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        font.family: detailsRoot.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: detailsRoot.secondaryColor
        Layout.fillWidth: true
      }

      // Guest IP addresses (gracefully "Unavailable" / "Inactive")
      Text {
        readonly property string ipLine: {
          if (!detailsRoot.detailsData) return ""
          var d = detailsRoot.detailsData
          var addrs = Array.isArray(d.ipAddresses) ? d.ipAddresses : []
          if (addrs.length > 0) {
            var formatted = []
            for (var i = 0; i < addrs.length; i++) {
              var a = addrs[i]
              formatted.push(String(a.ip) + "/" + String(a.prefix) + " (" + String(a.source) + ")")
            }
            return strings.t("details.ip") + ": " + formatted.join(", ")
          }
          var fallback = d.ipStatus === "inactive" ? strings.t("details.ipInactive") : strings.t("details.ipUnavailable")
          return strings.t("details.ip") + ": " + fallback
        }
        text: ipLine
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        font.family: detailsRoot.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: (detailsRoot.detailsData && Array.isArray(detailsRoot.detailsData.ipAddresses) && detailsRoot.detailsData.ipAddresses.length > 0)
          ? detailsRoot.accentColor
          : detailsRoot.secondaryColor
        Layout.fillWidth: true
      }

      // Network interfaces with per-MAC editing (Phase 3.4)
      Repeater {
        model: detailsRoot.netInterfacesList
        ColumnLayout {
          id: nicRow
          required property var modelData
          readonly property string nicMac: String(modelData.mac || "")
          readonly property bool isEditable: modelData.editable === true && nicMac !== ""
          readonly property bool canEditNow: isEditable
            && detailsRoot.mutationsAllowed
            && !detailsRoot.actionBusy
            && detailsRoot.netConfig !== null
            && ((detailsRoot.netConfig.canEditPersistent && modelData.persistentEditable)
              || (detailsRoot.netConfig.canEditLive && modelData.liveEditable))
          readonly property bool isSelectedForEdit: detailsRoot.editNetMac !== "" && detailsRoot.editNetMac === nicMac

          Layout.fillWidth: true
          spacing: Style.spacing.sm

          RowLayout {
            Layout.fillWidth: true
            spacing: Style.spacing.md

            Text {
              readonly property string netText: {
                var parts = [detailsRoot.strings.t("details.nic") + ": " + String(nicRow.modelData.type || "net")]
                if (nicRow.modelData.source) parts[0] += " (" + String(nicRow.modelData.source) + ")"
                if (nicRow.modelData.model) parts.push(String(nicRow.modelData.model))
                if (nicRow.nicMac !== "") parts.push(nicRow.nicMac)
                return parts.join(" · ")
              }
              text: netText
              textFormat: Text.PlainText
              wrapMode: Text.Wrap
              font.family: detailsRoot.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: detailsRoot.secondaryColor
              Layout.fillWidth: true
            }

            Rectangle {
              id: nicEditBtn
              visible: detailsRoot.netConfig !== null
              implicitWidth: nicEditTxt.implicitWidth + Style.space(10)
              implicitHeight: Style.space(22)
              radius: Style.cornerRadius
              opacity: nicRow.canEditNow ? 1.0 : 0.45
              color: nicRow.isSelectedForEdit
                ? Style.selectedFill
                : ((nicEditMouse.containsMouse && nicRow.canEditNow) ? Style.hoverFill : Style.normalFill)
              border.width: Style.normalBorderWidth
              border.color: nicRow.isSelectedForEdit ? detailsRoot.accentColor : Style.normalBorderColor

              Text {
                id: nicEditTxt
                anchors.centerIn: parent
                text: detailsRoot.strings.t("details.nicEdit")
                textFormat: Text.PlainText
                font.family: detailsRoot.fontFamily
                font.pixelSize: Style.font.bodySmall
                font.bold: nicRow.isSelectedForEdit
                color: nicRow.isSelectedForEdit ? detailsRoot.accentColor : detailsRoot.foreground
              }

              MouseArea {
                id: nicEditMouse
                anchors.fill: parent
                hoverEnabled: true
                cursorShape: nicRow.canEditNow ? Qt.PointingHandCursor : Qt.ArrowCursor
                onClicked: {
                  if (!nicRow.canEditNow) return
                  if (nicRow.isSelectedForEdit) detailsRoot._closeNetEditor()
                  else detailsRoot._openNetEditor(nicRow.modelData)
                }
              }

              PanelToolTip {
                visible: nicEditMouse.containsMouse && !nicRow.canEditNow && String(nicRow.modelData.unsupportedReason || "") !== ""
                text: String(nicRow.modelData.unsupportedReason || "")
              }
            }
          }

          Text {
            visible: nicRow.modelData.pendingNextBoot === true
            text: "  " + detailsRoot.strings.t("details.nicNextBootPending")
              .arg(String(nicRow.modelData.persistentType || ""))
              .arg(String(nicRow.modelData.persistentSource || ""))
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            font.family: detailsRoot.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: detailsRoot.accentColor
            Layout.fillWidth: true
          }
        }
      }

      // Inline Per-NIC Network Editor (MAC-targeted, dynamic networks & bridges, explicit scopes)
      Rectangle {
        id: netEditorBox
        visible: detailsRoot.editNetMac !== "" && detailsRoot.activeNetIface !== null && detailsRoot.netConfig !== null
        Layout.fillWidth: true
        implicitHeight: netEditorCol.implicitHeight + Style.space(12)
        radius: Style.cornerRadius
        color: Style.hoverFill
        border.width: Style.normalBorderWidth
        border.color: detailsRoot.accentColor

        readonly property bool canScopePersistent: !!(detailsRoot.netConfig && detailsRoot.netConfig.canEditPersistent
          && detailsRoot.activeNetIface && detailsRoot.activeNetIface.persistentEditable)
        readonly property bool canScopeLive: !!(detailsRoot.netConfig && detailsRoot.netConfig.canEditLive
          && detailsRoot.activeNetIface && detailsRoot.activeNetIface.liveEditable)
        readonly property bool canScopeBoth: canScopePersistent && canScopeLive
        readonly property bool wantPersistent: detailsRoot.editNetScope === "persistent" || detailsRoot.editNetScope === "live_and_persistent"
        readonly property bool wantLive: detailsRoot.editNetScope === "live" || detailsRoot.editNetScope === "live_and_persistent"

        readonly property var selectedNetObj: {
          if (detailsRoot.editNetType !== "network") return null
          for (var i = 0; i < detailsRoot.netAvailableNetworks.length; i++) {
            if (String(detailsRoot.netAvailableNetworks[i].name) === detailsRoot.editNetSource) return detailsRoot.netAvailableNetworks[i]
          }
          return null
        }
        readonly property var selectedBridgeObj: {
          if (detailsRoot.editNetType !== "bridge") return null
          for (var i = 0; i < detailsRoot.netAvailableBridges.length; i++) {
            if (String(detailsRoot.netAvailableBridges[i].name) === detailsRoot.editNetSource) return detailsRoot.netAvailableBridges[i]
          }
          return null
        }
        readonly property bool targetSourceValid: (detailsRoot.editNetType === "network" && selectedNetObj !== null)
          || (detailsRoot.editNetType === "bridge" && selectedBridgeObj !== null)
        readonly property bool blockedInactiveLiveNet: wantLive && detailsRoot.editNetType === "network"
          && selectedNetObj !== null && selectedNetObj.active !== true

        readonly property bool netChanged: {
          if (!detailsRoot.activeNetIface || !targetSourceValid) return false
          var pDiff = wantPersistent && (
            String(detailsRoot.activeNetIface.persistentType || "") !== detailsRoot.editNetType
            || String(detailsRoot.activeNetIface.persistentSource || "") !== detailsRoot.editNetSource
          )
          var lDiff = wantLive && (
            String(detailsRoot.activeNetIface.liveType || "") !== detailsRoot.editNetType
            || String(detailsRoot.activeNetIface.liveSource || "") !== detailsRoot.editNetSource
          )
          return pDiff || lDiff
        }

        readonly property bool canApplyNet: detailsRoot.mutationsAllowed
          && !detailsRoot.actionBusy
          && !detailsRoot.netExternalDrift
          && targetSourceValid
          && !blockedInactiveLiveNet
          && netChanged
          && ((wantPersistent ? canScopePersistent : true) && (wantLive ? canScopeLive : true))

        readonly property string netWarningText: {
          var warnings = []
          if (blockedInactiveLiveNet) {
            warnings.push(detailsRoot.strings.t("details.nicNetworkInactiveLiveErr").arg(detailsRoot.editNetSource))
          }
          if (wantLive) {
            warnings.push(detailsRoot.strings.t("details.nicLiveConnectivityWarn"))
          }
          if (!wantLive && detailsRoot.editNetType === "network" && selectedNetObj !== null && selectedNetObj.active !== true) {
            warnings.push(detailsRoot.strings.t("details.nicNetworkInactiveWarn").arg(detailsRoot.editNetSource))
          }
          if (detailsRoot.editNetType === "bridge" && selectedBridgeObj !== null && selectedBridgeObj.up !== true) {
            warnings.push(
              detailsRoot.strings.t("details.nicBridgeDownWarn")
                .arg(detailsRoot.editNetSource)
                .arg(String(selectedBridgeObj.operstate || "unknown"))
            )
          }
          return warnings.join("\n")
        }

        ColumnLayout {
          id: netEditorCol
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.verticalCenter: parent.verticalCenter
          anchors.leftMargin: Style.spacing.sm
          anchors.rightMargin: Style.spacing.sm
          spacing: Style.spacing.md

          Text {
            text: detailsRoot.strings.t("details.nic") + " " + detailsRoot.editNetMac + " →"
            textFormat: Text.PlainText
            font.family: detailsRoot.fontFamily
            font.pixelSize: Style.font.bodySmall
            font.bold: true
            color: detailsRoot.foreground
            Layout.fillWidth: true
          }

          // Scope selector (Persistent | Live | Live + Persistent)
          RowLayout {
            Layout.fillWidth: true
            spacing: Style.spacing.md

            Repeater {
              model: [
                { id: "persistent", label: detailsRoot.strings.t("details.scopePersistent"), enabled: netEditorBox.canScopePersistent },
                { id: "live", label: detailsRoot.strings.t("details.scopeLive"), enabled: netEditorBox.canScopeLive },
                { id: "live_and_persistent", label: detailsRoot.strings.t("details.scopeBoth"), enabled: netEditorBox.canScopeBoth }
              ]
              Rectangle {
                required property var modelData
                readonly property bool selected: detailsRoot.editNetScope === modelData.id
                implicitWidth: scNetLbl.implicitWidth + Style.space(10)
                implicitHeight: Style.space(24)
                radius: Style.cornerRadius
                opacity: modelData.enabled ? 1.0 : 0.4
                color: selected ? Style.selectedFill : Style.normalFill
                border.width: Style.normalBorderWidth
                border.color: selected ? detailsRoot.accentColor : Style.normalBorderColor

                Text {
                  id: scNetLbl
                  anchors.centerIn: parent
                  text: modelData.label
                  textFormat: Text.PlainText
                  font.family: detailsRoot.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  font.bold: selected
                  color: selected ? detailsRoot.accentColor : detailsRoot.foreground
                }
                MouseArea {
                  anchors.fill: parent
                  enabled: modelData.enabled
                  cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
                  onClicked: detailsRoot.editNetScope = modelData.id
                }
              }
            }
          }

          // Type selector (NAT / Network vs Host Bridge)
          RowLayout {
            Layout.fillWidth: true
            spacing: Style.spacing.md

            Repeater {
              model: [
                { id: "network", label: detailsRoot.strings.t("details.nicTypeNetwork") },
                { id: "bridge", label: detailsRoot.strings.t("details.nicTypeBridge") }
              ]
              Rectangle {
                required property var modelData
                readonly property bool selected: detailsRoot.editNetType === modelData.id
                implicitWidth: typeNetLbl.implicitWidth + Style.space(12)
                implicitHeight: Style.space(24)
                radius: Style.cornerRadius
                color: selected ? Style.selectedFill : Style.normalFill
                border.width: Style.normalBorderWidth
                border.color: selected ? detailsRoot.accentColor : Style.normalBorderColor

                Text {
                  id: typeNetLbl
                  anchors.centerIn: parent
                  text: modelData.label
                  textFormat: Text.PlainText
                  font.family: detailsRoot.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  font.bold: selected
                  color: selected ? detailsRoot.accentColor : detailsRoot.foreground
                }
                MouseArea {
                  anchors.fill: parent
                  cursorShape: Qt.PointingHandCursor
                  onClicked: detailsRoot._selectNetType(modelData.id)
                }
              }
            }
          }

          // Dynamically discovered sources (libvirt networks or host bridges)
          Flow {
            visible: (detailsRoot.editNetType === "network" && detailsRoot.netAvailableNetworks.length > 0)
              || (detailsRoot.editNetType === "bridge" && detailsRoot.netAvailableBridges.length > 0)
            Layout.fillWidth: true
            spacing: Style.spacing.md

            Repeater {
              model: detailsRoot.editNetType === "network"
                ? detailsRoot.netAvailableNetworks
                : detailsRoot.netAvailableBridges
              Rectangle {
                required property var modelData
                readonly property string srcName: String(modelData.name || "")
                readonly property bool selected: detailsRoot.editNetSource === srcName
                readonly property string statusTag: detailsRoot.editNetType === "network"
                  ? (modelData.active ? "active" : "inactive")
                  : String(modelData.operstate || "unknown")
                implicitWidth: srcChipTxt.implicitWidth + Style.space(12)
                implicitHeight: Style.space(24)
                radius: Style.cornerRadius
                color: selected ? Style.selectedFill : Style.normalFill
                border.width: Style.normalBorderWidth
                border.color: selected ? detailsRoot.accentColor : Style.normalBorderColor

                Text {
                  id: srcChipTxt
                  anchors.centerIn: parent
                  text: srcName + " (" + statusTag + ")"
                  textFormat: Text.PlainText
                  font.family: detailsRoot.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  font.bold: selected
                  color: selected ? detailsRoot.accentColor : detailsRoot.foreground
                }
                MouseArea {
                  anchors.fill: parent
                  cursorShape: Qt.PointingHandCursor
                  onClicked: detailsRoot.editNetSource = srcName
                }
              }
            }
          }

          Text {
            visible: (detailsRoot.editNetType === "network" && detailsRoot.netAvailableNetworks.length === 0)
              || (detailsRoot.editNetType === "bridge" && detailsRoot.netAvailableBridges.length === 0)
            text: detailsRoot.editNetType === "network"
              ? detailsRoot.strings.t("details.nicNoNetworks")
              : detailsRoot.strings.t("details.nicNoBridges")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            font.family: detailsRoot.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: detailsRoot.warningColor
            Layout.fillWidth: true
          }

          // External drift banner + Reload button
          RowLayout {
            visible: detailsRoot.netExternalDrift
            Layout.fillWidth: true
            spacing: Style.spacing.md

            Text {
              text: detailsRoot.strings.t("details.nicConfigChanged")
              textFormat: Text.PlainText
              wrapMode: Text.Wrap
              font.family: detailsRoot.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: detailsRoot.urgentColor
              Layout.fillWidth: true
            }

            Rectangle {
              implicitWidth: netReloadTxt.implicitWidth + Style.space(10)
              implicitHeight: Style.space(24)
              radius: Style.cornerRadius
              color: netReloadMouse.containsMouse ? Style.selectedFill : Style.normalFill
              border.width: Style.normalBorderWidth
              border.color: detailsRoot.warningColor

              Text {
                id: netReloadTxt
                anchors.centerIn: parent
                text: detailsRoot.strings.t("details.hwReload")
                textFormat: Text.PlainText
                font.family: detailsRoot.fontFamily
                font.pixelSize: Style.font.bodySmall
                font.bold: true
                color: detailsRoot.warningColor
              }
              MouseArea {
                id: netReloadMouse
                anchors.fill: parent
                hoverEnabled: true
                cursorShape: Qt.PointingHandCursor
                onClicked: detailsRoot._openNetEditor(detailsRoot.activeNetIface)
              }
            }
          }

          // Connectivity / inactive-network / bridge-down warning
          Text {
            visible: netEditorBox.netWarningText !== ""
            text: netEditorBox.netWarningText
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            font.family: detailsRoot.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: netEditorBox.blockedInactiveLiveNet ? detailsRoot.urgentColor : detailsRoot.warningColor
            Layout.fillWidth: true
          }

          RowLayout {
            Layout.fillWidth: true
            spacing: Style.spacing.md

            Item { Layout.fillWidth: true }

            Rectangle {
              implicitWidth: netCancelTxt.implicitWidth + Style.space(12)
              implicitHeight: Style.space(26)
              radius: Style.cornerRadius
              color: netCancelMouse.containsMouse ? Style.selectedFill : Style.normalFill
              border.width: Style.normalBorderWidth
              border.color: Style.normalBorderColor

              Text {
                id: netCancelTxt
                anchors.centerIn: parent
                text: detailsRoot.strings.t("action.cancel")
                textFormat: Text.PlainText
                font.family: detailsRoot.fontFamily
                font.pixelSize: Style.font.bodySmall
                color: detailsRoot.foreground
              }
              MouseArea {
                id: netCancelMouse
                anchors.fill: parent
                hoverEnabled: true
                cursorShape: Qt.PointingHandCursor
                onClicked: detailsRoot._closeNetEditor()
              }
            }

            Rectangle {
              id: netApplyBtn
              implicitWidth: netApplyTxt.implicitWidth + Style.space(12)
              implicitHeight: Style.space(26)
              radius: Style.cornerRadius
              opacity: netEditorBox.canApplyNet ? 1.0 : 0.45
              color: (netApplyMouse.containsMouse && netEditorBox.canApplyNet) ? Style.selectedFill : Style.normalFill
              border.width: Style.normalBorderWidth
              border.color: netEditorBox.canApplyNet
                ? (netEditorBox.wantLive ? detailsRoot.warningColor : detailsRoot.accentColor)
                : Style.normalBorderColor

              Text {
                id: netApplyTxt
                anchors.centerIn: parent
                text: detailsRoot.strings.t("details.nicApply")
                textFormat: Text.PlainText
                font.family: detailsRoot.fontFamily
                font.pixelSize: Style.font.bodySmall
                font.bold: netEditorBox.canApplyNet
                color: netEditorBox.canApplyNet
                  ? (netEditorBox.wantLive ? detailsRoot.warningColor : detailsRoot.accentColor)
                  : detailsRoot.foreground
              }
              MouseArea {
                id: netApplyMouse
                anchors.fill: parent
                enabled: netEditorBox.canApplyNet
                hoverEnabled: true
                cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
                onClicked: {
                  var curDesc = String(detailsRoot.activeNetIface.type || "") + ":" + String(detailsRoot.activeNetIface.source || "")
                  var liveChanging = netEditorBox.wantLive && (
                    String(detailsRoot.activeNetIface.liveType || "") !== detailsRoot.editNetType
                    || String(detailsRoot.activeNetIface.liveSource || "") !== detailsRoot.editNetSource
                  )
                  detailsRoot.interfaceNetworkApplyRequested(
                    detailsRoot.domainUuid,
                    detailsRoot.domainName,
                    detailsRoot.editNetMac,
                    detailsRoot.editNetScope,
                    detailsRoot.editNetType,
                    detailsRoot.editNetSource,
                    netEditorBox.wantPersistent ? detailsRoot._syncedNetFp : "",
                    netEditorBox.wantLive ? detailsRoot._syncedNetLiveFp : "",
                    curDesc,
                    liveChanging
                  )
                }
              }
            }
          }
        }
      }

      // Disks with allocation / capacity, missing-file indicator & per-disk relink trigger (Phase 3.3)
      Repeater {
        model: (detailsRoot.detailsData && Array.isArray(detailsRoot.detailsData.disks))
          ? detailsRoot.detailsData.disks
          : []
        ColumnLayout {
          id: diskRow
          required property var modelData
          readonly property string targetDev: String(modelData.target || "")
          readonly property bool isMissing: modelData.sourceExists === false
          readonly property bool isRelinkable: modelData.relinkable === true
          readonly property bool canRelinkNow: isRelinkable
            && detailsRoot.mutationsAllowed
            && !detailsRoot.actionBusy
            && detailsRoot.detailsData !== null
            && detailsRoot.detailsData.persistent === true
            && String(detailsRoot.detailsData.state || "") === "shutoff"
          readonly property bool isSelectedForRelink: detailsRoot.relinkTarget !== "" && detailsRoot.relinkTarget === targetDev

          Layout.fillWidth: true
          spacing: Style.spacing.sm

          RowLayout {
            Layout.fillWidth: true
            spacing: Style.spacing.md

            Text {
              readonly property string diskHeader: {
                var dev = diskRow.targetDev || "disk"
                var fmt = diskRow.modelData.driverType ? (" (" + String(diskRow.modelData.driverType) + ")") : ""
                var sizing = (diskRow.modelData.capacityBytes !== null && diskRow.modelData.capacityBytes !== undefined)
                  ? (" · " + detailsRoot.formatBytes(diskRow.modelData.allocationBytes) + " / " + detailsRoot.formatBytes(diskRow.modelData.capacityBytes))
                  : ""
                return detailsRoot.strings.t("details.disk") + ": " + dev + fmt + sizing
              }
              text: diskHeader
              textFormat: Text.PlainText
              wrapMode: Text.Wrap
              font.family: detailsRoot.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: detailsRoot.secondaryColor
              Layout.fillWidth: true
            }

            Rectangle {
              visible: diskRow.isMissing
              implicitWidth: missLbl.implicitWidth + Style.space(8)
              implicitHeight: Style.space(20)
              radius: Style.cornerRadius
              color: Style.normalFill
              border.width: Style.normalBorderWidth
              border.color: detailsRoot.urgentColor

              Text {
                id: missLbl
                anchors.centerIn: parent
                text: detailsRoot.strings.t("details.diskMissing")
                textFormat: Text.PlainText
                font.family: detailsRoot.fontFamily
                font.pixelSize: Style.font.bodySmall
                font.bold: true
                color: detailsRoot.urgentColor
              }
            }

            Rectangle {
              id: relinkToggleBtn
              visible: diskRow.isRelinkable
              implicitWidth: relinkToggleTxt.implicitWidth + Style.space(10)
              implicitHeight: Style.space(22)
              radius: Style.cornerRadius
              opacity: diskRow.canRelinkNow ? 1.0 : 0.45
              color: diskRow.isSelectedForRelink
                ? Style.selectedFill
                : ((relinkToggleMouse.containsMouse && diskRow.canRelinkNow) ? Style.hoverFill : Style.normalFill)
              border.width: Style.normalBorderWidth
              border.color: diskRow.isSelectedForRelink ? detailsRoot.accentColor : Style.normalBorderColor

              Text {
                id: relinkToggleTxt
                anchors.centerIn: parent
                text: detailsRoot.strings.t("details.diskRelink")
                textFormat: Text.PlainText
                font.family: detailsRoot.fontFamily
                font.pixelSize: Style.font.bodySmall
                font.bold: diskRow.isSelectedForRelink
                color: diskRow.isSelectedForRelink ? detailsRoot.accentColor : detailsRoot.foreground
              }

              MouseArea {
                id: relinkToggleMouse
                anchors.fill: parent
                hoverEnabled: true
                cursorShape: diskRow.canRelinkNow ? Qt.PointingHandCursor : Qt.ArrowCursor
                onClicked: {
                  if (!diskRow.canRelinkNow) return
                  if (diskRow.isSelectedForRelink) {
                    detailsRoot.relinkTarget = ""
                    detailsRoot.relinkOriginalSource = ""
                    relinkPathInput.text = ""
                  } else {
                    detailsRoot.relinkTarget = diskRow.targetDev
                    detailsRoot.relinkOriginalSource = String(diskRow.modelData.source || "")
                    relinkPathInput.text = String(diskRow.modelData.source || "")
                  }
                }
              }

              PanelToolTip {
                visible: relinkToggleMouse.containsMouse && !diskRow.canRelinkNow
                text: detailsRoot.strings.t("details.diskRelinkOfflineHint")
              }
            }
          }

          Text {
            visible: String(diskRow.modelData.source || "") !== ""
            text: "  " + String(diskRow.modelData.source || "")
            textFormat: Text.PlainText
            wrapMode: Text.WrapAnywhere
            font.family: detailsRoot.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: diskRow.isMissing ? detailsRoot.warningColor : detailsRoot.secondaryColor
            Layout.fillWidth: true
          }
        }
      }

      // Inline Multi-Disk Relink Editor (shown for the selected target disk)
      Rectangle {
        id: relinkEditorBox
        visible: detailsRoot.relinkTarget !== ""
        Layout.fillWidth: true
        implicitHeight: relinkCol.implicitHeight + Style.space(12)
        radius: Style.cornerRadius
        color: Style.hoverFill
        border.width: Style.normalBorderWidth
        border.color: detailsRoot.accentColor

        ColumnLayout {
          id: relinkCol
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.verticalCenter: parent.verticalCenter
          anchors.leftMargin: Style.spacing.sm
          anchors.rightMargin: Style.spacing.sm
          spacing: Style.spacing.md

          Text {
            text: detailsRoot.strings.t("details.disk") + " " + detailsRoot.relinkTarget + " →"
            textFormat: Text.PlainText
            font.family: detailsRoot.fontFamily
            font.pixelSize: Style.font.bodySmall
            font.bold: true
            color: detailsRoot.foreground
            Layout.fillWidth: true
          }

          RowLayout {
            Layout.fillWidth: true
            spacing: Style.spacing.md

            Rectangle {
              Layout.fillWidth: true
              implicitHeight: Style.space(28)
              radius: Style.cornerRadius
              color: Style.normalFill
              border.width: Style.normalBorderWidth
              border.color: relinkPathInput.activeFocus ? detailsRoot.accentColor : Style.normalBorderColor

              TextInput {
                id: relinkPathInput
                anchors.fill: parent
                anchors.leftMargin: Style.spacing.xs
                anchors.rightMargin: Style.spacing.xs
                verticalAlignment: Text.AlignVCenter
                font.family: detailsRoot.fontFamily
                font.pixelSize: Style.font.bodySmall
                color: detailsRoot.foreground
                selectionColor: detailsRoot.accentColor
                selectByMouse: true
                clip: true
                enabled: detailsRoot.mutationsAllowed && !detailsRoot.actionBusy

                Text {
                  visible: relinkPathInput.text.length === 0
                  anchors.fill: parent
                  verticalAlignment: Text.AlignVCenter
                  text: detailsRoot.strings.t("details.diskPathPlaceholder")
                  textFormat: Text.PlainText
                  elide: Text.ElideRight
                  font.family: detailsRoot.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: detailsRoot.secondaryColor
                  opacity: 0.7
                }
              }
            }

            Rectangle {
              visible: detailsRoot.filePickerAvailable
              implicitWidth: browseTxt.implicitWidth + Style.space(12)
              implicitHeight: Style.space(28)
              radius: Style.cornerRadius
              opacity: (!detailsRoot.actionBusy && detailsRoot.mutationsAllowed) ? 1.0 : 0.45
              color: browseMouse.containsMouse ? Style.selectedFill : Style.normalFill
              border.width: Style.normalBorderWidth
              border.color: Style.normalBorderColor

              Text {
                id: browseTxt
                anchors.centerIn: parent
                text: detailsRoot.strings.t("details.diskBrowse")
                textFormat: Text.PlainText
                font.family: detailsRoot.fontFamily
                font.pixelSize: Style.font.bodySmall
                color: detailsRoot.foreground
              }

              MouseArea {
                id: browseMouse
                anchors.fill: parent
                enabled: detailsRoot.mutationsAllowed && !detailsRoot.actionBusy
                hoverEnabled: true
                cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
                onClicked: {
                  relinkPathInput.focus = false
                  detailsRoot.diskPickerRequested(
                    detailsRoot.domainUuid,
                    detailsRoot.domainName,
                    detailsRoot.relinkTarget,
                    relinkPathInput.text !== "" ? relinkPathInput.text : detailsRoot.relinkOriginalSource
                  )
                }
              }
            }
          }

          RowLayout {
            Layout.fillWidth: true
            spacing: Style.spacing.md

            Item { Layout.fillWidth: true }

            Rectangle {
              implicitWidth: relinkCancelTxt.implicitWidth + Style.space(12)
              implicitHeight: Style.space(26)
              radius: Style.cornerRadius
              color: relinkCancelMouse.containsMouse ? Style.selectedFill : Style.normalFill
              border.width: Style.normalBorderWidth
              border.color: Style.normalBorderColor

              Text {
                id: relinkCancelTxt
                anchors.centerIn: parent
                text: detailsRoot.strings.t("action.cancel")
                textFormat: Text.PlainText
                font.family: detailsRoot.fontFamily
                font.pixelSize: Style.font.bodySmall
                color: detailsRoot.foreground
              }

              MouseArea {
                id: relinkCancelMouse
                anchors.fill: parent
                hoverEnabled: true
                cursorShape: Qt.PointingHandCursor
                onClicked: {
                  relinkPathInput.focus = false
                  detailsRoot.relinkTarget = ""
                  detailsRoot.relinkOriginalSource = ""
                  relinkPathInput.text = ""
                }
              }
            }

            Rectangle {
              id: relinkReviewBtn
              readonly property bool canReview: detailsRoot.mutationsAllowed
                && !detailsRoot.actionBusy
                && detailsRoot.relinkTarget !== ""
                && relinkPathInput.text.length > 0
                && relinkPathInput.text.charAt(0) === "/"

              implicitWidth: relinkReviewTxt.implicitWidth + Style.space(12)
              implicitHeight: Style.space(26)
              radius: Style.cornerRadius
              opacity: relinkReviewBtn.canReview ? 1.0 : 0.45
              color: (relinkReviewMouse.containsMouse && relinkReviewBtn.canReview) ? Style.selectedFill : Style.normalFill
              border.width: Style.normalBorderWidth
              border.color: relinkReviewBtn.canReview ? detailsRoot.accentColor : Style.normalBorderColor

              Text {
                id: relinkReviewTxt
                anchors.centerIn: parent
                text: detailsRoot.strings.t("details.diskReviewRelink")
                textFormat: Text.PlainText
                font.family: detailsRoot.fontFamily
                font.pixelSize: Style.font.bodySmall
                font.bold: relinkReviewBtn.canReview
                color: relinkReviewBtn.canReview ? detailsRoot.accentColor : detailsRoot.foreground
              }

              MouseArea {
                id: relinkReviewMouse
                anchors.fill: parent
                enabled: relinkReviewBtn.canReview
                hoverEnabled: true
                cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
                onClicked: {
                  relinkPathInput.focus = false
                  detailsRoot.diskRelinkInspectRequested(
                    detailsRoot.domainUuid,
                    detailsRoot.domainName,
                    detailsRoot.relinkTarget,
                    relinkPathInput.text
                  )
                }
              }
            }
          }
        }
      }
    }

    // ---- Compact Scrollable Live Stats Box (90px max height)
    Rectangle {
      visible: detailsRoot.statsData !== null && Array.isArray(detailsRoot.statsData.lines) && detailsRoot.statsData.lines.length > 0
      Layout.fillWidth: true
      implicitHeight: Math.min(Style.space(90), statsContent.implicitHeight + Style.space(10))
      radius: Style.cornerRadius
      color: Style.hoverFill
      border.width: Style.normalBorderWidth
      border.color: Style.normalBorderColor
      clip: true

      Flickable {
        anchors.fill: parent
        anchors.margins: Style.spacing.xs
        contentWidth: width
        contentHeight: statsContent.implicitHeight
        clip: true
        boundsBehavior: Flickable.StopAtBounds

        Text {
          id: statsContent
          width: parent.width
          text: (detailsRoot.statsData && Array.isArray(detailsRoot.statsData.lines))
            ? detailsRoot.statsData.lines.join("\n")
            : ""
          textFormat: Text.PlainText
          wrapMode: Text.WrapAnywhere
          font.family: detailsRoot.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: detailsRoot.secondaryColor
        }
      }
    }

    // ---- Snapshot Manager
    SnapshotManager {
      id: snapshotMgr
      Layout.fillWidth: true
      snapshotData: detailsRoot.snapshotData
      strings: detailsRoot.strings
      fontFamily: detailsRoot.fontFamily
      foreground: detailsRoot.foreground
      secondaryColor: detailsRoot.secondaryColor
      accentColor: detailsRoot.accentColor
      warningColor: detailsRoot.warningColor
      urgentColor: detailsRoot.urgentColor
      mutationsAllowed: detailsRoot.mutationsAllowed
      actionBusy: detailsRoot.actionBusy
      domainUuid: detailsRoot.domainUuid
      domainName: detailsRoot.domainName
      onCreateRequested: function(u, dn, sn, desc) { detailsRoot.snapshotCreateRequested(u, dn, sn, desc) }
      onRevertRequested: function(u, dn, sn, fp) { detailsRoot.snapshotRevertRequested(u, dn, sn, fp) }
      onDeleteRequested: function(u, dn, sn, fp) { detailsRoot.snapshotDeleteRequested(u, dn, sn, fp) }
    }
  }
}
