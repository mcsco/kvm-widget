import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Commons as Commons
import qs.Ui

Rectangle {
  id: card

  required property var domain
  required property var strings
  required property string fontFamily
  required property color foreground
  required property color secondaryColor
  required property color accentColor
  required property color warningColor
  required property color urgentColor
  required property bool mutationsAllowed
  required property bool consoleAllowed
  required property bool actionBusy
  required property string pendingAction
  property var reconcileInfo: null // { action, name, phase, startedAtMs, deadlineMs } | null
  property bool overflowOpen: false
  property bool expanded: false
  property var detailsData: null
  property var statsData: null
  property var snapshotData: null
  property var snapshotCount: domain.snapshotCount
  property bool detailsLoading: false
  property string detailsError: ""
  property var hardwareReconcileInfo: null
  property bool filePickerAvailable: false
  property var pickedDiskSelection: null
  property var lastAppliedNetworkResult: null
  property bool cloneActive: false
  property bool cloneLocked: false

  readonly property bool editingInput: expanded && detailsLoader.item && detailsLoader.item.editingInput === true

  signal actionRequested(string uuid, string name, string action)
  signal destructiveRequested(string uuid, string name, string action, bool persistent)
  signal overflowToggled(string uuid)
  signal expandToggled(string uuid)
  signal autostartToggled(string uuid, string name, bool enabled)
  signal hardwareRequested(string uuid, string name, string scope, int vcpus, int memoryMiB, string configFingerprint, string liveFingerprint)
  signal hardwareReconcileDismissed(string uuid)
  signal diskPickerRequested(string uuid, string name, string targetDev, string initialPath)
  signal diskRelinkInspectRequested(string uuid, string name, string targetDev, string newPath)
  signal interfaceNetworkApplyRequested(string uuid, string name, string mac, string scope, string newType, string newSource, string configFingerprint, string liveFingerprint, string currentDesc, bool interruptsConnectivity)
  signal cloneInspectRequested(string uuid, string name, string newName, string storageDir)
  signal snapshotCreateRequested(string uuid, string name, string snapName, string description)
  signal snapshotRevertRequested(string uuid, string name, string snapName, string fingerprint)
  signal snapshotDeleteRequested(string uuid, string name, string snapName, string fingerprint)

  readonly property string domUuid: String(domain.uuid || "")
  readonly property string domName: String(domain.name || domUuid)
  readonly property string domState: String(domain.state || "nostate")
  readonly property bool isPending: pendingAction !== ""
  readonly property string reconcilePhase: reconcileInfo ? String(reconcileInfo.phase || "") : ""
  readonly property string reconcileAction: reconcileInfo ? String(reconcileInfo.action || "") : ""
  readonly property bool isAwaitingReconcile: reconcilePhase === "awaiting" || reconcilePhase === "connection_lost"
  readonly property bool isShutdownStalled: reconcilePhase === "stalled" && reconcileAction === "shutdown"

  readonly property bool isRunningLike: domState === "running" || domState === "blocked" || domState === "shutdown"
  readonly property bool isPausedLike: domState === "paused" || domState === "pmsuspended"
  readonly property bool isStoppedLike: domState === "shutoff" || domState === "crashed" || domState === "nostate"
  readonly property bool isPersistent: domain.persistent !== false
  readonly property bool hasGraphics: domain.hasGraphics === true

  // Visibly disable mutation controls whenever the global backend action process is busy,
  // this VM has a pending call, an async lifecycle call is awaiting reconciliation, or
  // this VM is the active clone source/destination.
  readonly property bool canMutate: mutationsAllowed && !actionBusy && !isPending && !isAwaitingReconcile && !cloneLocked
  // Confirmed force-off remains available even while graceful shutdown is awaiting or stalled (unless clone-locked).
  readonly property bool canForceOff: mutationsAllowed && !actionBusy && !isPending && !cloneLocked
  readonly property bool canConsole: consoleAllowed && !actionBusy && !isPending && hasGraphics && (isRunningLike || isPausedLike)
  readonly property bool hasOverflowActions: isRunningLike || isPausedLike || (isStoppedLike && isPersistent)

  readonly property color stateColor: {
    if (isShutdownStalled) return warningColor
    if (domState === "running") return accentColor
    if (domState === "paused" || domState === "pmsuspended" || domState === "shutdown") return warningColor
    if (domState === "crashed") return urgentColor
    return secondaryColor
  }

  readonly property string stateLabel: strings.t("vm.state." + domState, strings.t("vm.state.nostate"))

  readonly property string subtitleLine: {
    if (cloneLocked) return strings.t("clone.lockedSubtitle")
    if (isPending) return strings.t("action.working")
    if (reconcilePhase === "connection_lost") return strings.t("reconcile.connectionLost")
    if (isShutdownStalled) return strings.t("reconcile.stalledShutdown")
    if (reconcilePhase === "awaiting" && reconcileAction === "shutdown") return strings.t("reconcile.awaitingShutdown")
    if (reconcilePhase === "awaiting" && reconcileAction === "reboot") return strings.t("reconcile.awaitingReboot")
    var parts = [stateLabel]
    var vcpus = Number(domain.vcpus || 0)
    var memMiB = Number(domain.memoryMiB || 0)
    if (vcpus > 0) parts.push(String(vcpus) + " vCPU")
    if (memMiB >= 1024) {
      var gib = Math.round((memMiB / 1024) * 10) / 10
      parts.push(String(gib) + " GiB")
    } else if (memMiB > 0) {
      parts.push(String(memMiB) + " MiB")
    }
    return parts.join(" · ")
  }

  readonly property string footerMeta: {
    var parts = [isPersistent ? strings.t("vm.persistent") : strings.t("vm.transient")]
    if (domain.firmware) parts.push(String(domain.firmware).toUpperCase())
    if (domain.osName) parts.push(String(domain.osName))
    if (domain.autostart === true) parts.push(strings.t("vm.autostart"))
    if (Number.isInteger(snapshotCount) && snapshotCount >= 0) {
      parts.push(strings.tn("vm.snapshots", snapshotCount).arg(snapshotCount))
    }
    return parts.join(" · ")
  }

  implicitHeight: cardColumn.implicitHeight + 2 * Style.spacing.xxl
  radius: Style.cornerRadius
  color: Style.normalFill
  border.width: Style.normalBorderWidth
  border.color: isShutdownStalled
    ? warningColor
    : ((isPending || isAwaitingReconcile || expanded) ? accentColor : Style.normalBorderColor)

  ColumnLayout {
    id: cardColumn
    anchors.left: parent.left
    anchors.right: parent.right
    anchors.verticalCenter: parent.verticalCenter
    anchors.leftMargin: Style.spacing.rowPaddingX
    anchors.rightMargin: Style.spacing.rowPaddingX
    spacing: Style.spacing.lg

    // ---- Title + State summary + Expand chevron
    RowLayout {
      Layout.fillWidth: true
      spacing: Style.spacing.lg

      Text {
        text: card.domState === "running" ? "●" : (card.isPausedLike ? "◐" : (card.domState === "crashed" ? "!" : "○"))
        textFormat: Text.PlainText
        font.family: card.fontFamily
        font.pixelSize: Style.font.body
        font.bold: true
        color: card.stateColor
      }

      ColumnLayout {
        Layout.fillWidth: true
        spacing: Style.spacing.xs

        Text {
          text: card.domName
          textFormat: Text.PlainText
          font.family: card.fontFamily
          font.pixelSize: Style.font.title
          font.bold: true
          color: card.foreground
          elide: Text.ElideRight
          Layout.fillWidth: true
        }

        Text {
          text: card.subtitleLine
          textFormat: Text.PlainText
          font.family: card.fontFamily
          font.pixelSize: Style.font.body
          color: card.isShutdownStalled
            ? card.warningColor
            : ((card.isPending || card.isAwaitingReconcile) ? card.accentColor : card.secondaryColor)
          elide: Text.ElideRight
          Layout.fillWidth: true
        }
      }

      // Details expand/collapse toggle
      Rectangle {
        implicitWidth: Style.space(32)
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        color: expandMouse.containsMouse ? Style.hoverFill : "transparent"

        Text {
          anchors.centerIn: parent
          text: card.expanded ? "▾" : "›"
          textFormat: Text.PlainText
          font.family: card.fontFamily
          font.pixelSize: Style.font.title
          color: card.expanded ? card.accentColor : card.secondaryColor
        }

        MouseArea {
          id: expandMouse
          anchors.fill: parent
          hoverEnabled: true
          cursorShape: Qt.PointingHandCursor
          onClicked: card.expandToggled(card.domUuid)
        }

        PanelToolTip {
          visible: expandMouse.containsMouse
          text: card.expanded ? strings.t("details.hide") : strings.t("details.show")
        }
      }
    }

    // ---- State-Aware Action Controls
    RowLayout {
      Layout.fillWidth: true
      spacing: Style.spacing.lg

      // Stopped -> Start
      Rectangle {
        visible: card.isStoppedLike
        implicitWidth: startRow.implicitWidth + 2 * Style.spacing.controlPaddingX
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        opacity: card.canMutate ? 1.0 : 0.45
        color: (startMouse.containsMouse && card.canMutate) ? Style.hoverFill : Style.normalFill
        border.width: Style.normalBorderWidth
        border.color: card.canMutate ? card.accentColor : Style.normalBorderColor

        RowLayout {
          id: startRow
          anchors.centerIn: parent
          spacing: Style.spacing.md

          Text {
            text: "\uf04b"
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.body
            color: card.accentColor
          }
          Text {
            text: strings.t("action.start")
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.body
            font.bold: true
            color: card.foreground
          }
        }

        MouseArea {
          id: startMouse
          anchors.fill: parent
          enabled: card.canMutate
          hoverEnabled: true
          cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
          onClicked: card.actionRequested(card.domUuid, card.domName, "start")
        }
      }

      // Stalled shutdown -> explicit confirmed Force off shortcut
      Rectangle {
        visible: card.isRunningLike && card.isShutdownStalled
        implicitWidth: stalledForceRow.implicitWidth + 2 * Style.spacing.controlPaddingX
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        opacity: card.canForceOff ? 1.0 : 0.45
        color: (stalledForceMouse.containsMouse && card.canForceOff) ? Style.hoverFill : Style.normalFill
        border.width: Style.normalBorderWidth
        border.color: card.canForceOff ? card.urgentColor : Style.normalBorderColor

        RowLayout {
          id: stalledForceRow
          anchors.centerIn: parent
          spacing: Style.spacing.md

          Text {
            text: "\uf011"
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.body
            color: card.urgentColor
          }
          Text {
            text: strings.t("action.forceOff")
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.body
            font.bold: true
            color: card.urgentColor
          }
        }

        MouseArea {
          id: stalledForceMouse
          anchors.fill: parent
          enabled: card.canForceOff
          hoverEnabled: true
          cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
          onClicked: card.destructiveRequested(card.domUuid, card.domName, "force_off", card.isPersistent)
        }
      }

      // Running -> Shutdown (explicit label + warning color)
      Rectangle {
        visible: card.isRunningLike && !card.isShutdownStalled
        implicitWidth: shutRow.implicitWidth + 2 * Style.spacing.controlPaddingX
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        opacity: card.canMutate ? 1.0 : 0.45
        color: (shutMouse.containsMouse && card.canMutate) ? Style.hoverFill : Style.normalFill
        border.width: Style.normalBorderWidth
        border.color: card.canMutate ? card.warningColor : Style.normalBorderColor

        RowLayout {
          id: shutRow
          anchors.centerIn: parent
          spacing: Style.spacing.md

          Text {
            text: "\uf011"
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.body
            color: card.warningColor
          }
          Text {
            text: strings.t("action.shutdown")
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.body
            font.bold: true
            color: card.warningColor
          }
        }

        MouseArea {
          id: shutMouse
          anchors.fill: parent
          enabled: card.canMutate
          hoverEnabled: true
          cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
          onClicked: card.actionRequested(card.domUuid, card.domName, "shutdown")
        }
      }

      // Running -> Reboot
      Rectangle {
        visible: card.domState === "running" || card.domState === "blocked"
        implicitWidth: Style.space(32)
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        opacity: card.canMutate ? 1.0 : 0.45
        color: (rebootMouse.containsMouse && card.canMutate) ? Style.hoverFill : Style.normalFill
        border.width: Style.normalBorderWidth
        border.color: (rebootMouse.containsMouse && card.canMutate) ? Style.hoverBorderColor : Style.normalBorderColor

        Text {
          anchors.centerIn: parent
          text: "\uf021"
          textFormat: Text.PlainText
          font.family: card.fontFamily
          font.pixelSize: Style.font.body
          color: card.foreground
        }

        MouseArea {
          id: rebootMouse
          anchors.fill: parent
          enabled: card.canMutate
          hoverEnabled: true
          cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
          onClicked: card.actionRequested(card.domUuid, card.domName, "reboot")
        }

        PanelToolTip {
          visible: rebootMouse.containsMouse
          text: strings.t("action.reboot")
        }
      }

      // Running -> Pause (suspend)
      Rectangle {
        visible: card.domState === "running" || card.domState === "blocked"
        implicitWidth: Style.space(32)
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        opacity: card.canMutate ? 1.0 : 0.45
        color: (pauseMouse.containsMouse && card.canMutate) ? Style.hoverFill : Style.normalFill
        border.width: Style.normalBorderWidth
        border.color: (pauseMouse.containsMouse && card.canMutate) ? Style.hoverBorderColor : Style.normalBorderColor

        Text {
          anchors.centerIn: parent
          text: "\uf04c"
          textFormat: Text.PlainText
          font.family: card.fontFamily
          font.pixelSize: Style.font.body
          color: card.foreground
        }

        MouseArea {
          id: pauseMouse
          anchors.fill: parent
          enabled: card.canMutate
          hoverEnabled: true
          cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
          onClicked: card.actionRequested(card.domUuid, card.domName, "suspend")
        }

        PanelToolTip {
          visible: pauseMouse.containsMouse
          text: strings.t("action.suspend")
        }
      }

      // Paused / Suspended -> Resume
      Rectangle {
        visible: card.isPausedLike
        implicitWidth: resumeRow.implicitWidth + 2 * Style.spacing.controlPaddingX
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        opacity: card.canMutate ? 1.0 : 0.45
        color: (resumeMouse.containsMouse && card.canMutate) ? Style.hoverFill : Style.normalFill
        border.width: Style.normalBorderWidth
        border.color: card.canMutate ? card.accentColor : Style.normalBorderColor

        RowLayout {
          id: resumeRow
          anchors.centerIn: parent
          spacing: Style.spacing.md

          Text {
            text: "\uf04b"
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.body
            color: card.accentColor
          }
          Text {
            text: strings.t("action.resume")
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.body
            font.bold: true
            color: card.foreground
          }
        }

        MouseArea {
          id: resumeMouse
          anchors.fill: parent
          enabled: card.canMutate
          hoverEnabled: true
          cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
          onClicked: card.actionRequested(card.domUuid, card.domName, "resume")
        }
      }

      // Active with graphics -> Console
      Rectangle {
        visible: (card.isRunningLike || card.isPausedLike) && card.hasGraphics
        implicitWidth: consoleRow.implicitWidth + 2 * Style.spacing.controlPaddingX
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        opacity: card.canConsole ? 1.0 : 0.45
        color: (consoleMouse.containsMouse && card.canConsole) ? Style.hoverFill : Style.normalFill
        border.width: Style.normalBorderWidth
        border.color: (consoleMouse.containsMouse && card.canConsole) ? Style.hoverBorderColor : Style.normalBorderColor

        RowLayout {
          id: consoleRow
          anchors.centerIn: parent
          spacing: Style.spacing.md

          Text {
            text: "\uf108"
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.body
            color: card.foreground
          }
          Text {
            text: strings.t("action.console")
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.body
            color: card.foreground
          }
        }

        MouseArea {
          id: consoleMouse
          anchors.fill: parent
          enabled: card.canConsole
          hoverEnabled: true
          cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
          onClicked: card.actionRequested(card.domUuid, card.domName, "console")
        }

        PanelToolTip {
          visible: consoleMouse.containsMouse
          text: strings.t("action.console")
        }
      }

      Item { Layout.fillWidth: true }

      // Overflow menu trigger (⋮) for destructive operations
      Rectangle {
        visible: card.hasOverflowActions
        readonly property bool overflowEnabled: (card.isRunningLike || card.isPausedLike) ? card.canForceOff : card.canMutate
        implicitWidth: Style.space(32)
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        opacity: overflowEnabled ? 1.0 : 0.45
        color: card.overflowOpen ? Style.selectedFill : ((moreMouse.containsMouse && overflowEnabled) ? Style.hoverFill : "transparent")
        border.width: card.overflowOpen ? Style.normalBorderWidth : 0
        border.color: Style.selectedBorderColor

        Text {
          anchors.centerIn: parent
          text: "\uf142"
          textFormat: Text.PlainText
          font.family: card.fontFamily
          font.pixelSize: Style.font.body
          color: card.foreground
        }

        MouseArea {
          id: moreMouse
          anchors.fill: parent
          enabled: parent.overflowEnabled
          hoverEnabled: true
          cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
          onClicked: card.overflowToggled(card.domUuid)
        }

        PanelToolTip {
          visible: moreMouse.containsMouse
          text: strings.t("action.more")
        }
      }
    }

    // ---- Inline Overflow Destructive Menu (storage deletion disabled in preview; delegate to virt-manager)
    Rectangle {
      readonly property bool menuEnabled: (card.isRunningLike || card.isPausedLike) ? card.canForceOff : card.canMutate
      visible: card.overflowOpen && menuEnabled && card.hasOverflowActions
      Layout.fillWidth: true
      implicitHeight: overflowCol.implicitHeight + 2 * Style.spacing.md
      radius: Style.cornerRadius
      color: Style.hoverFill
      border.width: Style.normalBorderWidth
      border.color: Style.normalBorderColor

      ColumnLayout {
        id: overflowCol
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.verticalCenter: parent.verticalCenter
        anchors.leftMargin: Style.spacing.sm
        anchors.rightMargin: Style.spacing.sm
        spacing: Style.spacing.md

        // Active domain -> Force off (destroy)
        Rectangle {
          visible: card.isRunningLike || card.isPausedLike
          Layout.fillWidth: true
          implicitHeight: Style.space(30)
          radius: Style.cornerRadius
          color: forceMouse.containsMouse ? Style.selectedFill : "transparent"

          Text {
            anchors.verticalCenter: parent.verticalCenter
            anchors.left: parent.left
            anchors.leftMargin: Style.spacing.md
            text: strings.t("action.forceOff")
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.body
            color: card.urgentColor
          }

          MouseArea {
            id: forceMouse
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: card.destructiveRequested(card.domUuid, card.domName, "force_off", card.isPersistent)
          }
        }

        // Stopped persistent domain -> Undefine (keep disk)
        Rectangle {
          visible: card.isStoppedLike && card.isPersistent
          Layout.fillWidth: true
          implicitHeight: Style.space(30)
          radius: Style.cornerRadius
          color: undefMouse.containsMouse ? Style.selectedFill : "transparent"

          Text {
            anchors.verticalCenter: parent.verticalCenter
            anchors.left: parent.left
            anchors.leftMargin: Style.spacing.md
            text: strings.t("action.undefine")
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.body
            color: card.warningColor
          }

          MouseArea {
            id: undefMouse
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: card.destructiveRequested(card.domUuid, card.domName, "undefine", card.isPersistent)
          }
        }

        // Note delegating disk deletion to virt-manager while Undefine + delete storage is disabled
        Text {
          visible: card.isStoppedLike && card.isPersistent
          text: strings.t("action.deleteStorageDelegated")
          textFormat: Text.PlainText
          wrapMode: Text.Wrap
          font.family: card.fontFamily
          font.pixelSize: Style.font.body
          color: card.secondaryColor
          Layout.fillWidth: true
          Layout.leftMargin: Style.spacing.md
          Layout.rightMargin: Style.spacing.md
          Layout.bottomMargin: Style.spacing.xxs
        }
      }
    }

    // ---- High-contrast Footer Metadata (never displays misleading OS: hvm)
    Text {
      text: card.footerMeta
      textFormat: Text.PlainText
      font.family: card.fontFamily
      font.pixelSize: Style.font.bodySmall
      color: card.secondaryColor
      elide: Text.ElideRight
      Layout.fillWidth: true
    }

    // ---- Lazy Expandable Details, Live Stats & Snapshots Drawer
    Loader {
      id: detailsLoader
      active: card.expanded
      visible: active
      Layout.fillWidth: true
      sourceComponent: Component {
        VmDetails {
          width: detailsLoader.width
          detailsData: card.detailsData
          statsData: card.statsData
          snapshotData: card.snapshotData
          loading: card.detailsLoading
          errorText: card.detailsError
          strings: card.strings
          fontFamily: card.fontFamily
          foreground: card.foreground
          secondaryColor: card.secondaryColor
          accentColor: card.accentColor
          warningColor: card.warningColor
          urgentColor: card.urgentColor
          mutationsAllowed: card.mutationsAllowed && !card.cloneLocked
          actionBusy: card.actionBusy
          hardwareReconcileInfo: card.hardwareReconcileInfo
          filePickerAvailable: card.filePickerAvailable
          pickedDiskSelection: card.pickedDiskSelection
          lastAppliedNetworkResult: card.lastAppliedNetworkResult
          cloneActive: card.cloneActive
          domainUuid: card.domUuid
          domainName: card.domName
          onAutostartToggled: function(u, n, en) { card.autostartToggled(u, n, en) }
          onHardwareRequested: function(u, n, sc, vc, mem, cfgFp, liveFp) { card.hardwareRequested(u, n, sc, vc, mem, cfgFp, liveFp) }
          onHardwareReconcileDismissed: function(u) { card.hardwareReconcileDismissed(u) }
          onDiskPickerRequested: function(u, n, td, ip) { card.diskPickerRequested(u, n, td, ip) }
          onDiskRelinkInspectRequested: function(u, n, td, np) { card.diskRelinkInspectRequested(u, n, td, np) }
          onInterfaceNetworkApplyRequested: function(u, n, m, sc, nt, ns, cfp, lfp, curD, ic) { card.interfaceNetworkApplyRequested(u, n, m, sc, nt, ns, cfp, lfp, curD, ic) }
          onCloneInspectRequested: function(u, n, nn, sd) { card.cloneInspectRequested(u, n, nn, sd) }
          onSnapshotCreateRequested: function(u, n, sn, desc) { card.snapshotCreateRequested(u, n, sn, desc) }
          onSnapshotRevertRequested: function(u, n, sn, fp) { card.snapshotRevertRequested(u, n, sn, fp) }
          onSnapshotDeleteRequested: function(u, n, sn, fp) { card.snapshotDeleteRequested(u, n, sn, fp) }
        }
      }
    }
  }
}
