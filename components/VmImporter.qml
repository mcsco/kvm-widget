import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Ui
import "../BackendState.js" as BackendState

Rectangle {
  id: importer

  property var capabilities: null
  property bool capabilitiesLoading: false
  property string capabilitiesError: ""
  property var pickedImportFile: null // { path, seq }
  property var importPlan: null
  property string importPlanReqId: ""
  property bool importPlanLoading: false
  property string importPlanError: ""
  property var importJob: BackendState.createIdleImportJob()
  property bool mutationsAllowed: false
  property bool mockMode: false
  property bool filePickerAvailable: false
  property var strings: null
  property string fontFamily: Style.font.family
  property color foreground: "#ffffff"
  property color secondaryColor: "#b8b8b8"
  property color accentColor: "#55aaff"
  property color warningColor: "#ffaa00"
  property color urgentColor: "#ff5555"

  property string draftSourcePath: ""
  property string draftName: ""
  property bool draftConvertOnly: false
  property string draftPoolUuid: ""
  property string draftOsVariant: "generic"
  property string draftVcpus: "2"
  property string draftMemoryMiB: "2048"
  property string draftFirmware: "bios"
  property bool draftTpm: false
  property string draftDiskBus: "virtio"
  property string draftNetType: "network"
  property string draftNetSource: ""
  property string draftNicModel: "virtio"
  property int _lastPickedSeq: 0

  signal closeRequested()
  signal browseSourceRequested(string initialPath)
  signal inspectPlanRequested(var spec)
  signal startImportRequested(var spec, string planFingerprint)

  readonly property bool editingInput: sourceInput.activeFocus
    || nameInput.activeFocus
    || (!draftConvertOnly && (vcpusInput.activeFocus || ramInput.activeFocus || osInput.activeFocus))

  readonly property bool jobActive: BackendState.isImportJobActive(importJob)
  readonly property bool uefiAvailable: !!(capabilities && capabilities.uefiAvailable === true)
  readonly property bool swtpmAvailable: !!(capabilities && capabilities.swtpmAvailable === true)
  readonly property int hostMaxVcpus: (capabilities && capabilities.hostMaxVcpus > 0) ? Number(capabilities.hostMaxVcpus) : 0
  readonly property int hostTotalMemoryMiB: (capabilities && capabilities.hostTotalMemoryMiB > 0) ? Number(capabilities.hostTotalMemoryMiB) : 0
  readonly property var existingNames: (capabilities && Array.isArray(capabilities.existingDomainNames)) ? capabilities.existingDomainNames : []
  readonly property var allPools: (capabilities && Array.isArray(capabilities.pools)) ? capabilities.pools : []
  readonly property var usablePools: {
    var out = []
    for (var i = 0; i < allPools.length; i++) {
      if (allPools[i] && allPools[i].usableForCreation === true) out.push(allPools[i])
    }
    return out
  }
  readonly property var discoveredNetworks: (capabilities && Array.isArray(capabilities.networks)) ? capabilities.networks : []
  readonly property var discoveredBridges: (capabilities && Array.isArray(capabilities.bridges)) ? capabilities.bridges : []

  readonly property string trimmedName: draftName.trim()
  readonly property bool nameSyntaxValid: /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$/.test(trimmedName)
  readonly property bool nameDuplicate: !draftConvertOnly && trimmedName !== "" && existingNames.indexOf(trimmedName) >= 0
  readonly property int parsedVcpus: /^\d+$/.test(draftVcpus.trim()) ? parseInt(draftVcpus.trim(), 10) : 0
  readonly property int parsedMemoryMiB: /^\d+$/.test(draftMemoryMiB.trim()) ? parseInt(draftMemoryMiB.trim(), 10) : 0

  readonly property bool canInspect: !jobActive
    && !importPlanLoading
    && draftSourcePath.indexOf("/") === 0
    && nameSyntaxValid
    && !nameDuplicate
    && draftPoolUuid !== ""
    && (draftConvertOnly || (parsedVcpus >= 1 && parsedMemoryMiB >= 256 && draftNetSource !== ""))

  readonly property var currentSpec: ({
    convertOnly: draftConvertOnly,
    name: trimmedName,
    sourcePath: draftSourcePath,
    poolUuid: draftPoolUuid,
    osVariant: draftOsVariant.trim() !== "" ? draftOsVariant.trim() : "generic",
    vcpus: draftConvertOnly ? 2 : parsedVcpus,
    memoryMiB: draftConvertOnly ? 2048 : parsedMemoryMiB,
    firmware: draftFirmware,
    tpm: draftTpm,
    diskBus: draftDiskBus,
    networkType: draftNetType,
    networkSource: draftNetSource,
    nicModel: draftNicModel
  })

  readonly property bool planMatchesCurrent: BackendState.isMatchingImportPlan(importPlanReqId, currentSpec, importPlan)
  readonly property bool canCommitImport: !mockMode
    && mutationsAllowed
    && !jobActive
    && canInspect
    && BackendState.canCommitImportPlan(importPlanReqId, currentSpec, importPlan, importPlanLoading, importPlanError)

  readonly property bool hasSummarySpace: planMatchesCurrent
    && importPlan !== null
    && importPlan.spaceSummary !== null
    && importPlan.spaceSummary !== undefined
    && importPlan.spaceSummary.availableBytes !== null
    && importPlan.spaceSummary.availableBytes !== undefined
  readonly property string summarySpaceText: hasSummarySpace
    ? tr("importer.spaceSummary")
        .replace("%1", formatBytes(importPlan.spaceSummary.requiredBytes))
        .replace("%2", formatBytes(importPlan.spaceSummary.availableBytes))
    : ""

  function tr(key) {
    return strings ? strings.t(key) : key
  }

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

  function initializeDefaultsFromCapabilities() {
    if (!capabilities) return
    if (draftPoolUuid === "") {
      if (capabilities.usableCreationPool && capabilities.usableCreationPool.uuid) {
        draftPoolUuid = String(capabilities.usableCreationPool.uuid)
      } else if (usablePools.length > 0) {
        draftPoolUuid = String(usablePools[0].uuid || "")
      }
    }
    if (draftNetSource === "") {
      if (discoveredNetworks.length > 0) {
        draftNetType = "network"
        var chosen = discoveredNetworks[0]
        for (var i = 0; i < discoveredNetworks.length; i++) {
          if (discoveredNetworks[i] && discoveredNetworks[i].active === true) {
            chosen = discoveredNetworks[i]
            break
          }
        }
        draftNetSource = String(chosen.name || "")
      } else if (discoveredBridges.length > 0) {
        draftNetType = "bridge"
        draftNetSource = String(discoveredBridges[0].name || "")
      }
    }
  }

  function suggestNameFromPath(pathStr) {
    if (draftName.trim() !== "") return
    var base = String(pathStr || "").split("/").pop() || ""
    base = base.replace(/\.(ova|vmdk\.gz|vmdk)$/i, "")
    base = base.replace(/[^a-zA-Z0-9._-]+/g, "-").replace(/^[^a-zA-Z0-9]+/, "").slice(0, 60)
    if (/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$/.test(base)) {
      draftName = base
    }
  }

  onCapabilitiesChanged: initializeDefaultsFromCapabilities()

  onPickedImportFileChanged: {
    if (!pickedImportFile) return
    var seq = Number(pickedImportFile.seq || 0)
    if (seq <= 0 || seq === _lastPickedSeq) return
    _lastPickedSeq = seq
    // Preserve source path verbatim (no .trim() — paths may end in spaces).
    draftSourcePath = String(pickedImportFile.path || "")
    suggestNameFromPath(draftSourcePath)
  }

  Layout.fillWidth: true
  implicitHeight: col.implicitHeight + 2 * Style.spacing.xxl
  radius: Style.cornerRadius
  color: Style.normalFill
  border.width: Style.normalBorderWidth
  border.color: Style.normalBorderColor

  ColumnLayout {
    id: col
    anchors.left: parent.left
    anchors.right: parent.right
    anchors.verticalCenter: parent.verticalCenter
    anchors.leftMargin: Style.spacing.rowPaddingX
    anchors.rightMargin: Style.spacing.rowPaddingX
    spacing: Style.spacing.lg

    // ---- Header
    RowLayout {
      Layout.fillWidth: true
      spacing: Style.spacing.lg

      Text {
        Layout.fillWidth: true
        text: importer.tr("importer.title")
        textFormat: Text.PlainText
        font.family: importer.fontFamily
        font.pixelSize: Style.font.subtitle
        font.weight: Font.Bold
        color: importer.foreground
        elide: Text.ElideRight
      }

      Rectangle {
        implicitWidth: closeLbl.implicitWidth + Style.space(14)
        implicitHeight: Style.space(26)
        radius: Style.cornerRadius
        color: closeArea.containsMouse ? Style.hoverFill : "transparent"
        border.width: Style.normalBorderWidth
        border.color: Style.normalBorderColor

        Text {
          id: closeLbl
          anchors.centerIn: parent
          text: importer.tr("wizard.closeBtn")
          textFormat: Text.PlainText
          font.family: importer.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: importer.secondaryColor
        }

        MouseArea {
          id: closeArea
          anchors.fill: parent
          hoverEnabled: true
          cursorShape: Qt.PointingHandCursor
          onClicked: importer.closeRequested()
        }
      }
    }

    Text {
      visible: importer.capabilitiesLoading
      Layout.fillWidth: true
      text: importer.tr("wizard.loadingCaps")
      textFormat: Text.PlainText
      font.family: importer.fontFamily
      font.pixelSize: Style.font.bodySmall
      color: importer.secondaryColor
    }

    Text {
      visible: importer.capabilitiesError !== ""
      Layout.fillWidth: true
      text: importer.capabilitiesError
      textFormat: Text.PlainText
      font.family: importer.fontFamily
      font.pixelSize: Style.font.bodySmall
      color: importer.urgentColor
      wrapMode: Text.WordWrap
    }

    // ---- Source file path + Browse
    Text {
      text: importer.tr("importer.sourceLabel")
      textFormat: Text.PlainText
      font.family: importer.fontFamily
      font.pixelSize: Style.font.bodySmall
      color: importer.secondaryColor
    }

    RowLayout {
      Layout.fillWidth: true
      spacing: Style.spacing.md

      Rectangle {
        Layout.fillWidth: true
        implicitHeight: Style.space(32)
        radius: Style.cornerRadius
        color: Style.normalFill
        border.width: Style.normalBorderWidth
        border.color: sourceInput.activeFocus ? Style.focusBorderColor : Style.normalBorderColor

        TextInput {
          id: sourceInput
          anchors.fill: parent
          anchors.leftMargin: Style.space(8)
          anchors.rightMargin: Style.space(8)
          verticalAlignment: TextInput.AlignVCenter
          font.family: importer.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: importer.foreground
          selectionColor: importer.accentColor
          clip: true
          text: importer.draftSourcePath
          // Preserve source path verbatim (no .trim()).
          onTextEdited: {
            importer.draftSourcePath = text
            importer.suggestNameFromPath(text)
          }
          Text {
            anchors.fill: parent
            verticalAlignment: Text.AlignVCenter
            text: importer.tr("importer.sourcePlaceholder")
            textFormat: Text.PlainText
            font.family: importer.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: importer.secondaryColor
            opacity: 0.65
            visible: sourceInput.text === ""
          }
        }
      }

      Rectangle {
        visible: importer.filePickerAvailable
        implicitWidth: browseLbl.implicitWidth + Style.space(12)
        implicitHeight: Style.space(32)
        radius: Style.cornerRadius
        color: browseArea.containsMouse ? Style.hoverFill : Style.normalFill
        border.width: Style.normalBorderWidth
        border.color: Style.normalBorderColor

        Text {
          id: browseLbl
          anchors.centerIn: parent
          text: importer.tr("importer.browseSource")
          textFormat: Text.PlainText
          font.family: importer.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: importer.foreground
        }

        MouseArea {
          id: browseArea
          anchors.fill: parent
          hoverEnabled: true
          cursorShape: Qt.PointingHandCursor
          onClicked: importer.browseSourceRequested(importer.draftSourcePath)
        }
      }
    }

    // ---- Convert-only (--no-create) checkbox
    Rectangle {
      Layout.fillWidth: true
      implicitHeight: Math.max(Style.space(30), convertLabel.implicitHeight + 2 * Style.spacing.md)
      radius: Style.cornerRadius
      color: importer.draftConvertOnly
        ? Qt.rgba(importer.accentColor.r, importer.accentColor.g, importer.accentColor.b, 0.18)
        : Style.normalFill
      border.width: Style.normalBorderWidth
      border.color: importer.draftConvertOnly ? importer.accentColor : Style.normalBorderColor

      RowLayout {
        anchors.fill: parent
        anchors.leftMargin: Style.space(8)
        anchors.rightMargin: Style.space(8)
        Text {
          id: convertLabel
          Layout.fillWidth: true
          text: (importer.draftConvertOnly ? "☑ " : "☐ ") + importer.tr("importer.convertOnly")
          textFormat: Text.PlainText
          font.family: importer.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: importer.draftConvertOnly ? importer.accentColor : importer.foreground
          wrapMode: Text.Wrap
        }
      }

      MouseArea {
        anchors.fill: parent
        cursorShape: Qt.PointingHandCursor
        onClicked: importer.draftConvertOnly = !importer.draftConvertOnly
      }
    }

    // ---- VM / Image Name
    Text {
      text: importer.tr("wizard.vmNameLabel")
      textFormat: Text.PlainText
      font.family: importer.fontFamily
      font.pixelSize: Style.font.bodySmall
      color: importer.secondaryColor
    }

    Rectangle {
      Layout.fillWidth: true
      implicitHeight: Style.space(32)
      radius: Style.cornerRadius
      color: Style.normalFill
      border.width: Style.normalBorderWidth
      border.color: nameInput.activeFocus ? Style.focusBorderColor : Style.normalBorderColor

      TextInput {
        id: nameInput
        anchors.fill: parent
        anchors.leftMargin: Style.space(8)
        anchors.rightMargin: Style.space(8)
        verticalAlignment: TextInput.AlignVCenter
        font.family: importer.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: importer.foreground
        selectionColor: importer.accentColor
        clip: true
        text: importer.draftName
        onTextEdited: importer.draftName = text
        Text {
          anchors.fill: parent
          verticalAlignment: Text.AlignVCenter
          text: importer.tr("wizard.vmNamePlaceholder")
          textFormat: Text.PlainText
          font.family: importer.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: importer.secondaryColor
          opacity: 0.65
          visible: nameInput.text === ""
        }
      }
    }

    Text {
      visible: importer.draftName !== "" && !importer.nameSyntaxValid
      Layout.fillWidth: true
      text: importer.tr("wizard.vmNameInvalid")
      textFormat: Text.PlainText
      font.family: importer.fontFamily
      font.pixelSize: Style.font.bodySmall
      color: importer.urgentColor
      wrapMode: Text.WordWrap
    }

    Text {
      visible: importer.nameDuplicate
      Layout.fillWidth: true
      text: importer.tr("wizard.vmNameExists")
      textFormat: Text.PlainText
      font.family: importer.fontFamily
      font.pixelSize: Style.font.bodySmall
      color: importer.urgentColor
      wrapMode: Text.WordWrap
    }

    // ---- Target Storage Pool
    Text {
      text: importer.tr("wizard.poolLabel")
      textFormat: Text.PlainText
      font.family: importer.fontFamily
      font.pixelSize: Style.font.bodySmall
      color: importer.secondaryColor
    }

    Text {
      visible: importer.usablePools.length === 0
      Layout.fillWidth: true
      text: importer.tr("wizard.noUsablePool")
      textFormat: Text.PlainText
      font.family: importer.fontFamily
      font.pixelSize: Style.font.bodySmall
      color: importer.urgentColor
      wrapMode: Text.WordWrap
    }

    Repeater {
      model: importer.usablePools
      delegate: Rectangle {
        required property var modelData
        readonly property string pUuid: String(modelData.uuid || "")
        readonly property bool selected: pUuid === importer.draftPoolUuid

        Layout.fillWidth: true
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        color: selected
          ? Qt.rgba(importer.accentColor.r, importer.accentColor.g, importer.accentColor.b, 0.2)
          : Style.normalFill
        border.width: Style.normalBorderWidth
        border.color: selected ? importer.accentColor : Style.normalBorderColor

        RowLayout {
          anchors.fill: parent
          anchors.leftMargin: Style.space(8)
          anchors.rightMargin: Style.space(8)
          spacing: Style.spacing.md

          Text {
            text: String(modelData.name || "")
            textFormat: Text.PlainText
            font.family: importer.fontFamily
            font.pixelSize: Style.font.bodySmall
            font.weight: selected ? Font.DemiBold : Font.Normal
            color: selected ? importer.accentColor : importer.foreground
          }

          Text {
            Layout.fillWidth: true
            text: String(modelData.targetPath || "")
            textFormat: Text.PlainText
            font.family: importer.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: importer.secondaryColor
            elide: Text.ElideMiddle
          }

          Text {
            text: importer.formatBytes(modelData.availableBytes)
            textFormat: Text.PlainText
            font.family: importer.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: importer.secondaryColor
          }
        }

        MouseArea {
          anchors.fill: parent
          cursorShape: Qt.PointingHandCursor
          onClicked: importer.draftPoolUuid = pUuid
        }
      }
    }

    // ---- VM Settings (hidden in Convert-Only mode)
    ColumnLayout {
      visible: !importer.draftConvertOnly
      Layout.fillWidth: true
      spacing: Style.spacing.md

      RowLayout {
        Layout.fillWidth: true
        spacing: Style.spacing.lg

        ColumnLayout {
          Layout.preferredWidth: Style.space(82)
          spacing: Style.space(2)
          Text {
            text: importer.tr("wizard.vcpusLabel")
            textFormat: Text.PlainText
            font.family: importer.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: importer.secondaryColor
          }
          Rectangle {
            Layout.fillWidth: true
            implicitHeight: Style.space(30)
            radius: Style.cornerRadius
            color: Style.normalFill
            border.width: Style.normalBorderWidth
            border.color: vcpusInput.activeFocus ? Style.focusBorderColor : Style.normalBorderColor
            TextInput {
              id: vcpusInput
              anchors.fill: parent
              anchors.leftMargin: Style.space(6)
              anchors.rightMargin: Style.space(6)
              verticalAlignment: TextInput.AlignVCenter
              font.family: importer.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: importer.foreground
              text: importer.draftVcpus
              onTextEdited: importer.draftVcpus = text
            }
          }
        }

        ColumnLayout {
          Layout.preferredWidth: Style.space(104)
          spacing: Style.space(2)
          Text {
            text: importer.tr("wizard.ramLabel")
            textFormat: Text.PlainText
            font.family: importer.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: importer.secondaryColor
          }
          Rectangle {
            Layout.fillWidth: true
            implicitHeight: Style.space(30)
            radius: Style.cornerRadius
            color: Style.normalFill
            border.width: Style.normalBorderWidth
            border.color: ramInput.activeFocus ? Style.focusBorderColor : Style.normalBorderColor
            TextInput {
              id: ramInput
              anchors.fill: parent
              anchors.leftMargin: Style.space(6)
              anchors.rightMargin: Style.space(6)
              verticalAlignment: TextInput.AlignVCenter
              font.family: importer.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: importer.foreground
              text: importer.draftMemoryMiB
              onTextEdited: importer.draftMemoryMiB = text
            }
          }
        }

        ColumnLayout {
          Layout.fillWidth: true
          spacing: Style.space(2)
          Text {
            text: importer.tr("wizard.osSearchLabel")
            textFormat: Text.PlainText
            font.family: importer.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: importer.secondaryColor
          }
          Rectangle {
            Layout.fillWidth: true
            implicitHeight: Style.space(30)
            radius: Style.cornerRadius
            color: Style.normalFill
            border.width: Style.normalBorderWidth
            border.color: osInput.activeFocus ? Style.focusBorderColor : Style.normalBorderColor
            TextInput {
              id: osInput
              anchors.fill: parent
              anchors.leftMargin: Style.space(6)
              anchors.rightMargin: Style.space(6)
              verticalAlignment: TextInput.AlignVCenter
              font.family: importer.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: importer.foreground
              text: importer.draftOsVariant
              onTextEdited: importer.draftOsVariant = text
            }
          }
        }
      }

      RowLayout {
        Layout.fillWidth: true
        spacing: Style.spacing.md

        Repeater {
          model: ["bios", "uefi"]
          delegate: Rectangle {
            required property string modelData
            readonly property bool allowed: modelData === "bios" || importer.uefiAvailable
            readonly property bool selected: importer.draftFirmware === modelData
            Layout.fillWidth: true
            implicitHeight: Style.space(28)
            radius: Style.cornerRadius
            opacity: allowed ? 1.0 : 0.45
            color: selected
              ? Qt.rgba(importer.accentColor.r, importer.accentColor.g, importer.accentColor.b, 0.2)
              : Style.normalFill
            border.width: Style.normalBorderWidth
            border.color: selected ? importer.accentColor : Style.normalBorderColor
            Text {
              anchors.centerIn: parent
              text: modelData.toUpperCase()
              textFormat: Text.PlainText
              font.family: importer.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: selected ? importer.accentColor : importer.foreground
            }
            MouseArea {
              anchors.fill: parent
              enabled: allowed
              cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
              onClicked: importer.draftFirmware = modelData
            }
          }
        }

        Rectangle {
          Layout.fillWidth: true
          implicitHeight: Style.space(28)
          radius: Style.cornerRadius
          opacity: importer.swtpmAvailable ? 1.0 : 0.45
          color: importer.draftTpm
            ? Qt.rgba(importer.accentColor.r, importer.accentColor.g, importer.accentColor.b, 0.2)
            : Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: importer.draftTpm ? importer.accentColor : Style.normalBorderColor
          Text {
            anchors.centerIn: parent
            text: (importer.draftTpm ? "☑ " : "☐ ") + "TPM 2.0"
            textFormat: Text.PlainText
            font.family: importer.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: importer.draftTpm ? importer.accentColor : importer.foreground
          }
          MouseArea {
            anchors.fill: parent
            enabled: importer.swtpmAvailable
            cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
            onClicked: importer.draftTpm = !importer.draftTpm
          }
        }
      }

      // Network selector
      RowLayout {
        Layout.fillWidth: true
        spacing: Style.spacing.md

        Repeater {
          model: [
            { id: "network", label: importer.tr("wizard.netTypeNat") },
            { id: "bridge", label: importer.tr("wizard.netTypeBridge") }
          ]
          delegate: Rectangle {
            required property var modelData
            readonly property bool selected: importer.draftNetType === modelData.id
            Layout.fillWidth: true
            implicitHeight: Style.space(28)
            radius: Style.cornerRadius
            color: selected
              ? Qt.rgba(importer.accentColor.r, importer.accentColor.g, importer.accentColor.b, 0.2)
              : Style.normalFill
            border.width: Style.normalBorderWidth
            border.color: selected ? importer.accentColor : Style.normalBorderColor
            Text {
              anchors.centerIn: parent
              text: modelData.label
              textFormat: Text.PlainText
              font.family: importer.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: selected ? importer.accentColor : importer.foreground
            }
            MouseArea {
              anchors.fill: parent
              cursorShape: Qt.PointingHandCursor
              onClicked: {
                importer.draftNetType = modelData.id
                if (modelData.id === "network") {
                  importer.draftNetSource = importer.discoveredNetworks.length > 0 ? String(importer.discoveredNetworks[0].name || "") : ""
                } else {
                  importer.draftNetSource = importer.discoveredBridges.length > 0 ? String(importer.discoveredBridges[0].name || "") : ""
                }
              }
            }
          }
        }
      }

      Repeater {
        model: importer.draftNetType === "network" ? importer.discoveredNetworks : importer.discoveredBridges
        delegate: Rectangle {
          required property var modelData
          readonly property string srcName: String(modelData.name || "")
          readonly property bool selected: srcName === importer.draftNetSource
          readonly property bool isUp: importer.draftNetType === "network" ? (modelData.active === true) : (modelData.up === true)
          Layout.fillWidth: true
          implicitHeight: Style.space(28)
          radius: Style.cornerRadius
          color: selected
            ? Qt.rgba(importer.accentColor.r, importer.accentColor.g, importer.accentColor.b, 0.2)
            : Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: selected ? importer.accentColor : Style.normalBorderColor

          RowLayout {
            anchors.fill: parent
            anchors.leftMargin: Style.space(8)
            anchors.rightMargin: Style.space(8)
            Text {
              Layout.fillWidth: true
              text: srcName + (modelData.bridge ? (" (" + String(modelData.bridge) + ")") : "")
              textFormat: Text.PlainText
              font.family: importer.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: selected ? importer.accentColor : importer.foreground
              elide: Text.ElideRight
            }
            Text {
              text: importer.draftNetType === "network" ? (isUp ? "active" : "inactive") : String(modelData.operstate || (isUp ? "up" : "down"))
              textFormat: Text.PlainText
              font.family: importer.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: isUp ? importer.accentColor : importer.warningColor
            }
          }

          MouseArea {
            anchors.fill: parent
            cursorShape: Qt.PointingHandCursor
            onClicked: importer.draftNetSource = srcName
          }
        }
      }
    }

    // ---- Plan validation results
    Text {
      visible: importer.importPlanLoading
      Layout.fillWidth: true
      text: importer.tr("importer.inspecting")
      textFormat: Text.PlainText
      font.family: importer.fontFamily
      font.pixelSize: Style.font.bodySmall
      color: importer.accentColor
    }

    Text {
      visible: importer.importPlanError !== ""
      Layout.fillWidth: true
      text: importer.importPlanError
      textFormat: Text.PlainText
      font.family: importer.fontFamily
      font.pixelSize: Style.font.bodySmall
      color: importer.urgentColor
      wrapMode: Text.WordWrap
    }

    Text {
      visible: importer.mockMode
      Layout.fillWidth: true
      text: importer.tr("importer.mockDisabled")
      textFormat: Text.PlainText
      font.family: importer.fontFamily
      font.pixelSize: Style.font.bodySmall
      color: importer.warningColor
      wrapMode: Text.WordWrap
    }

    ColumnLayout {
      visible: importer.planMatchesCurrent && importer.importPlan !== null
      Layout.fillWidth: true
      spacing: Style.space(2)

      Text {
        visible: importer.importPlan && importer.importPlan.sourceInfo
        Layout.fillWidth: true
        text: importer.tr("importer.sourceSummary")
          .replace("%1", (importer.importPlan && importer.importPlan.sourceInfo) ? String(importer.importPlan.sourceInfo.kind || "") : "")
          .replace("%2", (importer.importPlan && importer.importPlan.sourceInfo) ? importer.formatBytes(importer.importPlan.sourceInfo.sizeBytes) : "—")
        textFormat: Text.PlainText
        font.family: importer.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: importer.secondaryColor
      }

      Text {
        visible: importer.importPlan && importer.importPlan.destDiskPath
        Layout.fillWidth: true
        text: importer.tr("importer.destSummary").replace("%1", importer.importPlan ? String(importer.importPlan.destDiskPath || "") : "")
        textFormat: Text.PlainText
        font.family: importer.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: importer.secondaryColor
        wrapMode: Text.WrapAnywhere
      }

      Text {
        visible: importer.hasSummarySpace
        Layout.fillWidth: true
        text: importer.summarySpaceText
        textFormat: Text.PlainText
        font.family: importer.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: importer.secondaryColor
      }

      Repeater {
        model: (importer.importPlan && Array.isArray(importer.importPlan.blockers)) ? importer.importPlan.blockers : []
        delegate: Text {
          required property string modelData
          Layout.fillWidth: true
          text: "• " + modelData
          textFormat: Text.PlainText
          font.family: importer.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: importer.urgentColor
          wrapMode: Text.WordWrap
        }
      }

      Repeater {
        model: (importer.importPlan && Array.isArray(importer.importPlan.warnings)) ? importer.importPlan.warnings : []
        delegate: Text {
          required property string modelData
          Layout.fillWidth: true
          text: "⚠ " + modelData
          textFormat: Text.PlainText
          font.family: importer.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: importer.warningColor
          wrapMode: Text.WordWrap
        }
      }
    }

    // ---- Footer buttons: Validate Plan + Start Import / Convert to QCOW2
    RowLayout {
      Layout.fillWidth: true
      spacing: Style.spacing.md

      Rectangle {
        implicitWidth: inspectLbl.implicitWidth + Style.space(16)
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        opacity: importer.canInspect ? 1.0 : 0.45
        color: (inspectArea.containsMouse && importer.canInspect) ? Style.hoverFill : "transparent"
        border.width: Style.normalBorderWidth
        border.color: Style.normalBorderColor

        Text {
          id: inspectLbl
          anchors.centerIn: parent
          text: importer.tr("importer.inspectBtn")
          textFormat: Text.PlainText
          font.family: importer.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: importer.foreground
        }

        MouseArea {
          id: inspectArea
          anchors.fill: parent
          enabled: importer.canInspect
          hoverEnabled: true
          cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
          onClicked: importer.inspectPlanRequested(importer.currentSpec)
        }
      }

      Item { Layout.fillWidth: true }

      Rectangle {
        implicitWidth: startLbl.implicitWidth + Style.space(18)
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        opacity: importer.canCommitImport ? 1.0 : 0.45
        color: importer.canCommitImport
          ? (startArea.containsMouse ? Qt.rgba(importer.accentColor.r, importer.accentColor.g, importer.accentColor.b, 0.35) : Qt.rgba(importer.accentColor.r, importer.accentColor.g, importer.accentColor.b, 0.22))
          : "transparent"
        border.width: Style.normalBorderWidth
        border.color: importer.canCommitImport ? importer.accentColor : Style.normalBorderColor

        Text {
          id: startLbl
          anchors.centerIn: parent
          text: importer.draftConvertOnly ? importer.tr("importer.convertBtn") : importer.tr("importer.startBtn")
          textFormat: Text.PlainText
          font.family: importer.fontFamily
          font.pixelSize: Style.font.bodySmall
          font.weight: Font.Bold
          color: importer.canCommitImport ? importer.accentColor : importer.secondaryColor
        }

        MouseArea {
          id: startArea
          anchors.fill: parent
          enabled: importer.canCommitImport
          hoverEnabled: true
          cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
          onClicked: {
            if (!importer.canCommitImport) return
            importer.startImportRequested(importer.currentSpec, String(importer.importPlan.planFingerprint || ""))
          }
        }
      }
    }
  }
}
