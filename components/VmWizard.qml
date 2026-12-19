import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Ui
import "../BackendState.js" as BackendState

Rectangle {
  id: wizard

  property var capabilities: null
  property bool capabilitiesLoading: false
  property string capabilitiesError: ""
  property var osVariants: null
  property bool osSearchLoading: false
  property var isoDiagnostics: null
  property bool isoDiagLoading: false
  property var pickedIsoFile: null // { path, seq }
  property var createPlan: null
  property string createPlanReqId: ""
  property bool createPlanLoading: false
  property string createPlanError: ""
  property var createJob: BackendState.createIdleCreateVmJob()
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

  property int step: 0 // 0=General, 1=Resources, 2=Storage, 3=Network, 4=Summary
  property string draftName: ""
  property string draftOsSearch: ""
  property string draftOsVariant: "generic"
  property string draftOsName: tr("wizard.genericOs")
  property string draftOsFamily: "other"
  property string draftVcpus: "2"
  property string draftMemoryMiB: "2048"
  property string draftFirmware: "bios"
  property bool draftTpm: false
  property string draftPoolUuid: ""
  property string draftDiskSizeGiB: "20"
  property string draftDiskBus: "virtio"
  property string draftIsoPath: ""
  property string draftNetType: "network"
  property string draftNetSource: ""
  property string draftNicModel: "virtio"
  property string osDefaultsHint: ""
  property var osDefaultsWarnings: []
  property bool _initializedFromCaps: false
  property int _lastPickedIsoSeq: 0

  signal closeRequested()
  signal searchOsVariantsRequested(string query)
  signal browseIsoRequested(string initialPath)
  signal diagnoseIsoRequested(string isoPath)
  signal inspectPlanRequested(var spec)
  signal startCreateRequested(var spec, string planFingerprint)
  signal cancelCreateRequested()
  signal dismissCreateJobRequested()
  signal copyRequested(string text)

  readonly property bool editingInput: (step === 0 && (vmNameInput.activeFocus || osSearchInput.activeFocus))
    || (step === 1 && (vcpusInput.activeFocus || ramInput.activeFocus))
    || (step === 2 && (diskSizeInput.activeFocus || isoPathInput.activeFocus))

  readonly property bool jobActive: BackendState.isCreateVmJobActive(createJob)
  readonly property bool uefiAvailable: !!(capabilities && capabilities.uefiAvailable === true)
  readonly property bool swtpmAvailable: !!(capabilities && capabilities.swtpmAvailable === true)
  readonly property bool virtInstallAvailable: !capabilities || capabilities.virtInstallAvailable !== false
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
  readonly property var visibleOsVariants: {
    if (osSearchLoading) return []
    if (Array.isArray(osVariants)) return osVariants
    if (draftOsSearch.trim() !== "") return []
    return capabilities && Array.isArray(capabilities.osVariants) ? capabilities.osVariants : []
  }

  readonly property string trimmedName: draftName.trim()
  readonly property bool nameSyntaxValid: /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$/.test(trimmedName)
  readonly property bool nameDuplicate: trimmedName !== "" && existingNames.indexOf(trimmedName) >= 0
  readonly property int parsedVcpus: /^\d+$/.test(draftVcpus.trim()) ? parseInt(draftVcpus.trim(), 10) : 0
  readonly property int parsedMemoryMiB: /^\d+$/.test(draftMemoryMiB.trim()) ? parseInt(draftMemoryMiB.trim(), 10) : 0
  readonly property int parsedDiskGiB: /^\d+$/.test(draftDiskSizeGiB.trim()) ? parseInt(draftDiskSizeGiB.trim(), 10) : 0

  readonly property bool step0Valid: nameSyntaxValid && !nameDuplicate && draftOsVariant !== ""
  readonly property bool step1Valid: parsedVcpus >= 1
    && (hostMaxVcpus <= 0 || parsedVcpus <= hostMaxVcpus)
    && parsedMemoryMiB >= 256
    && (hostTotalMemoryMiB <= 0 || parsedMemoryMiB <= hostTotalMemoryMiB)
    && (draftFirmware === "bios" || (draftFirmware === "uefi" && uefiAvailable))
    && (!draftTpm || swtpmAvailable)
  readonly property bool step2Valid: draftPoolUuid !== ""
    && parsedDiskGiB >= 1 && parsedDiskGiB <= 16384
    && draftIsoPath.indexOf("/") === 0
  readonly property bool step3Valid: draftNetSource !== ""

  readonly property var currentSpec: ({
    name: trimmedName,
    osVariant: draftOsVariant,
    vcpus: parsedVcpus,
    memoryMiB: parsedMemoryMiB,
    firmware: draftFirmware,
    tpm: draftTpm,
    poolUuid: draftPoolUuid,
    diskSizeGiB: parsedDiskGiB,
    diskBus: draftDiskBus,
    isoPath: draftIsoPath,
    networkType: draftNetType,
    networkSource: draftNetSource,
    nicModel: draftNicModel
  })

  readonly property bool planMatchesCurrent: BackendState.isMatchingCreatePlan(createPlanReqId, currentSpec, createPlan)
  readonly property bool canCommitCreate: !mockMode
    && mutationsAllowed
    && !jobActive
    && BackendState.canCommitCreatePlan(createPlanReqId, currentSpec, createPlan, createPlanLoading, createPlanError)

  readonly property bool isWin11Selected: _isWin11OrNewer(draftOsVariant)
  readonly property bool hasSummarySpace: planMatchesCurrent
    && createPlan !== null
    && createPlan.spaceSummary !== null
    && createPlan.spaceSummary !== undefined
    && createPlan.spaceSummary.availableBytes !== null
    && createPlan.spaceSummary.availableBytes !== undefined
  readonly property string summarySpaceText: hasSummarySpace
    ? tr("wizard.summarySpace")
        .replace("%1", formatBytes(createPlan.spaceSummary.requiredBytes))
        .replace("%2", formatBytes(createPlan.spaceSummary.availableBytes))
    : ""

  readonly property var activeIsoDiag: (isoDiagnostics && BackendState.sameLocalPath(isoDiagnostics.path, draftIsoPath))
    ? isoDiagnostics
    : null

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

  function _isWindowsOs(shortId, family) {
    var fam = String(family || "").toLowerCase()
    var sid = String(shortId || "").toLowerCase()
    return fam.indexOf("win") === 0 || sid.indexOf("win") === 0
  }

  function _isWin11OrNewer(shortId) {
    var sid = String(shortId || "").toLowerCase()
    return sid.indexOf("win11") === 0 || sid.indexOf("win2k22") === 0 || sid.indexOf("win2k25") === 0
  }

  function selectOsVariant(shortId, displayName, family) {
    draftOsVariant = String(shortId || "generic")
    draftOsName = String(displayName || draftOsVariant)
    draftOsFamily = String(family || "other")
    var isWin = _isWindowsOs(draftOsVariant, draftOsFamily)
    var warnings = []
    if (isWin) {
      draftDiskBus = "sata"
      draftNicModel = "e1000e"
      if (parsedMemoryMiB < 4096 && (hostTotalMemoryMiB <= 0 || hostTotalMemoryMiB >= 4096)) {
        draftMemoryMiB = "4096"
      }
      if (parsedDiskGiB < 64) {
        draftDiskSizeGiB = "64"
      }
      if (_isWin11OrNewer(draftOsVariant)) {
        draftFirmware = uefiAvailable ? "uefi" : "bios"
        draftTpm = swtpmAvailable
        if (!uefiAvailable) warnings.push(tr("wizard.win11Uefi"))
        if (!swtpmAvailable) warnings.push(tr("wizard.win11Tpm"))
      }
      warnings.push(tr("wizard.windowsDrivers"))
    } else {
      draftDiskBus = "virtio"
      draftNicModel = "virtio"
      draftFirmware = uefiAvailable ? "uefi" : "bios"
      draftTpm = false
    }
    osDefaultsWarnings = warnings
    osDefaultsHint = tr("wizard.osDefaultsHint")
      .replace("%1", draftDiskBus)
      .replace("%2", draftNicModel)
      .replace("%3", draftFirmware.toUpperCase() + (draftTpm ? " + TPM 2.0" : ""))
  }

  function initializeDefaultsFromCapabilities() {
    if (!capabilities) return
    if (!_initializedFromCaps) {
      _initializedFromCaps = true
      if (uefiAvailable) draftFirmware = "uefi"
      if (hostMaxVcpus > 0 && parsedVcpus > hostMaxVcpus) draftVcpus = String(Math.max(1, hostMaxVcpus))
      if (hostTotalMemoryMiB > 0 && parsedMemoryMiB > hostTotalMemoryMiB) {
        draftMemoryMiB = String(Math.max(256, Math.floor(hostTotalMemoryMiB / 2)))
      }
    }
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

  function goToStep(targetStep) {
    if (targetStep < 0 || targetStep > 4) return
    step = targetStep
    if (step === 4) {
      inspectPlanRequested(currentSpec)
    }
  }

  function stepCanAdvance() {
    if (step === 0) return step0Valid
    if (step === 1) return step1Valid
    if (step === 2) return step2Valid
    if (step === 3) return step3Valid
    return false
  }

  function resetWizard() {
    step = 0
    draftName = ""
    draftOsSearch = ""
    draftOsVariant = "generic"
    draftOsName = tr("wizard.genericOs")
    draftOsFamily = "other"
    draftVcpus = "2"
    draftMemoryMiB = "2048"
    draftFirmware = uefiAvailable ? "uefi" : "bios"
    draftTpm = false
    draftDiskSizeGiB = "20"
    draftDiskBus = "virtio"
    draftIsoPath = ""
    draftNicModel = "virtio"
    osDefaultsHint = ""
    osDefaultsWarnings = []
    draftPoolUuid = ""
    draftNetSource = ""
    _initializedFromCaps = false
    initializeDefaultsFromCapabilities()
  }

  onCapabilitiesChanged: initializeDefaultsFromCapabilities()

  onPickedIsoFileChanged: {
    if (!pickedIsoFile) return
    var seq = Number(pickedIsoFile.seq || 0)
    if (seq <= 0 || seq === _lastPickedIsoSeq) return
    _lastPickedIsoSeq = seq
    draftIsoPath = String(pickedIsoFile.path || "")
    if (draftIsoPath !== "") {
      diagnoseIsoRequested(draftIsoPath)
    }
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

    // ---- Header row
    RowLayout {
      Layout.fillWidth: true
      spacing: Style.spacing.lg

      Text {
        Layout.fillWidth: true
        text: wizard.tr("wizard.title")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.subtitle
        font.weight: Font.Bold
        color: wizard.foreground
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
          text: wizard.tr("wizard.closeBtn")
          textFormat: Text.PlainText
          font.family: wizard.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: wizard.secondaryColor
        }

        MouseArea {
          id: closeArea
          anchors.fill: parent
          hoverEnabled: true
          cursorShape: Qt.PointingHandCursor
          onClicked: wizard.closeRequested()
        }
      }
    }

    // ---- Step indicator strip
    RowLayout {
      Layout.fillWidth: true
      spacing: Style.spacing.md

      Repeater {
        model: [
          wizard.tr("wizard.stepGeneral"),
          wizard.tr("wizard.stepResources"),
          wizard.tr("wizard.stepStorage"),
          wizard.tr("wizard.stepNetwork"),
          wizard.tr("wizard.stepSummary")
        ]

        delegate: Rectangle {
          required property int index
          required property string modelData
          Layout.fillWidth: true
          implicitWidth: stepText.implicitWidth + 2 * Style.spacing.sm
          implicitHeight: Style.space(26)
          radius: Style.cornerRadius
          color: wizard.step === index ? Qt.rgba(wizard.accentColor.r, wizard.accentColor.g, wizard.accentColor.b, 0.2) : "transparent"
          border.width: Style.normalBorderWidth
          border.color: wizard.step === index ? wizard.accentColor : Style.normalBorderColor

          Text {
            id: stepText
            anchors.centerIn: parent
            width: parent.width - 2 * Style.spacing.sm
            horizontalAlignment: Text.AlignHCenter
            text: String(index + 1) + ". " + modelData
            textFormat: Text.PlainText
            font.family: wizard.fontFamily
            font.pixelSize: Style.font.bodySmall
            font.weight: wizard.step === index ? Font.DemiBold : Font.Normal
            color: wizard.step === index ? wizard.accentColor : wizard.secondaryColor
            elide: Text.ElideRight
          }

          MouseArea {
            anchors.fill: parent
            enabled: index <= wizard.step && !wizard.jobActive
            cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
            onClicked: wizard.goToStep(index)
          }
        }
      }
    }

    // ---- Loading / capabilities error / missing virt-install banners
    Text {
      visible: wizard.capabilitiesLoading
      Layout.fillWidth: true
      text: wizard.tr("wizard.loadingCaps")
      textFormat: Text.PlainText
      font.family: wizard.fontFamily
      font.pixelSize: Style.font.bodySmall
      color: wizard.secondaryColor
    }

    Text {
      visible: wizard.capabilitiesError !== ""
      Layout.fillWidth: true
      text: wizard.capabilitiesError
      textFormat: Text.PlainText
      font.family: wizard.fontFamily
      font.pixelSize: Style.font.bodySmall
      color: wizard.urgentColor
      wrapMode: Text.WordWrap
    }

    Text {
      visible: !wizard.capabilitiesLoading && !wizard.virtInstallAvailable
      Layout.fillWidth: true
      text: wizard.tr("wizard.virtInstallMissing")
      textFormat: Text.PlainText
      font.family: wizard.fontFamily
      font.pixelSize: Style.font.bodySmall
      color: wizard.urgentColor
      wrapMode: Text.WordWrap
    }

    // ================================================================
    // STEP 0: GENERAL (VM Name + OS Variant)
    // ================================================================
    ColumnLayout {
      visible: wizard.step === 0
      Layout.fillWidth: true
      spacing: Style.spacing.md

      Text {
        text: wizard.tr("wizard.vmNameLabel")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.secondaryColor
      }

      Rectangle {
        Layout.fillWidth: true
        implicitHeight: Style.space(32)
        radius: Style.cornerRadius
        color: Style.normalFill
        border.width: Style.normalBorderWidth
        border.color: vmNameInput.activeFocus ? Style.focusBorderColor : Style.normalBorderColor

        TextInput {
          id: vmNameInput
          anchors.fill: parent
          anchors.leftMargin: Style.space(8)
          anchors.rightMargin: Style.space(8)
          verticalAlignment: TextInput.AlignVCenter
          font.family: wizard.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: wizard.foreground
          selectionColor: wizard.accentColor
          clip: true
          text: wizard.draftName
          onTextEdited: wizard.draftName = text
          Text {
            anchors.fill: parent
            verticalAlignment: Text.AlignVCenter
            text: wizard.tr("wizard.vmNamePlaceholder")
            textFormat: Text.PlainText
            font.family: wizard.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: wizard.secondaryColor
            opacity: 0.65
            visible: vmNameInput.text === ""
          }
        }
      }

      Text {
        visible: wizard.draftName !== "" && !wizard.nameSyntaxValid
        Layout.fillWidth: true
        text: wizard.tr("wizard.vmNameInvalid")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.urgentColor
        wrapMode: Text.WordWrap
      }

      Text {
        visible: wizard.nameDuplicate
        Layout.fillWidth: true
        text: wizard.tr("wizard.vmNameExists")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.urgentColor
        wrapMode: Text.WordWrap
      }

      Text {
        text: wizard.tr("wizard.osSearchLabel")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.secondaryColor
      }

      Rectangle {
        Layout.fillWidth: true
        implicitHeight: Style.space(32)
        radius: Style.cornerRadius
        color: Style.normalFill
        border.width: Style.normalBorderWidth
        border.color: osSearchInput.activeFocus ? Style.focusBorderColor : Style.normalBorderColor

        TextInput {
          id: osSearchInput
          anchors.fill: parent
          anchors.leftMargin: Style.space(8)
          anchors.rightMargin: Style.space(8)
          verticalAlignment: TextInput.AlignVCenter
          font.family: wizard.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: wizard.foreground
          selectionColor: wizard.accentColor
          clip: true
          text: wizard.draftOsSearch
          onTextEdited: {
            wizard.draftOsSearch = text
            wizard.searchOsVariantsRequested(text)
          }
          Text {
            anchors.fill: parent
            verticalAlignment: Text.AlignVCenter
            text: wizard.tr("wizard.osSearchPlaceholder")
            textFormat: Text.PlainText
            font.family: wizard.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: wizard.secondaryColor
            opacity: 0.65
            visible: osSearchInput.text === ""
          }
        }
      }

      Text {
        Layout.fillWidth: true
        text: wizard.tr("wizard.osSelected").replace("%1", wizard.draftOsName).replace("%2", wizard.draftOsVariant)
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.accentColor
        elide: Text.ElideRight
      }

      Rectangle {
        Layout.fillWidth: true
        implicitHeight: Math.min(Style.space(116), osListCol.implicitHeight + Style.space(8))
        radius: Style.cornerRadius
        color: Style.normalFill
        border.width: Style.normalBorderWidth
        border.color: Style.normalBorderColor
        clip: true

        Flickable {
          anchors.fill: parent
          anchors.margins: Style.space(4)
          contentWidth: width
          contentHeight: osListCol.implicitHeight
          clip: true
          boundsBehavior: Flickable.StopAtBounds

          ColumnLayout {
            id: osListCol
            width: parent.width
            spacing: Style.space(2)

            Repeater {
              model: wizard.visibleOsVariants

              delegate: Rectangle {
                required property var modelData
                readonly property string sid: String(modelData.shortId || "")
                readonly property string label: String(modelData.name || sid)
                readonly property string fam: String(modelData.family || "")
                readonly property bool selected: sid === wizard.draftOsVariant

                Layout.fillWidth: true
                implicitHeight: Style.space(26)
                radius: Style.cornerRadius
                color: selected
                  ? Qt.rgba(wizard.accentColor.r, wizard.accentColor.g, wizard.accentColor.b, 0.22)
                  : (osRowArea.containsMouse ? Style.hoverFill : "transparent")

                RowLayout {
                  anchors.fill: parent
                  anchors.leftMargin: Style.space(6)
                  anchors.rightMargin: Style.space(6)
                  spacing: Style.spacing.md

                  Text {
                    Layout.fillWidth: true
                    text: label
                    textFormat: Text.PlainText
                    font.family: wizard.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    font.weight: selected ? Font.DemiBold : Font.Normal
                    color: selected ? wizard.accentColor : wizard.foreground
                    elide: Text.ElideRight
                  }

                  Text {
                    text: sid
                    textFormat: Text.PlainText
                    font.family: wizard.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    color: wizard.secondaryColor
                  }
                }

                MouseArea {
                  id: osRowArea
                  anchors.fill: parent
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onClicked: wizard.selectOsVariant(sid, label, fam)
                }
              }
            }

            Text {
              visible: wizard.visibleOsVariants.length === 0 && !wizard.capabilitiesLoading
              Layout.fillWidth: true
              text: wizard.osSearchLoading ? wizard.tr("wizard.osSearching")
                : wizard.tr(Array.isArray(wizard.osVariants) ? "wizard.osNoMatches" : "wizard.osUnavailable")
              textFormat: Text.PlainText
              font.family: wizard.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: wizard.secondaryColor
              wrapMode: Text.WordWrap
            }
          }
        }
      }

      Text {
        visible: wizard.osDefaultsHint !== ""
        Layout.fillWidth: true
        text: wizard.osDefaultsHint
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.secondaryColor
        wrapMode: Text.WordWrap
      }

      Repeater {
        model: wizard.osDefaultsWarnings
        delegate: Text {
          required property string modelData
          Layout.fillWidth: true
          text: "⚠ " + modelData
          textFormat: Text.PlainText
          font.family: wizard.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: wizard.warningColor
          wrapMode: Text.WordWrap
        }
      }
    }

    // ================================================================
    // STEP 1: RESOURCES (vCPUs, RAM, Firmware, TPM 2.0)
    // ================================================================
    ColumnLayout {
      visible: wizard.step === 1
      Layout.fillWidth: true
      spacing: Style.spacing.md

      RowLayout {
        Layout.fillWidth: true
        spacing: Style.spacing.md

        ColumnLayout {
          Layout.fillWidth: true
          spacing: Style.space(2)

          RowLayout {
            Layout.fillWidth: true
            Text {
              text: wizard.tr("wizard.vcpusLabel")
              textFormat: Text.PlainText
              font.family: wizard.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: wizard.secondaryColor
            }
            Item { Layout.fillWidth: true }
            Text {
              text: wizard.hostMaxVcpus > 0
                ? wizard.tr("wizard.hostCapVcpus").replace("%1", String(wizard.hostMaxVcpus))
                : wizard.tr("wizard.hostCapUnknown")
              textFormat: Text.PlainText
              font.family: wizard.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: wizard.secondaryColor
            }
          }

          Rectangle {
            Layout.fillWidth: true
            implicitHeight: Style.space(32)
            radius: Style.cornerRadius
            color: Style.normalFill
            border.width: Style.normalBorderWidth
            border.color: vcpusInput.activeFocus ? Style.focusBorderColor : Style.normalBorderColor

            TextInput {
              id: vcpusInput
              anchors.fill: parent
              anchors.leftMargin: Style.space(8)
              anchors.rightMargin: Style.space(8)
              verticalAlignment: TextInput.AlignVCenter
              font.family: wizard.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: wizard.foreground
              selectionColor: wizard.accentColor
              clip: true
              text: wizard.draftVcpus
              onTextEdited: wizard.draftVcpus = text
            }
          }
        }

        ColumnLayout {
          Layout.fillWidth: true
          spacing: Style.space(2)

          RowLayout {
            Layout.fillWidth: true
            Text {
              text: wizard.tr("wizard.ramLabel")
              textFormat: Text.PlainText
              font.family: wizard.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: wizard.secondaryColor
            }
            Item { Layout.fillWidth: true }
            Text {
              text: wizard.hostTotalMemoryMiB > 0
                ? wizard.tr("wizard.hostCapRam").replace("%1", String(wizard.hostTotalMemoryMiB))
                : wizard.tr("wizard.hostCapUnknown")
              textFormat: Text.PlainText
              font.family: wizard.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: wizard.secondaryColor
            }
          }

          Rectangle {
            Layout.fillWidth: true
            implicitHeight: Style.space(32)
            radius: Style.cornerRadius
            color: Style.normalFill
            border.width: Style.normalBorderWidth
            border.color: ramInput.activeFocus ? Style.focusBorderColor : Style.normalBorderColor

            TextInput {
              id: ramInput
              anchors.fill: parent
              anchors.leftMargin: Style.space(8)
              anchors.rightMargin: Style.space(8)
              verticalAlignment: TextInput.AlignVCenter
              font.family: wizard.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: wizard.foreground
              selectionColor: wizard.accentColor
              clip: true
              text: wizard.draftMemoryMiB
              onTextEdited: wizard.draftMemoryMiB = text
            }
          }
        }
      }

      Text {
        text: wizard.tr("wizard.firmwareLabel")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.secondaryColor
      }

      RowLayout {
        Layout.fillWidth: true
        spacing: Style.spacing.md

        Rectangle {
          Layout.fillWidth: true
          implicitHeight: Style.space(30)
          radius: Style.cornerRadius
          color: wizard.draftFirmware === "bios"
            ? Qt.rgba(wizard.accentColor.r, wizard.accentColor.g, wizard.accentColor.b, 0.2)
            : Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: wizard.draftFirmware === "bios" ? wizard.accentColor : Style.normalBorderColor

          Text {
            anchors.centerIn: parent
            text: wizard.tr("wizard.firmwareBios")
            textFormat: Text.PlainText
            font.family: wizard.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: wizard.draftFirmware === "bios" ? wizard.accentColor : wizard.foreground
          }

          MouseArea {
            anchors.fill: parent
            cursorShape: Qt.PointingHandCursor
            onClicked: wizard.draftFirmware = "bios"
          }
        }

        Rectangle {
          Layout.fillWidth: true
          implicitHeight: Style.space(30)
          radius: Style.cornerRadius
          opacity: wizard.uefiAvailable ? 1.0 : 0.45
          color: wizard.draftFirmware === "uefi"
            ? Qt.rgba(wizard.accentColor.r, wizard.accentColor.g, wizard.accentColor.b, 0.2)
            : Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: wizard.draftFirmware === "uefi" ? wizard.accentColor : Style.normalBorderColor

          Text {
            anchors.centerIn: parent
            text: wizard.tr("wizard.firmwareUefi")
            textFormat: Text.PlainText
            font.family: wizard.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: wizard.draftFirmware === "uefi" ? wizard.accentColor : wizard.foreground
          }

          MouseArea {
            anchors.fill: parent
            enabled: wizard.uefiAvailable
            cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
            onClicked: wizard.draftFirmware = "uefi"
          }
        }
      }

      Text {
        visible: !wizard.uefiAvailable
        Layout.fillWidth: true
        text: wizard.tr("wizard.firmwareUefiMissing")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.warningColor
        wrapMode: Text.WordWrap
      }

      // TPM 2.0 toggle
      Rectangle {
        Layout.fillWidth: true
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        opacity: wizard.swtpmAvailable ? 1.0 : 0.45
        color: wizard.draftTpm
          ? Qt.rgba(wizard.accentColor.r, wizard.accentColor.g, wizard.accentColor.b, 0.2)
          : Style.normalFill
        border.width: Style.normalBorderWidth
        border.color: wizard.draftTpm ? wizard.accentColor : Style.normalBorderColor

        RowLayout {
          anchors.fill: parent
          anchors.leftMargin: Style.space(8)
          anchors.rightMargin: Style.space(8)
          Text {
            text: (wizard.draftTpm ? "☑ " : "☐ ") + wizard.tr("wizard.tpmLabel")
            textFormat: Text.PlainText
            font.family: wizard.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: wizard.draftTpm ? wizard.accentColor : wizard.foreground
          }
        }

        MouseArea {
          anchors.fill: parent
          enabled: wizard.swtpmAvailable
          cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
          onClicked: wizard.draftTpm = !wizard.draftTpm
        }
      }

      Text {
        visible: !wizard.swtpmAvailable
        Layout.fillWidth: true
        text: wizard.tr("wizard.tpmMissing")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.warningColor
        wrapMode: Text.WordWrap
      }

      Text {
        visible: wizard.isWin11Selected && (wizard.draftFirmware !== "uefi" || !wizard.draftTpm)
        Layout.fillWidth: true
        text: "⚠ " + wizard.tr("wizard.win11OverrideWarn")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.warningColor
        wrapMode: Text.WordWrap
      }
    }

    // ================================================================
    // STEP 2: STORAGE (Pool, Disk Size, Disk Bus, ISO + QEMU Check)
    // ================================================================
    ColumnLayout {
      visible: wizard.step === 2
      Layout.fillWidth: true
      spacing: Style.spacing.md

      Text {
        text: wizard.tr("wizard.poolLabel")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.secondaryColor
      }

      Text {
        visible: wizard.usablePools.length === 0
        Layout.fillWidth: true
        text: wizard.tr("wizard.noUsablePool")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.urgentColor
        wrapMode: Text.WordWrap
      }

      Repeater {
        model: wizard.usablePools
        delegate: Rectangle {
          required property var modelData
          readonly property string pUuid: String(modelData.uuid || "")
          readonly property bool selected: pUuid === wizard.draftPoolUuid

          Layout.fillWidth: true
          implicitHeight: Style.space(30)
          radius: Style.cornerRadius
          color: selected
            ? Qt.rgba(wizard.accentColor.r, wizard.accentColor.g, wizard.accentColor.b, 0.2)
            : Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: selected ? wizard.accentColor : Style.normalBorderColor

          RowLayout {
            anchors.fill: parent
            anchors.leftMargin: Style.space(8)
            anchors.rightMargin: Style.space(8)
            spacing: Style.spacing.md

            Text {
              text: String(modelData.name || "")
              textFormat: Text.PlainText
              font.family: wizard.fontFamily
              font.pixelSize: Style.font.bodySmall
              font.weight: selected ? Font.DemiBold : Font.Normal
              color: selected ? wizard.accentColor : wizard.foreground
            }

            Text {
              Layout.fillWidth: true
              text: String(modelData.targetPath || "")
              textFormat: Text.PlainText
              font.family: wizard.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: wizard.secondaryColor
              elide: Text.ElideMiddle
            }

            Text {
              text: wizard.formatBytes(modelData.availableBytes)
              textFormat: Text.PlainText
              font.family: wizard.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: wizard.secondaryColor
            }
          }

          MouseArea {
            anchors.fill: parent
            cursorShape: Qt.PointingHandCursor
            onClicked: wizard.draftPoolUuid = pUuid
          }
        }
      }

      RowLayout {
        Layout.fillWidth: true
        spacing: Style.spacing.md

        ColumnLayout {
          Layout.preferredWidth: Style.space(120)
          spacing: Style.space(2)

          Text {
            text: wizard.tr("wizard.diskSizeLabel")
            textFormat: Text.PlainText
            font.family: wizard.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: wizard.secondaryColor
          }

          Rectangle {
            Layout.fillWidth: true
            implicitHeight: Style.space(32)
            radius: Style.cornerRadius
            color: Style.normalFill
            border.width: Style.normalBorderWidth
            border.color: diskSizeInput.activeFocus ? Style.focusBorderColor : Style.normalBorderColor

            TextInput {
              id: diskSizeInput
              anchors.fill: parent
              anchors.leftMargin: Style.space(8)
              anchors.rightMargin: Style.space(8)
              verticalAlignment: TextInput.AlignVCenter
              font.family: wizard.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: wizard.foreground
              selectionColor: wizard.accentColor
              clip: true
              text: wizard.draftDiskSizeGiB
              onTextEdited: wizard.draftDiskSizeGiB = text
            }
          }
        }

        ColumnLayout {
          Layout.fillWidth: true
          spacing: Style.space(2)

          Text {
            text: wizard.tr("wizard.diskBusLabel")
            textFormat: Text.PlainText
            font.family: wizard.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: wizard.secondaryColor
          }

          RowLayout {
            Layout.fillWidth: true
            spacing: Style.spacing.md

            Repeater {
              model: ["virtio", "sata", "scsi"]
              delegate: Rectangle {
                required property string modelData
                readonly property bool selected: wizard.draftDiskBus === modelData
                Layout.fillWidth: true
                implicitHeight: Style.space(32)
                radius: Style.cornerRadius
                color: selected
                  ? Qt.rgba(wizard.accentColor.r, wizard.accentColor.g, wizard.accentColor.b, 0.2)
                  : Style.normalFill
                border.width: Style.normalBorderWidth
                border.color: selected ? wizard.accentColor : Style.normalBorderColor

                Text {
                  anchors.centerIn: parent
                  text: modelData
                  textFormat: Text.PlainText
                  font.family: wizard.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: selected ? wizard.accentColor : wizard.foreground
                }

                MouseArea {
                  anchors.fill: parent
                  cursorShape: Qt.PointingHandCursor
                  onClicked: wizard.draftDiskBus = modelData
                }
              }
            }
          }
        }
      }

      Text {
        text: wizard.tr("wizard.isoLabel")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.secondaryColor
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
          border.color: isoPathInput.activeFocus ? Style.focusBorderColor : Style.normalBorderColor

          TextInput {
            id: isoPathInput
            anchors.fill: parent
            anchors.leftMargin: Style.space(8)
            anchors.rightMargin: Style.space(8)
            verticalAlignment: TextInput.AlignVCenter
            font.family: wizard.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: wizard.foreground
            selectionColor: wizard.accentColor
            clip: true
            text: wizard.draftIsoPath
            // Preserve ISO path verbatim (no .trim() — paths may end in spaces).
            onTextEdited: wizard.draftIsoPath = text
            Text {
              anchors.fill: parent
              verticalAlignment: Text.AlignVCenter
              text: wizard.tr("wizard.isoPlaceholder")
              textFormat: Text.PlainText
              font.family: wizard.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: wizard.secondaryColor
              opacity: 0.65
              visible: isoPathInput.text === ""
            }
          }
        }

        Rectangle {
          visible: wizard.filePickerAvailable
          implicitWidth: isoBrowseLbl.implicitWidth + Style.space(12)
          implicitHeight: Style.space(32)
          radius: Style.cornerRadius
          color: isoBrowseArea.containsMouse ? Style.hoverFill : Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: Style.normalBorderColor

          Text {
            id: isoBrowseLbl
            anchors.centerIn: parent
            text: wizard.tr("wizard.isoBrowse")
            textFormat: Text.PlainText
            font.family: wizard.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: wizard.foreground
          }

          MouseArea {
            id: isoBrowseArea
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: wizard.browseIsoRequested(wizard.draftIsoPath)
          }
        }

        Rectangle {
          implicitWidth: isoCheckLbl.implicitWidth + Style.space(12)
          implicitHeight: Style.space(32)
          radius: Style.cornerRadius
          opacity: wizard.draftIsoPath.indexOf("/") === 0 ? 1.0 : 0.45
          color: isoCheckArea.containsMouse ? Style.hoverFill : Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: Style.normalBorderColor

          Text {
            id: isoCheckLbl
            anchors.centerIn: parent
            text: wizard.isoDiagLoading ? "…" : wizard.tr("wizard.isoCheck")
            textFormat: Text.PlainText
            font.family: wizard.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: wizard.foreground
          }

          MouseArea {
            id: isoCheckArea
            anchors.fill: parent
            enabled: wizard.draftIsoPath.indexOf("/") === 0 && !wizard.isoDiagLoading
            hoverEnabled: true
            cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
            onClicked: wizard.diagnoseIsoRequested(wizard.draftIsoPath)
          }
        }
      }

      // ISO QEMU accessibility diagnostics
      ColumnLayout {
        visible: wizard.activeIsoDiag !== null
        Layout.fillWidth: true
        spacing: Style.space(2)

        Text {
          Layout.fillWidth: true
          text: {
            var d = wizard.activeIsoDiag
            if (!d) return ""
            if (d.severity === "ok") {
              var key = d.accessCertainty === "inferred" ? "wizard.isoOkInferred" : "wizard.isoOk"
              return "✓ " + wizard.tr(key).replace("%1", wizard.formatBytes(d.sizeBytes))
            }
            if (d.severity === "warning") return "⚠ " + wizard.tr("wizard.isoWarn")
            return "✕ " + wizard.tr("wizard.isoErr")
          }
          textFormat: Text.PlainText
          font.family: wizard.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: {
            var d = wizard.activeIsoDiag
            if (!d) return wizard.secondaryColor
            if (d.severity === "ok") return wizard.accentColor
            if (d.severity === "warning") return wizard.warningColor
            return wizard.urgentColor
          }
        }

        Repeater {
          model: (wizard.activeIsoDiag && Array.isArray(wizard.activeIsoDiag.issues)) ? wizard.activeIsoDiag.issues : []
          delegate: Text {
            required property string modelData
            Layout.fillWidth: true
            text: "• " + modelData
            textFormat: Text.PlainText
            font.family: wizard.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: wizard.warningColor
            wrapMode: Text.WordWrap
          }
        }

        Repeater {
          model: (wizard.activeIsoDiag && Array.isArray(wizard.activeIsoDiag.recommendations)) ? wizard.activeIsoDiag.recommendations : []
          delegate: RowLayout {
            required property string modelData
            Layout.fillWidth: true
            spacing: Style.spacing.md

            Text {
              Layout.fillWidth: true
              text: modelData
              textFormat: Text.PlainText
              font.family: wizard.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: wizard.secondaryColor
              wrapMode: Text.WordWrap
            }

            Rectangle {
              implicitWidth: copyIsoHintLbl.implicitWidth + Style.space(10)
              implicitHeight: Style.space(24)
              radius: Style.cornerRadius
              color: copyIsoHintArea.containsMouse ? Style.hoverFill : "transparent"
              border.width: Style.normalBorderWidth
              border.color: Style.normalBorderColor

              Text {
                id: copyIsoHintLbl
                anchors.centerIn: parent
                text: wizard.tr("storage.copyPath")
                textFormat: Text.PlainText
                font.family: wizard.fontFamily
                font.pixelSize: Style.font.bodySmall
                color: wizard.secondaryColor
              }

              MouseArea {
                id: copyIsoHintArea
                anchors.fill: parent
                hoverEnabled: true
                cursorShape: Qt.PointingHandCursor
                onClicked: wizard.copyRequested(modelData)
              }
            }
          }
        }
      }
    }

    // ================================================================
    // STEP 3: NETWORK (NAT vs Host Bridge, Source, NIC Model)
    // ================================================================
    ColumnLayout {
      visible: wizard.step === 3
      Layout.fillWidth: true
      spacing: Style.spacing.md

      Text {
        text: wizard.tr("wizard.netTypeLabel")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.secondaryColor
      }

      RowLayout {
        Layout.fillWidth: true
        spacing: Style.spacing.md

        Rectangle {
          Layout.fillWidth: true
          implicitHeight: Style.space(30)
          radius: Style.cornerRadius
          color: wizard.draftNetType === "network"
            ? Qt.rgba(wizard.accentColor.r, wizard.accentColor.g, wizard.accentColor.b, 0.2)
            : Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: wizard.draftNetType === "network" ? wizard.accentColor : Style.normalBorderColor

          Text {
            anchors.centerIn: parent
            text: wizard.tr("wizard.netTypeNat")
            textFormat: Text.PlainText
            font.family: wizard.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: wizard.draftNetType === "network" ? wizard.accentColor : wizard.foreground
          }

          MouseArea {
            anchors.fill: parent
            cursorShape: Qt.PointingHandCursor
            onClicked: {
              wizard.draftNetType = "network"
              wizard.draftNetSource = wizard.discoveredNetworks.length > 0 ? String(wizard.discoveredNetworks[0].name || "") : ""
            }
          }
        }

        Rectangle {
          Layout.fillWidth: true
          implicitHeight: Style.space(30)
          radius: Style.cornerRadius
          color: wizard.draftNetType === "bridge"
            ? Qt.rgba(wizard.accentColor.r, wizard.accentColor.g, wizard.accentColor.b, 0.2)
            : Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: wizard.draftNetType === "bridge" ? wizard.accentColor : Style.normalBorderColor

          Text {
            anchors.centerIn: parent
            text: wizard.tr("wizard.netTypeBridge")
            textFormat: Text.PlainText
            font.family: wizard.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: wizard.draftNetType === "bridge" ? wizard.accentColor : wizard.foreground
          }

          MouseArea {
            anchors.fill: parent
            cursorShape: Qt.PointingHandCursor
            onClicked: {
              wizard.draftNetType = "bridge"
              wizard.draftNetSource = wizard.discoveredBridges.length > 0 ? String(wizard.discoveredBridges[0].name || "") : ""
            }
          }
        }
      }

      Text {
        text: wizard.tr("wizard.netSourceLabel")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.secondaryColor
      }

      Text {
        visible: wizard.draftNetType === "network" && wizard.discoveredNetworks.length === 0
        Layout.fillWidth: true
        text: wizard.tr("wizard.noNetworks")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.warningColor
      }

      Text {
        visible: wizard.draftNetType === "bridge" && wizard.discoveredBridges.length === 0
        Layout.fillWidth: true
        text: wizard.tr("wizard.noBridges")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.warningColor
      }

      Repeater {
        model: wizard.draftNetType === "network" ? wizard.discoveredNetworks : wizard.discoveredBridges
        delegate: Rectangle {
          required property var modelData
          readonly property string srcName: String(modelData.name || "")
          readonly property bool selected: srcName === wizard.draftNetSource
          readonly property bool isUp: wizard.draftNetType === "network" ? (modelData.active === true) : (modelData.up === true)

          Layout.fillWidth: true
          implicitHeight: Style.space(30)
          radius: Style.cornerRadius
          color: selected
            ? Qt.rgba(wizard.accentColor.r, wizard.accentColor.g, wizard.accentColor.b, 0.2)
            : Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: selected ? wizard.accentColor : Style.normalBorderColor

          RowLayout {
            anchors.fill: parent
            anchors.leftMargin: Style.space(8)
            anchors.rightMargin: Style.space(8)
            spacing: Style.spacing.md

            Text {
              Layout.fillWidth: true
              text: srcName + (modelData.bridge ? (" (" + String(modelData.bridge) + ")") : "")
              textFormat: Text.PlainText
              font.family: wizard.fontFamily
              font.pixelSize: Style.font.bodySmall
              font.weight: selected ? Font.DemiBold : Font.Normal
              color: selected ? wizard.accentColor : wizard.foreground
              elide: Text.ElideRight
            }

            Text {
              text: wizard.draftNetType === "network"
                ? (isUp ? "active" : "inactive")
                : String(modelData.operstate || (isUp ? "up" : "down"))
              textFormat: Text.PlainText
              font.family: wizard.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: isUp ? wizard.accentColor : wizard.warningColor
            }
          }

          MouseArea {
            anchors.fill: parent
            cursorShape: Qt.PointingHandCursor
            onClicked: wizard.draftNetSource = srcName
          }
        }
      }

      Text {
        text: wizard.tr("wizard.nicModelLabel")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.secondaryColor
      }

      RowLayout {
        Layout.fillWidth: true
        spacing: Style.spacing.md

        Repeater {
          model: ["virtio", "e1000e", "rtl8139"]
          delegate: Rectangle {
            required property string modelData
            readonly property bool selected: wizard.draftNicModel === modelData
            Layout.fillWidth: true
            implicitHeight: Style.space(30)
            radius: Style.cornerRadius
            color: selected
              ? Qt.rgba(wizard.accentColor.r, wizard.accentColor.g, wizard.accentColor.b, 0.2)
              : Style.normalFill
            border.width: Style.normalBorderWidth
            border.color: selected ? wizard.accentColor : Style.normalBorderColor

            Text {
              anchors.centerIn: parent
              text: modelData
              textFormat: Text.PlainText
              font.family: wizard.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: selected ? wizard.accentColor : wizard.foreground
            }

            MouseArea {
              anchors.fill: parent
              cursorShape: Qt.PointingHandCursor
              onClicked: wizard.draftNicModel = modelData
            }
          }
        }
      }
    }

    // ================================================================
    // STEP 4: SUMMARY & STREAMING CREATE PROGRESS
    // ================================================================
    ColumnLayout {
      visible: wizard.step === 4
      Layout.fillWidth: true
      spacing: Style.spacing.md

      RowLayout {
        Layout.fillWidth: true
        spacing: Style.spacing.md

        Text {
          Layout.fillWidth: true
          text: wizard.trimmedName + " · " + wizard.draftOsVariant
          textFormat: Text.PlainText
          font.family: wizard.fontFamily
          font.pixelSize: Style.font.subtitle
          font.weight: Font.DemiBold
          color: wizard.foreground
          elide: Text.ElideRight
        }

        Rectangle {
          visible: !wizard.jobActive
          implicitWidth: revalLbl.implicitWidth + Style.space(12)
          implicitHeight: Style.space(26)
          radius: Style.cornerRadius
          color: revalArea.containsMouse ? Style.hoverFill : "transparent"
          border.width: Style.normalBorderWidth
          border.color: Style.normalBorderColor

          Text {
            id: revalLbl
            anchors.centerIn: parent
            text: wizard.tr("wizard.summaryRevalidate")
            textFormat: Text.PlainText
            font.family: wizard.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: wizard.secondaryColor
          }

          MouseArea {
            id: revalArea
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: wizard.inspectPlanRequested(wizard.currentSpec)
          }
        }
      }

      Text {
        Layout.fillWidth: true
        text: wizard.tr("wizard.summaryResources")
          .replace("%1", String(wizard.parsedVcpus))
          .replace("%2", String(wizard.parsedMemoryMiB))
          .replace("%3", wizard.draftFirmware.toUpperCase())
          .replace("%4", wizard.draftTpm ? " + TPM 2.0" : "")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.secondaryColor
      }

      Text {
        Layout.fillWidth: true
        text: wizard.tr("wizard.summaryDestDisk")
          .replace("%1", (wizard.planMatchesCurrent && wizard.createPlan && wizard.createPlan.destDiskPath) ? String(wizard.createPlan.destDiskPath) : (wizard.trimmedName + ".qcow2"))
          .replace("%2", String(wizard.parsedDiskGiB))
          .replace("%3", wizard.draftDiskBus)
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.secondaryColor
        wrapMode: Text.WordWrap
      }

      Text {
        Layout.fillWidth: true
        text: wizard.tr("wizard.summaryIso").replace("%1", wizard.draftIsoPath)
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.secondaryColor
        wrapMode: Text.WordWrap
      }

      Text {
        Layout.fillWidth: true
        text: wizard.tr("wizard.summaryNetwork")
          .replace("%1", wizard.draftNetType)
          .replace("%2", wizard.draftNetSource)
          .replace("%3", wizard.draftNicModel)
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.secondaryColor
      }

      Text {
        id: summarySpaceLabel
        visible: wizard.hasSummarySpace
        Layout.fillWidth: true
        text: wizard.summarySpaceText
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.secondaryColor
      }

      Text {
        visible: wizard.createPlanLoading
        Layout.fillWidth: true
        text: wizard.tr("wizard.summaryInspecting")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.accentColor
      }

      Text {
        visible: wizard.createPlanError !== ""
        Layout.fillWidth: true
        text: wizard.createPlanError
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.urgentColor
        wrapMode: Text.WordWrap
      }

      Text {
        visible: wizard.mockMode
        Layout.fillWidth: true
        text: wizard.tr("wizard.mockCreateDisabled")
        textFormat: Text.PlainText
        font.family: wizard.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: wizard.warningColor
        wrapMode: Text.WordWrap
      }

      // Blockers
      ColumnLayout {
        visible: wizard.planMatchesCurrent && wizard.createPlan && Array.isArray(wizard.createPlan.blockers) && wizard.createPlan.blockers.length > 0
        Layout.fillWidth: true
        spacing: Style.space(2)

        Text {
          text: wizard.tr("wizard.summaryBlockers")
          textFormat: Text.PlainText
          font.family: wizard.fontFamily
          font.pixelSize: Style.font.bodySmall
          font.weight: Font.DemiBold
          color: wizard.urgentColor
        }

        Repeater {
          model: (wizard.planMatchesCurrent && wizard.createPlan && Array.isArray(wizard.createPlan.blockers)) ? wizard.createPlan.blockers : []
          delegate: Text {
            required property string modelData
            Layout.fillWidth: true
            text: "• " + modelData
            textFormat: Text.PlainText
            font.family: wizard.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: wizard.urgentColor
            wrapMode: Text.WordWrap
          }
        }
      }

      // Warnings
      ColumnLayout {
        visible: wizard.planMatchesCurrent && wizard.createPlan && Array.isArray(wizard.createPlan.warnings) && wizard.createPlan.warnings.length > 0
        Layout.fillWidth: true
        spacing: Style.space(2)

        Text {
          text: wizard.tr("wizard.summaryWarnings")
          textFormat: Text.PlainText
          font.family: wizard.fontFamily
          font.pixelSize: Style.font.bodySmall
          font.weight: Font.DemiBold
          color: wizard.warningColor
        }

        Repeater {
          model: (wizard.planMatchesCurrent && wizard.createPlan && Array.isArray(wizard.createPlan.warnings)) ? wizard.createPlan.warnings : []
          delegate: Text {
            required property string modelData
            Layout.fillWidth: true
            text: "• " + modelData
            textFormat: Text.PlainText
            font.family: wizard.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: wizard.warningColor
            wrapMode: Text.WordWrap
          }
        }
      }

      // Command preview (when plan matches and argvPreview available)
      ColumnLayout {
        visible: wizard.planMatchesCurrent && wizard.createPlan && Array.isArray(wizard.createPlan.argvPreview) && wizard.createPlan.argvPreview.length > 0
        Layout.fillWidth: true
        spacing: Style.space(2)

        Text {
          text: wizard.tr("wizard.summaryCommand")
          textFormat: Text.PlainText
          font.family: wizard.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: wizard.secondaryColor
        }

        Rectangle {
          Layout.fillWidth: true
          implicitHeight: cmdPreviewTxt.implicitHeight + Style.space(8)
          radius: Style.cornerRadius
          color: Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: Style.normalBorderColor

          Text {
            id: cmdPreviewTxt
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            anchors.leftMargin: Style.space(6)
            anchors.rightMargin: Style.space(6)
            text: (wizard.planMatchesCurrent && wizard.createPlan && Array.isArray(wizard.createPlan.argvPreview))
              ? wizard.createPlan.argvPreview.join(" ")
              : ""
            textFormat: Text.PlainText
            font.family: wizard.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: wizard.secondaryColor
            wrapMode: Text.WrapAnywhere
          }
        }
      }
    }

    // ---- Navigation footer
    RowLayout {
      Layout.fillWidth: true
      spacing: Style.spacing.md

      Rectangle {
        visible: wizard.step > 0 && !wizard.jobActive
        implicitWidth: backLbl.implicitWidth + Style.space(16)
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        color: backArea.containsMouse ? Style.hoverFill : "transparent"
        border.width: Style.normalBorderWidth
        border.color: Style.normalBorderColor

        Text {
          id: backLbl
          anchors.centerIn: parent
          text: wizard.tr("wizard.back")
          textFormat: Text.PlainText
          font.family: wizard.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: wizard.foreground
        }

        MouseArea {
          id: backArea
          anchors.fill: parent
          hoverEnabled: true
          cursorShape: Qt.PointingHandCursor
          onClicked: wizard.goToStep(wizard.step - 1)
        }
      }

      Item { Layout.fillWidth: true }

      Rectangle {
        visible: wizard.step < 4 && !wizard.jobActive
        implicitWidth: nextLbl.implicitWidth + Style.space(18)
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        opacity: wizard.stepCanAdvance() ? 1.0 : 0.45
        color: wizard.stepCanAdvance()
          ? (nextArea.containsMouse ? Qt.rgba(wizard.accentColor.r, wizard.accentColor.g, wizard.accentColor.b, 0.3) : Qt.rgba(wizard.accentColor.r, wizard.accentColor.g, wizard.accentColor.b, 0.2))
          : "transparent"
        border.width: Style.normalBorderWidth
        border.color: wizard.stepCanAdvance() ? wizard.accentColor : Style.normalBorderColor

        Text {
          id: nextLbl
          anchors.centerIn: parent
          text: wizard.tr("wizard.next")
          textFormat: Text.PlainText
          font.family: wizard.fontFamily
          font.pixelSize: Style.font.bodySmall
          font.weight: Font.DemiBold
          color: wizard.stepCanAdvance() ? wizard.accentColor : wizard.secondaryColor
        }

        MouseArea {
          id: nextArea
          anchors.fill: parent
          enabled: wizard.stepCanAdvance()
          hoverEnabled: true
          cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
          onClicked: wizard.goToStep(wizard.step + 1)
        }
      }

      Rectangle {
        visible: wizard.step === 4 && !wizard.jobActive
        implicitWidth: createLbl.implicitWidth + Style.space(20)
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        opacity: wizard.canCommitCreate ? 1.0 : 0.45
        color: wizard.canCommitCreate
          ? (createArea.containsMouse ? Qt.rgba(wizard.accentColor.r, wizard.accentColor.g, wizard.accentColor.b, 0.35) : Qt.rgba(wizard.accentColor.r, wizard.accentColor.g, wizard.accentColor.b, 0.22))
          : "transparent"
        border.width: Style.normalBorderWidth
        border.color: wizard.canCommitCreate ? wizard.accentColor : Style.normalBorderColor

        Text {
          id: createLbl
          anchors.centerIn: parent
          text: wizard.tr("wizard.createBtn")
          textFormat: Text.PlainText
          font.family: wizard.fontFamily
          font.pixelSize: Style.font.bodySmall
          font.weight: Font.Bold
          color: wizard.canCommitCreate ? wizard.accentColor : wizard.secondaryColor
        }

        MouseArea {
          id: createArea
          anchors.fill: parent
          enabled: wizard.canCommitCreate
          hoverEnabled: true
          cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
          onClicked: {
            if (!wizard.canCommitCreate) return
            wizard.startCreateRequested(wizard.currentSpec, String(wizard.createPlan.planFingerprint || ""))
          }
        }
      }
    }
  }
}
