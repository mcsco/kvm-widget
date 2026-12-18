import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Ui

Rectangle {
  id: card

  property var pools: []
  property var preferredPool: null
  property var qemuIdentity: null
  property var pathDiagnostics: null
  property var pickedStorageDir: null // { path, seq }
  property var strings: null
  property string fontFamily: Style.font.family
  property color foreground: "#ffffff"
  property color secondaryColor: "#b8b8b8"
  property color accentColor: "#55aaff"
  property color warningColor: "#ffaa00"
  property color urgentColor: "#ff5555"
  property bool mutationsAllowed: false
  property bool actionBusy: false
  property bool filePickerAvailable: false

  property bool expanded: false
  property bool createOpen: false
  property string draftPoolName: ""
  property string draftPoolPath: ""
  property bool draftCreateDir: false
  property bool draftAutostart: true
  property bool draftSetPreferred: true
  property int _lastPickedSeq: 0

  readonly property bool editingInput: createOpen && (poolNameInput.activeFocus || poolPathInput.activeFocus)

  signal copyRequested(string text)
  signal preferredPoolSelected(string uuid, string name)
  signal browseDirectoryRequested(string initialPath)
  signal diagnosePathRequested(string path)
  signal createPoolRequested(string name, string path, bool autostart, bool createDirectory, bool setAsPreferred)

  onPickedStorageDirChanged: {
    if (!pickedStorageDir) return
    var seq = Number(pickedStorageDir.seq || 0)
    if (seq <= 0 || seq === _lastPickedSeq) return
    _lastPickedSeq = seq
    draftPoolPath = String(pickedStorageDir.path || "")
    if (draftPoolPath !== "") {
      createOpen = true
      expanded = true
      diagnosePathRequested(draftPoolPath)
    }
  }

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

  readonly property string preferredPath: (preferredPool && preferredPool.targetPath)
    ? String(preferredPool.targetPath)
    : ""
  readonly property var activeDiag: (createOpen && pathDiagnostics && String(pathDiagnostics.path || "") === draftPoolPath)
    ? pathDiagnostics
    : (preferredPool && preferredPool.diagnostics ? preferredPool.diagnostics : null)
  readonly property bool canSubmitCreate: mutationsAllowed
    && !actionBusy
    && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$/.test(draftPoolName.trim())
    && draftPoolPath.indexOf("/") === 0

  Layout.fillWidth: true
  implicitHeight: col.implicitHeight + 2 * Style.spacing.xl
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

    // ---- Collapsible header row
    RowLayout {
      Layout.fillWidth: true
      spacing: Style.spacing.lg

      Item {
        Layout.fillWidth: true
        implicitHeight: Math.max(Style.space(24), headerRow.implicitHeight)

        RowLayout {
          id: headerRow
          anchors.fill: parent
          spacing: Style.spacing.lg

          Text {
            text: card.expanded ? "▾" : "▸"
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.subtitle
            color: card.secondaryColor
          }

          Text {
            text: "\uf013"
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.subtitle
            color: card.accentColor
          }

          Text {
            text: card.tr("storage.title")
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.subtitle
            font.bold: true
            color: card.foreground
          }

          Text {
            text: card.preferredPath !== "" ? card.preferredPath : card.tr("storage.noPool")
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: card.secondaryColor
            elide: Text.ElideMiddle
            horizontalAlignment: Text.AlignRight
            Layout.fillWidth: true
          }
        }

        MouseArea {
          anchors.fill: parent
          cursorShape: Qt.PointingHandCursor
          onClicked: card.expanded = !card.expanded
        }
      }

      Rectangle {
        visible: card.preferredPath !== ""
        implicitWidth: Style.space(24)
        implicitHeight: Style.space(24)
        radius: Style.cornerRadius
        color: copyPathMouse.containsMouse ? Style.hoverFill : "transparent"
        border.width: Style.normalBorderWidth
        border.color: Style.normalBorderColor

        Text {
          anchors.centerIn: parent
          text: "\uf0c5"
          textFormat: Text.PlainText
          font.family: card.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: card.foreground
        }

        MouseArea {
          id: copyPathMouse
          anchors.fill: parent
          hoverEnabled: true
          cursorShape: Qt.PointingHandCursor
          onClicked: card.copyRequested(card.preferredPath)
        }
      }
    }

    // ---- Expanded Image Storage body
    ColumnLayout {
      visible: card.expanded
      Layout.fillWidth: true
      spacing: Style.spacing.lg

      // QEMU service identity + preferred pool capacity
      RowLayout {
        Layout.fillWidth: true
        spacing: Style.spacing.lg

        Text {
          visible: card.qemuIdentity !== null && card.qemuIdentity !== undefined
          text: card.qemuIdentity
            ? card.tr("storage.qemuIdentity")
                .arg(String(card.qemuIdentity.user || "qemu"))
                .arg(String(card.qemuIdentity.group || "kvm"))
                .arg(String(card.qemuIdentity.source || "default"))
            : ""
          textFormat: Text.PlainText
          font.family: card.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: card.secondaryColor
          elide: Text.ElideRight
          Layout.fillWidth: true
        }

        Text {
          visible: card.activeDiag !== null
          text: {
            if (!card.activeDiag) return ""
            if (card.activeDiag.severity === "error") return card.tr("storage.diagErr")
            if (card.activeDiag.accessCertainty === "uncertain") return card.tr("storage.diagUncertain")
            if (card.activeDiag.severity === "ok") {
              return card.activeDiag.identityConfirmed === false
                ? card.tr("storage.diagOkInferred")
                : card.tr("storage.diagOk")
            }
            return card.tr("storage.diagWarn")
          }
          textFormat: Text.PlainText
          font.family: card.fontFamily
          font.pixelSize: Style.font.bodySmall
          font.bold: true
          color: {
            if (!card.activeDiag) return card.secondaryColor
            if (card.activeDiag.severity === "ok") return card.accentColor
            if (card.activeDiag.severity === "error") return card.urgentColor
            return card.warningColor
          }
        }
      }

      // Preferred pool capacity line
      Text {
        visible: card.preferredPool !== null && card.preferredPool !== undefined
        text: card.preferredPool
          ? card.tr("storage.capacityLine")
              .arg(card.formatBytes(card.preferredPool.availableBytes))
              .arg(card.formatBytes(card.preferredPool.capacityBytes))
              .arg(Number(card.preferredPool.volumeCount || 0))
          : ""
        textFormat: Text.PlainText
        font.family: card.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: card.secondaryColor
        Layout.fillWidth: true
      }

      // Permission diagnostic issues & non-destructive recommendations
      Rectangle {
        visible: card.activeDiag !== null && Array.isArray(card.activeDiag.issues) && card.activeDiag.issues.length > 0
        Layout.fillWidth: true
        implicitHeight: diagCol.implicitHeight + Style.space(10)
        radius: Style.cornerRadius
        color: Style.hoverFill
        border.width: Style.normalBorderWidth
        border.color: (card.activeDiag && card.activeDiag.severity === "error") ? card.urgentColor : card.warningColor

        ColumnLayout {
          id: diagCol
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.verticalCenter: parent.verticalCenter
          anchors.margins: Style.spacing.sm
          spacing: Style.spacing.sm

          Repeater {
            model: (card.activeDiag && Array.isArray(card.activeDiag.issues)) ? card.activeDiag.issues : []
            Text {
              required property var modelData
              text: "• " + String(modelData)
              textFormat: Text.PlainText
              wrapMode: Text.Wrap
              font.family: card.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: (card.activeDiag && card.activeDiag.severity === "error") ? card.urgentColor : card.warningColor
              Layout.fillWidth: true
            }
          }

          Repeater {
            model: (card.activeDiag && Array.isArray(card.activeDiag.recommendations)) ? card.activeDiag.recommendations : []
            RowLayout {
              required property var modelData
              Layout.fillWidth: true
              spacing: Style.spacing.md

              Text {
                text: String(modelData)
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                font.family: card.fontFamily
                font.pixelSize: Style.font.bodySmall
                color: card.secondaryColor
                Layout.fillWidth: true
              }

              Rectangle {
                visible: String(modelData).indexOf("setfacl") !== -1
                implicitWidth: copyHintTxt.implicitWidth + Style.space(8)
                implicitHeight: Style.space(22)
                radius: Style.cornerRadius
                color: copyHintMouse.containsMouse ? Style.selectedFill : Style.normalFill
                border.width: Style.normalBorderWidth
                border.color: Style.normalBorderColor

                Text {
                  id: copyHintTxt
                  anchors.centerIn: parent
                  text: card.tr("storage.copyHint")
                  textFormat: Text.PlainText
                  font.family: card.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: card.foreground
                }
                MouseArea {
                  id: copyHintMouse
                  anchors.fill: parent
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onClicked: {
                    var idx = String(modelData).indexOf("setfacl")
                    card.copyRequested(idx >= 0 ? String(modelData).slice(idx) : String(modelData))
                  }
                }
              }
            }
          }
        }
      }

      // Preferred pool selector pills (when > 0 pools exist)
      ColumnLayout {
        visible: Array.isArray(card.pools) && card.pools.length > 0
        Layout.fillWidth: true
        spacing: Style.spacing.sm

        Text {
          text: card.tr("storage.preferredLabel")
          textFormat: Text.PlainText
          font.family: card.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: card.secondaryColor
          Layout.fillWidth: true
        }

        Flow {
          Layout.fillWidth: true
          spacing: Style.spacing.md

          Repeater {
            model: Array.isArray(card.pools) ? card.pools : []

            Rectangle {
              required property var modelData
              readonly property bool isPref: modelData.isPreferred === true
              implicitWidth: poolPillTxt.implicitWidth + Style.space(14)
              implicitHeight: Style.space(26)
              radius: Style.cornerRadius
              color: isPref ? Style.selectedFill : (poolPillMouse.containsMouse ? Style.hoverFill : "transparent")
              border.width: Style.normalBorderWidth
              border.color: isPref ? card.accentColor : Style.normalBorderColor

              Text {
                id: poolPillTxt
                anchors.centerIn: parent
                text: String(modelData.name || "") + (isPref ? " ★" : "")
                textFormat: Text.PlainText
                font.family: card.fontFamily
                font.pixelSize: Style.font.bodySmall
                font.bold: isPref
                color: isPref ? card.accentColor : card.foreground
              }

              MouseArea {
                id: poolPillMouse
                anchors.fill: parent
                hoverEnabled: true
                enabled: !isPref && !card.actionBusy
                cursorShape: Qt.PointingHandCursor
                onClicked: card.preferredPoolSelected(String(modelData.uuid || ""), String(modelData.name || ""))
              }
            }
          }
        }
      }

      // Create directory pool toggle & inline form
      RowLayout {
        Layout.fillWidth: true
        spacing: Style.spacing.lg

        Rectangle {
          implicitWidth: newPoolBtnTxt.implicitWidth + Style.space(12)
          implicitHeight: Style.space(26)
          radius: Style.cornerRadius
          color: newPoolBtnMouse.containsMouse ? Style.hoverFill : "transparent"
          border.width: Style.normalBorderWidth
          border.color: card.createOpen ? card.accentColor : Style.normalBorderColor
          opacity: card.mutationsAllowed ? 1.0 : 0.45

          Text {
            id: newPoolBtnTxt
            anchors.centerIn: parent
            text: card.tr("storage.createToggle")
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.bodySmall
            font.bold: card.createOpen
            color: card.createOpen ? card.accentColor : card.foreground
          }

          MouseArea {
            id: newPoolBtnMouse
            anchors.fill: parent
            hoverEnabled: true
            enabled: card.mutationsAllowed
            cursorShape: Qt.PointingHandCursor
            onClicked: card.createOpen = !card.createOpen
          }
        }

        Item { Layout.fillWidth: true }
      }

      ColumnLayout {
        visible: card.createOpen
        Layout.fillWidth: true
        spacing: Style.spacing.md

        RowLayout {
          Layout.fillWidth: true
          spacing: Style.spacing.md

          Text {
            text: card.tr("storage.poolNameLabel")
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: card.secondaryColor
            Layout.preferredWidth: Style.space(76)
          }

          Rectangle {
            Layout.fillWidth: true
            implicitHeight: Style.space(28)
            radius: Style.cornerRadius
            color: Style.hoverFill
            border.width: Style.normalBorderWidth
            border.color: poolNameInput.activeFocus ? Style.focusBorderColor : Style.normalBorderColor

            TextInput {
              id: poolNameInput
              anchors.fill: parent
              anchors.leftMargin: Style.space(6)
              anchors.rightMargin: Style.space(6)
              verticalAlignment: TextInput.AlignVCenter
              font.family: card.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: card.foreground
              clip: true
              text: card.draftPoolName
              onTextChanged: card.draftPoolName = text
            }

            Text {
              anchors.fill: parent
              anchors.leftMargin: Style.space(6)
              verticalAlignment: Text.AlignVCenter
              visible: poolNameInput.text === ""
              text: card.tr("storage.poolNamePlaceholder")
              textFormat: Text.PlainText
              font.family: card.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: card.secondaryColor
              elide: Text.ElideRight
            }
          }
        }

        RowLayout {
          Layout.fillWidth: true
          spacing: Style.spacing.md

          Text {
            text: card.tr("storage.poolPathLabel")
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: card.secondaryColor
            Layout.preferredWidth: Style.space(76)
          }

          Rectangle {
            Layout.fillWidth: true
            implicitHeight: Style.space(28)
            radius: Style.cornerRadius
            color: Style.hoverFill
            border.width: Style.normalBorderWidth
            border.color: poolPathInput.activeFocus ? Style.focusBorderColor : Style.normalBorderColor

            TextInput {
              id: poolPathInput
              anchors.fill: parent
              anchors.leftMargin: Style.space(6)
              anchors.rightMargin: Style.space(6)
              verticalAlignment: TextInput.AlignVCenter
              font.family: card.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: card.foreground
              clip: true
              text: card.draftPoolPath
              onTextChanged: card.draftPoolPath = text
            }

            Text {
              anchors.fill: parent
              anchors.leftMargin: Style.space(6)
              verticalAlignment: Text.AlignVCenter
              visible: poolPathInput.text === ""
              text: card.tr("storage.poolPathPlaceholder")
              textFormat: Text.PlainText
              font.family: card.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: card.secondaryColor
              elide: Text.ElideRight
            }
          }

          Rectangle {
            visible: card.filePickerAvailable
            implicitWidth: browseTxt.implicitWidth + Style.space(10)
            implicitHeight: Style.space(28)
            radius: Style.cornerRadius
            color: browseMouse.containsMouse ? Style.selectedFill : Style.normalFill
            border.width: Style.normalBorderWidth
            border.color: Style.normalBorderColor

            Text {
              id: browseTxt
              anchors.centerIn: parent
              text: card.tr("storage.browseDir")
              textFormat: Text.PlainText
              font.family: card.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: card.foreground
            }
            MouseArea {
              id: browseMouse
              anchors.fill: parent
              hoverEnabled: true
              cursorShape: Qt.PointingHandCursor
              onClicked: card.browseDirectoryRequested(card.draftPoolPath !== "" ? card.draftPoolPath : (card.preferredPath || "/var/lib/libvirt/images"))
            }
          }

          Rectangle {
            implicitWidth: diagBtnTxt.implicitWidth + Style.space(10)
            implicitHeight: Style.space(28)
            radius: Style.cornerRadius
            color: diagBtnMouse.containsMouse ? Style.selectedFill : Style.normalFill
            border.width: Style.normalBorderWidth
            border.color: Style.normalBorderColor
            opacity: card.draftPoolPath.indexOf("/") === 0 ? 1.0 : 0.45

            Text {
              id: diagBtnTxt
              anchors.centerIn: parent
              text: card.tr("storage.diagnoseBtn")
              textFormat: Text.PlainText
              font.family: card.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: card.foreground
            }
            MouseArea {
              id: diagBtnMouse
              anchors.fill: parent
              hoverEnabled: true
              enabled: card.draftPoolPath.indexOf("/") === 0
              cursorShape: Qt.PointingHandCursor
              onClicked: card.diagnosePathRequested(card.draftPoolPath)
            }
          }
        }

        // Option toggles row
        Flow {
          Layout.fillWidth: true
          spacing: Style.spacing.lg

          Rectangle {
            implicitWidth: mkDirTxt.implicitWidth + Style.space(12)
            implicitHeight: Style.space(24)
            radius: Style.cornerRadius
            color: card.draftCreateDir ? Style.selectedFill : "transparent"
            border.width: Style.normalBorderWidth
            border.color: card.draftCreateDir ? card.accentColor : Style.normalBorderColor

            Text {
              id: mkDirTxt
              anchors.centerIn: parent
              text: (card.draftCreateDir ? "☑ " : "☐ ") + card.tr("storage.createIfMissing")
              textFormat: Text.PlainText
              font.family: card.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: card.draftCreateDir ? card.accentColor : card.secondaryColor
            }
            MouseArea {
              anchors.fill: parent
              cursorShape: Qt.PointingHandCursor
              onClicked: card.draftCreateDir = !card.draftCreateDir
            }
          }

          Rectangle {
            implicitWidth: autoPoolTxt.implicitWidth + Style.space(12)
            implicitHeight: Style.space(24)
            radius: Style.cornerRadius
            color: card.draftAutostart ? Style.selectedFill : "transparent"
            border.width: Style.normalBorderWidth
            border.color: card.draftAutostart ? card.accentColor : Style.normalBorderColor

            Text {
              id: autoPoolTxt
              anchors.centerIn: parent
              text: (card.draftAutostart ? "☑ " : "☐ ") + card.tr("storage.autostartPool")
              textFormat: Text.PlainText
              font.family: card.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: card.draftAutostart ? card.accentColor : card.secondaryColor
            }
            MouseArea {
              anchors.fill: parent
              cursorShape: Qt.PointingHandCursor
              onClicked: card.draftAutostart = !card.draftAutostart
            }
          }

          Rectangle {
            implicitWidth: prefPoolTxt.implicitWidth + Style.space(12)
            implicitHeight: Style.space(24)
            radius: Style.cornerRadius
            color: card.draftSetPreferred ? Style.selectedFill : "transparent"
            border.width: Style.normalBorderWidth
            border.color: card.draftSetPreferred ? card.accentColor : Style.normalBorderColor

            Text {
              id: prefPoolTxt
              anchors.centerIn: parent
              text: (card.draftSetPreferred ? "☑ " : "☐ ") + card.tr("storage.useAsPreferred")
              textFormat: Text.PlainText
              font.family: card.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: card.draftSetPreferred ? card.accentColor : card.secondaryColor
            }
            MouseArea {
              anchors.fill: parent
              cursorShape: Qt.PointingHandCursor
              onClicked: card.draftSetPreferred = !card.draftSetPreferred
            }
          }
        }

        RowLayout {
          Layout.fillWidth: true
          spacing: Style.spacing.lg

          Item { Layout.fillWidth: true }

          Rectangle {
            implicitWidth: createSubmitTxt.implicitWidth + Style.space(16)
            implicitHeight: Style.space(28)
            radius: Style.cornerRadius
            color: card.canSubmitCreate ? (createSubmitMouse.containsMouse ? Style.selectedFill : Style.hoverFill) : "transparent"
            border.width: Style.normalBorderWidth
            border.color: card.canSubmitCreate ? card.accentColor : Style.normalBorderColor
            opacity: card.canSubmitCreate ? 1.0 : 0.45

            Text {
              id: createSubmitTxt
              anchors.centerIn: parent
              text: card.tr("storage.createBtn")
              textFormat: Text.PlainText
              font.family: card.fontFamily
              font.pixelSize: Style.font.bodySmall
              font.bold: true
              color: card.canSubmitCreate ? card.accentColor : card.secondaryColor
            }
            MouseArea {
              id: createSubmitMouse
              anchors.fill: parent
              hoverEnabled: true
              enabled: card.canSubmitCreate
              cursorShape: Qt.PointingHandCursor
              onClicked: {
                card.createPoolRequested(
                  card.draftPoolName.trim(),
                  card.draftPoolPath,
                  card.draftAutostart,
                  card.draftCreateDir,
                  card.draftSetPreferred
                )
              }
            }
          }
        }
      }

      Text {
        text: card.tr("storage.migrationNote")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        font.family: card.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: card.secondaryColor
        opacity: 0.85
        Layout.fillWidth: true
      }
    }
  }
}
