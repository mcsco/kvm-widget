import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Commons as Commons
import qs.Ui

ColumnLayout {
  id: snapRoot

  required property var snapshotData
  required property var strings
  required property string fontFamily
  required property color foreground
  required property color secondaryColor
  required property color accentColor
  required property color warningColor
  required property color urgentColor
  required property bool mutationsAllowed
  required property bool actionBusy
  required property string domainUuid
  required property string domainName

  property bool creating: false
  property string newName: ""
  property string newDescription: ""

  readonly property bool editingInput: creating && (nameInput.activeFocus || descInput.activeFocus)
  readonly property var snapshots: (snapshotData && Array.isArray(snapshotData.snapshots)) ? snapshotData.snapshots : []
  readonly property bool canCreate: mutationsAllowed && !actionBusy && snapshotData !== null && snapshotData.canCreate === true

  signal createRequested(string uuid, string domainName, string snapName, string description)
  signal revertRequested(string uuid, string domainName, string snapName, string fingerprint)
  signal deleteRequested(string uuid, string domainName, string snapName, string fingerprint)

  spacing: Style.spacing.md

  // ---- Header + Create button
  RowLayout {
    Layout.fillWidth: true
    spacing: Style.spacing.lg

    Text {
      text: strings.t("details.snapshotsHeader").arg(snapRoot.snapshots.length)
      textFormat: Text.PlainText
      font.family: snapRoot.fontFamily
      font.pixelSize: Style.font.bodySmall
      font.bold: true
      color: snapRoot.foreground
      Layout.fillWidth: true
    }

    Rectangle {
      implicitWidth: createBtnTxt.implicitWidth + Style.space(14)
      implicitHeight: Style.space(26)
      radius: Style.cornerRadius
      opacity: snapRoot.canCreate ? 1.0 : 0.45
      color: (createBtnMouse.containsMouse && snapRoot.canCreate) ? Style.hoverFill : Style.normalFill
      border.width: Style.normalBorderWidth
      border.color: snapRoot.canCreate ? snapRoot.accentColor : Style.normalBorderColor

      Text {
        id: createBtnTxt
        anchors.centerIn: parent
        text: snapRoot.creating ? strings.t("action.cancel") : strings.t("snapshot.create")
        textFormat: Text.PlainText
        font.family: snapRoot.fontFamily
        font.pixelSize: Style.font.bodySmall
        color: snapRoot.foreground
      }

      MouseArea {
        id: createBtnMouse
        anchors.fill: parent
        enabled: snapRoot.canCreate || snapRoot.creating
        hoverEnabled: true
        cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
        onClicked: {
          snapRoot.creating = !snapRoot.creating
          if (!snapRoot.creating) {
            snapRoot.newName = ""
            snapRoot.newDescription = ""
          }
        }
      }

      PanelToolTip {
        visible: createBtnMouse.containsMouse && !snapRoot.canCreate && snapRoot.snapshotData && snapRoot.snapshotData.createBlockedReason
        text: (snapRoot.snapshotData && snapRoot.snapshotData.createBlockedReason) ? String(snapRoot.snapshotData.createBlockedReason) : ""
      }
    }
  }

  // ---- Explicit support-matrix explanation when create is disabled
  Text {
    visible: !snapRoot.creating && snapRoot.snapshotData !== null && snapRoot.snapshotData.canCreate === false && Boolean(snapRoot.snapshotData.createBlockedReason)
    text: (snapRoot.snapshotData && snapRoot.snapshotData.createBlockedReason) ? String(snapRoot.snapshotData.createBlockedReason) : ""
    textFormat: Text.PlainText
    wrapMode: Text.Wrap
    font.family: snapRoot.fontFamily
    font.pixelSize: Style.font.bodySmall
    color: snapRoot.secondaryColor
    Layout.fillWidth: true
  }

  // ---- Inline Create Form
  Rectangle {
    visible: snapRoot.creating
    Layout.fillWidth: true
    implicitHeight: createFormCol.implicitHeight + Style.space(12)
    radius: Style.cornerRadius
    color: Style.hoverFill
    border.width: Style.normalBorderWidth
    border.color: Style.focusBorderColor

    ColumnLayout {
      id: createFormCol
      anchors.left: parent.left
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      anchors.leftMargin: Style.spacing.md
      anchors.rightMargin: Style.spacing.md
      spacing: Style.spacing.md

      Rectangle {
        Layout.fillWidth: true
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        color: Style.normalFill
        border.width: Style.normalBorderWidth
        border.color: nameInput.activeFocus ? Style.focusBorderColor : Style.normalBorderColor

        TextInput {
          id: nameInput
          anchors.fill: parent
          anchors.leftMargin: Style.spacing.md
          anchors.rightMargin: Style.spacing.md
          verticalAlignment: TextInput.AlignVCenter
          font.family: snapRoot.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: snapRoot.foreground
          text: snapRoot.newName
          onTextChanged: snapRoot.newName = text
          clip: true
        }

        Text {
          anchors.fill: parent
          anchors.leftMargin: Style.spacing.md
          verticalAlignment: Text.AlignVCenter
          visible: nameInput.text === ""
          text: strings.t("snapshot.namePlaceholder")
          textFormat: Text.PlainText
          font.family: snapRoot.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: snapRoot.secondaryColor
        }
      }

      Rectangle {
        Layout.fillWidth: true
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        color: Style.normalFill
        border.width: Style.normalBorderWidth
        border.color: descInput.activeFocus ? Style.focusBorderColor : Style.normalBorderColor

        TextInput {
          id: descInput
          anchors.fill: parent
          anchors.leftMargin: Style.spacing.md
          anchors.rightMargin: Style.spacing.md
          verticalAlignment: TextInput.AlignVCenter
          font.family: snapRoot.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: snapRoot.foreground
          text: snapRoot.newDescription
          onTextChanged: snapRoot.newDescription = text
          clip: true
        }

        Text {
          anchors.fill: parent
          anchors.leftMargin: Style.spacing.md
          verticalAlignment: Text.AlignVCenter
          visible: descInput.text === ""
          text: strings.t("snapshot.descPlaceholder")
          textFormat: Text.PlainText
          font.family: snapRoot.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: snapRoot.secondaryColor
        }
      }

      RowLayout {
        Layout.fillWidth: true
        Item { Layout.fillWidth: true }

        Rectangle {
          readonly property bool valid: snapRoot.newName.trim().length > 0 && snapRoot.canCreate
          implicitWidth: submitTxt.implicitWidth + Style.space(14)
          implicitHeight: Style.space(28)
          radius: Style.cornerRadius
          opacity: valid ? 1.0 : 0.45
          color: (submitMouse.containsMouse && valid) ? Style.selectedFill : Style.normalFill
          border.width: Style.normalBorderWidth
          border.color: valid ? snapRoot.accentColor : Style.normalBorderColor

          Text {
            id: submitTxt
            anchors.centerIn: parent
            text: strings.t("snapshot.save")
            textFormat: Text.PlainText
            font.family: snapRoot.fontFamily
            font.pixelSize: Style.font.bodySmall
            font.bold: true
            color: snapRoot.foreground
          }

          MouseArea {
            id: submitMouse
            anchors.fill: parent
            enabled: parent.valid
            hoverEnabled: true
            cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
            onClicked: {
              var n = snapRoot.newName.trim()
              var d = snapRoot.newDescription.trim()
              snapRoot.creating = false
              snapRoot.newName = ""
              snapRoot.newDescription = ""
              snapRoot.createRequested(snapRoot.domainUuid, snapRoot.domainName, n, d)
            }
          }
        }
      }
    }
  }

  // ---- Snapshot List
  Text {
    visible: snapRoot.snapshots.length === 0
    text: strings.t("snapshot.empty")
    textFormat: Text.PlainText
    font.family: snapRoot.fontFamily
    font.pixelSize: Style.font.bodySmall
    color: snapRoot.secondaryColor
  }

  Repeater {
    model: snapRoot.snapshots

    Rectangle {
      id: snapItem
      required property var modelData
      readonly property bool hasFingerprint: typeof modelData.fingerprint === "string" && modelData.fingerprint.length === 64
      readonly property bool canRev: snapRoot.mutationsAllowed && !snapRoot.actionBusy && modelData.canRevert === true && hasFingerprint
      readonly property bool canDel: snapRoot.mutationsAllowed && !snapRoot.actionBusy && modelData.canDelete === true && hasFingerprint

      Layout.fillWidth: true
      implicitHeight: snapRowCol.implicitHeight + Style.space(10)
      radius: Style.cornerRadius
      color: Style.hoverFill
      border.width: Style.normalBorderWidth
      border.color: modelData.isCurrent ? snapRoot.accentColor : Style.normalBorderColor

      ColumnLayout {
        id: snapRowCol
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.verticalCenter: parent.verticalCenter
        anchors.leftMargin: Style.spacing.md
        anchors.rightMargin: Style.spacing.md
        spacing: Style.spacing.sm

        RowLayout {
          Layout.fillWidth: true
          spacing: Style.spacing.lg

          Text {
            text: String(snapItem.modelData.name || "") + (snapItem.modelData.isCurrent ? " *" : "")
            textFormat: Text.PlainText
            font.family: snapRoot.fontFamily
            font.pixelSize: Style.font.bodySmall
            font.bold: true
            color: snapItem.modelData.isCurrent ? snapRoot.accentColor : snapRoot.foreground
            elide: Text.ElideRight
            Layout.fillWidth: true
          }

          // Revert button
          Rectangle {
            implicitWidth: revTxt.implicitWidth + Style.space(10)
            implicitHeight: Style.space(24)
            radius: Style.cornerRadius
            opacity: snapItem.canRev ? 1.0 : 0.4
            color: (revMouse.containsMouse && snapItem.canRev) ? Style.selectedFill : Style.normalFill
            border.width: Style.normalBorderWidth
            border.color: snapItem.canRev ? snapRoot.warningColor : Style.normalBorderColor

            Text {
              id: revTxt
              anchors.centerIn: parent
              text: snapRoot.strings.t("snapshot.revert")
              textFormat: Text.PlainText
              font.family: snapRoot.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: snapRoot.warningColor
            }

            MouseArea {
              id: revMouse
              anchors.fill: parent
              enabled: snapItem.canRev
              hoverEnabled: true
              cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
              onClicked: snapRoot.revertRequested(snapRoot.domainUuid, snapRoot.domainName, String(snapItem.modelData.name || ""), String(snapItem.modelData.fingerprint || ""))
            }

            PanelToolTip {
              visible: revMouse.containsMouse && !snapItem.canRev && Boolean(snapItem.modelData.revertBlockedReason)
              text: String(snapItem.modelData.revertBlockedReason || "")
            }
          }

          // Delete button
          Rectangle {
            implicitWidth: delTxt.implicitWidth + Style.space(10)
            implicitHeight: Style.space(24)
            radius: Style.cornerRadius
            opacity: snapItem.canDel ? 1.0 : 0.4
            color: (delMouse.containsMouse && snapItem.canDel) ? Style.selectedFill : Style.normalFill
            border.width: Style.normalBorderWidth
            border.color: snapItem.canDel ? snapRoot.urgentColor : Style.normalBorderColor

            Text {
              id: delTxt
              anchors.centerIn: parent
              text: snapRoot.strings.t("snapshot.delete")
              textFormat: Text.PlainText
              font.family: snapRoot.fontFamily
              font.pixelSize: Style.font.bodySmall
              color: snapRoot.urgentColor
            }

            MouseArea {
              id: delMouse
              anchors.fill: parent
              enabled: snapItem.canDel
              hoverEnabled: true
              cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
              onClicked: snapRoot.deleteRequested(snapRoot.domainUuid, snapRoot.domainName, String(snapItem.modelData.name || ""), String(snapItem.modelData.fingerprint || ""))
            }

            PanelToolTip {
              visible: delMouse.containsMouse && !snapItem.canDel && Boolean(snapItem.modelData.deleteBlockedReason)
              text: String(snapItem.modelData.deleteBlockedReason || "")
            }
          }
        }

        Text {
          readonly property string meta: {
            var parts = [String(modelData.state || "unknown")]
            if (modelData.isExternal) parts.push(strings.t("snapshot.external"))
            if (modelData.parent) parts.push("parent: " + String(modelData.parent))
            if (modelData.description) parts.push(String(modelData.description))
            return parts.join(" · ")
          }
          text: meta
          textFormat: Text.PlainText
          font.family: snapRoot.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: snapRoot.secondaryColor
          elide: Text.ElideRight
          Layout.fillWidth: true
        }
      }
    }
  }
}
