import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Ui

Rectangle {
  id: card

  property var network: null
  property var strings: null
  property string fontFamily: Style.font.family
  property color foreground: "#ffffff"
  property color secondaryColor: "#b8b8b8"
  property color accentColor: "#55aaff"
  property color warningColor: "#ffaa00"
  property color urgentColor: "#ff5555"
  property bool mutationsAllowed: false
  property bool actionBusy: false

  signal startRequested(string uuid, string name)
  signal stopRequested(string uuid, string name)
  signal autostartToggled(string uuid, string name, bool enabled)

  function tr(key) {
    return strings ? strings.t(key) : key
  }

  readonly property bool hasNetwork: network !== null && network !== undefined && String(network.name || "") !== ""
  readonly property bool isActive: hasNetwork && network.active === true
  readonly property bool isAutostart: hasNetwork && network.autostart === true
  readonly property bool canToggleAuto: hasNetwork && network.canToggleAutostart !== false && mutationsAllowed && !actionBusy
  readonly property string netUuid: hasNetwork ? String(network.uuid || "") : ""
  readonly property string netName: hasNetwork ? String(network.name || "") : ""
  readonly property string netBridge: hasNetwork ? String(network.bridge || "") : ""
  readonly property string netMode: hasNetwork ? String(network.forwardMode || "nat").toUpperCase() : ""
  readonly property int runningVms: hasNetwork ? Number(network.runningDomainCount || 0) : 0

  Layout.fillWidth: true
  implicitHeight: contentCol.implicitHeight + 2 * Style.spacing.xl
  radius: Style.cornerRadius
  color: Style.normalFill
  border.width: Style.normalBorderWidth
  border.color: Style.normalBorderColor

  ColumnLayout {
    id: contentCol
    anchors.left: parent.left
    anchors.right: parent.right
    anchors.verticalCenter: parent.verticalCenter
    anchors.leftMargin: Style.spacing.rowPaddingX
    anchors.rightMargin: Style.spacing.rowPaddingX
    spacing: Style.spacing.lg

    RowLayout {
      Layout.fillWidth: true
      spacing: Style.spacing.lg

      Text {
        text: "\uf0e8"
        textFormat: Text.PlainText
        font.family: card.fontFamily
        font.pixelSize: Style.font.subtitle
        color: card.isActive ? card.accentColor : card.secondaryColor
      }

      Text {
        text: {
          if (!card.hasNetwork) return card.tr("hostNet.empty")
          if (card.netBridge !== "") {
            return card.tr("hostNet.title").arg(card.netName).arg(card.netMode).arg(card.netBridge)
          }
          return card.tr("hostNet.titleNoBridge").arg(card.netName).arg(card.netMode)
        }
        textFormat: Text.PlainText
        font.family: card.fontFamily
        font.pixelSize: Style.font.subtitle
        font.bold: true
        color: card.hasNetwork ? card.foreground : card.secondaryColor
        elide: Text.ElideRight
        Layout.fillWidth: true
      }
    }

    RowLayout {
      visible: card.hasNetwork
      Layout.fillWidth: true
      spacing: Style.spacing.lg

      Text {
        text: {
          var stTxt = card.tr(card.isActive ? "hostNet.active" : "hostNet.inactive")
          var autoTxt = card.tr(card.isAutostart ? "hostNet.yes" : "hostNet.no")
          if (card.runningVms > 0) {
            return card.tr("hostNet.statusWithVms").arg(stTxt).arg(autoTxt).arg(card.runningVms)
          }
          return card.tr("hostNet.statusLine").arg(stTxt).arg(autoTxt)
        }
        textFormat: Text.PlainText
        font.family: card.fontFamily
        font.pixelSize: Style.font.body
        color: card.secondaryColor
        elide: Text.ElideRight
        Layout.fillWidth: true
      }

      Rectangle {
        visible: card.netUuid !== ""
        readonly property bool enabledBtn: card.mutationsAllowed && !card.actionBusy
        implicitWidth: toggleNetTxt.implicitWidth + 2 * Style.spacing.controlPaddingX
        implicitHeight: Style.spacing.controlHeight
        radius: Style.cornerRadius
        color: toggleNetMouse.containsMouse && enabledBtn ? Style.hoverFill : "transparent"
        border.width: Style.normalBorderWidth
        border.color: card.isActive ? card.urgentColor : card.accentColor
        opacity: enabledBtn ? 1.0 : 0.45

        Text {
          id: toggleNetTxt
          anchors.centerIn: parent
          text: card.isActive ? card.tr("hostNet.stop") : card.tr("hostNet.start")
          textFormat: Text.PlainText
          font.family: card.fontFamily
          font.pixelSize: Style.font.body
          font.bold: true
          color: card.isActive ? card.urgentColor : card.accentColor
        }

        MouseArea {
          id: toggleNetMouse
          anchors.fill: parent
          hoverEnabled: true
          enabled: parent.enabledBtn
          cursorShape: Qt.PointingHandCursor
          onClicked: {
            if (card.isActive) card.stopRequested(card.netUuid, card.netName)
            else card.startRequested(card.netUuid, card.netName)
          }
        }
      }

      Rectangle {
        visible: card.netUuid !== ""
        implicitWidth: Style.spacing.controlHeight
        implicitHeight: Style.spacing.controlHeight
        radius: Style.cornerRadius
        color: autoMouse.containsMouse && card.canToggleAuto ? Style.hoverFill : (card.isAutostart ? Style.selectedFill : "transparent")
        border.width: Style.normalBorderWidth
        border.color: card.isAutostart ? card.accentColor : Style.normalBorderColor
        opacity: card.canToggleAuto ? 1.0 : 0.45

        Text {
          anchors.centerIn: parent
          text: card.isAutostart ? "\uf00c" : "—"
          textFormat: Text.PlainText
          font.family: card.fontFamily
          font.pixelSize: Style.font.body
          color: card.isAutostart ? card.accentColor : card.secondaryColor
        }

        MouseArea {
          id: autoMouse
          anchors.fill: parent
          hoverEnabled: true
          enabled: card.canToggleAuto
          cursorShape: Qt.PointingHandCursor
          onClicked: card.autostartToggled(card.netUuid, card.netName, !card.isAutostart)
        }
      }
    }
  }
}
