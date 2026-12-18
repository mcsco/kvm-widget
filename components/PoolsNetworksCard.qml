import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Ui

Rectangle {
  id: card

  property var pools: []
  property var networks: []
  property var bridges: []
  property var poolVolumesByUuid: ({})
  property string poolVolumesLoadingUuid: ""
  property var strings: null
  property string fontFamily: Style.font.family
  property color foreground: "#ffffff"
  property color secondaryColor: "#b8b8b8"
  property color accentColor: "#55aaff"
  property color warningColor: "#ffaa00"
  property color urgentColor: "#ff5555"
  property bool mutationsAllowed: false
  property bool actionBusy: false

  property bool expanded: false
  property string expandedPoolUuid: ""
  property string expandedNetUuid: ""

  signal poolRefreshRequested(string uuid, string name)
  signal poolStartRequested(string uuid, string name)
  signal poolStopRequested(string uuid, string name)
  signal poolAutostartToggled(string uuid, string name, bool enabled)
  signal poolPreferredRequested(string uuid, string name)
  signal poolVolumesRequested(string uuid)
  signal networkStartRequested(string uuid, string name)
  signal networkStopRequested(string uuid, string name)
  signal networkAutostartToggled(string uuid, string name, bool enabled)
  signal copyRequested(string text)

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

  function formatNetSubnets(ipRanges) {
    if (!Array.isArray(ipRanges) || ipRanges.length === 0) return ""
    var parts = []
    for (var i = 0; i < ipRanges.length; i++) {
      var r = ipRanges[i]
      var s = String(r.address || "")
      if (r.prefix) s += "/" + String(r.prefix)
      else if (r.netmask) s += " (" + String(r.netmask) + ")"
      parts.push(s)
    }
    return parts.join(", ")
  }

  readonly property int poolCount: Array.isArray(pools) ? pools.length : 0
  readonly property int netCount: Array.isArray(networks) ? networks.length : 0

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

    // ---- Collapsible Header
    Item {
      Layout.fillWidth: true
      implicitHeight: Math.max(Style.space(24), poolsNetsHeaderRow.implicitHeight)

      RowLayout {
        id: poolsNetsHeaderRow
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
          text: card.tr("poolsNets.title")
          textFormat: Text.PlainText
          font.family: card.fontFamily
          font.pixelSize: Style.font.subtitle
          font.bold: true
          color: card.foreground
          Layout.fillWidth: true
        }

        Text {
          text: card.tr("poolsNets.summary").arg(card.poolCount).arg(card.netCount)
          textFormat: Text.PlainText
          font.family: card.fontFamily
          font.pixelSize: Style.font.bodySmall
          color: card.secondaryColor
        }
      }

      MouseArea {
        anchors.fill: parent
        cursorShape: Qt.PointingHandCursor
        onClicked: card.expanded = !card.expanded
      }
    }

    // ---- Expanded Content (capped scrollable Flickable so panel stays comfortable)
    Flickable {
      visible: card.expanded
      Layout.fillWidth: true
      Layout.preferredHeight: Math.min(Style.space(260), innerCol.implicitHeight)
      contentWidth: width
      contentHeight: innerCol.implicitHeight
      clip: true
      boundsBehavior: Flickable.StopAtBounds

      ColumnLayout {
        id: innerCol
        width: parent.width
        spacing: Style.spacing.md

        // ==== Storage Pools Section
        ColumnLayout {
          Layout.fillWidth: true
          spacing: Style.spacing.md

          Text {
            text: card.tr("poolsNets.poolsSection")
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.bodySmall
            font.bold: true
            color: card.accentColor
          }

          Text {
            visible: card.poolCount === 0
            text: card.tr("poolsNets.noPools")
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: card.secondaryColor
          }

          Repeater {
            model: Array.isArray(card.pools) ? card.pools : []

            Rectangle {
              required property var modelData
              readonly property string pUuid: String(modelData.uuid || "")
              readonly property string pName: String(modelData.name || "")
              readonly property bool pActive: modelData.active === true
              readonly property bool pAuto: modelData.autostart === true
              readonly property bool pPref: modelData.isPreferred === true
              readonly property bool volsOpen: card.expandedPoolUuid === pUuid
              readonly property var volObj: (card.poolVolumesByUuid && card.poolVolumesByUuid[pUuid]) || null
              readonly property var volList: (volObj && Array.isArray(volObj.volumes)) ? volObj.volumes : []

              Layout.fillWidth: true
              implicitHeight: poolItemCol.implicitHeight + 2 * Style.spacing.lg
              radius: Style.cornerRadius
              color: Style.hoverFill
              border.width: Style.normalBorderWidth
              border.color: pPref ? card.accentColor : Style.normalBorderColor

              ColumnLayout {
                id: poolItemCol
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                anchors.margins: Style.spacing.lg
                spacing: Style.spacing.sm

                RowLayout {
                  Layout.fillWidth: true
                  spacing: Style.spacing.md

                  Text {
                    text: pName + (pPref ? (" [" + card.tr("storage.preferredBadge") + "]") : "")
                    textFormat: Text.PlainText
                    font.family: card.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                    color: pPref ? card.accentColor : card.foreground
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                  }

                  Text {
                    text: String(modelData.type || "") + " · " + String(modelData.state || "")
                    textFormat: Text.PlainText
                    font.family: card.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    color: pActive ? card.accentColor : card.secondaryColor
                  }
                }

                Text {
                  visible: String(modelData.targetPath || "") !== ""
                  text: String(modelData.targetPath || "")
                  textFormat: Text.PlainText
                  font.family: card.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: card.secondaryColor
                  elide: Text.ElideMiddle
                  Layout.fillWidth: true
                }

                Text {
                  text: card.tr("storage.capacityLine")
                    .arg(card.formatBytes(modelData.availableBytes))
                    .arg(card.formatBytes(modelData.capacityBytes))
                    .arg(Number(modelData.volumeCount || 0))
                  textFormat: Text.PlainText
                  font.family: card.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: card.secondaryColor
                  Layout.fillWidth: true
                }

                Flow {
                  Layout.fillWidth: true
                  spacing: Style.spacing.md

                  // Volumes toggle
                  Rectangle {
                    implicitWidth: volBtnTxt.implicitWidth + Style.space(10)
                    implicitHeight: Style.space(24)
                    radius: Style.cornerRadius
                    color: volsOpen ? Style.selectedFill : "transparent"
                    border.width: Style.normalBorderWidth
                    border.color: volsOpen ? card.accentColor : Style.normalBorderColor

                    Text {
                      id: volBtnTxt
                      anchors.centerIn: parent
                      text: (volsOpen ? "▾ " : "▸ ") + card.tr("poolsNets.volumesToggle").arg(Number(modelData.volumeCount || 0))
                      textFormat: Text.PlainText
                      font.family: card.fontFamily
                      font.pixelSize: Style.font.bodySmall
                      color: volsOpen ? card.accentColor : card.foreground
                    }
                    MouseArea {
                      anchors.fill: parent
                      cursorShape: Qt.PointingHandCursor
                      onClicked: {
                        if (card.expandedPoolUuid === pUuid) {
                          card.expandedPoolUuid = ""
                        } else {
                          card.expandedPoolUuid = pUuid
                          if (pActive) card.poolVolumesRequested(pUuid)
                        }
                      }
                    }
                  }

                  // Refresh pool
                  Rectangle {
                    visible: pActive
                    implicitWidth: refBtnTxt.implicitWidth + Style.space(10)
                    implicitHeight: Style.space(24)
                    radius: Style.cornerRadius
                    color: "transparent"
                    border.width: Style.normalBorderWidth
                    border.color: Style.normalBorderColor
                    opacity: card.mutationsAllowed && !card.actionBusy ? 1.0 : 0.45

                    Text {
                      id: refBtnTxt
                      anchors.centerIn: parent
                      text: card.tr("poolsNets.refresh")
                      textFormat: Text.PlainText
                      font.family: card.fontFamily
                      font.pixelSize: Style.font.bodySmall
                      color: card.foreground
                    }
                    MouseArea {
                      anchors.fill: parent
                      enabled: card.mutationsAllowed && !card.actionBusy
                      cursorShape: Qt.PointingHandCursor
                      onClicked: card.poolRefreshRequested(pUuid, pName)
                    }
                  }

                  // Start / Stop pool
                  Rectangle {
                    readonly property bool poolToggleEnabled: card.mutationsAllowed && !card.actionBusy && (pActive ? (modelData.canStop !== false) : true)
                    implicitWidth: pStTxt.implicitWidth + Style.space(10)
                    implicitHeight: Style.space(24)
                    radius: Style.cornerRadius
                    color: "transparent"
                    border.width: Style.normalBorderWidth
                    border.color: pActive ? card.urgentColor : card.accentColor
                    opacity: poolToggleEnabled ? 1.0 : 0.45

                    Text {
                      id: pStTxt
                      anchors.centerIn: parent
                      text: pActive ? card.tr("hostNet.stop") : card.tr("hostNet.start")
                      textFormat: Text.PlainText
                      font.family: card.fontFamily
                      font.pixelSize: Style.font.bodySmall
                      color: pActive ? card.urgentColor : card.accentColor
                    }
                    MouseArea {
                      anchors.fill: parent
                      enabled: parent.poolToggleEnabled
                      cursorShape: Qt.PointingHandCursor
                      onClicked: {
                        if (pActive) card.poolStopRequested(pUuid, pName)
                        else card.poolStartRequested(pUuid, pName)
                      }
                    }
                  }

                  // Autostart toggle
                  Rectangle {
                    visible: modelData.persistent !== false
                    implicitWidth: pAutoTxt.implicitWidth + Style.space(10)
                    implicitHeight: Style.space(24)
                    radius: Style.cornerRadius
                    color: pAuto ? Style.selectedFill : "transparent"
                    border.width: Style.normalBorderWidth
                    border.color: pAuto ? card.accentColor : Style.normalBorderColor
                    opacity: card.mutationsAllowed && !card.actionBusy ? 1.0 : 0.45

                    Text {
                      id: pAutoTxt
                      anchors.centerIn: parent
                      text: "Auto: " + card.tr(pAuto ? "hostNet.yes" : "hostNet.no")
                      textFormat: Text.PlainText
                      font.family: card.fontFamily
                      font.pixelSize: Style.font.bodySmall
                      color: pAuto ? card.accentColor : card.secondaryColor
                    }
                    MouseArea {
                      anchors.fill: parent
                      enabled: card.mutationsAllowed && !card.actionBusy
                      cursorShape: Qt.PointingHandCursor
                      onClicked: card.poolAutostartToggled(pUuid, pName, !pAuto)
                    }
                  }

                  // Set preferred
                  Rectangle {
                    visible: !pPref
                    implicitWidth: setPrefTxt.implicitWidth + Style.space(10)
                    implicitHeight: Style.space(24)
                    radius: Style.cornerRadius
                    color: "transparent"
                    border.width: Style.normalBorderWidth
                    border.color: Style.normalBorderColor
                    opacity: !card.actionBusy ? 1.0 : 0.45

                    Text {
                      id: setPrefTxt
                      anchors.centerIn: parent
                      text: card.tr("storage.setPreferred")
                      textFormat: Text.PlainText
                      font.family: card.fontFamily
                      font.pixelSize: Style.font.bodySmall
                      color: card.foreground
                    }
                    MouseArea {
                      anchors.fill: parent
                      enabled: !card.actionBusy
                      cursorShape: Qt.PointingHandCursor
                      onClicked: card.poolPreferredRequested(pUuid, pName)
                    }
                  }
                }

                // Expandable Volumes list
                ColumnLayout {
                  visible: volsOpen
                  Layout.fillWidth: true
                  spacing: Style.spacing.sm

                  Text {
                    visible: !pActive
                    text: card.tr("poolsNets.inactivePool")
                    textFormat: Text.PlainText
                    font.family: card.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    color: card.secondaryColor
                  }

                  Text {
                    visible: pActive && card.poolVolumesLoadingUuid === pUuid
                    text: card.tr("poolsNets.volumesLoading")
                    textFormat: Text.PlainText
                    font.family: card.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    color: card.secondaryColor
                  }

                  Text {
                    visible: pActive && card.poolVolumesLoadingUuid !== pUuid && volList.length === 0
                    text: card.tr("poolsNets.noVolumes")
                    textFormat: Text.PlainText
                    font.family: card.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    color: card.secondaryColor
                  }

                  Repeater {
                    model: pActive ? volList : []
                    RowLayout {
                      required property var modelData
                      Layout.fillWidth: true
                      spacing: Style.spacing.md

                      Text {
                        text: "• " + String(modelData.name || "")
                        textFormat: Text.PlainText
                        font.family: card.fontFamily
                        font.pixelSize: Style.font.bodySmall
                        color: card.foreground
                        elide: Text.ElideMiddle
                        Layout.fillWidth: true
                      }

                      Text {
                        text: (modelData.format ? (String(modelData.format) + " · ") : "")
                          + card.formatBytes(modelData.allocationBytes)
                          + "/" + card.formatBytes(modelData.capacityBytes)
                        textFormat: Text.PlainText
                        font.family: card.fontFamily
                        font.pixelSize: Style.font.bodySmall
                        color: card.secondaryColor
                      }
                    }
                  }
                }
              }
            }
          }
        }

        // ==== Virtual Networks Section
        ColumnLayout {
          Layout.fillWidth: true
          spacing: Style.spacing.md

          Text {
            text: card.tr("poolsNets.netsSection")
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.bodySmall
            font.bold: true
            color: card.accentColor
          }

          Text {
            visible: card.netCount === 0
            text: card.tr("hostNet.empty")
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: card.secondaryColor
          }

          Repeater {
            model: Array.isArray(card.networks) ? card.networks : []

            Rectangle {
              required property var modelData
              readonly property string nUuid: String(modelData.uuid || "")
              readonly property string nName: String(modelData.name || "")
              readonly property bool nActive: modelData.active === true
              readonly property bool nAuto: modelData.autostart === true
              readonly property bool leasesOpen: card.expandedNetUuid === nUuid
              readonly property var leasesList: Array.isArray(modelData.leases) ? modelData.leases : []
              readonly property string subnetStr: card.formatNetSubnets(modelData.ipRanges)

              Layout.fillWidth: true
              implicitHeight: netItemCol.implicitHeight + 2 * Style.spacing.lg
              radius: Style.cornerRadius
              color: Style.hoverFill
              border.width: Style.normalBorderWidth
              border.color: Style.normalBorderColor

              ColumnLayout {
                id: netItemCol
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                anchors.margins: Style.spacing.lg
                spacing: Style.spacing.sm

                RowLayout {
                  Layout.fillWidth: true
                  spacing: Style.spacing.md

                  Text {
                    text: nName + (modelData.bridge ? (" (" + String(modelData.bridge) + ")") : "")
                    textFormat: Text.PlainText
                    font.family: card.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                    color: card.foreground
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                  }

                  Text {
                    text: String(modelData.forwardMode || "nat") + " · " + card.tr(nActive ? "hostNet.active" : "hostNet.inactive")
                    textFormat: Text.PlainText
                    font.family: card.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    color: nActive ? card.accentColor : card.secondaryColor
                  }
                }

                Text {
                  visible: subnetStr !== ""
                  text: subnetStr
                  textFormat: Text.PlainText
                  font.family: card.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  color: card.secondaryColor
                  elide: Text.ElideRight
                  Layout.fillWidth: true
                }

                Flow {
                  Layout.fillWidth: true
                  spacing: Style.spacing.md

                  // Leases toggle
                  Rectangle {
                    implicitWidth: lBtnTxt.implicitWidth + Style.space(10)
                    implicitHeight: Style.space(24)
                    radius: Style.cornerRadius
                    color: leasesOpen ? Style.selectedFill : "transparent"
                    border.width: Style.normalBorderWidth
                    border.color: leasesOpen ? card.accentColor : Style.normalBorderColor

                    Text {
                      id: lBtnTxt
                      anchors.centerIn: parent
                      text: (leasesOpen ? "▾ " : "▸ ") + card.tr("hostNet.leasesToggle").arg(leasesList.length)
                      textFormat: Text.PlainText
                      font.family: card.fontFamily
                      font.pixelSize: Style.font.bodySmall
                      color: leasesOpen ? card.accentColor : card.foreground
                    }
                    MouseArea {
                      anchors.fill: parent
                      cursorShape: Qt.PointingHandCursor
                      onClicked: card.expandedNetUuid = (card.expandedNetUuid === nUuid) ? "" : nUuid
                    }
                  }

                  // Start / Stop network
                  Rectangle {
                    visible: nUuid !== ""
                    implicitWidth: nStTxt.implicitWidth + Style.space(10)
                    implicitHeight: Style.space(24)
                    radius: Style.cornerRadius
                    color: "transparent"
                    border.width: Style.normalBorderWidth
                    border.color: nActive ? card.urgentColor : card.accentColor
                    opacity: card.mutationsAllowed && !card.actionBusy ? 1.0 : 0.45

                    Text {
                      id: nStTxt
                      anchors.centerIn: parent
                      text: nActive ? card.tr("hostNet.stop") : card.tr("hostNet.start")
                      textFormat: Text.PlainText
                      font.family: card.fontFamily
                      font.pixelSize: Style.font.bodySmall
                      color: nActive ? card.urgentColor : card.accentColor
                    }
                    MouseArea {
                      anchors.fill: parent
                      enabled: card.mutationsAllowed && !card.actionBusy
                      cursorShape: Qt.PointingHandCursor
                      onClicked: {
                        if (nActive) card.networkStopRequested(nUuid, nName)
                        else card.networkStartRequested(nUuid, nName)
                      }
                    }
                  }

                  // Autostart toggle
                  Rectangle {
                    visible: nUuid !== "" && modelData.persistent !== false
                    implicitWidth: nAutoTxt.implicitWidth + Style.space(10)
                    implicitHeight: Style.space(24)
                    radius: Style.cornerRadius
                    color: nAuto ? Style.selectedFill : "transparent"
                    border.width: Style.normalBorderWidth
                    border.color: nAuto ? card.accentColor : Style.normalBorderColor
                    opacity: card.mutationsAllowed && !card.actionBusy ? 1.0 : 0.45

                    Text {
                      id: nAutoTxt
                      anchors.centerIn: parent
                      text: "Auto: " + card.tr(nAuto ? "hostNet.yes" : "hostNet.no")
                      textFormat: Text.PlainText
                      font.family: card.fontFamily
                      font.pixelSize: Style.font.bodySmall
                      color: nAuto ? card.accentColor : card.secondaryColor
                    }
                    MouseArea {
                      anchors.fill: parent
                      enabled: card.mutationsAllowed && !card.actionBusy
                      cursorShape: Qt.PointingHandCursor
                      onClicked: card.networkAutostartToggled(nUuid, nName, !nAuto)
                    }
                  }
                }

                // Expandable DHCP leases
                ColumnLayout {
                  visible: leasesOpen
                  Layout.fillWidth: true
                  spacing: Style.spacing.sm

                  Text {
                    visible: modelData.leasesSupported === false
                    text: card.tr("hostNet.leasesUnsupported")
                    textFormat: Text.PlainText
                    font.family: card.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    color: card.secondaryColor
                  }

                  Text {
                    visible: modelData.leasesSupported !== false && leasesList.length === 0
                    text: card.tr("hostNet.noLeases")
                    textFormat: Text.PlainText
                    font.family: card.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    color: card.secondaryColor
                  }

                  Repeater {
                    model: leasesList
                    RowLayout {
                      required property var modelData
                      Layout.fillWidth: true
                      spacing: Style.spacing.md

                      Text {
                        text: "• " + String(modelData.ip || "")
                          + (modelData.hostname ? (" (" + String(modelData.hostname) + ")") : "")
                        textFormat: Text.PlainText
                        font.family: card.fontFamily
                        font.pixelSize: Style.font.bodySmall
                        color: card.foreground
                        elide: Text.ElideRight
                        Layout.fillWidth: true
                      }

                      Text {
                        visible: String(modelData.mac || "") !== ""
                        text: String(modelData.mac || "")
                        textFormat: Text.PlainText
                        font.family: card.fontFamily
                        font.pixelSize: Style.font.bodySmall
                        color: card.secondaryColor
                      }
                    }
                  }
                }
              }
            }
          }
        }

        // ==== Host Bridges Section
        ColumnLayout {
          Layout.fillWidth: true
          spacing: Style.spacing.md

          Text {
            text: card.tr("hostNet.bridgesTitle")
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.bodySmall
            font.bold: true
            color: card.accentColor
          }

          Text {
            visible: !Array.isArray(card.bridges) || card.bridges.length === 0
            text: card.tr("hostNet.noBridges")
            textFormat: Text.PlainText
            font.family: card.fontFamily
            font.pixelSize: Style.font.bodySmall
            color: card.secondaryColor
          }

          Repeater {
            model: Array.isArray(card.bridges) ? card.bridges : []
            RowLayout {
              required property var modelData
              Layout.fillWidth: true
              spacing: Style.spacing.md

              Text {
                text: "• " + String(modelData.name || "")
                textFormat: Text.PlainText
                font.family: card.fontFamily
                font.pixelSize: Style.font.bodySmall
                font.bold: true
                color: card.foreground
                Layout.fillWidth: true
              }

              Text {
                text: card.tr("hostNet.bridgeStatus")
                  .arg(String(modelData.operstate || "unknown"))
                  .arg(Number(modelData.runningDomainCount || 0))
                textFormat: Text.PlainText
                font.family: card.fontFamily
                font.pixelSize: Style.font.bodySmall
                color: modelData.up === true ? card.accentColor : card.secondaryColor
              }
            }
          }
        }
      }
    }
  }
}
