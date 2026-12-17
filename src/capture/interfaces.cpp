#include "capture/interfaces.h"
#include "capture/types.h"
#include <filesystem>
#include <fstream>
#include <net/if.h>
#include <net/if_arp.h>

namespace sonda {
namespace {
namespace fs = std::filesystem;
bool existsAt(const fs::path& path) {
    std::error_code ec;
    return fs::exists(path, ec);
}
int hardware(const std::string& name) {
    int type = -1;
    std::ifstream(fs::path("/sys/class/net") / name / "type") >> type;
    return type;
}
bool special(std::string_view name) {
    return name.starts_with("bluetooth") || name.starts_with("dbus-") || name == "nflog" ||
           name == "nfqueue" || name.starts_with("usbmon") || name.starts_with("netfilter");
}
} // namespace

bool eligibleDevice(const std::string& name) {
    if (name == "any")
        return if_nametoindex("any") == 0;
    if (!validName(name) || !if_nametoindex(name.c_str()) || special(name))
        return false;
    const int type = hardware(name);
    return type == ARPHRD_ETHER || type == ARPHRD_LOOPBACK;
}

std::string category(InterfaceKind kind) {
    switch (kind) {
    case InterfaceKind::Physical:
        return "Físicas";
    case InterfaceKind::All:
        return "Captura geral";
    case InterfaceKind::Loopback:
        return "Loopback";
    case InterfaceKind::Virtual:
        return "Virtuais";
    case InterfaceKind::Bridge:
        return "Bridges";
    case InterfaceKind::Container:
        return "Contêineres";
    case InterfaceKind::Special:
        return "Fontes especiais";
    default:
        return "Não classificadas";
    }
}
void classify(NetworkInterface& device) {
    const auto& name = device.name;
    device.supported = eligibleDevice(name);
    if (name == "any" && device.supported) {
        device.kind = InterfaceKind::All;
        device.description = "Todas as interfaces de rede";
    } else if (device.loopback) {
        device.kind = InterfaceKind::Loopback;
        device.description = "Comunicação local";
    } else if (!validName(name) || !if_nametoindex(name.c_str())) {
        device.kind = special(name) ? InterfaceKind::Special : InterfaceKind::Unknown;
        if (name == "dbus-session")
            device.description = "Barramento D-Bus da sessão";
        else if (name == "dbus-system")
            device.description = "Barramento D-Bus do sistema";
        else if (name.starts_with("bluetooth"))
            device.description = "Monitoramento Bluetooth";
        else if (name == "nflog")
            device.description = "Registros do Netfilter";
        else if (name == "nfqueue")
            device.description = "Fila do Netfilter";
        else if (name.starts_with("usbmon"))
            device.description = "Monitoramento USB";
    } else {
        const auto path = fs::path("/sys/class/net") / name;
        const bool bridge = existsAt(path / "bridge");
        const bool virt = existsAt(fs::path("/sys/devices/virtual/net") / name);
        if (existsAt(path / "device")) {
            device.kind = InterfaceKind::Physical;
            if (existsAt(path / "wireless") || existsAt(path / "phy80211"))
                device.description = "Wi-Fi";
            else if (!device.description && device.supported)
                device.description = "Ethernet";
        } else if (virt && ((bridge && (name.starts_with("docker") || name.starts_with("cni") ||
                                        name.starts_with("podman"))) ||
                            (existsAt(path / "brport") && name.starts_with("veth")))) {
            device.kind = InterfaceKind::Container;
            device.description =
                bridge ? "Bridge de contêineres (provável)" : "Par virtual de contêiner (provável)";
        } else if (bridge) {
            device.kind = InterfaceKind::Bridge;
            device.description = "Ponte de rede";
        } else if (virt) {
            device.kind = InterfaceKind::Virtual;
            if (!device.description)
                device.description = "Interface virtual";
        }
    }
}
} // namespace sonda
