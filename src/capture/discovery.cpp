#include "capture/discovery.h"
#include "capture/interfaces.h"

#include <algorithm>
#include <arpa/inet.h>
#include <memory>
#include <pcap/pcap.h>
#include <stdexcept>

namespace sonda {
NetworkInterface describeInterface(const pcap_if& device) {
    NetworkInterface result;
    if (!device.name || !*device.name) {
        throw std::runtime_error("A libpcap retornou uma interface sem nome.");
    }
    result.name = device.name;
    if (device.description && *device.description) {
        result.description = device.description;
    }
    result.loopback = (device.flags & PCAP_IF_LOOPBACK) != 0;
    for (auto* entry = device.addresses; entry; entry = entry->next) {
        const auto* address = entry->addr;
        if (!address) {
            continue;
        }
        const int family = address->sa_family;
        const void* bytes = nullptr;
        if (family == AF_INET) {
            bytes = &reinterpret_cast<const sockaddr_in*>(address)->sin_addr;
        } else if (family == AF_INET6) {
            bytes = &reinterpret_cast<const sockaddr_in6*>(address)->sin6_addr;
        } else {
            continue;
        }
        char buffer[INET6_ADDRSTRLEN]{};
        if (!inet_ntop(family, bytes, buffer, sizeof(buffer))) {
            throw std::runtime_error("Falha ao converter o endereço de " + result.name);
        }
        auto& values = family == AF_INET ? result.ipv4 : result.ipv6;
        if (std::ranges::find(values, buffer) == values.end()) {
            values.emplace_back(buffer);
        }
    }
    return result;
}

Interfaces discoverInterfaces() {
    char error[PCAP_ERRBUF_SIZE]{};
    pcap_if_t* head = nullptr;
    if (pcap_findalldevs(&head, error) != 0) {
        throw std::runtime_error(std::string("Falha ao listar interfaces (libpcap). ") + error);
    }
    const std::unique_ptr<pcap_if_t, decltype(&pcap_freealldevs)> list(head, pcap_freealldevs);
    Interfaces result;
    for (auto* device = list.get(); device; device = device->next) {
        result.push_back(describeInterface(*device));
        classify(result.back());
    }
    std::ranges::stable_sort(result, {}, &NetworkInterface::kind);
    return result;
}

std::string captureVersion() {
    return pcap_lib_version();
}
} // namespace sonda
