#pragma once

#include "core/network_interface.h"

struct pcap_if;

namespace sonda {
Interfaces discoverInterfaces();
NetworkInterface describeInterface(const pcap_if& device);
std::string captureVersion();
} // namespace sonda
