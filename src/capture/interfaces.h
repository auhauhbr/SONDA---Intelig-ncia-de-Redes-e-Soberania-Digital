#pragma once
#include "core/network_interface.h"

namespace sonda {
void classify(NetworkInterface& device);
std::string category(InterfaceKind kind);
bool eligibleDevice(const std::string& name);
} // namespace sonda
