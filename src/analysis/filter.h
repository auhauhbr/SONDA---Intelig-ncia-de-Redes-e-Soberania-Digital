#pragma once
#include "capture/types.h"
#include <functional>
namespace sonda {
// An empty expression accepts all retained records.
using PacketFilter = std::function<bool(const CapturedPacket&)>;
PacketFilter compileFilter(std::string_view expression);
} // namespace sonda
