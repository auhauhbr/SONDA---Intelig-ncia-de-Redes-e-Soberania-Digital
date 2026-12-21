#pragma once
#include "capture/types.h"
namespace sonda {
// Records stay immutable until this call returns.
void exportPcap(const std::string& path, std::span<const CapturedPacket* const> records,
                bool replace = false);
} // namespace sonda
