#pragma once
#include "capture/types.h"
#include <stop_token>
namespace sonda {
// Records stay immutable until this call returns.
// Returns false on cancellation before publication. Errors throw.
bool exportPcap(const std::string& path, std::span<const CapturedPacket* const> records,
                bool replace = false, const std::stop_token& stop = {});
} // namespace sonda
