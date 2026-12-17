#pragma once
#include "capture/source.h"

namespace sonda {
using OpenSource = PacketSource (*)(const CaptureConfiguration&);
int runWorker(int fd, OpenSource openSource);
} // namespace sonda
