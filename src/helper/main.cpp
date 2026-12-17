#include "capture/worker.h"
#include "helper/security.h"
#include <exception>

namespace {
sonda::PacketSource openDevice(const sonda::CaptureConfiguration& config) {
    sonda::verifyInstallation();
    auto source = sonda::PacketSource::live(config);
    sonda::dropPrivileges();
    return source;
}
} // namespace

int main(int argc, char**) {
    if (argc != 1)
        return 1;
    try {
        sonda::prepareHelper();
    } catch (const std::exception&) {
        return 1;
    }
    return sonda::runWorker(0, openDevice);
}
