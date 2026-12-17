#include "capture/session.h"
#include <iostream>
using namespace std::chrono_literals;

int main(int argc, char** argv) {
    if (argc > 2 || (argc == 2 && std::string_view(argv[1]) != "--installed")) {
        std::cerr << "Uso: sonda_loopback [--installed]\n";
        return 1;
    }
    sonda::CaptureSession session(argc == 2 ? INSTALLED_HELPER : HELPER_PATH);
    if (!session.start({"lo"}))
        return 1;
    const auto deadline = std::chrono::steady_clock::now() + 8s;
    while (std::chrono::steady_clock::now() < deadline) {
        const auto s = session.snapshot();
        if (s.state == sonda::CaptureState::Error) {
            std::cerr << s.error << "\n";
            return s.error.find("Permissão insuficiente") != std::string::npos ? 77 : 1;
        }
        if (s.state == sonda::CaptureState::Running && s.stats.totals.elapsedUs >= 1000000)
            session.stop();
        if (s.state == sonda::CaptureState::Stopped) {
            std::cout << s.stats.totals.packets << " pacotes em lo\n";
            return 0;
        }
        std::this_thread::sleep_for(20ms);
    }
    return 1;
}
