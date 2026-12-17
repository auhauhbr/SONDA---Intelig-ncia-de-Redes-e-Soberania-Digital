#pragma once
#include "core/privileges.h"
#include <cstdint>

namespace sonda {
// Never start Qt with active privileges. A session may have a nonempty
// inheritable set even though no privileges were granted by exec.
enum class StartupAction : std::uint8_t { Allow, ClearInherited, Reject };

inline StartupAction startupAction(cap_t actual) {
    Capabilities stripped(actual ? cap_dup(actual) : nullptr, cap_free);
    Capabilities empty(cap_init(), cap_free);
    if (!stripped || !empty || cap_clear_flag(stripped.get(), CAP_INHERITABLE) ||
        cap_compare(stripped.get(), empty.get()) != 0)
        return StartupAction::Reject;
    return cap_compare(actual, empty.get()) == 0 ? StartupAction::Allow
                                                 : StartupAction::ClearInherited;
}

inline bool prepareDesktop() {
    if (!regularIdentity())
        return false;
    Capabilities actual(cap_get_proc(), cap_free);
    switch (startupAction(actual.get())) {
    case StartupAction::Reject:
        return false;
    case StartupAction::ClearInherited:
        if (cap_clear_flag(actual.get(), CAP_INHERITABLE) || cap_set_proc(actual.get()))
            return false;
        break;
    case StartupAction::Allow:
        break;
    }
    return noCapabilities();
}
} // namespace sonda
