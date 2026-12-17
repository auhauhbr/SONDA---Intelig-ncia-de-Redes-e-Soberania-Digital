#pragma once

#include <memory>
#include <sys/capability.h>
#include <unistd.h>

namespace sonda {
using Capabilities = std::unique_ptr<std::remove_pointer_t<cap_t>, decltype(&cap_free)>;

inline bool regularIdentity() {
    return getuid() != 0 && geteuid() == getuid() && getgid() == getegid();
}

// Ambient capabilities are a subset of the permitted and inheritable sets.
inline bool noCapabilities() {
    const Capabilities actual(cap_get_proc(), cap_free);
    const Capabilities empty(cap_init(), cap_free);
    return actual && empty && cap_compare(actual.get(), empty.get()) == 0;
}
} // namespace sonda
