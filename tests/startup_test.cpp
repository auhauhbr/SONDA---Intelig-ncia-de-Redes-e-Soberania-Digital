#include "app/privileges.h"
#include <gtest/gtest.h>

namespace {
using namespace sonda;
TEST(DesktopStartup, RejectsFailedQueryAndActiveSets) {
    EXPECT_EQ(startupAction(nullptr), StartupAction::Reject);
    for (const auto flags :
         {"cap_net_raw=p", "cap_net_raw=ep", "cap_net_raw=eip", "cap_sys_nice=ip"}) {
        Capabilities caps(cap_from_text(flags), cap_free);
        ASSERT_TRUE(caps);
        EXPECT_EQ(startupAction(caps.get()), StartupAction::Reject);
    }
}
TEST(DesktopStartup, OnlyDropsInheritableWhenOtherwiseEmpty) {
    Capabilities caps(cap_from_text("cap_sys_nice,cap_net_raw=i"), cap_free);
    ASSERT_TRUE(caps);
    EXPECT_EQ(startupAction(caps.get()), StartupAction::ClearInherited);
    ASSERT_EQ(cap_clear_flag(caps.get(), CAP_INHERITABLE), 0);
    EXPECT_EQ(startupAction(caps.get()), StartupAction::Allow);
}
} // namespace
