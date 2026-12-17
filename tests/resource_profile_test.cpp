#include "sovereignty/resource_profile.h"
#include <gtest/gtest.h>

namespace {
using namespace sonda::sovereignty;

TEST(ResourceProfile, StartsWithoutEvidence) {
    const ResourceProfile profile;
    EXPECT_TRUE(std::holds_alternative<Unknown>(profile.asn.value));
    EXPECT_FALSE(profile.asn.source);
    EXPECT_FALSE(profile.asn.updated);
    EXPECT_FALSE(profile.asn.confidence);
}

TEST(ResourceProfile, KeepsGeographyOwnershipAndControlIndependent) {
    ResourceProfile profile;
    profile.estimatedIpCountry.value = "BR";
    profile.registrationCountry.value = "PT";
    profile.corporateController.value = Indeterminate{};
    profile.registrationCountry.source = "Registro de teste";
    profile.registrationCountry.confidence = Confidence::High;
    EXPECT_EQ(std::get<std::string>(profile.estimatedIpCountry.value), "BR");
    EXPECT_EQ(std::get<std::string>(profile.registrationCountry.value), "PT");
    EXPECT_TRUE(std::holds_alternative<Unknown>(profile.resourceHolder.value));
    EXPECT_TRUE(std::holds_alternative<Indeterminate>(profile.corporateController.value));
    EXPECT_FALSE(profile.estimatedIpCountry.confidence);
    EXPECT_FALSE(profile.corporateController.source);
}
} // namespace
