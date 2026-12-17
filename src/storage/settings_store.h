#pragma once

#include "core/settings.h"
#include <filesystem>
#include <memory>

struct sqlite3;

namespace sonda {
class SettingsStore {
public:
    explicit SettingsStore(const std::filesystem::path& path);
    [[nodiscard]] Settings load() const;
    void save(const Settings& settings);

private:
    std::unique_ptr<sqlite3, int (*)(sqlite3*)> database;
};
std::string storageVersion();
} // namespace sonda
