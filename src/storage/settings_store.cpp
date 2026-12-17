#include "storage/settings_store.h"

#include <sqlite3.h>
#include <stdexcept>

namespace sonda {
namespace {
using Statement = std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>;

void check(sqlite3* db, int code) {
    if (code != SQLITE_OK) {
        throw std::runtime_error(std::string("Erro do SQLite. ") +
                                 (db ? sqlite3_errmsg(db) : sqlite3_errstr(code)));
    }
}

Statement prepare(sqlite3* db, const char* sql) {
    sqlite3_stmt* statement = nullptr;
    check(db, sqlite3_prepare_v2(db, sql, -1, &statement, nullptr));
    return {statement, sqlite3_finalize};
}

int schemaVersion(sqlite3* db) {
    auto query = prepare(db, "PRAGMA user_version");
    if (sqlite3_step(query.get()) != SQLITE_ROW) {
        throw std::runtime_error("Não foi possível ler a versão do esquema.");
    }
    return sqlite3_column_int(query.get(), 0);
}
} // namespace

SettingsStore::SettingsStore(const std::filesystem::path& path) : database(nullptr, sqlite3_close) {
    if (path.empty()) {
        throw std::runtime_error("Caminho de configurações indisponível.");
    }
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path());
    }
    sqlite3* raw = nullptr;
    const int code =
        sqlite3_open_v2(path.c_str(), &raw, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    database.reset(raw);
    check(raw, code);
    check(raw, sqlite3_busy_timeout(raw, 500));
    check(raw, sqlite3_exec(raw, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr));
    switch (schemaVersion(raw)) {
    case 0:
        check(raw, sqlite3_exec(raw, R"(
            CREATE TABLE settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                theme TEXT NOT NULL CHECK (theme IN ('dark', 'light')),
                interface_name TEXT
            );
            PRAGMA user_version = 1;
        )",
                                nullptr, nullptr, nullptr));
        break;
    case 1:
        break;
    default:
        throw std::runtime_error("Versão incompatível do banco de configurações.");
    }
    check(raw, sqlite3_exec(raw, "COMMIT", nullptr, nullptr, nullptr));
}

Settings SettingsStore::load() const {
    auto query = prepare(database.get(), "SELECT theme, interface_name FROM settings WHERE id = 1");
    const int code = sqlite3_step(query.get());
    if (code == SQLITE_DONE) {
        return {};
    }
    if (code != SQLITE_ROW) {
        check(database.get(), code);
    }
    const auto* value = sqlite3_column_text(query.get(), 0);
    if (!value) {
        throw std::runtime_error("Tema ausente nas configurações.");
    }
    Settings result;
    const std::string_view theme(reinterpret_cast<const char*>(value));
    if (theme == "light") {
        result.theme = Theme::Light;
    } else if (theme != "dark") {
        throw std::runtime_error("Tema desconhecido nas configurações.");
    }
    if (const auto* name = sqlite3_column_text(query.get(), 1)) {
        result.interfaceName = reinterpret_cast<const char*>(name);
    }
    return result;
}

void SettingsStore::save(const Settings& settings) {
    auto* db = database.get();
    auto query =
        prepare(db, "INSERT OR REPLACE INTO settings (id, theme, interface_name) VALUES (1, ?, ?)");
    const auto* theme = settings.theme == Theme::Dark ? "dark" : "light";
    check(db, sqlite3_bind_text(query.get(), 1, theme, -1, SQLITE_STATIC));
    if (settings.interfaceName) {
        check(db, sqlite3_bind_text(query.get(), 2, settings.interfaceName->c_str(), -1,
                                    SQLITE_TRANSIENT));
    }
    const int code = sqlite3_step(query.get());
    if (code != SQLITE_DONE) {
        check(db, code);
    }
}

std::string storageVersion() {
    return sqlite3_libversion();
}
} // namespace sonda
