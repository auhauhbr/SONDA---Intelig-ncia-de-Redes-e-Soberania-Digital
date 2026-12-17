#include "storage/settings_store.h"
#include <QTemporaryDir>
#include <fstream>
#include <gtest/gtest.h>
#include <sqlite3.h>

namespace {
using namespace sonda;

class Storage : public testing::Test {
protected:
    QTemporaryDir directory;
    std::filesystem::path path;
    void SetUp() override {
        ASSERT_TRUE(directory.isValid());
        path = std::filesystem::path(directory.path().toStdString()) / "settings.db";
    }
};

TEST_F(Storage, CreatesDirectoryAndUsesDefaults) {
    path = path.parent_path() / "sonda" / "settings.db";
    SettingsStore store(path);
    EXPECT_TRUE(std::filesystem::is_regular_file(path));
    const auto settings = store.load();
    EXPECT_EQ(settings.theme, Theme::Dark);
    EXPECT_FALSE(settings.interfaceName);
}

TEST_F(Storage, PersistsPreferencesAcrossReopen) {
    const Settings settings{Theme::Light, "test'0"};
    SettingsStore(path).save(settings);
    EXPECT_EQ(SettingsStore(path).load(), settings);
}

TEST_F(Storage, ReplacesAndClearsSelection) {
    SettingsStore store(path);
    store.save({Theme::Light, "eth0"});
    store.save({});
    EXPECT_EQ(store.load(), Settings{});
}

TEST_F(Storage, RejectsDirectoryAsDatabase) {
    EXPECT_THROW(SettingsStore{path.parent_path()}, std::runtime_error);
}

TEST_F(Storage, RejectsCorruptedFile) {
    std::ofstream(path) << "invalid";
    EXPECT_THROW(SettingsStore{path}, std::runtime_error);
    EXPECT_EQ(std::filesystem::file_size(path), 7u);
}

TEST_F(Storage, RejectsUnknownSchema) {
    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open(path.c_str(), &db), SQLITE_OK);
    EXPECT_EQ(sqlite3_exec(db, "PRAGMA user_version=2", nullptr, nullptr, nullptr), SQLITE_OK);
    ASSERT_EQ(sqlite3_close(db), SQLITE_OK);
    EXPECT_THROW(SettingsStore{path}, std::runtime_error);
    ASSERT_EQ(sqlite3_open(path.c_str(), &db), SQLITE_OK);
    sqlite3_stmt* query = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(db, "PRAGMA user_version", -1, &query, nullptr), SQLITE_OK);
    EXPECT_EQ(sqlite3_step(query), SQLITE_ROW);
    EXPECT_EQ(sqlite3_column_int(query, 0), 2);
    EXPECT_EQ(sqlite3_finalize(query), SQLITE_OK);
    EXPECT_EQ(sqlite3_close(db), SQLITE_OK);
}

TEST_F(Storage, PreservesLastSavedSettingsAfterWriteError) {
    SettingsStore store(path);
    const Settings saved{Theme::Light, "eth0"};
    store.save(saved);
    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open(path.c_str(), &db), SQLITE_OK);
    EXPECT_EQ(sqlite3_exec(db,
                           "CREATE TRIGGER deny_write BEFORE INSERT ON settings "
                           "BEGIN SELECT RAISE(ABORT, 'denied'); END;",
                           nullptr, nullptr, nullptr),
              SQLITE_OK);
    EXPECT_EQ(sqlite3_close(db), SQLITE_OK);
    EXPECT_THROW(store.save({}), std::runtime_error);
    EXPECT_EQ(store.load(), saved);
}
} // namespace
