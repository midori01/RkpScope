#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;

#define SQLITE_OK           0
#define SQLITE_ROW          100
#define SQLITE_DONE         101
#define SQLITE_OPEN_READONLY  0x00000001
#define SQLITE_OPEN_READWRITE 0x00000002

typedef int (*fn_open_v2)(const char *, sqlite3 **, int, const char *);
typedef int (*fn_close)(sqlite3 *);
typedef int (*fn_busy_timeout)(sqlite3 *, int);
typedef int (*fn_exec)(sqlite3 *, const char *, int (*)(void *, int, char **, char **), void *, char **);
typedef int (*fn_prepare_v2)(sqlite3 *, const char *, int, sqlite3_stmt **, const char **);
typedef int (*fn_step)(sqlite3_stmt *);
typedef int64_t (*fn_column_int64)(sqlite3_stmt *, int);
typedef int (*fn_finalize)(sqlite3_stmt *);
typedef const char *(*fn_errmsg)(sqlite3 *);
typedef void (*fn_free)(void *);

static fn_open_v2 p_open_v2;
static fn_close p_close;
static fn_busy_timeout p_busy_timeout;
static fn_exec p_exec;
static fn_prepare_v2 p_prepare_v2;
static fn_step p_step;
static fn_column_int64 p_column_int64;
static fn_finalize p_finalize;
static fn_errmsg p_errmsg;
static fn_free p_free;

static const char *DEFAULT_DB = "/data/misc/keystore/omk/data/keymaster.db";
#define BACKUP_PATH "/data/adb/omk/keymaster.db.pre_nosb.bak"
#define BACKUP_TMP BACKUP_PATH ".tmp"

static int load_sqlite(void) {
    static const char *cands[] = {
        "/system/lib64/libsqlite.so",
        "libsqlite.so",
        NULL
    };
    void *h = NULL;
    for (int i = 0; cands[i]; i++) {
        h = dlopen(cands[i], RTLD_NOW);
        if (h) break;
    }
    if (!h) {
        fprintf(stderr, "omk_db_clean: dlopen libsqlite.so failed: %s\n", dlerror());
        return -1;
    }

#define LOAD(var, sym) do { \
    var = dlsym(h, sym); \
    if (!var) { \
        fprintf(stderr, "omk_db_clean: missing symbol %s\n", sym); \
        return -1; \
    } \
} while (0)

    LOAD(p_open_v2, "sqlite3_open_v2");
    LOAD(p_close, "sqlite3_close");
    LOAD(p_busy_timeout, "sqlite3_busy_timeout");
    LOAD(p_exec, "sqlite3_exec");
    LOAD(p_prepare_v2, "sqlite3_prepare_v2");
    LOAD(p_step, "sqlite3_step");
    LOAD(p_column_int64, "sqlite3_column_int64");
    LOAD(p_finalize, "sqlite3_finalize");
    LOAD(p_errmsg, "sqlite3_errmsg");
    LOAD(p_free, "sqlite3_free");
#undef LOAD
    return 0;
}

static int query_i64(sqlite3 *db, const char *sql, int64_t *out) {
    sqlite3_stmt *stmt = NULL;
    int rc = p_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "omk_db_clean: query prepare failed: %s\n", p_errmsg(db));
        return -1;
    }
    rc = p_step(stmt);
    if (rc == SQLITE_ROW) {
        *out = p_column_int64(stmt, 0);
    }
    if (p_finalize(stmt) != SQLITE_OK || rc != SQLITE_ROW) {
        fprintf(stderr, "omk_db_clean: query failed: %s\n", p_errmsg(db));
        return -1;
    }
    return 0;
}

static int exec_sql(sqlite3 *db, const char *sql) {
    char *err = NULL;
    int rc = p_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "omk_db_clean: sql error (%d): %s\n", rc, err ? err : p_errmsg(db));
        if (err) p_free(err);
        return -1;
    }
    return 0;
}

static int table_exists(sqlite3 *db, const char *name) {
    char sql[160];
    int64_t cnt = 0;
    snprintf(sql, sizeof(sql),
             "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='%s';",
             name);
    if (query_i64(db, sql, &cnt) != 0) return -1;
    return cnt > 0;
}

int main(int argc, char **argv) {
    const char *db_path = (argc >= 2 && argv[1][0]) ? argv[1] : DEFAULT_DB;
    int do_backup = (argc < 2); /* Auto-backup default live DB only */

    struct stat st;
    if (stat(db_path, &st) != 0) {
        if (errno == ENOENT) return 0;
        perror("omk_db_clean: stat");
        return 1;
    }
    if (!S_ISREG(st.st_mode) || st.st_size == 0) {
        return 0;
    }

    if (load_sqlite() != 0) {
        return 1;
    }

    sqlite3 *db = NULL;
    if (p_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        fprintf(stderr, "omk_db_clean: ro open failed: %s\n", db ? p_errmsg(db) : "oom");
        if (db) p_close(db);
        return 1;
    }
    p_busy_timeout(db, 3000);

    int has_core = table_exists(db, "keyentry");
    if (has_core == 1) has_core = table_exists(db, "blobentry");
    if (has_core == 1) has_core = table_exists(db, "blobmetadata");
    if (has_core != 1) {
        p_close(db);
        return has_core < 0;
    }

    int64_t sb_ke = 0, sb_bm = 0;
    if (query_i64(db,
                  "SELECT count(*) FROM keyentry WHERE km_uuid = X'00000000000000000000000000000002';",
                  &sb_ke) != 0 ||
        query_i64(db,
                  "SELECT count(*) FROM blobmetadata WHERE tag = 4 AND data = X'00000000000000000000000000000002';",
                  &sb_bm) != 0) {
        p_close(db);
        return 1;
    }
    p_close(db);
    db = NULL;

    if (sb_ke == 0 && sb_bm == 0) {
        return 0; /* Already clean; fast exit without touching DB */
    }

    if (p_open_v2(db_path, &db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK) {
        fprintf(stderr, "omk_db_clean: rw open failed: %s\n", db ? p_errmsg(db) : "oom");
        if (db) p_close(db);
        return 1;
    }
    p_busy_timeout(db, 5000);

    int has_kp = table_exists(db, "keyparameter");
    int has_km = table_exists(db, "keymetadata");
    int has_gr = table_exists(db, "grant");
    if (has_kp < 0 || has_km < 0 || has_gr < 0) {
        p_close(db);
        return 1;
    }

    if (do_backup) {
        mkdir("/data/adb/omk", 0755);
        unlink(BACKUP_TMP);
        mode_t mask = umask(0077);
        int rc = exec_sql(db, "VACUUM INTO '" BACKUP_TMP "';");
        umask(mask);
        if (rc != 0 || chmod(BACKUP_TMP, 0600) != 0 || rename(BACKUP_TMP, BACKUP_PATH) != 0) {
            unlink(BACKUP_TMP);
            p_close(db);
            return 1;
        }
        fprintf(stderr, "omk_db_clean: backed up %s -> %s\n", db_path, BACKUP_PATH);
    }

    if (exec_sql(db, "BEGIN IMMEDIATE;") != 0) {
        p_close(db);
        return 1;
    }

    const char *prep_sql =
        "CREATE TEMP TABLE _sb_ke(id INTEGER PRIMARY KEY);"
        "INSERT OR IGNORE INTO _sb_ke(id) "
        "  SELECT id FROM keyentry WHERE km_uuid = X'00000000000000000000000000000002';"
        "INSERT OR IGNORE INTO _sb_ke(id) "
        "  SELECT DISTINCT b.keyentryid FROM blobentry b "
        "  JOIN blobmetadata m ON b.id = m.blobentryid "
        "  WHERE m.tag = 4 AND m.data = X'00000000000000000000000000000002';"
        "CREATE TEMP TABLE _sb_be(id INTEGER PRIMARY KEY);"
        "INSERT OR IGNORE INTO _sb_be(id) "
        "  SELECT id FROM blobentry WHERE keyentryid IN (SELECT id FROM _sb_ke);"
        "INSERT OR IGNORE INTO _sb_be(id) "
        "  SELECT blobentryid FROM blobmetadata "
        "  WHERE tag = 4 AND data = X'00000000000000000000000000000002';"
        "DELETE FROM blobmetadata WHERE blobentryid IN (SELECT id FROM _sb_be);"
        "DELETE FROM blobentry WHERE id IN (SELECT id FROM _sb_be);";

    if (exec_sql(db, prep_sql) != 0) goto fail_rb;
    if (has_kp && exec_sql(db, "DELETE FROM keyparameter WHERE keyentryid IN (SELECT id FROM _sb_ke);") != 0) goto fail_rb;
    if (has_km && exec_sql(db, "DELETE FROM keymetadata WHERE keyentryid IN (SELECT id FROM _sb_ke);") != 0) goto fail_rb;
    if (has_gr && exec_sql(db, "DELETE FROM \"grant\" WHERE keyentryid IN (SELECT id FROM _sb_ke);") != 0) goto fail_rb;
    if (exec_sql(db, "DELETE FROM keyentry WHERE id IN (SELECT id FROM _sb_ke);") != 0) goto fail_rb;

    int64_t ke_del = 0, be_del = 0;
    if (query_i64(db, "SELECT count(*) FROM _sb_ke;", &ke_del) != 0 ||
        query_i64(db, "SELECT count(*) FROM _sb_be;", &be_del) != 0) goto fail_rb;

    if (exec_sql(db, "DROP TABLE _sb_be; DROP TABLE _sb_ke; COMMIT;") != 0) goto fail_rb;

    p_close(db);
    db = NULL;

    /* Preserve original DB ownership and permissions */
    chown(db_path, st.st_uid, st.st_gid);
    chmod(db_path, st.st_mode & 0777);

    char aux[512];
    static const char *exts[] = { "-wal", "-shm", "-journal", NULL };
    for (int i = 0; exts[i]; i++) {
        snprintf(aux, sizeof(aux), "%s%s", db_path, exts[i]);
        if (access(aux, F_OK) == 0) {
            chown(aux, st.st_uid, st.st_gid);
            chmod(aux, st.st_mode & 0777);
        }
    }

    fprintf(stderr, "omk_db_clean: purged legacy StrongBox rows (keyentry=%lld, blobentry=%lld)\n",
            (long long)ke_del, (long long)be_del);
    return 0;

fail_rb:
    exec_sql(db, "ROLLBACK;");
    p_close(db);
    return 1;
}
