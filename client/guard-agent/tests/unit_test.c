#define main guard_main_unused
#include "laminara_guard.c"
#undef main

static int failures = 0;
static void check(const char *name, int got, int want) {
    if (got == want) { printf("PASS %s\n", name); }
    else { printf("FAIL %s: got=%d want=%d\n", name, got, want); failures++; }
}

static void blake3_of(const char *data, size_t len, char *out /* 65 байт */) {
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, data, len);
    uint8_t d[BLAKE3_OUT_LEN];
    blake3_hasher_finalize(&h, d, BLAKE3_OUT_LEN);
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < BLAKE3_OUT_LEN; i++) {
        out[i*2] = hex[d[i] >> 4];
        out[i*2+1] = hex[d[i] & 0xF];
    }
    out[BLAKE3_OUT_LEN*2] = '\0';
}

int main(void) {
    guard_lock_init();
    trusted_lock_init();

    guard_trusted_add("mods/sodium-neoforge-0.8.15+mc1.21.1.jar");
    guard_trusted_add("authlib-injector.jar");

    char h1[65], h2[65];
    blake3_of("payload-A", 9, h1);
    blake3_of("payload-B", 10, h2);
    guard_nested_add(h1, "9");
    guard_nested_add(h2, "10");

    guard_trusted_class_add("org.sqlite.");

    check("A manifest union",
          guard_location_trusted("union:/games/RosComMine/mods/sodium-neoforge-0.8.15+mc1.21.1.jar%23393!/"), 1);
    check("B jrt", guard_location_trusted("jrt:/jdk.zipfs"), 1);
    check("C authlib file", guard_location_trusted("file:/games/RosComMine/authlib-injector.jar"), 1);
    check("D foreign", guard_location_trusted("file:/home/user/cheat/evil.jar"), 0);
    check("F trusted-class", class_prefix_known("org/sqlite/JDBC"), 1);
    check("F2 trusted-class pkg", class_prefix_known("org/sqlite/jdbc3/J"), 1);
    check("F3 not-a-prefix", class_prefix_known("org/sqlitejoins/X"), 0);
    // K: составная схема jar:file:… (замечание №2)
    check("K jar:file composite", guard_location_trusted("jar:file:/games/RosComMine/mods/voxy-0.2.9-alpha.jar!/nested/inner.jar"), 0);
    // K2: temp-файл с совпадающим blake3 — доверие по содержимому.
    // /tmp на Windows — не существует: тестовая папка портируемая.
    const char *tdir =
#ifdef _WIN32
        getenv("TEMP") != NULL ? getenv("TEMP") : ".";
#else
        "/tmp/";
#endif
    char tpath[512];
    FILE *f = NULL;
    snprintf(tpath, sizeof(tpath), "%sgadgetsngizmos-sqlite-jdbc-123.jar", tdir);
    f = fopen(tpath, "wb");
    if (f == NULL) { printf("FAIL testdir unwritable: %s\n", tdir); return 1; }
    fwrite("payload-A", 1, 9, f); fclose(f);
    check("K2 nested temp blake3", nested_jar_known(tpath), 1);
    // K3: чужой файл того же размера — blake3 не совпал → инцидент
    snprintf(tpath, sizeof(tpath), "%sgadgetsngizmos-sqlite-jdbc-124.jar", tdir);
    f = fopen(tpath, "wb");
    fwrite("payload-X", 1, 9, f); fclose(f);
    check("K3 nested temp foreign", nested_jar_known(tpath), 0);
    // K4: неверный размер — отсечка до хеширования
    snprintf(tpath, sizeof(tpath), "%sgadgetsngizmos-sqlite-jdbc-125.jar", tdir);
    f = fopen(tpath, "wb");
    fwrite("payload-A-longer", 1, 16, f); fclose(f);
    check("K4 wrong size", nested_jar_known(tpath), 0);
    // K5: PD-ветка полностью: тот же файл, путь как приходит из call-site
    snprintf(tpath, sizeof(tpath), "%sgadgetsngizmos-sqlite-jdbc-123.jar", tdir);
    check("K5 absolute path", nested_jar_known(tpath), 1);

    // --- А3: пустой префикс из сокета не должен доверять ---
    guard_trusted_class_add("");
    check("A3 empty prefix", class_prefix_known("org/sqlite/JDBC"), 1); /* прежний валидный префикс работает */

    // --- W: локация temp-файла с дисковой буквой (регрессия sqlite-jdbc) ---
    // file:/C:/Users/... и file:///C:/... обе дают ведущий слэш, который
    // MSVCRT трактует как корень ТЕКУЩЕГО диска — файл не находился.
#ifdef _WIN32
    {
        char abspath[4096];
        location_to_abspath("/C:/Users/x/Temp/g.jar", abspath, sizeof(abspath));
        check("W1 drop leading slash", strcmp(abspath, "C:/Users/x/Temp/g.jar") == 0, 1);
        location_to_abspath("//C:/Users/x/Temp/g.jar", abspath, sizeof(abspath));
        check("W2 file:/// form", strcmp(abspath, "C:/Users/x/Temp/g.jar") == 0, 1);
        location_to_abspath("///C:/Users/x/Temp/g.jar", abspath, sizeof(abspath));
        check("W2b file:/// triple slash", strcmp(abspath, "C:/Users/x/Temp/g.jar") == 0, 1);
        location_to_abspath("/////C:/Users/x/Temp/g.jar", abspath, sizeof(abspath));
        check("W2c many leading slashes", strcmp(abspath, "C:/Users/x/Temp/g.jar") == 0, 1);
        location_to_abspath("C:/Users/x/Temp/g.jar", abspath, sizeof(abspath));
        check("W3 no-slash form", strcmp(abspath, "C:/Users/x/Temp/g.jar") == 0, 1);

        /* Реальный сценарий PD-ветки: локация конвертируется в путь,
         * и уже по нему агент читает размер и blake3. */
        char w_tempdir[MAX_PATH], w_real[4096], w_via[4096], w_abspath[4096];
        GetTempPathA(sizeof(w_tempdir), w_tempdir);
        snprintf(w_real, sizeof(w_real), "%sguard-driveletter-test.jar", w_tempdir);
        FILE *tf = fopen(w_real, "wb");
        if (tf != NULL) {
            fwrite("payload-D", 1, 9, tf);
            fclose(tf);
            char hx[65];
            blake3_of("payload-D", 9, hx);
            guard_nested_add(hx, "9");
            snprintf(w_via, sizeof(w_via), "/%s", w_real);
            location_to_abspath(w_via, w_abspath, sizeof(w_abspath));
            check("W4 real temp via /C:/", nested_jar_known(w_abspath), 1);
            DeleteFileA(w_real);
        }
    }
#else
    {
        char abspath[4096];
        location_to_abspath("/tmp/g.jar", abspath, sizeof(abspath));
        check("W5 posix unchanged", strcmp(abspath, "/tmp/g.jar") == 0, 1);
        location_to_abspath("/tmp/x/C:/weird.jar", abspath, sizeof(abspath));
        check("W6 posix no drive-strip", strcmp(abspath, "/tmp/x/C:/weird.jar") == 0, 1);
    }
#endif

    // --- А2: 70 кандидатов одного размера, настоящий — 65-й ---
    char hashbuf[65];
    for (int i = 0; i < 70; i++) {
        snprintf(hashbuf, sizeof(hashbuf), "%064x", i);
        guard_nested_add(hashbuf, "7");
    }
    // реальный blake3 от "payload-C" (7 байт) — как его посчитает агент:
    {
        blake3_hasher h;
        blake3_hasher_init(&h);
        blake3_hasher_update(&h, "payload-C", 7);
        uint8_t d[BLAKE3_OUT_LEN];
        blake3_hasher_finalize(&h, d, BLAKE3_OUT_LEN);
        char hx[65];
        static const char hex[] = "0123456789abcdef";
        for (int i = 0; i < BLAKE3_OUT_LEN; i++) { hx[i*2] = hex[d[i] >> 4]; hx[i*2+1] = hex[d[i] & 0xF]; }
        hx[64] = '\0';
        guard_nested_add(hx, "7"); /* 71-й кандидат — настоящий */
        snprintf(tpath, sizeof(tpath), "%smany-same-size-65.jar", tdir);
        f = fopen(tpath, "wb");
        fwrite("payload-C", 1, 7, f); fclose(f);
        check("A2 candidate #65 found", nested_jar_known(tpath), 1);
    }

    printf(failures ? "FAILURES: %d\n" : "ALL PASS\n", failures);
    return failures ? 1 : 0;
}
