/*
 * Laminara Guard — JVMTI-сторож классов (4-й уровень защиты).
 * Компилируется самим cargo (core/build.rs) в cdylib и вшивается в exe
 * лаунчера. Никаких зависимостей: заголовки JNI/JVMTI вендорены в include/.
 *
 * Контроль источника каждого класса, загружаемого игровым JVM.
 * Политика доверия — по источнику и происхождению загрузчика, БЕЗ списка
 * конкретных модлоадеров: работает с любым лоадером, включая будущие.
 *
 *   1. Класс с ProtectionDomain, чей CodeSource указывает на файл из
 *      списка, переданного лаунчером (файлы подписанного манифеста,
 *      проверенные при установке и liveVerify) — доверен. Экземпляр
 *      загрузчика помечается тегом JVMTI как доверенный.
 *   2. Сгенерированный класс (ProtectionDomain == NULL) от загрузчика
 *      с доверенным тегом (TransformingClassLoader, Knot, синтетика
 *      миксинов и т.д.) — доверен.
 *   3. Класс из byte[] немаркированного загрузчика, или из файла вне
 *      манифеста — инцидент: репорт лаунчеру; в enforce — остановка игры.
 *      Решение о бане — сервер, по репорту.
 *
 * Bootstrap-классы (loader == NULL) доверены: JDK-имидж доставляется
 * и контролируется самим лаунчером.
 *
 * Транспорт: TCP 127.0.0.1:<порт> (порт передаёт лаунчер в опциях),
 * строки:
 *   launcher -> agent:  "MODE <режим>", "F <файл>" (повтор), "GO" —
 *                       список доверенных файлов передан.
 *   agent -> launcher:  "HELLO <версия>",
 *                       "EV suspect <loader> <class> <reason>",
 *                       "EV trusted <loader> <class> -"
 */

#include <jvmti.h>
#include <jni.h>

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdatomic.h>

#include "blake3.h"

#ifdef _WIN32
/* winsock2.h ДО windows.h: иначе mingw ругается на переопределения */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

/* Экспорт Agent_OnLoad/Agent_OnUnload делает Rust-shim, который генерирует
 * build.rs ядра лаунчера и линкует эту статическую библиотеку в cdylib. */

#define TAG_TRUSTED ((jlong) 0x4C414D47) /* 'LAMG' */

#ifndef GUARD_VERSION
#define GUARD_VERSION "dev"
#endif

/* --- журнал агента: %TEMP%/laminara-guard.log (нативный stderr игры в
 * launcher.log не попадает, а разбираться надо по файлу) --- */
static FILE *GUARD_LOG = NULL;
static char GUARD_LOG_PATH[1024] = ""; /* опция log=<путь> из -agentpath */
static void glog(const char *fmt, ...) {
    if (GUARD_LOG == NULL) return;
    time_t now = time(NULL);
    struct tm *lt = localtime(&now);
    fprintf(GUARD_LOG, "[%02d:%02d:%02d] ",
            lt->tm_hour, lt->tm_min, lt->tm_sec);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(GUARD_LOG, fmt, ap);
    va_end(ap);
    fputc('\n', GUARD_LOG);
    fflush(GUARD_LOG);
}

/* Открыть журнал агента. Путь приходит опцией log=<путь> из -agentpath
 * (лаунчер знает свой temp_dir, на macOS $TMPDIR != /tmp — раньше хвост в
 * crash-репорте искался не там, где писал агент). Без опции — прежний
 * дефолт. Раз в прогон больше 4 МБ — переносим в .old: агент аппендится
 * на каждом запуске игры без ограничения роста. */
static void guard_open_log(void) {
    char path[1056];
    if (GUARD_LOG_PATH[0] != '\0') {
        snprintf(path, sizeof(path), "%s", GUARD_LOG_PATH);
    } else {
#ifdef _WIN32
        char tmpdir[MAX_PATH];
        if (GetTempPathA(MAX_PATH, tmpdir) <= 0) return;
        snprintf(path, sizeof(path), "%slaminara-guard.log", tmpdir);
#else
        snprintf(path, sizeof(path), "/tmp/laminara-guard.log");
#endif
    }
    FILE *probe = fopen(path, "rb");
    if (probe != NULL) {
        long size = 0;
        if (fseek(probe, 0, SEEK_END) == 0) size = ftell(probe);
        fclose(probe);
        if (size > 4L * 1024L * 1024L) {
            char oldp[1088];
            snprintf(oldp, sizeof(oldp), "%s.old", path);
            remove(oldp);
            rename(path, oldp);
        }
    }
    GUARD_LOG = fopen(path, "a");
}

static jvmtiEnv *GUARD_JVMTI = NULL;
static JavaVM *GUARD_VM = NULL;
static volatile int GUARD_HALTED = 0; /* первый инцидент: остальные молчат */

static int GUARD_PORT = 0;
static char GUARD_MODE[16] = "observe";
static volatile atomic_int CLASSPATH_RECEIVED = 0; /* между потоками */

/* --- сокет --- */
#ifdef _WIN32
static SOCKET GUARD_SOCK = INVALID_SOCKET;
static int guard_sock_ok(void) { return GUARD_SOCK != INVALID_SOCKET; }
#else
static int GUARD_SOCK = -1;
static int guard_sock_ok(void) { return GUARD_SOCK >= 0; }
#endif

/* --- общий замок на сокет (хук стреляет из многих потоков) --- */
#ifdef _WIN32
static CRITICAL_SECTION GUARD_SEND_LOCK;
static void guard_lock_init(void) { InitializeCriticalSection(&GUARD_SEND_LOCK); }
static void guard_lock(void) { EnterCriticalSection(&GUARD_SEND_LOCK); }
static void guard_unlock(void) { LeaveCriticalSection(&GUARD_SEND_LOCK); }
#else
static pthread_mutex_t GUARD_SEND_LOCK;
static void guard_lock_init(void) { pthread_mutex_init(&GUARD_SEND_LOCK, NULL); }
static void guard_lock(void) { pthread_mutex_lock(&GUARD_SEND_LOCK); }
static void guard_unlock(void) { pthread_mutex_unlock(&GUARD_SEND_LOCK); }
#endif

/* --- множество доверенных файлов --- */
static char **TRUSTED_FILES = NULL;
static int TRUSTED_COUNT = 0;
static int TRUSTED_CAP = 0;
/* --- вложенные jar (jar-in-jar): «blake3 содержимого → размер».
 * Моды несут библиотеки внутри себя (JarJar); на macOS загрузчик
 * ИЗВЛЕКАЕТ их во временный каталог с переименованием
 * ("gadgetsngizmos-sqlite-jdbc-<случайное>.jar"), и CodeSource классов
 * указывает на этот temp-файл — по имени он непринадлежащий манифесту.
 * Доверие решает СОДЕРЖИМОЕ: агент знает blake3 каждого вложенного jar
 * (посчитан лаунчером из подписанных модов), при классе с temp-CodeSource
 * подбирает кандидатов по размеру, читает файл, хеширует и сверяет.
 * Имя temp-файла в решении не участвует: подделать его можно, содержимое
 * подписанного мода нельзя. Локация всё равно обязана быть файловой —
 * память/натива это не спасает. --- */
typedef struct {
    char *hash_hex; /* blake3 содержимого вложенного jar, hex */
    char *size_str; /* размер вложенного jar, байтов, строкой */
} nested_entry;
static nested_entry *NESTED_JARS = NULL;
static int NESTED_COUNT = 0;
static int NESTED_CAP = 0;
/* --- страховочные доверенные классы из манифеста (guardTrustedClasses):
 * префиксы имён классов, доверяемые при файловом CodeSource вне F-списка.
 * ЗАПАСНОЙ ВАРИАНТ: платформенные кейсы чинятся кодом (нормализация
 * локаций, jar-in-jar), поле — чтобы не ждать пересборку лаунчера. --- */
static char **TRUSTED_CLASSES = NULL;
static int TRUSTED_CLASSES_COUNT = 0;
static int TRUSTED_CLASSES_CAP = 0;
#ifdef _WIN32
static CRITICAL_SECTION TRUSTED_LOCK;
#else
static pthread_mutex_t TRUSTED_LOCK;
#endif
static void trusted_lock_init(void) {
#ifdef _WIN32
    InitializeCriticalSection(&TRUSTED_LOCK);
#else
    pthread_mutex_init(&TRUSTED_LOCK, NULL);
#endif
}

static void guard_trusted_add(const char *path) {
    size_t len = strlen(path);
    char *copy = malloc(len + 1);
    if (copy == NULL) return;
    for (size_t i = 0; i < len; i++) {
        char c = path[i];
        copy[i] = (c == '/' || c == '\\') ? '/' : (char) tolower((unsigned char) c);
    }
    copy[len] = '\0';
#ifdef _WIN32
    EnterCriticalSection(&TRUSTED_LOCK);
#else
    pthread_mutex_lock(&TRUSTED_LOCK);
#endif
    if (TRUSTED_COUNT == TRUSTED_CAP) {
        int cap = TRUSTED_CAP ? TRUSTED_CAP * 2 : 64;
        char **grown = realloc(TRUSTED_FILES, (size_t) cap * sizeof(char *));
        if (grown != NULL) {
            TRUSTED_FILES = grown;
            TRUSTED_CAP = cap;
        }
    }
    if (TRUSTED_COUNT < TRUSTED_CAP) TRUSTED_FILES[TRUSTED_COUNT++] = copy;
    else free(copy);
#ifdef _WIN32
    LeaveCriticalSection(&TRUSTED_LOCK);
#else
    pthread_mutex_unlock(&TRUSTED_LOCK);
#endif
}

/* Добавить вложенный jar (команда "J <blake3hex> <size>").
 * Имя temp-копии в решении не участвует вовсе: подделать его можно,
 * содержимое подписанного мода нельзя. Размер — дешёвая первичная
 * отсечка кандидатов, blake3 — окончательное решение. */
static void guard_nested_add(const char *hash_hex, const char *size_str) {
    char *hash_copy = malloc(strlen(hash_hex) + 1);
    char *size_copy = malloc(strlen(size_str) + 1);
    nested_entry *grown = NULL;
    if (hash_copy == NULL || size_copy == NULL) {
        free(hash_copy); free(size_copy);
        return;
    }
    strcpy(hash_copy, hash_hex);
    strcpy(size_copy, size_str);
#ifdef _WIN32
    EnterCriticalSection(&TRUSTED_LOCK);
#else
    pthread_mutex_lock(&TRUSTED_LOCK);
#endif
    if (NESTED_COUNT == NESTED_CAP) {
        int cap = NESTED_CAP ? NESTED_CAP * 2 : 16;
        grown = realloc(NESTED_JARS, (size_t) cap * sizeof(nested_entry));
        if (grown != NULL) {
            NESTED_JARS = grown;
            NESTED_CAP = cap;
        }
    }
    if (NESTED_COUNT < NESTED_CAP) {
        NESTED_JARS[NESTED_COUNT].hash_hex = hash_copy;
        NESTED_JARS[NESTED_COUNT].size_str = size_copy;
        NESTED_COUNT++;
    } else {
        free(hash_copy); free(size_copy);
    }
#ifdef _WIN32
    LeaveCriticalSection(&TRUSTED_LOCK);
#else
    pthread_mutex_unlock(&TRUSTED_LOCK);
#endif
}

/* Добавить страховочный префикс классов (команда "C <префикс>"). */
static void guard_trusted_class_add(const char *prefix) {
    size_t len = strlen(prefix);
    char *copy = malloc(len + 1);
    if (copy == NULL) return;
    memcpy(copy, prefix, len);
    copy[len] = '\0';
#ifdef _WIN32
    EnterCriticalSection(&TRUSTED_LOCK);
#else
    pthread_mutex_lock(&TRUSTED_LOCK);
#endif
    if (TRUSTED_CLASSES_COUNT == TRUSTED_CLASSES_CAP) {
        int cap = TRUSTED_CLASSES_CAP ? TRUSTED_CLASSES_CAP * 2 : 8;
        char **grown = realloc(TRUSTED_CLASSES, (size_t) cap * sizeof(char *));
        if (grown != NULL) {
            TRUSTED_CLASSES = grown;
            TRUSTED_CLASSES_CAP = cap;
        }
    }
    if (TRUSTED_CLASSES_COUNT < TRUSTED_CLASSES_CAP) {
        TRUSTED_CLASSES[TRUSTED_CLASSES_COUNT++] = copy;
    } else {
        free(copy);
    }
#ifdef _WIN32
    LeaveCriticalSection(&TRUSTED_LOCK);
#else
    pthread_mutex_unlock(&TRUSTED_LOCK);
#endif
}

/* blake3 файла + размер против ожидаемых. 0 — не совпало. */
static int nested_verify_file(const char *path, const char *hash_hex, const char *size_str);

/* Локация после срезания схемы и декодирования → путь для fopen.
 * POSIX-путь ("/tmp/…", "/Users/…") начинается с '/' и остаётся как есть.
 * Windows: "file:/C:/…" и "file:///C:/…" дают "/C:/…", а MSVCRT трактует
 * ведущий слэш как корень ТЕКУЩЕГО диска ("\C:\Users\…" — файла там нет,
 * sqlite-jdbc из temp получал file-outside-manifest): срезаем слэш перед
 * буквой диска. Двойной слэш ("//C:/…") уже схлопнут циклом; финальная
 * проверка ловит оставшийся "/X:/" в любой из форм. */
static void location_to_abspath(const char *decoded, char *abspath, size_t cap) {
    size_t dl = strlen(decoded);
    size_t w = 0;
#ifdef _WIN32
    /* Windows: file:/C:/…, file:///C:/…, ////C:/… дают 1..N ведущих слэшей
     * перед буквой диска. Все их срезаем — иначе fopen идёт по
     * "\C:\Users\…" (корень текущего диска) и файл «не найден».
     * Классический POSIX-путь ("/Users/…") остаётся: там слэш один и
     * следующего символа-буквы с ':' нет. */
    size_t skip = 0;
    while (skip < dl && decoded[skip] == '/') skip++;
    if (skip > 0 && skip + 2 < dl && isalpha((unsigned char) decoded[skip])
        && decoded[skip + 1] == ':') {
        decoded += skip;
        dl -= skip;
    }
#endif
    if (dl > 0 && decoded[0] != '/' && w + 1 < cap) {
        abspath[w++] = '/';
    }
    for (const char *q = decoded; *q != '\0' && w + 1 < cap; q++) {
        char c = *q;
#ifdef _WIN32
        if (w == 1 && abspath[0] == '/' && c == '/'
            && q + 1 < decoded + dl && isalpha((unsigned char) q[1])) {
            continue;
        }
#endif
        abspath[w++] = c;
    }
    abspath[w] = '\0';
#ifdef _WIN32
    if (w >= 3 && abspath[0] == '/' && isalpha((unsigned char) abspath[1])
        && abspath[2] == ':') {
        memmove(abspath, abspath + 1, w); /* w байтов включая завершающий '\0' */
    }
#endif
}

/* Файл — легитимный извлечённый jar-in-jar? Решает СОДЕРЖИМОЕ, имя не
 * участвует вовсе: temp-копии переименовываются непредсказуемо
 * ("gadgetsngizmos-sqlite-jdbc-<случайное>.jar"), а подделать имя —
 * тривиально. Кандидаты отбираются по размеру файла (дешёвая отсечка),
 * затем файл целиком хешируется: blake3 совпал хотя бы с одним вложенным
 * jar из подписанных модов — доверие (загрузчик тегируется), иначе
 * инцидент. Путь НЕ проверяется: доверие даёт только содержимое. Файл
 * из F-списка и так доверен раньше; любой ДРУГОЙ путь (temp, память
 * пользователя, куда угодно) проходит одну и ту же хеш-сверку —
 * подделать содержимое подписанного мода нельзя в любом каталоге. */
static int nested_jar_known(const char *path) {
    long file_size = 0;
    {
        FILE *f = fopen(path, "rb");
        if (f == NULL) return 0;
        if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return 0; }
        file_size = ftell(f);
        fclose(f);
        if (file_size <= 0) return 0;
    }
    char hash_hex[128];
    char size_str[32];
#ifdef _WIN32
    EnterCriticalSection(&TRUSTED_LOCK);
#else
    pthread_mutex_lock(&TRUSTED_LOCK);
#endif
    /* кандидаты по размеру: динамический массив — фиксированный [64]
     * обрезал бы список на 65-м одно-размерном jar и дал ложный инцидент.
     * Копии строк делаем ПОД локом (Б2): NESTED_JARS может расти через
     * realloc в reader-потоке. */
    int *candidates = malloc((size_t) (NESTED_COUNT > 0 ? NESTED_COUNT : 1) * sizeof(int));
    int cand_count = 0;
    char **hash_copies = NULL;
    char **size_copies = NULL;
    if (candidates == NULL) {
#ifdef _WIN32
        LeaveCriticalSection(&TRUSTED_LOCK);
#else
        pthread_mutex_unlock(&TRUSTED_LOCK);
#endif
        return 0;
    }
    for (int i = 0; i < NESTED_COUNT; i++) {
        if (strtoul(NESTED_JARS[i].size_str, NULL, 10) == (unsigned long) file_size) {
            // realloc в отдельную переменную: при неудаче старый указатель
            // не теряется, и уже скопированные строки освобождаются ниже.
            char **grown_hash = realloc(hash_copies, (size_t) (cand_count + 1) * sizeof(char *));
            char **grown_size = realloc(size_copies, (size_t) (cand_count + 1) * sizeof(char *));
            if (grown_hash != NULL) hash_copies = grown_hash;
            if (grown_size != NULL) size_copies = grown_size;
            if (grown_hash == NULL || grown_size == NULL) {
                break;
            }
            char *hash_copy = strdup(NESTED_JARS[i].hash_hex);
            char *size_copy = strdup(NESTED_JARS[i].size_str);
            if (hash_copy == NULL || size_copy == NULL) {
                free(hash_copy);
                free(size_copy);
                break;
            }
            hash_copies[cand_count] = hash_copy;
            size_copies[cand_count] = size_copy;
            candidates[cand_count++] = i;
        }
    }
#ifdef _WIN32
    LeaveCriticalSection(&TRUSTED_LOCK);
#else
    pthread_mutex_unlock(&TRUSTED_LOCK);
#endif
    int verdict = 0;
    for (int c = 0; c < cand_count; c++) {
        if (nested_verify_file(path, hash_copies[c], size_copies[c])) { verdict = 1; break; }
    }
    for (int c = 0; c < cand_count; c++) { free(hash_copies[c]); free(size_copies[c]); }
    free(hash_copies);
    free(size_copies);
    free(candidates);
    return verdict;
}

/* blake3 файла + размер против ожидаемых. 0 — не совпало. */
static int nested_verify_file(const char *path, const char *hash_hex, const char *size_str) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) return 0;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return 0; }
    long file_size = ftell(f);
    if (file_size <= 0 || strtoul(size_str, NULL, 10) != (unsigned long) file_size) {
        fclose(f);
        return 0;
    }
    rewind(f);
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    unsigned char chunk[65536];
    size_t read;
    while ((read = fread(chunk, 1, sizeof(chunk), f)) > 0) {
        blake3_hasher_update(&hasher, chunk, read);
    }
    fclose(f);
    uint8_t digest[BLAKE3_OUT_LEN];
    blake3_hasher_finalize(&hasher, digest, BLAKE3_OUT_LEN);
    char actual[BLAKE3_OUT_LEN * 2 + 1];
    static const char hex_digits[] = "0123456789abcdef";
    for (int i = 0; i < BLAKE3_OUT_LEN; i++) {
        actual[i * 2] = hex_digits[digest[i] >> 4];
        actual[i * 2 + 1] = hex_digits[digest[i] & 0xF];
    }
    actual[BLAKE3_OUT_LEN * 2] = '\0';
    return strcmp(actual, hash_hex) == 0;
}

/* Имя класса под страховочным префиксом? (префикс "org.sqlite." совпадает
 * с "org.sqlite.JDBC" и "org.sqlite.jdbc3.J"; точное совпадение тоже).
 * Имя класса из ClassFileLoadHook приходит в VM-формате СО СЛЭШАМИ
 * ("org/sqlite/JDBC"), префикс из манифеста — с точками: перед сравнением
 * копируем имя, заменяя '/' на '.', иначе сверка всегда ложна. */
static int class_prefix_known(const char *name) {
    if (name == NULL) return 0;
    char dotted[1024];
    size_t len = strlen(name);
    if (len >= sizeof(dotted)) return 0;
    for (size_t i = 0; i <= len; i++) {
        dotted[i] = name[i] == '/' ? '.' : name[i];
    }
    int found = 0;
#ifdef _WIN32
    EnterCriticalSection(&TRUSTED_LOCK);
#else
    pthread_mutex_lock(&TRUSTED_LOCK);
#endif
    for (int i = 0; i < TRUSTED_CLASSES_COUNT && !found; i++) {
        const char *prefix = TRUSTED_CLASSES[i];
        size_t plen = strlen(prefix);
        if (plen == 0) continue; /* пустой префикс из сокета — не доверять */
        if (strncmp(dotted, prefix, plen) != 0) continue;
        /* "org.sqlite." уже включает границу пакета — после него 'J' от
         * "JDBC" легитимен. Префикс без точки на конце ("org.sqlite")
         * обязан совпасть целиком или по границе сегмента, иначе
         * "org.sqlitejoins" тоже пройдёт. */
        if (prefix[plen - 1] == '.' || dotted[plen] == '\0' || dotted[plen] == '.') {
            found = 1;
        }
    }
#ifdef _WIN32
    LeaveCriticalSection(&TRUSTED_LOCK);
#else
    pthread_mutex_unlock(&TRUSTED_LOCK);
#endif
    return found;
}

/* Нормализация CodeSource-локации и сверка с F-списком (определена ниже). */
static int guard_location_trusted(const char *loc);

/* --- провенанс классов из памяти: самоопределяющаяся политика.
 * Класс, определённый в памяти (без CodeSource), доверяется, если
 * ВЕСЬ стек определяющего потока происходит из JDK или файлов
 * манифеста: движки (Nashorn, ASM-генераторы библиотек) проходят
 * автоматически — никаких списков имён. Код из недоверенного
 * источника (его классы не прошли файловую проверку) — инцидент. --- */
typedef enum {
    STACK_TRUSTED = 0,   /* все кадры из доверенных источников */
    STACK_NATIVE = 1,    /* определяющий поток без Java-кадров (нативщина) */
    STACK_UNTRUSTED = 2  /* в стеке код из недоверенного источника */
} stack_verdict_t;

/* Имя класса (из JVMTI-сигнатуры "Lpkg/Class;") под страховочным
 * префиксом манифеста? Раньше проверка жила только в PD-ветке хука, а
 * провенанс стека (guard_class_location_trusted) её не звал — политика
 * расходилась: классы из guardTrustedClasses в стеке считались
 * недоверенными. */
static int class_signature_prefix_known(jvmtiEnv *jvmti, jclass cls) {
    char *sig = NULL;
    if ((*jvmti)->GetClassSignature(jvmti, cls, &sig, NULL) != JVMTI_ERROR_NONE
        || sig == NULL) {
        return 0;
    }
    int ok = 0;
    size_t n = strlen(sig);
    if (n >= 3 && sig[0] == 'L' && sig[n - 1] == ';') {
        char name[1024];
        size_t m = n - 2;
        if (m < sizeof(name)) {
            memcpy(name, sig + 1, m);
            name[m] = '\0';
            ok = class_prefix_known(name);
        }
    }
    (*jvmti)->Deallocate(jvmti, (unsigned char *) sig);
    return ok;
}

/* CodeSource класса доверенный? (манифест или jrt:) */
static int guard_class_location_trusted(JNIEnv *jni, jclass cls) {
    if ((*jni)->PushLocalFrame(jni, 16) != 0) return 0;
    int ok = 0;
    jmethodID getPD = (*jni)->GetMethodID(jni, cls, "getProtectionDomain",
                                          "()Ljava/security/ProtectionDomain;");
    if (getPD != NULL) {
        jobject pd = (*jni)->CallObjectMethod(jni, cls, getPD);
        if (pd != NULL && !(*jni)->ExceptionCheck(jni)) {
            jclass pdClass = (*jni)->GetObjectClass(jni, pd);
            jmethodID getCS = (*jni)->GetMethodID(jni, pdClass, "getCodeSource",
                                                  "()Ljava/security/CodeSource;");
            if (getCS != NULL) {
                jobject cs = (*jni)->CallObjectMethod(jni, pd, getCS);
                if (cs != NULL && !(*jni)->ExceptionCheck(jni)) {
                    jclass csClass = (*jni)->GetObjectClass(jni, cs);
                    jmethodID getLoc = (*jni)->GetMethodID(jni, csClass, "getLocation",
                                                           "()Ljava/net/URL;");
                    if (getLoc != NULL) {
                        jobject url = (*jni)->CallObjectMethod(jni, cs, getLoc);
                        if (url != NULL && !(*jni)->ExceptionCheck(jni)) {
                            jclass urlClass = (*jni)->GetObjectClass(jni, url);
                            jmethodID midStr = (*jni)->GetMethodID(jni, urlClass, "toString",
                                                                   "()Ljava/lang/String;");
                            if (midStr != NULL) {
                                jstring js = (jstring) (*jni)->CallObjectMethod(jni, url, midStr);
                                if (js != NULL && !(*jni)->ExceptionCheck(jni)) {
                                    const char *loc = (*jni)->GetStringUTFChars(jni, js, NULL);
                                    if (loc != NULL) {
                                        ok = guard_location_trusted(loc);
                                        (*jni)->ReleaseStringUTFChars(jni, js, loc);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if ((*jni)->ExceptionCheck(jni)) (*jni)->ExceptionClear(jni);
    if (!ok) ok = class_signature_prefix_known(GUARD_JVMTI, cls);
    (*jni)->PopLocalFrame(jni, NULL);
    return ok;
}

static stack_verdict_t guard_stack_provenance(JNIEnv *jni, jvmtiEnv *jvmti,
                                              char *offender, size_t offender_len) {
    jvmtiFrameInfo frames[24];
    jint count = 0;
    if ((*jvmti)->GetStackTrace(jvmti, NULL, 0, 24, frames, &count) != JVMTI_ERROR_NONE)
        return STACK_NATIVE;                 /* стек недоступен — не рискуем */
    if (count == 0) return STACK_NATIVE;     /* нативное определение */
    if ((*jni)->EnsureLocalCapacity(jni, count * 2 + 8) != JNI_OK)
        return STACK_NATIVE;
    for (int i = 0; i < count; i++) {
        jclass cls = NULL;
        if ((*jvmti)->GetMethodDeclaringClass(jvmti, frames[i].method, &cls) != JVMTI_ERROR_NONE
            || cls == NULL) continue;        /* кадр не резолвится — пропускаем */
        jobject ldr = NULL;
        int have_ldr = (*jvmti)->GetClassLoader(jvmti, cls, &ldr) == JVMTI_ERROR_NONE;
        if (!have_ldr || ldr == NULL) {      /* JDK-внутренности в стеке */
            if (have_ldr && ldr != NULL) (*jni)->DeleteLocalRef(jni, ldr);
            (*jni)->DeleteLocalRef(jni, cls);
            continue;
        }
        jlong tag = 0;
        int trusted = ((*GUARD_JVMTI)->GetTag(GUARD_JVMTI, ldr, &tag) == JVMTI_ERROR_NONE
                       && tag == TAG_TRUSTED);
        if (!trusted) trusted = guard_class_location_trusted(jni, cls);
        (*jni)->DeleteLocalRef(jni, ldr);
        if (trusted) {
            (*jni)->DeleteLocalRef(jni, cls);
            continue;
        }
        /* недоверенный кадр: имя класса кадра — в журнал */
        if (offender != NULL && offender_len > 0) {
            char *sig = NULL;
            if ((*jvmti)->GetClassSignature(jvmti, cls, &sig, NULL) == JVMTI_ERROR_NONE
                && sig != NULL) {
                strncpy(offender, sig, offender_len - 1);
                offender[offender_len - 1] = '\0';
                (*jvmti)->Deallocate(jvmti, (unsigned char *) sig);
            }
        }
        (*jni)->DeleteLocalRef(jni, cls);
        return STACK_UNTRUSTED;
    }
    return STACK_TRUSTED;
}

/* Разбор CodeSource-локации в общем виде для всех мест:
 * срезает схему (jar:/union:/bundle:/file:), %XX-декодирует, отрезает
 * маркер вложенного jar (#N!/ и !/). Возвращает decoded (оригинальный
 * регистр, слэши как пришли) и norm (lowered, слэши /, без ведущих /).
 * Раньше в хуке была инлайн-копия, не знавшая jar: — копии разошлись. */
static void location_normalize(const char *loc, char *decoded, size_t decoded_cap,
                               char *norm, size_t norm_cap) {
    const char *src = loc != NULL ? loc : "";
    if (strncmp(src, "jar:", 4) == 0) src += 4;
    if (strncmp(src, "union:", 6) == 0) src += 6;
    else if (strncmp(src, "bundle:", 7) == 0) src += 7;
    else if (strncmp(src, "file:", 5) == 0) src += 5;
    size_t dl = 0;
    for (const char *q = src; *q != '\0' && dl + 1 < decoded_cap; q++) {
        if (*q == '#') break;                  /* union: ...jar#N!/ */
        if (*q == '%' && isxdigit((unsigned char) q[1])
                      && isxdigit((unsigned char) q[2])) {
            char hex[3] = { q[1], q[2], '\0' };
            decoded[dl++] = (char) strtol(hex, NULL, 16);
            q += 2;
        } else {
            decoded[dl++] = *q;
        }
    }
    decoded[dl] = '\0';
    /* %23 декодируется в '#' уже здесь — срезаем номер jar в union-URL
     * (...jar#166!/) ПОСЛЕ декодирования */
    char *hash = strchr(decoded, '#');
    if (hash != NULL) { dl = (size_t) (hash - decoded); decoded[dl] = '\0'; }
    char *bang = strstr(decoded, "!/");        /* вложенный jar */
    if (bang != NULL) { dl = (size_t) (bang - decoded); decoded[dl] = '\0'; }
    while (dl > 0 && decoded[dl - 1] == '/') decoded[--dl] = '\0';
    const char *p = decoded;
    while (*p == '/') p++;
    size_t n = strlen(p);
    if (n >= norm_cap) n = norm_cap - 1;
    for (size_t i = 0; i < n; i++) {
        char c = p[i];
        norm[i] = (c == '/' || c == '\\') ? '/' : (char) tolower((unsigned char) c);
    }
    norm[n] = '\0';
}

/* Нормализация CodeSource-локации и сверка с F-списком. jrt: (образ
 * исполнения JDK) доверен всегда. Возвращает 1 — доверенная. */
static int guard_location_trusted(const char *loc) {
    char decoded[4096];
    char norm[4096];
    location_normalize(loc, decoded, sizeof(decoded), norm, sizeof(norm));
    if (strncmp(norm, "jrt:", 4) == 0) return 1;
    size_t n = strlen(norm);
    /* под локом: reader-поток может делать realloc TRUSTED_FILES/JARS —
     * чтение без лока = use-after-free */
    int trusted_hit = 0;
#ifdef _WIN32
    EnterCriticalSection(&TRUSTED_LOCK);
#else
    pthread_mutex_lock(&TRUSTED_LOCK);
#endif
    for (int i = 0; i < TRUSTED_COUNT && !trusted_hit; i++) {
        size_t tl = strlen(TRUSTED_FILES[i]);
        if (n >= tl && strcmp(norm + (n - tl), TRUSTED_FILES[i]) == 0) trusted_hit = 1;
    }
#ifdef _WIN32
    LeaveCriticalSection(&TRUSTED_LOCK);
#else
    pthread_mutex_unlock(&TRUSTED_LOCK);
#endif
    if (trusted_hit) return 1;
    /* Вложенный jar (jar-in-jar): часть платформ извлекает их во временную
     * папку с переименованием, и CodeSource не совпадает с F-списком по
     * хвосту. Решает содержимое: blake3 против подписанных модов. fopen
     * требует абсолютный путь в оригинальном регистре — берём decoded. */
    char abspath[4096];
    location_to_abspath(decoded, abspath, sizeof(abspath));
    return nested_jar_known(abspath);
}

/* --- сокет: отправка строки (с завершающим \n, без рекурсии) --- */
static void guard_send_line_locked(const char *line) {
    if (!guard_sock_ok()) return;
    char buf[4096];
    int total = snprintf(buf, sizeof(buf), "%s\n", line);
    if (total <= 0) return;
    if ((size_t) total >= sizeof(buf)) total = (int) sizeof(buf) - 1;
    size_t sent = 0;
    while (sent < (size_t) total) {
#ifdef _WIN32
        int n = send(GUARD_SOCK, buf + sent, (int) ((size_t) total - sent), 0);
#else
        ssize_t n = write(GUARD_SOCK, buf + sent, (size_t) total - sent);
#endif
        if (n <= 0) return;
        sent += (size_t) n;
    }
}

/* --- читатель команд лаунчера (отдельный поток) --- */
static void guard_reader(void) {
    char buf[4096];
    size_t used = 0;
    for (;;) {
        char chunk[1024];
#ifdef _WIN32
        int n = recv(GUARD_SOCK, chunk, (int) sizeof(chunk), 0);
#else
        ssize_t n = read(GUARD_SOCK, chunk, sizeof(chunk));
#endif
        if (n <= 0) break; /* лаунчер закрыл соединение */
        for (int i = 0; i < n; i++) {
            char c = chunk[i];
            if (c == '\n' || used + 1 >= sizeof(buf)) {
                buf[used] = '\0';
                if (strncmp(buf, "F ", 2) == 0) {
                    guard_trusted_add(buf + 2);
                } else if (strncmp(buf, "J ", 2) == 0) {
                    /* "J <blake3hex> <size>" — содержимое решает, имя нет */
                    char hash[128], size[32];
                    if (sscanf(buf + 2, "%127s %31s", hash, size) == 2) {
                        guard_nested_add(hash, size);
                    }
                } else if (strncmp(buf, "C ", 2) == 0) {
                    guard_trusted_class_add(buf + 2);
                } else if (strncmp(buf, "GO", 2) == 0) {
                    atomic_store(&CLASSPATH_RECEIVED, 1);
                } else if (strncmp(buf, "MODE ", 5) == 0) {
                    strncpy(GUARD_MODE, buf + 5, sizeof(GUARD_MODE) - 1);
                    GUARD_MODE[sizeof(GUARD_MODE) - 1] = '\0';
                }
                used = 0;
            } else {
                buf[used++] = c;
            }
        }
    }
}

#ifdef _WIN32
static DWORD WINAPI guard_reader_thread(LPVOID arg) {
    (void) arg;
    guard_reader();
    return 0;
}
static void guard_spawn_reader(void) {
    HANDLE t = CreateThread(NULL, 0, guard_reader_thread, NULL, 0, NULL);
    if (t != NULL) CloseHandle(t);
}
#else
static void *guard_reader_thread(void *arg) {
    (void) arg;
    guard_reader();
    return NULL;
}
static void guard_spawn_reader(void) {
    pthread_t t;
    if (pthread_create(&t, NULL, guard_reader_thread, NULL) == 0) pthread_detach(t);
}
#endif

static void guard_connect(void) {
    int attempts;
    for (attempts = 0; attempts < 30; attempts++) {
        struct sockaddr_in addr;
        glog("connect: попытка %d", attempts + 1);
#ifdef _WIN32
        SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
        if (s != INVALID_SOCKET) {
#else
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s >= 0) {
#endif
            memset(&addr, 0, sizeof(addr));
            addr.sin_family = AF_INET;
            addr.sin_port = htons((unsigned short) GUARD_PORT);
            addr.sin_addr.s_addr = htonl(0x7F000001); /* 127.0.0.1 */
            if (connect(s, (struct sockaddr *) &addr, sizeof(addr)) == 0) {
                GUARD_SOCK = s;
                glog("connect: соединение установлено");
                char hello[64];
                snprintf(hello, sizeof(hello), "HELLO 1.0 mode=%s v=%s", GUARD_MODE, GUARD_VERSION);
                guard_send_line_locked(hello);
                glog("connect: HELLO отправлен");
                guard_spawn_reader();
                return;
            }
#ifdef _WIN32
            closesocket(s);
#else
            close(s);
#endif
        }
#ifdef _WIN32
        Sleep(500);
#else
        sleep(1);
#endif
    }
    /* лаунчер не ответил: работаем молча, игру не мешаем */
}

/* --- хук загрузки классов --- */

/* Инцидент → репорт в журнал лаунчера; в режиме enforce — сообщение игроку
 * в stderr игры (консоль лаунчера его прокачает, как у liveVerify) и
 * мгновенная остановка процесса (без atexit — иначе JVM дохнет медленно,
 * хук продолжит стрелять, и лаунчер захлебнётся репортами). Решение о бане
 * — сервер, по репорту. */
static void guard_stop(JNIEnv *jni, const char *name, const char *reason) {
    if (GUARD_HALTED) return;
    GUARD_HALTED = 1;

    fprintf(stderr, "laminara-guard v%s: инцидент: класс %s (%s)\n",
            GUARD_VERSION, name != NULL ? name : "?", reason);
    fflush(stderr);
    glog("ИНЦИДЕНТ: класс %s (%s)", name != NULL ? name : "?", reason);

    char line[1400];
    snprintf(line, sizeof(line), "EV suspect unknown-loader %s %s v=%s nested=%d",
             name != NULL ? name : "?", reason, GUARD_VERSION, NESTED_COUNT);
    guard_lock();
    guard_send_line_locked(line);
    guard_unlock();

    if (strcmp(GUARD_MODE, "enforce") != 0) {
        return; /* observe: только репорт */
    }
    if (jni != NULL) {
        fprintf(stderr,
                "ЗАЩИТА ИГРЫ: класс %s (%s) — игра остановлена\n",
                name != NULL ? name : "?", reason);
        fflush(stderr);
    }
#ifdef _WIN32
    TerminateProcess(GetCurrentProcess(), 1);
#else
    _exit(1);
#endif
}

static void JNICALL
guard_class_hook(jvmtiEnv *jvmti, JNIEnv *jni, jclass class_being_redefined,
                 jobject loader, const char *name, jobject protection_domain,
                 jint class_data_len, const unsigned char *class_data,
                 jint *new_class_data_len, unsigned char **new_class_data) {
    if (GUARD_HALTED) return; /* игра уже останавливается: молчим */
    (void) jvmti;
    (void) class_being_redefined;
    (void) class_data_len;
    (void) class_data;
    /* new_class_data/new_class_data_len НЕ трогаем: мы класс не
     * трансформируем. Перезапись нулём — вне спецификации JVMTI и
     * ломала бы трансформации других агентов (authlib-injector). */

    /* диагностика: нетривиальные загрузчики (первые 40) + все классы с evil */
    static int hook_count = 0;
    if (loader != NULL && hook_count < 40) {
        hook_count++;
        glog("хук[%d]: %s pd=%s", hook_count, name != NULL ? name : "(NULL)",
             protection_domain != NULL ? "есть" : "NULL");
    }
    if (name != NULL && strstr(name, "evil") != NULL) {
        glog("*** ХУК ВИДЕЛ %s ***", name);
    }

    if (loader == NULL) {
        /* JDK-имидж от лаунчера — доверен. Известный предел: класс,
         * определённый в bootstrap нативным кодом (JNI DefineClass из
         * внедрённой dll), здесь неотличим от JDK-загрузки — ранние
         * классы лаунчера тоже приходят без Java-кадров. Нативная
         * инъекция = исполнение кода в процессе, это уровень ОС/антивируса
         * и серверной аналитики, не класс-гварда. */
        return;
    }

    jlong tag = 0;
    if ((*GUARD_JVMTI)->GetTag(GUARD_JVMTI, loader, &tag) == JVMTI_ERROR_NONE
        && tag == TAG_TRUSTED) {
        return; /* загрузчик уже помечен доверенным */
    }

    if (protection_domain != NULL) {
        /* класс из файла: CodeSource должен указывать в манифест */
        static int pd_logged = 0;
        if (pd_logged < 15) {
            pd_logged++;
            glog("PD-ветка: %s handshake=%d", name != NULL ? name : "?", CLASSPATH_RECEIVED);
        }
        if (!atomic_load(&CLASSPATH_RECEIVED)) {
            /* handshake не прошёл: доверяем диску (манифест+liveVerify),
             * помечаем загрузчик, чтобы синтетика миксинов не шумела */
            (*GUARD_JVMTI)->SetTag(GUARD_JVMTI, loader, TAG_TRUSTED);
            return;
        }
        if (!jni || !guard_sock_ok()) return;
        if ((*jni)->PushLocalFrame(jni, 16) != 0) return;

        jclass pdClass = (*jni)->GetObjectClass(jni, protection_domain);
        jmethodID midCS = (*jni)->GetMethodID(jni, pdClass, "getCodeSource",
                                              "()Ljava/security/CodeSource;");
        jstring location = NULL;
        if (midCS != NULL) {
            jobject cs = (*jni)->CallObjectMethod(jni, protection_domain, midCS);
            if (cs != NULL && !(*jni)->ExceptionCheck(jni)) {
                jclass csClass = (*jni)->GetObjectClass(jni, cs);
                jmethodID midLoc = (*jni)->GetMethodID(jni, csClass, "getLocation",
                                                       "()Ljava/net/URL;");
                if (midLoc != NULL) {
                    jobject url = (*jni)->CallObjectMethod(jni, cs, midLoc);
                    if (url != NULL && !(*jni)->ExceptionCheck(jni)) {
                        jclass urlClass = (*jni)->GetObjectClass(jni, url);
                        jmethodID midStr = (*jni)->GetMethodID(jni, urlClass, "toString",
                                                               "()Ljava/lang/String;");
                        if (midStr != NULL) {
                            location = (jstring) (*jni)->CallObjectMethod(jni, url, midStr);
                        }
                    }
                }
            }
            (*jni)->ExceptionClear(jni);
        }
        if (location == NULL) {
            /* CodeSource без локации: класс определён из памяти. Провенанс
             * решает: движки из доверенных jar проходят, чужой код — нет. */
            (*jni)->PopLocalFrame(jni, NULL);
            char offender[256];
            offender[0] = '\0';
            stack_verdict_t v = guard_stack_provenance(jni, jvmti, offender, sizeof(offender));
            if (v == STACK_NATIVE) { guard_stop(jni, name, "native-define"); return; }
            if (v == STACK_UNTRUSTED) {
                if (offender[0] != '\0') glog("недоверенный кадр: %s", offender);
                guard_stop(jni, name, "memory-define-untrusted-caller");
                return;
            }
            return; /* генератор из доверенного кода — самоопределение */
        }
        if (location != NULL) {
            const char *loc = (*jni)->GetStringUTFChars(jni, location, NULL);
            static int loc_logged = 0;
            if (loc_logged < 15) {
                loc_logged++;
                glog("PD-ветка: локация %s = %s", name != NULL ? name : "?", loc);
            }
            if (strncmp(loc, "jrt:", 4) == 0) {
                /* класс из образа исполнения JDK (platform-модули типа
                 * jdk.zipfs): сам образ доставлен лаунчером, доверяем и
                 * помечаем загрузчик, чтобы не гонять отражение на каждый
                 * класс JDK. */
                (*GUARD_JVMTI)->SetTag(GUARD_JVMTI, loader, TAG_TRUSTED);
                (*jni)->ReleaseStringUTFChars(jni, location, loc);
                (*jni)->PopLocalFrame(jni, NULL);
                return;
            }
            if (loc != NULL) {
                /* Та же нормализация, что в guard_location_trusted: одна
                 * функция на оба места — копии расходились (инлайн не знал
                 * jar:), однажды это стало бы ложным инцидентом. */
                char decoded[4096];
                char norm[4096];
                location_normalize(loc, decoded, sizeof(decoded), norm, sizeof(norm));
                size_t n = strlen(norm);
                /* сверка по хвосту: CodeSource абсолютный путь, список
                 * из лаунчера тоже; нормализация слэшей/регистра выше */
                int ok = 0;
                for (int i = 0; i < TRUSTED_COUNT && !ok; i++) {
                    size_t tl = strlen(TRUSTED_FILES[i]);
                    if (n >= tl && strcmp(norm + (n - tl), TRUSTED_FILES[i]) == 0) ok = 1;
                }
                /* Страховка из манифеста: класс под guardTrustedClasses
                 * с файловым CodeSource — доверен (запасной вариант,
                 * платформенные кейсы чинятся кодом). */
                if (!ok && class_prefix_known(name)) ok = 1;
                /* Вложенный jar (JarJar): на macOS загрузчик извлекает их
                 * во временный каталог с переименованием — путь не совпадёт
                 * с F-списком по хвосту. Доверие решает СОДЕРЖИМОЕ:
                 * blake3 файла против хешей вложенных jar подписанных
                 * модов. Для fopen нужен АБСОЛЮТНЫЙ путь в ОРИГИНАЛЬНОМ
                 * регистре (на регистрозависимых ФС lowered norm не
                 * откроется): decoded до lowercase, слэши целы. Ведущий
                 * слэш восстановим, Windows-drive "/c:/..." — в "C:/...". */
                if (!ok) {
                    char abspath[4096];
                    location_to_abspath(decoded, abspath, sizeof(abspath));
                    if (nested_jar_known(abspath)) ok = 1;
                }
                if (ok) {
                    (*GUARD_JVMTI)->SetTag(GUARD_JVMTI, loader, TAG_TRUSTED);
                } else {
                    /* Виновник в reason: без пути оператор получал только
                     * «file-outside-manifest» и гадал, чей это файл.
                     * Локацию прижимаем к хвосту (важнее конец пути) и
                     * ограничиваем длину — reason уходит в строку EV
                     * (буфер 1400 байт) и в stderr. */
                    char reason[769];
                    const char *shown = (loc != NULL) ? loc : "";
                    size_t shown_len = strlen(shown);
                    const char *tail = shown;
                    const char *ellipsis = "";
                    if (shown_len > 640) {
                        tail = shown + (shown_len - 640);
                        ellipsis = "...";
                    }
                    snprintf(reason, sizeof(reason),
                             "file-outside-manifest loc=%s%s", ellipsis, tail);
                    guard_stop(jni, name, reason);
                }
                (*jni)->ReleaseStringUTFChars(jni, location, loc);
            }
        }
        (*jni)->PopLocalFrame(jni, NULL);
        return;
    }

    /* ProtectionDomain == NULL: генерированный класс (синтетика миксинов,
     * лямбды, ASM). Провенанс стека решает: движки из доверенных jar
     * проходят, чужой код — нет.
     * Гейт по handshake (как в PD-ветке): reader-поток ещё стримит списки
     * и делает realloc — гонять провенанс по неполному F-списку значит
     * ловить ложные memory-define-untrusted-caller на честных модах. */
    if (!atomic_load(&CLASSPATH_RECEIVED)) return;
    char offender[256];
    offender[0] = '\0';
    stack_verdict_t v = guard_stack_provenance(jni, jvmti, offender, sizeof(offender));
    if (v == STACK_NATIVE) { guard_stop(jni, name, "native-define"); return; }
    if (v == STACK_UNTRUSTED) {
        if (offender[0] != '\0') glog("недоверенный кадр: %s", offender);
        guard_stop(jni, name, "generated-untagged-loader");
        return;
    }
}

/* Внутренняя логика точки входа JVM. Экспортирует Agent_OnLoad Rust-shim
 * (guard_shim.rs, генерируется в build.rs ядра), он же передаёт аргументы. */
jint laminara_agent_onload(JavaVM *vm, char *options) {
    GUARD_VM = vm;

    if (options != NULL) {
        /* Разбираем копию: strtok портит строку, а её ещё печатаем в лог. */
        char opts[2048];
        snprintf(opts, sizeof(opts), "%s", options);
        /* log= идёт последней опцией и забирает остаток строки целиком:
         * путь может содержать запятую (имя пользователя Windows), а
         * strtok режет по запятым. Лаунчер всегда ставит log= в конец. */
        char *log_at = strstr(opts, ",log=");
        if (log_at != NULL) {
            *log_at = '\0';
            strncpy(GUARD_LOG_PATH, log_at + 5, sizeof(GUARD_LOG_PATH) - 1);
            GUARD_LOG_PATH[sizeof(GUARD_LOG_PATH) - 1] = '\0';
        } else if (strncmp(opts, "log=", 4) == 0) {
            strncpy(GUARD_LOG_PATH, opts + 4, sizeof(GUARD_LOG_PATH) - 1);
            GUARD_LOG_PATH[sizeof(GUARD_LOG_PATH) - 1] = '\0';
            opts[0] = '\0';
        }
        char *ctx = NULL;
#ifdef _WIN32
        char *tok = strtok_s(opts, ",", &ctx);
#else
        char *tok = strtok_r(opts, ",", &ctx);
#endif
        while (tok != NULL) {
            if (strncmp(tok, "port=", 5) == 0) {
                GUARD_PORT = atoi(tok + 5);
            } else if (strncmp(tok, "mode=", 5) == 0) {
                strncpy(GUARD_MODE, tok + 5, sizeof(GUARD_MODE) - 1);
                GUARD_MODE[sizeof(GUARD_MODE) - 1] = '\0';
            }
#ifdef _WIN32
            tok = strtok_s(NULL, ",", &ctx);
#else
            tok = strtok_r(NULL, ",", &ctx);
#endif
        }
    }
    guard_open_log();
    glog("=== OnLoad, опции агента: %s", options != NULL ? options : "(нет)");
    if (GUARD_PORT <= 0) return JNI_OK; /* без порта сторож молчит */

    guard_lock_init();
    trusted_lock_init();

#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif

    if ((*GUARD_VM)->GetEnv(GUARD_VM, (void **) &GUARD_JVMTI, JVMTI_VERSION_1_2) != JNI_OK) {
        return JNI_OK;
    }

    jvmtiCapabilities caps;
    memset(&caps, 0, sizeof(caps));
    caps.can_tag_objects = 1;
    caps.can_generate_all_class_hook_events = 1;
    jvmtiError cap_err = (*GUARD_JVMTI)->AddCapabilities(GUARD_JVMTI, &caps);

    jvmtiEventCallbacks cb;
    memset(&cb, 0, sizeof(cb));
    cb.ClassFileLoadHook = &guard_class_hook;
    jvmtiError cb_err = (*GUARD_JVMTI)->SetEventCallbacks(GUARD_JVMTI, &cb, (jint) sizeof(cb));
    jvmtiError en_err = (*GUARD_JVMTI)->SetEventNotificationMode(GUARD_JVMTI, JVMTI_ENABLE,
                                            JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, NULL);
    glog("JVMTI: capabilities=%d callbacks=%d cflh=%d (0=OK)",
         (int) cap_err, (int) cb_err, (int) en_err);
    jvmtiPhase phase = JVMTI_PHASE_ONLOAD;
    (*GUARD_JVMTI)->GetPhase(GUARD_JVMTI, &phase);
    glog("фаза после настройки: %d (10=LIVE, 1=ONLOAD, 6=PRIMORDIAL)", (int) phase);

    guard_connect(); /* ретраи внутри, игру не блокирует */
    return JNI_OK;
}

void laminara_agent_onunload(JavaVM *vm) {
#ifdef _WIN32
    if (GUARD_SOCK != INVALID_SOCKET) closesocket(GUARD_SOCK);
    WSACleanup();
#else
    if (GUARD_SOCK >= 0) close(GUARD_SOCK);
#endif
}
