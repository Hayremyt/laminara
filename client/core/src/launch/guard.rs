//! Сторож классов (JVMTI-агент, см. client/guard-agent/README.md) —
//! 4-й уровень защиты.
//!
//! Бинарь агента собирается при сборке лаунчера: build.rs компилирует
//! C-код в статическую библиотеку (cc) и линкует cdylib, которая вшивается
//! в exe (build.rs → OUT_DIR → include_bytes!).
//! Лаунчер распаковывает его в `libraries/laminara/guard/` профиля —
//! рядом с библиотеками — и регистрирует **в полученном манифесте**
//! (запись с хешем от вшитых байтов): живой контроль целостности следит
//! за бинарем как за файлом библиотек, сервер о стороже не знает.
//!
//! Лаунчер открывает ephemeral-порт на 127.0.0.1, передаёт агенту все пути
//! подписанного манифеста и собирает репорты об инцидентах. Агент работает
//! в enforce-режиме: инцидент — мгновенная остановка игры; решение о бане
//! по репортам — за сервером.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::CoreError;
use crate::proto::core::v1::{FilePolicy, Hash, HashAlgo, Manifest, ManifestFile, ObjectRef};

/// Вшитый бинарь сторожа под текущую платформу.
const GUARD_BINARY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/guard.bin"));

/// Имя распакованного бинаря в профиле (платформенно-зависимое).
const GUARD_NAME: &str = if cfg!(windows) {
    "laminara-guard.dll"
} else if cfg!(target_os = "macos") {
    "liblaminara_guard.dylib"
} else {
    "laminara-guard.so"
};

/// Путь агента внутри профиля — в структуре библиотек, рядом с jar'ами.
const GUARD_DIR: &str = "libraries/laminara/guard";

/// Хвост журнала сторожа (%TEMP%/laminara-guard.log, на Unix — /tmp):
/// самый жирный диагностический лог (все хуки, локации, недоверенные
/// кадры) раньше никуда не попадал — ни в crash-репорт, ни в кнопку
/// журналов. Читаем последние N байт, если файл есть.
pub fn log_tail(byte_limit: usize) -> String {
    let path = std::env::temp_dir().join("laminara-guard.log");
    let Ok(bytes) = std::fs::read(&path) else {
        return String::new();
    };
    if bytes.len() <= byte_limit {
        return String::from_utf8_lossy(&bytes).into_owned();
    }
    let start = bytes.len() - byte_limit;
    // срез с середины строки некрасив — начинаем со следующей
    let text = String::from_utf8_lossy(&bytes[start..]).into_owned();
    match text.find('\n') {
        Some(end) => text[end + 1..].to_string(),
        None => text,
    }
}

/// Разложенный сторож: путь для `-agentpath` и порт слушателя репортов.
pub(crate) struct GuardAgent {
    pub path: PathBuf,
    pub port: u16,
}
/// Запись агента в манифесте, полученном с сервера. Хеш — от вшитых
/// байтов: живой контроль целостности следит за бинарем как за любым
/// файлом библиотек, хотя сервер его не выкладывал.
pub(crate) fn manifest_entry() -> ManifestFile {
    ManifestFile {
        path: format!("{GUARD_DIR}/{GUARD_NAME}"),
        object: Some(ObjectRef {
            hash: Some(Hash {
                algo: HashAlgo::Blake3 as i32,
                value: blake3::hash(GUARD_BINARY).as_bytes().to_vec(),
            }),
            size: GUARD_BINARY.len() as u64,
        }),
        policy: FilePolicy::UserWritable as i32, /* файл лаунчера, не сборки */
        ..Default::default()
    }
}

/// Распаковать вшитого сторожа в профиль и вернуть путь.
fn extract(profile_dir: &Path) -> Option<PathBuf> {
    let path = profile_dir.join(GUARD_DIR).join(GUARD_NAME);
    let same = std::fs::read(&path)
        .map(|existing| existing == GUARD_BINARY)
        .unwrap_or(false);
    if same {
        return Some(path); /* уже разложен и актуален */
    }
    std::fs::create_dir_all(path.parent()?).ok()?;
    std::fs::write(&path, GUARD_BINARY).ok()?;
    Some(path)
}

/// Разложить сторожа, открыть слушатель репортов и вернуть данные для
/// `-agentpath`. Игра стартует независимо от агента: сторож — надстройка.
pub(crate) fn deploy(
    profile_dir: &Path,
    classpath_files: &[String],
    manifest: Option<&Manifest>,
) -> Option<GuardAgent> {
    let path = extract(profile_dir)?;
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(listener) => listener,
        Err(error) => {
            tracing::warn!(error = %error, "сторож: не открылся локальный порт");
            return None;
        }
    };
    let port = listener.local_addr().ok()?.port();

    let files = classpath_files.to_vec();
    // Вложенные jar (jar-in-jar: JarJar/UnionFS) с их СОДЕРЖИМЫМ. На части
    // платформ загрузчик извлекает их во временную папку, переименовывая
    // ("<мод>-<библиотека>-<случайное>.jar"), и CodeSource классов указывает
    // на temp-файл вне манифеста. Имя подделать можно, хеш — нет: агент
    // получает blake3 каждого вложенного jar (посчитан из подписанных
    // модов) и при temp-CodeSource сверяет содержимое файла.
    let nested = manifest
        .map(|manifest| nested_jars_cached(manifest, profile_dir))
        .unwrap_or_default();
    // Страховочный эшелон: префиксы имён классов из манифеста
    // (laminara.settings.json → guardTrustedClasses). Только для классов
    // с файловым CodeSource, который не совпал ни по хвосту, ни по
    // jar-in-jar. НЕ замена код-фиксам: новый платформенный кейс чинится
    // в коде, а поле — на случай «сейчас игроки не могут играть, а фикс
    // только в следующем релизе лаунчера» (агент в exe — пересборка).
    let trusted_classes = manifest
        .map(|manifest| manifest.guard_trusted_classes.clone())
        .unwrap_or_default();
    std::thread::spawn(move || serve(listener, files, nested, trusted_classes));
    Some(GuardAgent { path, port })
}

/// Вложенные jar всех манифестных модов: blake3 + размер (имя не участвует).
/// Рекурсия БЕЗ ограничения глубины: глубина ограничена сама собой — каждый
/// следующий уровень строго меньше предыдущего (jar не может содержать сам
/// себя: содержимое уровня N+1 — подмножество байтов уровня N), поэтому
/// рекурсия гарантированно завершается. Защита от деградации — бюджет
/// суммарного байтового чтения: как только лимит исчерпан, сбор останавливается
/// (на практике 243 МБ для 254 модов; лимит — с запасом для больших сборок).
/// Содержимое вложенных jar гарантированно совпадает с подписанным модом
/// (файлы проверены синком и liveVerify). Дубликат содержимого — одна запись.
const MAX_NESTED_TOTAL_MB: u64 = 1024;

/// Кэш вложенных jar на диске: сбор читает сотни мегабайт (все jar
/// манифеста, рекурсивно) на каждом запуске игры — синхронно, до спавна.
/// Ключ — хеш подписанного манифеста (меняется только при обновлении
/// сборки), значение — готовый J-список. Файл в .laminara рядом с ledger;
/// порча кэша безвредна: пересчитается в обычном порядке.
const NESTED_CACHE_FILE: &str = "nested-cache.json";

fn nested_jars_cached(manifest: &Manifest, profile_dir: &Path) -> Vec<NestedJar> {
    let state_dir = profile_dir.join(".laminara");
    let cache_path = state_dir.join(NESTED_CACHE_FILE);
    let manifest_hash = manifest_cache_key(manifest);
    if let Ok(text) = std::fs::read_to_string(&cache_path) {
        if let Ok(entry) = serde_json::from_str::<NestedCache>(&text) {
            if entry.manifest_hash == manifest_hash
                && entry.entries.len() == entry.entries_count
            {
                return entry.entries;
            }
        }
    }
    let computed = nested_jars(manifest, profile_dir);
    let entry = NestedCache {
        manifest_hash,
        entries_count: computed.len(),
        entries: computed.clone(),
    };
    if let Ok(text) = serde_json::to_string(&entry) {
        let _ = std::fs::create_dir_all(&state_dir);
        let _ = std::fs::write(&cache_path, text);
    }
    computed
}

/// Ключ кэша: путь+хеш каждого файла манифеста (то же, что подписывает сервер).
fn manifest_cache_key(manifest: &Manifest) -> String {
    let mut hasher = blake3::Hasher::new();
    for file in &manifest.files {
        hasher.update(file.path.as_bytes());
        if let Some(object) = file.object.as_ref() {
            hasher.update(&object.size.to_le_bytes());
            if let Some(hash) = object.hash.as_ref() {
                hasher.update(&hash.value);
            }
        }
    }
    hasher.finalize().to_hex().to_string()
}

#[derive(serde::Serialize, serde::Deserialize)]
struct NestedCache {
    manifest_hash: String,
    entries_count: usize,
    entries: Vec<NestedJar>,
}

fn nested_jars(manifest: &Manifest, profile_dir: &Path) -> Vec<NestedJar> {
    let mut out: Vec<NestedJar> = Vec::new();
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut total: u64 = 0;
    // ВСЕ манифестные jar — не только mods/: модлоадеры таскают jij-библиотеки
    // в libraries/*.jar, их temp-извлечённые классы тоже получат CodeSource вне
    // манифеста. Центральный каталог читается дёшево, хешируются только
    // jar-записи.
    for file in &manifest.files {
        let path = file.path.clone();
        if !path.ends_with(".jar") {
            continue;
        }
        let Ok(data) = std::fs::read(profile_dir.join(&path)) else {
            continue;
        };
        collect_nested(&data, &mut out, &mut seen, &mut total);
    }
    out
}

/// Рекурсивно: все jar-записи архива → blake3+size, и их содержимое —
/// вглубь без ограничения уровней. Завершение гарантировано дедупом по
/// blake3: каждая вложенная копия посещается один раз, циклическое
/// включение (zip-квин) упирается в «уже посещено» или в бюджет чтения —
/// самосодержащийся архив без дедупа был бы бесконечной рекурсией.
fn collect_nested(
    data: &[u8],
    out: &mut Vec<NestedJar>,
    seen: &mut std::collections::HashSet<u64>,
    total: &mut u64,
) {
    let Ok(mut archive) = zip::read::ZipArchive::new(std::io::Cursor::new(data)) else {
        return;
    };
    for index in 0..archive.len() {
        if *total > MAX_NESTED_TOTAL_MB * 1024 * 1024 {
            // Атомарный флаг: рекурсия вглубь заходит в каждый вложенный
            // кадр, локальный булев флаг дублировал бы warn на каждый.
            use std::sync::atomic::{AtomicBool, Ordering};
            static WARNED: AtomicBool = AtomicBool::new(false);
            if !WARNED.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    total_mb = *total / 1024 / 1024,
                    limit_mb = MAX_NESTED_TOTAL_MB,
                    "сбор вложенных jar урезан бюджетом — часть temp-классов получит file-outside-manifest; увеличьте MAX_NESTED_TOTAL_MB или уменьшите вложения"
                );
            }
            return;
        }
        let Ok(entry) = archive.by_index(index) else {
            continue;
        };
        let entry_name = entry.name().to_string();
        let Some(base) = entry_name.rsplit('/').next() else {
            continue;
        };
        if !base.ends_with(".jar") {
            continue;
        }
        // Бюджет до чтения: zip-бомба или гигантская запись не рвёт память —
        // take() обрезает чтение остатком бюджета.
        let budget_left = MAX_NESTED_TOTAL_MB * 1024 * 1024 - (*total).min(MAX_NESTED_TOTAL_MB * 1024 * 1024);
        if budget_left == 0 {
            return;
        }
        let mut buf = Vec::new();
        let mut reader = std::io::BufReader::new(entry).take(budget_left);
        if reader.read_to_end(&mut buf).is_err() {
            continue;
        }
        // take() мог обрезать чтение по остатку бюджета: обрезанный хвост —
        // не настоящий jar, и класть его хеш в J-список (агенту на сверку)
        // значит разрешать файл, которого у подписанного мода нет.
        // Полный остаток буфера (limit() != 0) — признак обрезки.
        if reader.limit() == 0 {
            tracing::warn!(path = %entry_name, "вложенный jar обрезан бюджетом — пропускаю");
            continue;
        }
        drop(reader);
        let size = buf.len() as u64;
        *total += size;
        let mut hasher = blake3::Hasher::new();
        hasher.update(&buf);
        let digest = hasher.finalize();
        // дедуп по blake3-хешу (первые 8 байт как ключ HashSet — коллизии
        // blake3 на практике невозможны, а полный hex дублирует память)
        let key = u64::from_le_bytes(digest.as_bytes()[0..8].try_into().unwrap());
        if !seen.insert(key) {
            continue; // то же содержимое уже в списке (и его вложенные тоже)
        }
        let hash_hex = digest.to_hex().to_string();
        out.push(NestedJar { hash_hex, size });
        // вглубь: вложенный jar может нести свои библиотеки
        collect_nested(&buf, out, seen, total);
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct NestedJar {
    hash_hex: String,
    size: u64,
}

fn serve(listener: TcpListener, files: Vec<String>, nested: Vec<NestedJar>, trusted_classes: Vec<String>) {
    // Агент ретраит подключение до 15 секунд: держим слушатель открытым.
    listener
        .set_nonblocking(true)
        .expect("switch listener to nonblocking");
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    return; /* агент не подключился — игра работает без репортов */
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(_) => return,
        }
    };
    listener
        .set_nonblocking(false)
        .expect("restore listener to blocking");
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    tracing::info!("сторож подключился — инциденты будут в журнале");

    let mut writer = stream.try_clone().expect("dup socket");
    let _ = writeln!(writer, "MODE enforce");

    // Классы, легитимно генерируемые в памяти движками игры (аудит всех
    // jar сборки на defineClass). Format "P <префикс>": класс пропускается,
    // если имя под префиксом И класс загрузчика имеет доверенный CodeSource
    // (манифест или jrt:) — самодельный загрузчик без доверенного jar
    // отсекается:
    // - nashorn-core: скрипты coremod'ов FML компилируются в память;
    // - konkrete (json-minidev): ASM-аксессоры <Bean>AccAccess;
    // - netty: копия NativeLibraryLoader при загрузке нативных библиотек;
    // - EMF: ASM-исполнители анимационных выражений;
    // - JDK dynamic proxies без пакета ($Proxy<N>).
    // Классы из памяти: провенанс определяющего кода проверяет сам агент
    // (стек-сверка с манифестом) — списков имён больше нет.

    for file in &files {
        let _ = writeln!(writer, "F {file}");
    }
    // J <blake3hex> <size>: вложенный jar из манифестного мода. Имя
    // temp-копии не участвует (на macOS загрузчик переименовывает
    // непредсказуемо) — агент при temp-CodeSource подбирает кандидатов
    // по размеру и сверяет содержимое по blake3. Подделать содержимое
    // подписанного мода нельзя, имя — можно, потому имя не проверяется.
    for jar in &nested {
        let _ = writeln!(writer, "J {} {}", jar.hash_hex, jar.size);
    }
    // C <префикс>: страховочные доверенные классы из манифеста
    // (guardTrustedClasses). Запасной вариант — см. docs/launcher/guard.mdx.
    for prefix in &trusted_classes {
        if !prefix.trim().is_empty() {
            let _ = writeln!(writer, "C {}", prefix.trim());
        }
    }
    let _ = writeln!(writer, "GO");

    let reader = BufReader::new(stream);
    for line in reader.lines() {
        match line {
            Ok(line) => {
                if line.starts_with("EV suspect") {
                    tracing::warn!(event = %line, "сторож: класс из неизвестного источника");
                } else if !line.is_empty() && !line.starts_with("HELLO") {
                    tracing::debug!(event = %line, "сторож");
                }
            }
            Err(_) => break, /* игра закрылась */
        }
    }
}

#[cfg(test)]
mod nested_tests {
    use super::*;
    use std::io::Write;

    fn build_jar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::write::ZipWriter::new(&mut cursor);
            for (name, body) in entries {
                zw.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
                zw.write_all(body).unwrap();
            }
            zw.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn two_level_jar_in_jar_is_collected() {
        // мод → вложенный jar → вложенно-вложенный jar (gadgetsngizmos →
        // sqlite-jdbc — реальный кейс, стрелявший на macOS)
        let innermost = build_jar(&[("org/sqlite/JDBC.class", b"JDBC bytes")]);
        let inner = build_jar(&[
            ("META-INF/libraries/sqlite-jdbc.jar", &innermost),
            ("com/example/Main.class", b"main bytes"),
        ]);
        let outer = build_jar(&[("META-INF/jarjar/gadgetsngizmos.jar", &inner)]);

        let manifest = Manifest {
            files: vec![ManifestFile {
                path: "mods/gadgets-and-gizmos.jar".into(),
                ..Default::default()
            }],
            ..Default::default()
        };

        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("mods")).unwrap();
        std::fs::write(dir.path().join("mods/gadgets-and-gizmos.jar"), &outer).unwrap();

        let jars = nested_jars(&manifest, dir.path());
        // оба уровня в списке: inner и innermost
        assert!(jars.iter().any(|j| j.size == inner.len() as u64), "уровень 1 не собран");
        assert!(
            jars.iter().any(|j| j.size == innermost.len() as u64),
            "уровень 2 не собран — именно он стрелял file-outside-manifest"
        );
        // дедуп: 282 записи в реальной сборке, а не тысячи повторов
        let unique: std::collections::HashSet<_> = jars.iter().map(|j| j.hash_hex.clone()).collect();
        assert_eq!(unique.len(), jars.len(), "дедуп сломан");
    }
}
