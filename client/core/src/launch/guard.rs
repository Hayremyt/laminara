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

use std::io::{BufRead, BufReader, Write};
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
    // Имена jar, вложенных в манифестные jar (jar-in-jar: JarJar/UnionFS).
    // NeoForge на части платформ распаковывает вложенные jar во временную
    // папку, и CodeSource классов из них указывает на файл вне манифеста
    // (например sqlite-jdbc изнутри voxy). Агент доверяет локацию, если её
    // имя файла есть в этом списке — имена уникальны в пределах сборки,
    // а класс всё равно должен прийти с файловым CodeSource: память/натива
    // это не спасает.
    let nested = manifest
        .map(|manifest| nested_jar_names(manifest, profile_dir))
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

/// Имена файлов всех jar-in-jar внутри манифестных jar (один уровень
/// вложенности — как их обрабатывают JarJar/UnionFS у NeoForge/Fabric).
/// Читается только центральный каталог zip: дёшево даже на сотне модов.
fn nested_jar_names(manifest: &Manifest, profile_dir: &Path) -> Vec<String> {
    let mut names = Vec::new();
    for file in &manifest.files {
        let path = file.path.clone();
        if !path.ends_with(".jar") || !path.starts_with("mods/") {
            continue; // jar-in-jar живут в модах
        }
        let full = profile_dir.join(&path);
        let data = match std::fs::read(&full) {
            Ok(data) => data,
            Err(_) => continue,
        };
        if let Ok(cursor) = zip::read::ZipArchive::new(std::io::Cursor::new(&data[..])) {
            for name in cursor.file_names() {
                let Some(base) = name.rsplit('/').next() else {
                    continue;
                };
                if base.ends_with(".jar") {
                    names.push(base.to_string());
                }
            }
        }
    }
    names.sort();
    names.dedup();
    names
}

fn serve(listener: TcpListener, files: Vec<String>, nested: Vec<String>, trusted_classes: Vec<String>) {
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
    // J <имя jar>: jar-in-jar из манифестных модов. Класс с CodeSource на
    // файл с таким именем доверяется, даже если файл лежит вне сборки
    // (распакованные вложенные jar у NeoForge на части платформ).
    for name in &nested {
        let _ = writeln!(writer, "J {name}");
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
