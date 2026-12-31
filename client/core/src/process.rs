use std::ffi::OsStr;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn command(program: impl AsRef<OsStr>) -> std::process::Command {
    #[allow(unused_mut)]
    let mut command = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

pub fn async_command(program: impl AsRef<OsStr>) -> tokio::process::Command {
    #[allow(unused_mut)]
    let mut command = tokio::process::Command::new(program);
    #[cfg(windows)]
    {
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

/// Переменные окружения, через которые JVM/загрузчик нативных библиотек
/// читает опции в обход argv: JAVA_TOOL_OPTIONS и JDK_JAVA_OPTIONS JVM
/// применяет ДО аргументов командной строки — -javaagent оттуда попадает
/// в premain раньше handshake сторожа, и чит получает доверие. LD_PRELOAD /
/// DYLD_INSERT_LIBRARIES — тот же класс для нативного уровня. Игровой
/// процесс их не наследует: легитимных сценариев, где они нужны игре,
/// нет, а фильтр jvm_tuning по argv их не видит вовсе.
pub const UNSAFE_ENVIRONMENT: &[&str] = &[
    "JAVA_TOOL_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "_JAVA_OPTIONS",
    "LD_PRELOAD",
    "DYLD_INSERT_LIBRARIES",
    "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
];

/// Снять опасные переменные окружения с команды игры.
pub fn scrub_environment<T>(command: &mut T) -> &mut T
where
    T: EnvironmentRemover,
{
    for name in UNSAFE_ENVIRONMENT {
        command.remove(name);
    }
    command
}

pub trait EnvironmentRemover {
    fn remove(&mut self, name: &str) -> &mut Self;
}

impl EnvironmentRemover for std::process::Command {
    fn remove(&mut self, name: &str) -> &mut Self {
        self.env_remove(name)
    }
}

impl EnvironmentRemover for tokio::process::Command {
    fn remove(&mut self, name: &str) -> &mut Self {
        self.env_remove(name)
    }
}
