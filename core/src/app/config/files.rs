// SPDX-License-Identifier: GPL-3.0-or-later
//! Filesystem access for configuration, referenced inputs, secrets and roots.
use super::Config;
use crate::error::{Error, Result};
use std::path::{Path, PathBuf};

impl Config {
    /// Файлы, на которые ссылаются настройки (после [`Config::load`] —
    /// с полными путями), и которые уже есть на диске: ссылки на серверы,
    /// пароли, сертификаты, базы и наборы правил, кеши подписок и fake-IP.
    /// Нужен, чтобы перенести настройки целиком (служба Windows).
    pub fn input_files(&self) -> Vec<PathBuf> {
        let outbound_paths: Vec<PathBuf> = self
            .outbounds
            .iter()
            .flat_map(|outbound| outbound.referenced_paths())
            .filter(|path| path.is_file())
            .cloned()
            .collect();
        let mut v: Vec<PathBuf> = outbound_paths;
        let mut add = |p: &Option<PathBuf>| {
            if let Some(p) = p {
                v.push(p.clone());
            }
        };
        for i in &self.inbounds {
            add(&i.auth_file);
        }
        for s in &self.subscriptions {
            add(&s.url_file);
            add(&s.ca_file);
            add(&s.cache_file);
        }
        if let Some(a) = &self.api {
            add(&a.token_file);
        }
        add(&self.route.geosite_file);
        add(&self.route.geoip_file);
        if let Some(d) = &self.dns {
            for s in &d.servers {
                add(&s.ca_file);
            }
            if let Some(f) = &d.fakeip {
                add(&f.cache_file);
            }
        }
        v.extend(self.route.rule_set.iter().map(|r| r.path.clone()));
        v.retain(|p| p.is_file());
        v.sort();
        v.dedup();
        v
    }

    /// Прочитать файл настроек; относительные пути внутри него
    /// становятся путями от его папки.
    pub fn load(path: &Path) -> Result<Self> {
        warn_if_readable_by_others(path);
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::Config(format!("не удалось прочитать {}: {e}", path.display())))?;
        Self::parse_at(&text, path.parent().unwrap_or(Path::new(".")))
    }
}

/// На Unix: файл с секретами не должен читаться другими пользователями.
pub fn warn_if_readable_by_others(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            if meta.permissions().mode() & 0o077 != 0 {
                tracing::warn!(
                    file = %path.display(),
                    "файл с секретом доступен другим пользователям; выполните chmod 600"
                );
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Прочитать секрет (ссылку или логин:пароль) из файла: первая непустая
/// строка без пробелов по краям.
pub fn read_secret_file(path: &Path) -> Result<String> {
    warn_if_readable_by_others(path);
    let text = std::fs::read_to_string(path)
        .map_err(|e| Error::Config(format!("не удалось прочитать {}: {e}", path.display())))?;
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_string)
        .ok_or_else(|| Error::Config(format!("файл {} пуст", path.display())))
}

/// PEM-файл с корневыми сертификатами.
pub fn load_ca(path: &Path) -> Result<rustls::RootCertStore> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;
    let mut roots = rustls::RootCertStore::empty();
    let iter = CertificateDer::pem_file_iter(path)
        .map_err(|e| Error::Config(format!("не удалось прочитать {}: {e}", path.display())))?;
    for cert in iter {
        let cert =
            cert.map_err(|e| Error::Config(format!("битый сертификат в {}: {e}", path.display())))?;
        roots.add(cert).map_err(|e| {
            Error::Config(format!(
                "сертификат из {} не подходит как корневой: {e}",
                path.display()
            ))
        })?;
    }
    if roots.is_empty() {
        return Err(Error::Config(format!(
            "в {} нет ни одного сертификата",
            path.display()
        )));
    }
    Ok(roots)
}
