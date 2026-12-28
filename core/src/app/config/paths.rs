// SPDX-License-Identifier: GPL-3.0-or-later
//! Resolve configuration-relative paths and enforce the API directory boundary.
use super::Config;
use crate::error::{Error, Result};
use std::path::{Path, PathBuf};

impl Config {
    /// Разобрать текст настроек так, будто файл лежит в папке `base`:
    /// относительные пути — от неё.
    pub fn parse_at(text: &str, base: &Path) -> Result<Self> {
        let mut cfg = Self::parse(text)?;
        for sub in &mut cfg.subscriptions {
            let tag = sub.tag.clone();
            sub.cache_file
                .get_or_insert_with(|| format!("{tag}.subscription").into());
        }
        let r = &mut cfg.route;
        r.geosite_file.get_or_insert_with(|| "geosite.dat".into());
        r.geoip_file.get_or_insert_with(|| "geoip.dat".into());
        cfg.for_each_path(&mut |p| {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        });
        Ok(cfg)
    }

    /// Все пути к файлам и папкам, упомянутые в настройках.
    pub fn for_each_path(&mut self, f: &mut dyn FnMut(&mut PathBuf)) {
        let opt = |p: &mut Option<PathBuf>, f: &mut dyn FnMut(&mut PathBuf)| {
            if let Some(v) = p {
                f(v);
            }
        };
        for i in &mut self.inbounds {
            opt(&mut i.auth_file, f);
        }
        for o in &mut self.outbounds {
            o.for_each_path(f);
        }
        for sub in &mut self.subscriptions {
            opt(&mut sub.url_file, f);
            opt(&mut sub.ca_file, f);
            opt(&mut sub.cache_file, f);
        }
        if let Some(a) = &mut self.api {
            opt(&mut a.token_file, f);
            opt(&mut a.external_ui, f);
        }
        let r = &mut self.route;
        opt(&mut r.geosite_file, f);
        opt(&mut r.geoip_file, f);
        for rs in &mut r.rule_set {
            f(&mut rs.path);
        }
        if let Some(d) = &mut self.dns {
            for s in &mut d.servers {
                opt(&mut s.ca_file, f);
            }
            if let Some(fk) = &mut d.fakeip {
                opt(&mut fk.cache_file, f);
            }
        }
    }

    /// Настройки, присланные через API: файлы — только из папки настроек
    /// (относительные пути без `..`). Иначе тот, у кого есть токен API,
    /// мог бы заставить клиент (служба Windows — от SYSTEM) читать и
    /// писать любые файлы компьютера.
    pub fn check_paths_confined(&mut self) -> Result<()> {
        let mut bad = None;
        self.for_each_path(&mut |p| {
            let ok = p.components().all(|c| {
                matches!(
                    c,
                    std::path::Component::Normal(_) | std::path::Component::CurDir
                )
            });
            if !ok && bad.is_none() {
                bad = Some(p.display().to_string());
            }
        });
        match bad {
            Some(p) => Err(Error::Config(format!(
                "«{p}»: в настройках через API — только файлы из папки настроек \
                 (относительный путь без ..)"
            ))),
            None => Ok(()),
        }
    }

    /// Вторая ступень [`Self::check_paths_confined`] — для настроек после
    /// [`Self::parse_at`] (пути уже от `base`, подставлены пути по
    /// умолчанию): каждый файл после разрешения символических ссылок лежит
    /// внутри `base`. Ссылка в папке настроек, ведущая наружу, иначе
    /// обошла бы проверку по компонентам пути. Для ещё не созданного файла
    /// проверяется ближайшая существующая папка над ним.
    pub fn check_paths_inside(&mut self, base: &Path) -> Result<()> {
        let root = base
            .canonicalize()
            .map_err(|e| Error::Config(format!("папка настроек {}: {e}", base.display())))?;
        let mut bad = None;
        self.for_each_path(&mut |p| {
            if bad.is_none() && !resolves_inside(p, &root) {
                bad = Some(p.display().to_string());
            }
        });
        match bad {
            Some(p) => Err(Error::Config(format!(
                "«{p}»: в настройках через API — только файлы из папки настроек \
                 (путь ведёт за её пределы, в том числе через символическую ссылку)"
            ))),
            None => Ok(()),
        }
    }
}

/// `p` после разрешения символических ссылок — внутри `root` (уже
/// канонического). Несуществующий хвост пути — только обычные имена.
fn resolves_inside(p: &Path, root: &Path) -> bool {
    let mut cur = p.to_path_buf();
    let mut tail = Vec::new();
    let real = loop {
        match cur.canonicalize() {
            Ok(c) => break c,
            Err(_) => {
                // Нет имени (`..`, корень) — не проверить, значит нельзя.
                let Some(name) = cur.file_name() else {
                    return false;
                };
                tail.push(name.to_owned());
                if !cur.pop() {
                    return false;
                }
            }
        }
    };
    real.starts_with(root) && tail.iter().all(|n| n != "..")
}
