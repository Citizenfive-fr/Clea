//! Fichiers de sauvegarde sur le disque : noms, liste, empreintes `.sha512`, écriture en une fois.

use super::*;

/// Seuls les noms faits par Cléa sont acceptés (pas de chemin, pas de `..`) : `clea-<date>-<id>.backup`.
pub fn is_backup_file_name(name: &str) -> bool {
    name.starts_with("clea-")
        && name.ends_with(".backup")
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && !name.contains("..")
}

/// Date d'une sauvegarde, lue dans son nom (`clea-20261114-103000-1a2b3c4d.backup`, UTC).
fn date_of(name: &str) -> Option<OffsetDateTime> {
    let stamp = name.get(5..20)?;
    PrimitiveDateTime::parse(stamp, STAMP)
        .ok()
        .map(|d| d.assume_utc())
}

/// Date et heure dans le nom des fichiers : `20261114-103000` (UTC)
pub(super) const STAMP: &[time::format_description::BorrowedFormatItem<'static>] =
    format_description!("[year][month][day]-[hour][minute][second]");

pub(super) fn fingerprint_name(file: &str) -> String {
    format!("{file}{FINGERPRINT_EXT}")
}

pub(super) fn sha512_hex(data: &[u8]) -> String {
    to_hex(&Sha512::digest(data))
}

/// Contenu du fichier d'empreinte, au format `sha512sum`.
pub(super) fn fingerprint_line(file: &str, data: &[u8]) -> String {
    format!("{}  {file}\n", sha512_hex(data))
}

/// Empreinte écrite dans un fichier `.sha512` (le premier mot de la ligne).
pub(super) fn parse_fingerprint(content: &str) -> Option<String> {
    let hash = content.split_whitespace().next()?;
    (hash.len() == 128 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| hash.to_ascii_lowercase())
}

pub(super) fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::read(path) {
        Ok(data) => Ok(Some(data)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("Lecture de {} impossible : {e}", path.display())),
    }
}

/// Écrit un fichier en une fois (fichier temporaire, puis renommage), lisible par son propriétaire seulement.
pub(super) fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    let result = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)?;
        if let Some(dir) = path.parent() {
            std::fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    })();
    result.map_err(|e| {
        std::fs::remove_file(&tmp).ok();
        format!("Écriture de {} impossible : {e}", path.display())
    })
}

/// Résultat de la vérification d'empreinte d'une sauvegarde.
#[derive(Debug, PartialEq)]
pub enum Fingerprint {
    Valid,
    Missing,
    Mismatch,
}

pub struct BackupFile {
    pub file: String,
    pub at: OffsetDateTime,
    pub size: u64,
    pub fingerprint: Fingerprint,
}

/// Sauvegardes du dossier, de la plus ancienne à la plus récente, empreinte vérifiée.
pub fn list(dir: &Path) -> Result<Vec<BackupFile>, String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("Lecture de {} impossible : {e}", dir.display())),
    };
    let mut backups = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let Some(file) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some(at) = date_of(&file).filter(|_| is_backup_file_name(&file)) else {
            continue;
        };
        let data = std::fs::read(entry.path()).map_err(|e| format!("Lecture de {file} : {e}"))?;
        let digest = sha512_hex(&data);
        let fingerprint = match read_optional(&dir.join(fingerprint_name(&file)))? {
            None => Fingerprint::Missing,
            Some(content) => match parse_fingerprint(&String::from_utf8_lossy(&content)) {
                Some(expected) if expected == digest => Fingerprint::Valid,
                _ => Fingerprint::Mismatch,
            },
        };
        backups.push(BackupFile {
            file,
            at,
            size: data.len() as u64,
            fingerprint,
        });
    }
    backups.sort_by(|a, b| a.at.cmp(&b.at).then_with(|| a.file.cmp(&b.file)));
    Ok(backups)
}

/// Problèmes à afficher : sauvegardes dont l'empreinte manque ou ne correspond plus.
pub fn problems(backups: &[BackupFile]) -> Vec<String> {
    backups
        .iter()
        .filter_map(|b| match b.fingerprint {
            Fingerprint::Valid => None,
            Fingerprint::Missing => Some(format!("{} : fichier d'empreinte absent.", b.file)),
            Fingerprint::Mismatch => Some(format!(
                "{} : modifiée depuis sa création (l'empreinte ne correspond plus).",
                b.file
            )),
        })
        .collect()
}

/// Nombre de sauvegardes faites pour `public_key` : dit au propriétaire si une ancienne clé de
/// sauvegarde sert encore.
pub fn backups_using_key(dir: &Path, public_key: &str) -> Result<usize, String> {
    let mut count = 0;
    for b in list(dir)? {
        let mut header = vec![0u8; header_len()];
        let mut file =
            std::fs::File::open(dir.join(&b.file)).map_err(|e| format!("{}: {e}", b.file))?;
        if std::io::Read::read_exact(&mut file, &mut header).is_ok()
            && file_public_key(&header).as_deref() == Some(public_key)
        {
            count += 1;
        }
    }
    Ok(count)
}
