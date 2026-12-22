use super::schedule::{is_due, last_month_day, last_week_day};
use super::*;

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("clea-test-{name}-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn backup_key_display_and_parse() {
    let new = generate_key();
    assert!(new.secret_display.starts_with("CLEA-BACKUP-KEY-V2-"));
    assert!(new.public_key.starts_with("b2:"));
    let secret = BackupSecret::parse(&new.secret_display.to_lowercase()).unwrap();
    assert_eq!(secret.public_key(), new.public_key);
    // Une clé de secours n'est pas une clé de sauvegarde
    let recovery = recovery::generate();
    assert!(BackupSecret::parse(&recovery.secret_display).is_err());
}

#[test]
fn backup_file_opens_only_with_its_key_and_untouched() {
    let new = generate_key();
    let secret = BackupSecret::parse(&new.secret_display).unwrap();
    let data = encrypt_file(&new.public_key, Uuid::new_v4(), b"{\"a\":1}").unwrap();
    assert_eq!(file_public_key(&data).unwrap(), new.public_key);
    assert_eq!(&*decrypt_file(&secret, &data).unwrap(), b"{\"a\":1}");

    let other = BackupSecret::parse(&generate_key().secret_display).unwrap();
    assert!(decrypt_file(&other, &data).is_err());
    let mut tampered = data.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(decrypt_file(&secret, &tampered).is_err());
    // L'en-tête est lié au contenu : changer l'id de la sauvegarde le casse
    let mut header_changed = data.clone();
    header_changed[FILE_MAGIC.len()] ^= 1;
    assert!(decrypt_file(&secret, &header_changed).is_err());
    assert!(decrypt_file(&secret, b"not a backup").is_err());
}

#[test]
fn fingerprints_are_checked_like_sha512sum() {
    let dir = temp_dir("list");
    let name = "clea-20261114-100000-1a2b3c4d.backup";
    std::fs::write(dir.join(name), b"data").unwrap();
    let line = fingerprint_line(name, b"data");
    assert!(line.ends_with(&format!("  {name}\n")));
    std::fs::write(dir.join(fingerprint_name(name)), &line).unwrap();
    // Pas des sauvegardes : ignorés
    std::fs::write(dir.join("notes.txt"), b"x").unwrap();
    std::fs::write(dir.join("clea-x.backup"), b"x").unwrap();

    let backups = list(&dir).unwrap();
    assert_eq!(backups.len(), 1);
    assert_eq!(backups[0].fingerprint, Fingerprint::Valid);
    assert_eq!(backups[0].at, time::macros::datetime!(2026-11-14 10:00 UTC));
    assert!(problems(&backups).is_empty());

    std::fs::write(dir.join(name), b"changed").unwrap();
    assert_eq!(list(&dir).unwrap()[0].fingerprint, Fingerprint::Mismatch);
    std::fs::remove_file(dir.join(fingerprint_name(name))).unwrap();
    let backups = list(&dir).unwrap();
    assert_eq!(backups[0].fingerprint, Fingerprint::Missing);
    assert_eq!(problems(&backups).len(), 1);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn expired_backups_are_deleted_with_their_fingerprint() {
    let dir = temp_dir("purge");
    for name in [
        "clea-20260101-000000-00000001.backup",
        "clea-20261110-000000-00000002.backup",
    ] {
        std::fs::write(dir.join(name), b"data").unwrap();
        std::fs::write(
            dir.join(fingerprint_name(name)),
            fingerprint_line(name, b"data"),
        )
        .unwrap();
    }
    let limit = OffsetDateTime::parse("2026-06-01T00:00:00Z", &Rfc3339).unwrap();
    assert_eq!(delete_older_than(&dir, limit).unwrap(), 1);
    assert!(!dir.join("clea-20260101-000000-00000001.backup").exists());
    assert!(!dir
        .join("clea-20260101-000000-00000001.backup.sha512")
        .exists());
    assert!(dir.join("clea-20261110-000000-00000002.backup").exists());
    assert_eq!(delete_older_than(&dir, limit).unwrap(), 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn schedule_is_due_at_the_right_time() {
    let t = |s: &str| OffsetDateTime::parse(s, &Rfc3339).unwrap();
    // Mensuelle, le 15
    let m15 = |last: Option<&str>, now| is_due("monthly", 15, 1, last.map(t), t(now));
    assert!(m15(None, "2026-11-14T10:00:00Z"));
    assert!(!m15(Some("2026-10-15T00:10:00Z"), "2026-11-14T23:59:00Z"));
    assert!(m15(Some("2026-10-15T00:10:00Z"), "2026-11-15T00:00:00Z"));
    assert!(!m15(Some("2026-11-15T00:10:00Z"), "2026-12-01T00:00:00Z"));
    // Choisie le 20 : la suivante est le 15 du mois d'après, en passant au nouvel an
    assert!(!m15(Some("2026-12-20T09:00:00Z"), "2027-01-14T09:00:00Z"));
    assert!(m15(Some("2026-12-20T09:00:00Z"), "2027-01-15T09:00:00Z"));
    assert_eq!(
        last_month_day(t("2027-01-10T00:00:00Z"), 15),
        t("2026-12-15T00:00:00Z")
    );
    // Hebdomadaire le mardi (2) : le 2026-11-17 est un mardi
    let tue = |last, now| is_due("weekly", 1, 2, Some(t(last)), t(now));
    assert!(!tue("2026-11-10T00:05:00Z", "2026-11-16T23:59:00Z"));
    assert!(tue("2026-11-10T00:05:00Z", "2026-11-17T00:00:00Z"));
    // Une sauvegarde manuelle le jeudi ne décale pas le mardi suivant
    assert!(tue("2026-11-12T15:00:00Z", "2026-11-17T00:00:00Z"));
    assert!(!tue("2026-11-17T00:05:00Z", "2026-11-23T12:00:00Z"));
    assert_eq!(
        last_week_day(t("2026-11-16T08:00:00Z"), 2),
        t("2026-11-10T00:00:00Z")
    );
    // Quotidienne, manuelle
    let daily = |last, now| is_due("daily", 1, 1, Some(t(last)), t(now));
    assert!(!daily("2026-11-14T10:00:00Z", "2026-11-15T09:59:00Z"));
    assert!(daily("2026-11-14T10:00:00Z", "2026-11-15T10:00:00Z"));
    assert!(!is_due("manual", 1, 1, None, t("2026-11-14T10:00:00Z")));
}

#[test]
fn only_backup_file_names_are_accepted() {
    assert!(is_backup_file_name("clea-20261114-100000-1a2b3c4d.backup"));
    assert!(!is_backup_file_name("../etc/passwd"));
    assert!(!is_backup_file_name("clea-../../x.backup"));
    assert!(!is_backup_file_name("clea-a/b.backup"));
    assert!(!is_backup_file_name(
        "clea-20261114-100000-1a2b3c4d.backup.sha512"
    ));
    assert!(!is_backup_file_name("clea-x.backup.tmp"));
}

#[test]
fn tables_are_listed_once() {
    for t in TABLES {
        assert_eq!(TABLES.iter().filter(|x| x == &t).count(), 1);
        assert!(!SKIPPED.contains(t));
    }
}
