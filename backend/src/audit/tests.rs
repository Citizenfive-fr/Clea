use super::maintenance::months_before;
use super::*;

fn stored(seq: i64, action: &str) -> (Uuid, String) {
    (Uuid::from_u128(seq as u128), action.to_string())
}

#[test]
fn months_before_keeps_the_day_or_takes_the_last_one() {
    use time::macros::datetime;
    let m = |at, n| months_before(at, n).unwrap();
    assert_eq!(
        m(datetime!(2026-12-14 10:30 UTC), 1),
        datetime!(2026-11-14 10:30 UTC)
    );
    assert_eq!(
        m(datetime!(2027-01-15 00:00 UTC), 1),
        datetime!(2026-12-15 00:00 UTC)
    );
    assert_eq!(
        m(datetime!(2026-12-14 00:00 UTC), 24),
        datetime!(2024-12-14 00:00 UTC)
    );
    assert_eq!(
        m(datetime!(2027-03-31 08:00 UTC), 1),
        datetime!(2027-02-28 08:00 UTC)
    );
    assert_eq!(
        m(datetime!(2028-03-31 08:00 UTC), 1),
        datetime!(2028-02-29 08:00 UTC)
    );
    assert_eq!(
        m(datetime!(2026-12-14 00:00 UTC), 0),
        datetime!(2026-12-14 00:00 UTC)
    );
}

#[test]
fn link_depends_on_previous_entry_and_content() {
    let key = keys::OrgKey::from_key_bytes(&[3u8; 32]).unwrap();
    let (id, action) = stored(1, "v2:aa");
    let e = Stored {
        seq: 1,
        id,
        user_id: None,
        resource_id: None,
        action: &action,
        resource_type: None,
        created_at: "v2:bb",
    };
    let a = link(&key, "", &e);
    assert_eq!(a, link(&key, "", &e));
    assert_eq!(a.len(), 64);
    // Autre point de départ, autre contenu, autre numéro : autre empreinte
    assert_ne!(a, link(&key, "x", &e));
    assert_ne!(
        a,
        link(
            &key,
            "",
            &Stored {
                action: "v2:ab",
                ..e
            }
        )
    );
    assert_ne!(a, link(&key, "", &Stored { seq: 2, ..e }));
    assert_ne!(
        a,
        link(
            &key,
            "",
            &Stored {
                user_id: Some(Uuid::nil()),
                ..e
            }
        )
    );
    // Une autre organisation ne peut pas refaire la même chaîne
    let other = keys::OrgKey::from_key_bytes(&[4u8; 32]).unwrap();
    assert_ne!(a, link(&other, "", &e));
}

#[test]
fn filters_by_hour_date_and_person() {
    let night = Filter {
        hour_from: Some(22),
        hour_to: Some(6),
        ..Filter::default()
    };
    assert!(night.time_matches("2026-11-30T23:10:00.000000Z"));
    assert!(night.time_matches("2026-11-30T03:00:00.000000Z"));
    assert!(!night.time_matches("2026-11-30T12:00:00.000000Z"));
    assert!(!night.time_matches("2026-11-30T06:00:00.000000Z"));
    // Paris en hiver : UTC+1, getTimezoneOffset() = -60 ; 21:30 UTC = 22:30 à Paris
    let paris = Filter {
        utc_offset_minutes: -60,
        ..night
    };
    assert!(paris.time_matches("2026-11-30T21:30:00.000000Z"));
    let day = Filter {
        date_from: time::Date::from_calendar_date(2026, time::Month::November, 30).ok(),
        date_to: time::Date::from_calendar_date(2026, time::Month::November, 30).ok(),
        utc_offset_minutes: -60,
        ..Filter::default()
    };
    // 23:30 UTC le 30 = 00:30 le 1er décembre à Paris
    assert!(!day.time_matches("2026-11-30T23:30:00.000000Z"));
    assert!(day.time_matches("2026-11-30T22:30:00.000000Z"));
    assert!(!day.time_matches("(illisible : entrée modifiée)"));
    assert!(Filter::default().time_matches("(illisible : entrée modifiée)"));

    let someone = Uuid::from_u128(7);
    let only = |person| Filter {
        person: Some(person),
        ..Filter::default()
    };
    assert!(only(Person::Account(someone)).person_matches(Some(someone), "auth.login"));
    assert!(!only(Person::Account(someone)).person_matches(None, "auth.login"));
    assert!(only(Person::Unknown).person_matches(None, "auth.login_unknown"));
    assert!(!only(Person::Server).person_matches(None, "auth.login_unknown"));
    assert!(only(Person::Server).person_matches(None, "master_key.rotated"));

    let by_hash = Filter {
        chain_prefix: Some("a3f19c0b".into()),
        ..Filter::default()
    };
    assert!(by_hash.chain_matches(Some("a3f19c0b7e2d4418")));
    assert!(!by_hash.chain_matches(Some("b3f19c0b7e2d4418")));
    assert!(!by_hash.chain_matches(None));
}

#[test]
fn anchor_keeps_number_and_fingerprint() {
    assert_eq!(parse_anchor(None), (0, String::new()));
    assert_eq!(parse_anchor(Some("12:abcd")), (12, "abcd".to_string()));
    assert_eq!(parse_anchor(Some("abimé")), (0, String::new()));
}

#[test]
fn labels_are_readable() {
    assert_eq!(label("auth.login"), "Connexion");
    assert_eq!(label("user.delete"), "Compte supprimé");
    assert_eq!(label("inconnu.action"), "inconnu.action");
}
