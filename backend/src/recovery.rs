//! Clé de secours : permet au propriétaire de rouvrir la clé de l'organisation si la clé
//! maîtresse est perdue.
//!
//! Une paire de clés est créée au setup. La clé de l'organisation est aussi verrouillée pour
//! la clé publique, avec HPKE (RFC 9180) en hybride post-quantique : KEM ML-KEM-1024 + P-384
//! (`MLKEM1024-P384`, id 0x0051, draft-ietf-hpke-pq) + HKDF-SHA384 + AES-256-GCM, la suite des
//! vecteurs de test du draft. Les données restent protégées tant que l'un des deux (ML-KEM ou
//! P-384) tient. La clé privée est une graine de 32 octets, montrée une fois au propriétaire
//! et jamais enregistrée.
//!
//! Formats enregistrés : clé publique `p2:` + hex, clé verrouillée `r2:` + hex(clé encapsulée
//! || texte chiffré).
//! Format affiché : `CLEA-RECOVERY-KEY-V2-` + 16 groupes de 4 caractères hex + 1 groupe de
//! contrôle. Le `2` est la version du format (`p1:`/`r1:`, X25519 seul, ne sont plus lus) :
//! un futur changement d'algorithme prendra un nouveau numéro.
//!
//! Le même code sert aux clés de sauvegarde (`backup`), avec leurs propres préfixes.

use hpke::{
    aead::AesGcm256, kdf::HkdfSha384, kem::MlKem1024P384, Deserializable, Kem as KemTrait, OpModeR,
    OpModeS, Serializable,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    error::AppError,
    keys::{from_hex, internal, to_hex, OrgKey, KEY_LEN},
};

type Kem = MlKem1024P384;
type Kdf = HkdfSha384;

/// Version des formats ci-dessous, écrite dans chaque préfixe.
pub(crate) const VERSION: u8 = 2;
const INFO: &[u8] = b"clea/recovery/v1";
const PUBLIC_LETTER: char = 'p';
const LOCKED_LETTER: char = 'r';
const DISPLAY_PREFIX: &str = "CLEA-RECOVERY-KEY-";
/// Ajouté après le préfixe affiché. Commence par une lettre qui n'est pas hexadécimale.
const DISPLAY_VERSION: &str = "V2-";
const CHECKSUM_DOMAIN: &[u8] = b"clea/recovery-checksum/v1\0";
const CHECKSUM_HEX: usize = 4;

/// Taille d'une clé publique, en octets.
pub(crate) fn public_len() -> usize {
    <<Kem as KemTrait>::PublicKey as Serializable>::size()
}

// --- Clés privées ---

/// Une clé privée (32 octets), effacée de la mémoire à la fin. La clé de la bibliothèque n'est
/// construite que le temps d'une opération : elle n'efface pas sa propre copie de la graine.
pub(crate) struct Secret(Zeroizing<[u8; KEY_LEN]>);

impl Secret {
    /// Clé publique qui correspond à cette clé privée.
    pub(crate) fn public(&self) -> Vec<u8> {
        // N'importe quels 32 octets font une clé privée valide (vérifié par un test)
        let private_key = <Kem as KemTrait>::PrivateKey::from_bytes(self.0.as_ref())
            .expect("32 bytes are a valid private key");
        Kem::sk_to_pk(&private_key).to_bytes().to_vec()
    }
}

/// Nouvelle paire de clés : (octets de la clé publique, clé privée).
pub(crate) fn new_pair() -> (Vec<u8>, Secret) {
    let (private_key, public_key) = Kem::gen_keypair();
    let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
    private_key.write_exact(bytes.as_mut());
    (public_key.to_bytes().to_vec(), Secret(bytes))
}

// --- Formes enregistrées (`p2:` + hex...) ---

/// Forme enregistrée : lettre + version + `:` + hex.
pub(crate) fn to_text(letter: char, bytes: &[u8]) -> String {
    format!("{letter}{VERSION}:{}", to_hex(bytes))
}

/// Relit une forme enregistrée (version actuelle seulement).
pub(crate) fn from_text(letter: char, text: &str) -> Option<Vec<u8>> {
    let hex = text.strip_prefix(&format!("{letter}{VERSION}:"))?;
    from_hex(hex)
}

/// Relit une clé publique enregistrée et vérifie sa longueur.
pub(crate) fn public_from_text(letter: char, text: &str) -> Option<Vec<u8>> {
    from_text(letter, text).filter(|bytes| bytes.len() == public_len())
}

// --- Clé de secours ---

/// Nouvelle paire de clés de secours : la partie publique va en base, le secret au propriétaire.
pub struct NewRecoveryKey {
    pub public_key: String,
    pub secret_display: Zeroizing<String>,
}

/// Un secret de secours retapé par le propriétaire (effacé de la mémoire à la fin).
pub struct RecoverySecret(Secret);

pub fn generate() -> NewRecoveryKey {
    let (public_key, secret) = new_pair();
    NewRecoveryKey {
        public_key: to_text(PUBLIC_LETTER, &public_key),
        secret_display: display(&secret),
    }
}

impl RecoverySecret {
    /// Lit la forme affichée. Accepte majuscules, minuscules, espaces et retours à la ligne.
    pub fn parse(input: &str) -> Result<Self, AppError> {
        parse_displayed(input, DISPLAY_PREFIX, CHECKSUM_DOMAIN, bad_secret).map(Self)
    }

    /// Clé publique qui correspond à ce secret, au format enregistré `p2:`.
    pub fn public_key(&self) -> String {
        to_text(PUBLIC_LETTER, &self.0.public())
    }
}

/// Verrouille une clé d'organisation pour la clé publique de secours (liée à l'id de l'organisation).
pub fn lock_for_recovery(public_key: &str, org_id: Uuid, key: &OrgKey) -> Result<String, AppError> {
    let bytes = public_from_text(PUBLIC_LETTER, public_key)
        .ok_or_else(|| internal("Clé publique de secours invalide"))?;
    let out = seal(&bytes, INFO, org_id.as_bytes(), key.as_bytes())
        .map_err(|_| internal("Chiffrement pour la clé de secours échoué"))?;
    Ok(to_text(LOCKED_LETTER, &out))
}

/// Rouvre une clé d'organisation avec le secret de secours.
pub fn unlock_with_recovery(
    secret: &RecoverySecret,
    org_id: Uuid,
    locked: &str,
) -> Result<OrgKey, AppError> {
    let data = from_text(LOCKED_LETTER, locked)
        .ok_or_else(|| internal("Format de clé de secours inattendu"))?;
    let bytes = Zeroizing::new(open(&secret.0, INFO, org_id.as_bytes(), &data).map_err(
        |e| match e {
            OpenError::Format => internal("Clé enfermée invalide"),
            OpenError::Key => internal("Cette clé de secours n'ouvre pas la clé de l'organisation"),
        },
    )?);
    OrgKey::from_key_bytes(&bytes)
}

// --- HPKE ---

/// Pourquoi une boîte HPKE ne s'est pas ouverte : données abîmées, ou mauvaise clé privée ou mauvais contexte.
pub(crate) enum OpenError {
    Format,
    Key,
}

/// Chiffrement HPKE en une fois pour une clé publique : renvoie clé encapsulée || texte chiffré.
/// `info` sépare les usages (secours, sauvegardes), `aad` lie la boîte à son propriétaire (un id).
pub(crate) fn seal(
    public_key: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, ()> {
    let public_key = <Kem as KemTrait>::PublicKey::from_bytes(public_key).map_err(|_| ())?;
    let (encapped, ciphertext) = hpke::single_shot_seal::<AesGcm256, Kdf, Kem>(
        &OpModeS::Base,
        &public_key,
        info,
        plaintext,
        aad,
    )
    .map_err(|_| ())?;
    let mut out = encapped.to_bytes().to_vec();
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Ouvre une boîte faite par `seal` avec la clé privée correspondante.
pub(crate) fn open(
    secret: &Secret,
    info: &[u8],
    aad: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, OpenError> {
    let encapped_len = <<Kem as KemTrait>::EncappedKey as Serializable>::size();
    if data.len() <= encapped_len {
        return Err(OpenError::Format);
    }
    let (encapped, ciphertext) = data.split_at(encapped_len);
    let encapped =
        <Kem as KemTrait>::EncappedKey::from_bytes(encapped).map_err(|_| OpenError::Format)?;
    let private_key =
        <Kem as KemTrait>::PrivateKey::from_bytes(secret.0.as_ref()).map_err(|_| OpenError::Key)?;
    hpke::single_shot_open::<AesGcm256, Kdf, Kem>(
        &OpModeR::Base,
        &private_key,
        &encapped,
        info,
        ciphertext,
        aad,
    )
    .map_err(|_| OpenError::Key)
}

// --- Forme affichée ---

/// Lit une clé privée affichée (`prefix` + `V2-` + groupes hex + groupe de contrôle).
/// Accepte majuscules, minuscules, espaces et retours à la ligne. `bad` construit l'erreur montrée.
pub(crate) fn parse_displayed(
    input: &str,
    prefix: &str,
    domain: &[u8],
    bad: fn(&str) -> AppError,
) -> Result<Secret, AppError> {
    let compact: Zeroizing<String> = Zeroizing::new(
        input
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect::<String>()
            .to_ascii_lowercase(),
    );
    let prefix_compact = format!("{prefix}{DISPLAY_VERSION}")
        .replace('-', "")
        .to_ascii_lowercase();
    let body = compact.strip_prefix(&prefix_compact).ok_or_else(|| {
        bad(&format!(
            "elle doit commencer par {prefix}{DISPLAY_VERSION}"
        ))
    })?;
    if body.len() != KEY_LEN * 2 + CHECKSUM_HEX {
        return Err(bad("longueur incorrecte"));
    }
    let (key_hex, checksum) = body.split_at(KEY_LEN * 2);
    let decoded = Zeroizing::new(from_hex(key_hex).ok_or_else(|| bad("caractère invalide"))?);
    if checksum != checksum_of(domain, &decoded) {
        return Err(bad("contrôle invalide"));
    }
    let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
    bytes.copy_from_slice(&decoded);
    Ok(Secret(bytes))
}

fn display(secret: &Secret) -> Zeroizing<String> {
    display_with(DISPLAY_PREFIX, CHECKSUM_DOMAIN, secret)
}

/// Forme affichée d'une clé privée : `prefix` + `V2-` + groupes de 4 caractères hex
/// + groupe de contrôle.
pub(crate) fn display_with(prefix: &str, domain: &[u8], secret: &Secret) -> Zeroizing<String> {
    let hex = Zeroizing::new(to_hex(secret.0.as_ref()));
    let mut out = Zeroizing::new(format!("{prefix}{DISPLAY_VERSION}"));
    for (i, chunk) in hex.as_bytes().chunks(4).enumerate() {
        if i > 0 {
            out.push('-');
        }
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
    }
    out.push('-');
    out.push_str(&checksum_of(domain, secret.0.as_ref()));
    out
}

/// Petite somme de contrôle pour repérer une clé mal recopiée (pas une protection). Couvre la version.
fn checksum_of(domain: &[u8], secret: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update([VERSION]);
    hasher.update(secret);
    to_hex(&hasher.finalize()[..CHECKSUM_HEX / 2])
}

fn bad_secret(reason: &str) -> AppError {
    AppError::BadRequest(format!("Clé de secours mal recopiée ({reason})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fait avec hpke 0.15.2 (HKDF-SHA384) : une mise à jour de la bibliothèque doit garder le
    // même format de clé et continuer d'ouvrir les clés d'organisation déjà verrouillées pour une
    // clé de secours. La clé publique est longue (1665 octets) : le test garde son SHA-256.
    const REF_SHOWN: &str = "CLEA-RECOVERY-KEY-V2-0909-0909-0909-0909-0909-0909-0909-0909-0909-0909-0909-0909-0909-0909-0909-0909-f17f";
    const REF_PUBLIC_SHA256: &str =
        "3c46a05760088b7732ddb6d6dfb6235868dc8cb14f90663550247a0d7637b7a4";
    const REF_LOCKED: &str = "\
         r2:2fb2611f610ca1a315ad3724b6618778f6051c3276d7e4dde5583af135a2f38517c7dadc8afd4a0e9935443\
         db7d218748963c2b4226a9f63a7bee5e500c823f4e03333be7d438e60dc83b7088914cd3bc8086023812c4da6e\
         07ab4e64ed0c12ff6bf446f39ea176cb80c06696a70de7a76ace0caf00ca0c4ce02686c13f3bd4d0b760ddf620\
         3960a78ab28e947966fc56998f55543d9f77bcdca78d1e2903421e0caf85f6d67dad4dc7f540a03df360a48561\
         93b8d4e100e356743b246161a83c1afbbea1771a5f434c69fb6762bbf0ea0f6262444961779b6e76a605238742\
         08597229ff592e420826b96819a90d8a29bcbdfa6ec37cdb7e72dbab22087881f17213c66160d8c0b4fea55800\
         d9a7f7220d30b6fbf9bbff7ee2f942941067c571451b3adde53051580c267a63971862a53a1c372d1bf412b754\
         088c8537aeff543ea1f5bbb36fd6a0250a3ac5dd1c7896410a19f63a2f831ee42b1bce58e2d1e57e04f84e6d44\
         d1908fed49f4733272a3be6b812833e78ce800803ad35a355a6cf63050999fa77036cdfa345205662141e2f1af\
         763607cae7b5e3ad58f3eeef7dd70074605e1df3d479ffd200ee36475153bb4565f42207b4158e8427b751e4e4\
         a50a9685ca5b471766f6718a191f76d84150b3355777b5c55063621721ef0789c217615423abe164d54537f3b6\
         95797e27389b86fe2a4a28bea2c0469485a36e408b785c9623fc40c88d49ebd29c2cfe60fc39fe29b0d8570085\
         33fc9b3fb737123f32b1747166d095fff19fc80e34f6654bff22e81ab20d69868d3d222f8b3ecdc850a7db559c\
         a6916de02fdaba8c462a405a9c9beba215d39eab543a8ae8ffba90c35963639c96c09ab102b19e98a154bc2810\
         8758da2aa0696d74885c9c0a0126244d17147e42a5af87471959584e434a6903f47d5e0cddbb55494f958f36ef\
         97a4b0e468e727ad34c7e8adcd37b2df254f053a62d6897edc5c79f2826cf9f81a45ffb3786d01650438d41a5f\
         709add59c2c2205fb0ab2a16fa183f24e7bdfbac25d6e4014d062c9286e598a6fa1bd68151c8f04b1e860b66e9\
         5f506893f0442ccd7687bf765691edfb7a107871fc27057f77ccf65185ad7b23badde8f334cd23a958ffcfe8d9\
         88c7b7317d8423b6bed810bcba8a5fac09690f48a503be603ac70dd37ef84970dd679fd99b27c64244f7df0e9e\
         fb645a5db939a005fe846733f18380ec47e88c911d4c6345688e6d62bc7b63a447864c8aa55181648d481caf7f\
         215270dc9be425d49f5930f080c2167dadcd9559338a4d68d469588125b380d24c0b66ad6d2f88200daee14f81\
         2d9be07ff4ae7f15ac0350750f8d3ba51e2639fd63b27998b67d0d0029899e67ada37ecd0f056a2b983bdeb904\
         78ed677b52275696bc6dc70b780026905e9e335862ecc7fddc83eb9ae417b4c84fa19a37f098e3efeebfae15a1\
         4019b51fefb470816cc2b1c7b389e965480a2e3aba0b83ef562f22a7dda231e3f0700de97b73aad882eeaefacc\
         efcbcfb8d39f954058e9e9c161e3be4f7111f0c737c67781fd4e0779a6b0fdc8c52c77b6c292a3852198e8655b\
         a196e77ec8933a79a1a31c1ecf52b6c8e055a77c1985df39a20e74dd18bf755e116bc0e37b8cd749da6d3c4b5b\
         17ea262864042506d63cf34bb14118ba3ed30e73bd299ea09e8cdc25f7bdf569870aa98cf06e38b68791b3cdfc\
         b66cd2da4ae49d7b4e08afeeaf6fc9c10b9793293cc08427f51227597f54b8af463f69954732e4daed61eb9aa9\
         055e39e350d947911369443c60862a4068f46f493fe4f29929c24c55657d29e19c2fcb5e837063da1acdfd0921\
         8fe9c124c03a3e5b97d47a98fe08de64907ebe9689979036fa99ed9e789f7a337ed55590dbc8c1073b08cfb373\
         dfd334c4d2f5359f71e25b0897fdc7e30a68e186c0f042a0714856ea44d3c6b137e6b1f848e2abfce30221b5df\
         629b95a541995f347da7d2f2a66ef658076890b29e6953de24633f8a54f0ad7f4c468e030ee7a4d476e71e581d\
         fad3259ea083f68acd36d1bd41ab64987be9543b8cfa060dd5d0d16985f9d0dcd453f98232389a97a778e23e3f\
         ae6662922fb8e0237e1ad498a0fb59044f1db10dc2ad940962b5b38c0b912d293d94869bb8178caef6c9813e8d\
         ceea266e2e862eef5cd76998aa8ae4da03fee7b22f0065ba75759efdc6331379ec8e576183da31e049326eb51b\
         6acc92a79aca4eeb4dfc2b8d476f97a95f1c7a22139f362c21fef4f033de70de869f2c6766140791c1ed25d505\
         bfbeec600f942db1aa24a682360db8863a491bf246a142f47600652655980952db7c6089efe47472f3b07fdae8\
         306a5c55cd029fa4d1c89132b13860f17c94554357be85a75a72979dad7c157ade8807ae839452f6e67d0b1860\
         0d61a6ccf";

    #[test]
    fn displayed_format_is_readable() {
        let new = generate();
        let s = new.secret_display.as_str();
        assert!(s.starts_with("CLEA-RECOVERY-KEY-V2-"));
        let groups: Vec<&str> = s["CLEA-RECOVERY-KEY-V2-".len()..].split('-').collect();
        assert_eq!(groups.len(), 17);
        assert!(groups.iter().all(|g| g.len() == 4));
        assert!(new.public_key.starts_with("p2:"));
    }

    #[test]
    fn lock_then_recover_the_organization_key() {
        let org = Uuid::new_v4();
        let key = OrgKey::generate();
        let new = generate();
        let locked = lock_for_recovery(&new.public_key, org, &key).unwrap();
        assert!(locked.starts_with("r2:"));
        let secret = RecoverySecret::parse(&new.secret_display).unwrap();
        assert_eq!(secret.public_key(), new.public_key);
        let opened = unlock_with_recovery(&secret, org, &locked).unwrap();
        assert_eq!(opened.as_bytes(), key.as_bytes());
    }

    #[test]
    fn parsing_tolerates_case_spaces_and_line_breaks() {
        let new = generate();
        let messy = new
            .secret_display
            .to_lowercase()
            .replace('-', " ")
            .replacen(' ', "\n", 3);
        assert!(RecoverySecret::parse(&messy).is_ok());
    }

    #[test]
    fn a_badly_copied_key_is_detected() {
        let new = generate();
        let s = new.secret_display.to_string();
        // Change un caractère de la partie clé
        let pos = "CLEA-RECOVERY-KEY-V2-".len() + 1;
        let c = s.as_bytes()[pos] as char;
        let swapped = if c == '0' { '1' } else { '0' };
        let mut bad = s.clone();
        bad.replace_range(pos..pos + 1, &swapped.to_string());
        let err = RecoverySecret::parse(&bad).err().expect("must be refused");
        assert!(matches!(err, AppError::BadRequest(m) if m.contains("mal recopiée")));
        assert!(RecoverySecret::parse("CLEA-RECOVERY-KEY-1234").is_err());
        assert!(RecoverySecret::parse("n'importe quoi").is_err());
    }

    #[test]
    fn wrong_secret_or_organization_cannot_recover() {
        let org = Uuid::new_v4();
        let new = generate();
        let locked = lock_for_recovery(&new.public_key, org, &OrgKey::generate()).unwrap();
        let other = RecoverySecret::parse(&generate().secret_display).unwrap();
        assert!(unlock_with_recovery(&other, org, &locked).is_err());
        let right = RecoverySecret::parse(&new.secret_display).unwrap();
        assert!(unlock_with_recovery(&right, Uuid::new_v4(), &locked).is_err());
    }

    #[test]
    fn existing_recovery_keys_still_work_after_updates() {
        let fixed = Secret(Zeroizing::new([9u8; KEY_LEN]));
        assert_eq!(display(&fixed).as_str(), REF_SHOWN);
        let secret = RecoverySecret::parse(REF_SHOWN).unwrap();
        let public = secret.public_key();
        assert!(public.starts_with("p2:"));
        assert_eq!(
            to_hex(&Sha256::digest(public.as_bytes())),
            REF_PUBLIC_SHA256
        );
        let org = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        let key = unlock_with_recovery(&secret, org, REF_LOCKED).unwrap();
        assert_eq!(key.as_bytes(), &[7u8; 32]);
    }

    #[test]
    fn private_keys_are_32_bytes_and_any_32_bytes_work() {
        // La forme affichée en dépend
        assert_eq!(
            <<Kem as KemTrait>::PrivateKey as Serializable>::size(),
            KEY_LEN
        );
        for byte in [0x00, 0xff] {
            let secret = Secret(Zeroizing::new([byte; KEY_LEN]));
            assert_eq!(secret.public().len(), public_len());
        }
    }

    #[test]
    fn old_formats_are_refused() {
        // Version 1 (X25519 seul, avant le passage au post-quantique) : plus lue
        let v1 = "CLEA-RECOVERY-KEY-0909-0909-0909-0909-0909-0909-0909-0909-0909-0909-0909-0909-0909-0909-0909-0909-7dea";
        assert!(RecoverySecret::parse(v1).is_err());
        let org = Uuid::new_v4();
        let secret = RecoverySecret::parse(REF_SHOWN).unwrap();
        assert!(unlock_with_recovery(&secret, org, "r1:00").is_err());
        assert!(lock_for_recovery("p1:00", org, &OrgKey::generate()).is_err());
        // Marque de version retirée : la somme de contrôle la couvre
        let no_marker = REF_SHOWN.replace("KEY-V2-", "KEY-");
        assert!(RecoverySecret::parse(&no_marker).is_err());
    }
}
