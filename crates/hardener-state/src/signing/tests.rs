#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms: several validators decide test
// context by looking for `cfg(test)` in the file they are reading, and a test
// module that moved out of its source file would otherwise be judged as
// production code by every one of them.

//! Unit tests for [`signing`].
//!
//! Split out of `signing.rs`. This file sits in the `signing/` directory
//! beside it, so `super` still resolves to `crate::signing` and every
//! import carried across unchanged, private items included.

use super::*;

/// A legacy key file: 32 raw bytes, no magic header.
fn write_legacy_key(path: &Path) -> Vec<u8> {
    let bytes: Vec<u8> = (0u8..32).collect();
    fs::write(path, &bytes).expect("write legacy key");
    bytes
}

#[test]
fn a_legacy_key_is_migrated_to_the_encrypted_format() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = dir.path().join("signing.key");
    let original = write_legacy_key(&key_path);

    let signer = CheckpointSigner::new_with_path(&key_path).expect("load legacy key");

    let stored = fs::read(&key_path).expect("key still readable");
    assert!(
        stored.starts_with(ENCRYPTED_KEY_MAGIC),
        "the migrated file must carry the encrypted magic"
    );
    assert_ne!(
        stored, original,
        "the plaintext key must not remain on disk"
    );
    // The key itself must survive the format change.
    let reloaded = CheckpointSigner::new_with_path(&key_path).expect("reload migrated key");
    assert_eq!(
        signer.public_key_bytes(),
        reloaded.public_key_bytes(),
        "migration must preserve the key, not mint a new one"
    );
}

#[test]
fn a_failed_migration_leaves_the_original_key_in_place() {
    // The old sequence removed the key and then created a new one, so a
    // failure at the second step destroyed it and only logged a warning,
    // taking the tamper-evidence of every existing checkpoint with it.
    // Migration must be all-or-nothing.
    //
    // The failure is induced by occupying the path the replacement is
    // written to with a directory, which cannot be opened as a file. A
    // read-only parent directory does NOT work here: it also blocks the
    // deletion, so the old destructive code preserved the key too and the
    // test passed against the very bug it was written for.
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = dir.path().join("signing.key");
    let original = write_legacy_key(&key_path);
    fs::create_dir(key_path.with_extension("migrating")).expect("occupy the temporary path");

    let result = CheckpointSigner::new_with_path(&key_path);

    assert!(
        result.is_ok(),
        "a key that loaded fine must still be usable when only its migration failed"
    );
    assert_eq!(
        fs::read(&key_path).expect("the key must still exist"),
        original,
        "a failed migration must leave the original key exactly as it was"
    );
}

/// Verification-only mode exists for trust separation (SAM-014): a reader that
/// has the public key can check signatures without the private one. It engaged
/// only when the private key was **absent**, which is not the situation it was
/// built for. The shipped layout is a root-owned `signing.key` at 0400 beside a
/// world-readable `signing.pub`, so for every unprivileged reader the private
/// key is present and unreadable, and that took the load path and failed.
///
/// The desktop is the reader this stranded: it could not construct a manager
/// for the system checkpoint database at all, so it could neither list nor
/// verify any privileged checkpoint.
#[test]
fn a_private_key_that_cannot_be_read_falls_back_to_the_public_one() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("a scratch directory");
    let key_path = dir.path().join("signing.key");

    // Generate a real pair through the normal path, then close the private key
    // exactly as the packaging does.
    let signed_by_owner = CheckpointSigner::new_with_path(&key_path).expect("a generated key");
    let payload = b"checkpoint bytes";
    let signature = signed_by_owner.sign(payload).expect("the owner can sign");
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o000))
        .expect("the private key is closed");

    let unreadable = std::fs::read(&key_path).is_err();
    let reader = CheckpointSigner::new_with_path(&key_path);

    let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));

    assert!(
        unreadable,
        "the private key must actually be unreadable, or this test proves \
         nothing; running as root would read it anyway and this assertion says so"
    );
    let reader = reader.expect(
        "a reader holding only the public key must still get a signer, because \
         verifying is what it is there to do",
    );
    assert!(
        reader.verify(payload, &signature).is_ok(),
        "and that signer verifies what the private key signed"
    );
    assert!(
        reader.sign(payload).is_err(),
        "while still being unable to sign, which is the separation this mode is for"
    );
}

/// The key that encrypts `signing.key` at rest has a known answer, and this is
/// what says so.
///
/// `KEY_DERIVATION_SALT` reads like a path (`linux-hardener-signing-key-v1`)
/// and is an HKDF input, so a project-wide rename takes it, compiles, and
/// passes everything else here: the encrypt/decrypt round trips all derive the
/// same wrong key and agree with each other. What they cannot do is read a key
/// an earlier binary wrote, which is every operator's key on every host that
/// has run `apply`.
///
/// The expected bytes are computed independently, from RFC 5869 in Python
/// (`extract = HMAC(salt, ikm)`, `expand = HMAC(prk, info || 0x01)`), rather
/// than recorded from this implementation, so this is a cross-implementation
/// answer rather than a snapshot of whatever the code happens to produce. The
/// salt, the `signing-key-encryption` info string and the algorithm choice are
/// all inputs to it, and moving any one of them fails here.
#[test]
fn the_key_derivation_has_a_known_answer() {
    // A fixed stand-in for /etc/machine-id, which is 32 hex characters.
    let machine_id = "0123456789abcdef0123456789abcdef";

    let derived = CheckpointSigner::derive_encryption_key_from(machine_id)
        .expect("the derivation succeeds for a well-formed machine identity");

    assert_eq!(
        derived,
        [
            0xce, 0x7c, 0xd9, 0x11, 0xf5, 0xe8, 0xb8, 0x52, 0x7c, 0x0a, 0x69, 0x87, 0xb6, 0x23,
            0x4e, 0x9f, 0x0d, 0x1b, 0xdc, 0xc5, 0x1c, 0x61, 0x93, 0xe4, 0xe7, 0x1a, 0xe4, 0xed,
            0x28, 0x21, 0xbc, 0x4c,
        ],
        "the at-rest key derivation moved. If that was a rename sweep over \
         KEY_DERIVATION_SALT, revert it: every signing key already on a host \
         decrypts with the old value and with nothing else, so changing it \
         loses the key and every signature made with it. If it was deliberate, \
         it needs a versioned derivation that falls back to v1 and \
         re-encrypts, not a new constant."
    );
}

// ---------------------------------------------------------------------------
// The four functions the 2026-08-11 mutation pass found unpinned.
//
// Seven survivors sat in this file's subject, which the Phase 4 triage rule
// calls bugs outright: it names disk, a host and a signature, and this is the
// signature. The derivation above already had a cross-implementation known
// answer; what follows covers the wrapper around it, the length guard, the
// public-key accessor and the can-sign predicate, none of which had anything.
// ---------------------------------------------------------------------------

/// `derive_encryption_key` is the wrapper that reads this host's identity and
/// hands it to the derivation the test above pins. It survived being replaced
/// by `Ok([0; 32])` and by `Ok([1; 32])`, and a constant there would encrypt
/// every host's signing key under the same key, which is the one thing
/// deriving from the machine identity exists to prevent.
///
/// The reference is computed independently, by reading the identity the same
/// way and deriving from it, rather than by calling the function a second
/// time. A comparison between two calls of one function cannot fail under any
/// mutation that makes it constant.
#[test]
fn the_wrapper_derives_from_this_host_identity_rather_than_a_constant() {
    let machine_id = fs::read_to_string("/etc/machine-id")
        .or_else(|_| fs::read_to_string("/var/lib/dbus/machine-id"));

    match machine_id {
        Ok(identity) => {
            let expected = CheckpointSigner::derive_encryption_key_from(identity.trim())
                .expect("the derivation succeeds for this host's identity");

            assert_eq!(
                CheckpointSigner::derive_encryption_key()
                    .expect("the wrapper succeeds where the identity is readable"),
                expected,
                "the wrapper must return the derivation of this host's machine-id. A \
                 constant here would give every host the same at-rest key"
            );
        }
        Err(_) => {
            // No machine-id under either path. The wrapper's only job is to
            // read one, so it must fail rather than answer.
            assert!(
                CheckpointSigner::derive_encryption_key().is_err(),
                "with no machine-id readable the wrapper must fail, not fall back \
                 to a key it invented"
            );
        }
    }
}

/// The length guard in `decrypt_key`, which both surviving mutants moved:
/// `<` became `>`, and the `4 + 12 + 32 + 16` that spells the format became a
/// subtraction. Forty bytes is the input that separates all three readings. It
/// is refused by the real guard, and passes under either mutant to fail later
/// with a decryption error instead, so asserting on *which* error is what kills
/// them.
#[test]
fn a_key_file_shorter_than_the_format_is_refused_for_its_length() {
    let error = CheckpointSigner::decrypt_key(&[0u8; 40])
        .expect_err("40 bytes cannot hold MAGIC(4) + NONCE(12) + CIPHERTEXT(32) + TAG(16)");

    assert!(
        error.to_string().contains("too short"),
        "a truncated key file must be refused for its length, before any \
         decryption is attempted: got {error}"
    );
}

/// The other side of the same boundary. A file long enough to parse must reach
/// decryption and fail there, so the guard cannot quietly widen into rejecting
/// well-formed input.
#[test]
fn a_key_file_long_enough_to_parse_fails_on_decryption_not_on_length() {
    let error = CheckpointSigner::decrypt_key(&[0u8; 80])
        .expect_err("80 zero bytes are long enough to parse and cannot decrypt");

    assert!(
        !error.to_string().contains("too short"),
        "a file past the minimum length must not be refused as too short: got {error}"
    );
}

/// `public_key_bytes` survived being replaced by `[0; 32]` and by `[1; 32]`,
/// and the reason is worth keeping. Its only previous assertion compared
/// `signer.public_key_bytes()` against `reloaded.public_key_bytes()`, which a
/// constant satisfies on both sides: that test proves the two calls agree and
/// never that either is right.
///
/// The reference here is the `.pub` file written beside the key by
/// `save_public_key`, which is a different path to the same bytes.
#[test]
fn the_public_key_accessor_returns_the_key_written_beside_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = dir.path().join("signing.key");
    let signer = CheckpointSigner::new_with_path(&key_path).expect("generate a signer");

    let on_disk = fs::read(key_path.with_extension("pub")).expect("read the public key file");

    assert_eq!(
        signer.public_key_bytes().as_slice(),
        on_disk.as_slice(),
        "the accessor must return the key that was written to disk, not a value \
         of its own"
    );
}

// ---------------------------------------------------------------------------
// The signing key's parent directory.
//
// `save_key` used to chmod it 0700, because the key lives there. It is also
// `/etc/linux-hardener`, the shared configuration directory the package
// installs 0755 with `config.toml` inside it, so one root run made the
// configuration unreadable to every unprivileged process and `Path::exists`
// reported it absent rather than forbidden. Four things must hold: an
// untouched directory stays untouched, our own 0700 is repaired, another
// restrictive mode is not, and the key file is still 0400 through all of it.
// ---------------------------------------------------------------------------

/// Creates `parent/` inside a scratch directory at exactly `mode`, generates a
/// key inside it, and answers with the parent's mode afterwards and the key's.
///
/// `create_dir` alone will not do: the process umask clears bits from it, so a
/// directory asked for at 0755 arrives at 0755 on this machine and at 0750
/// under a stricter umask, and the whole point here is the exact value.
fn modes_after_saving_a_key_under(mode: u32) -> (u32, u32) {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let parent = dir.path().join("parent");
    fs::create_dir(&parent).expect("create the parent directory");
    fs::set_permissions(&parent, fs::Permissions::from_mode(mode)).expect("pin the parent's mode");

    let key_path = parent.join("signing.key");
    CheckpointSigner::new_with_path(&key_path).expect("generate and save a key");

    let parent_mode = fs::metadata(&parent)
        .expect("the parent must still be there")
        .permissions()
        .mode()
        & 0o777;
    let key_mode = fs::metadata(&key_path)
        .expect("the key must have been written")
        .permissions()
        .mode()
        & 0o777;
    (parent_mode, key_mode)
}

/// The installed case, and the defect. The package ships `/etc/linux-hardener`
/// at 0755; saving a key into it must leave it there.
#[test]
fn saving_a_key_leaves_the_installed_directory_mode_alone() {
    let (parent_mode, _) = modes_after_saving_a_key_under(0o755);

    assert_eq!(
        parent_mode, 0o755,
        "the key's parent is the shared configuration directory; narrowing it \
         hides config.toml from every unprivileged reader, and Path::exists \
         reports that as absent rather than forbidden"
    );
}

/// The repair, for hosts where a root run already narrowed the directory. They
/// cannot fix themselves any other way: the package only sets the mode at
/// install time.
#[test]
fn a_directory_narrowed_to_0700_is_widened_on_the_next_save() {
    let (parent_mode, _) = modes_after_saving_a_key_under(0o700);

    assert_eq!(
        parent_mode, 0o755,
        "0700 is exactly what this code used to write, so it is repaired"
    );
}

/// The arm that makes the two above mean something. Without it they pass just
/// as well against an unconditional chmod to 0755, which would override an
/// administrator who chose a restrictive mode deliberately. 0o750 is not a mode
/// this code ever wrote, so it is not ours to change.
#[test]
fn a_deliberately_restrictive_directory_mode_is_not_widened() {
    let (parent_mode, _) = modes_after_saving_a_key_under(0o750);

    assert_eq!(
        parent_mode, 0o750,
        "only the exact 0700 this code used to write is repaired; any other \
         restrictive mode is an administrator's decision"
    );
}

/// The security guard on the whole change. Widening the directory is safe only
/// because the credential is protected by its own mode, so if that ever moves,
/// this must fail. It is checked under all three parent modes, since the
/// repair path touches permissions in the same call.
#[test]
fn the_key_file_itself_stays_root_read_only() {
    for parent in [0o755, 0o700, 0o750] {
        let (_, key_mode) = modes_after_saving_a_key_under(parent);
        assert_eq!(
            key_mode, 0o400,
            "the signing key must stay read-only to its owner whatever its \
             parent's mode is: that, and not the directory, is what keeps it \
             secret (parent was {parent:o})"
        );
    }
}

/// `can_sign` survived being replaced by `false`. A signer that generated its
/// own key holds the private half, and reporting otherwise would make every
/// checkpoint go unsigned on a host that could sign perfectly well.
#[test]
fn a_signer_that_generated_its_own_key_can_sign() {
    let dir = tempfile::tempdir().expect("tempdir");
    let signer = CheckpointSigner::new_with_path(&dir.path().join("signing.key"))
        .expect("generate a signer");

    assert!(
        signer.can_sign(),
        "a freshly generated signer holds its private key and must report that it \
         can sign"
    );
}

/// Bytes from a hexadecimal string, for the known answer below.
fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("valid hex"))
        .collect()
}

/// The first test vector of RFC 8032, section 7.1: a fixed secret key, the
/// public key it must derive and the signature it must produce over the empty
/// message.
///
/// Every checkpoint on a host is signed with a key this library reads from
/// disk, and verified against signatures an earlier release wrote. A release
/// of the library that derived a different public key from the same 32 bytes,
/// or signed differently, would make every stored checkpoint fail
/// verification, and nothing else in this file would notice: the other tests
/// sign and verify with the same build. This one compares against bytes the
/// standard fixes, so it holds across a change of library version, which is
/// when it was written (RUSTSEC-2026-0620, the move to curve25519-dalek 5).
#[test]
fn signing_matches_the_rfc_8032_known_answer() {
    let secret: [u8; 32] =
        from_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .try_into()
            .expect("32 bytes");
    let public = from_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let expected = from_hex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e3970\
         1cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );

    let signing_key = SigningKey::from_bytes(&secret);
    assert_eq!(
        signing_key.verifying_key().as_bytes().as_slice(),
        public.as_slice(),
        "the public key derived from a stored secret must not change between releases"
    );

    let signature: Signature = signing_key.sign(b"");
    assert_eq!(
        signature.to_bytes().as_slice(),
        expected.as_slice(),
        "Ed25519 signing is deterministic, so the signature is fixed by the standard"
    );
    signing_key
        .verifying_key()
        .verify(b"", &Signature::from_bytes(&signature.to_bytes()))
        .expect("the standard's own signature must verify");
}
