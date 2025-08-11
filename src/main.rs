use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT as G,
    ristretto::RistrettoPoint,
    scalar::Scalar,
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha512};

#[derive(Clone)]
struct Ct {
    c: RistrettoPoint, // C = r·H + x·G
    d: RistrettoPoint, // D = r·P
}

fn random_scalar_nonzero() -> Scalar {
    loop {
        let mut wide = [0u8; 64];
        OsRng.fill_bytes(&mut wide);
        let s = Scalar::from_bytes_mod_order_wide(&wide);
        if s != Scalar::ZERO {
            return s;
        }
    }
}

fn keygen(h: &RistrettoPoint) -> (Scalar, RistrettoPoint) {
    // sk = s ∈ Z_l, pk = P = s^{-1} · H
    let s = random_scalar_nonzero();
    let p = h * s.invert();
    (s, p)
}

fn enc(p: &RistrettoPoint, h: &RistrettoPoint, x: u64) -> Ct {
    let r = random_scalar_nonzero();
    let c = r * h + Scalar::from(x) * G; // r·H + x·G
    let d = r * p;                       // r·P
    Ct { c, d }
}

fn add_ct(a: &Ct, b: &Ct) -> Ct {
    Ct {
        c: a.c + b.c,
        d: a.d + b.d,
    }
}

fn dec_bruteforce(sk: &Scalar, ct: &Ct, bound: u64) -> Option<u64> {
    // Recover: C - s·D = x·G, then small-range DLOG for x ∈ [0..bound]
    let z = ct.c - (sk * ct.d);
    for i in 0..=bound {
        if Scalar::from(i) * G == z {
            return Some(i);
        }
    }
    None
}

fn main() {
    // Choose independent H by hashing a domain separator into the group.
    let digest = Sha512::digest(b"JOPA");
    let mut uniform = [0u8; 64];
    uniform.copy_from_slice(&digest);
    let h = RistrettoPoint::from_uniform_bytes(&uniform);

    // KeyGen
    let (sk, pk) = keygen(&h);

    // Test messages (small so brute-force decode is trivial)
    let x: u64 = 17;
    let y: u64 = 23;

    // Encrypt
    let ctx = enc(&pk, &h, x);
    let cty = enc(&pk, &h, y);

    // Homomorphic add: component-wise
    let ctsum = add_ct(&ctx, &cty);

    // Decrypt (brute-force within a safe bound for this demo)
    let bound = 1_000u64;
    let dx = dec_bruteforce(&sk, &ctx, bound).expect("decode x failed");
    let dy = dec_bruteforce(&sk, &cty, bound).expect("decode y failed");
    let dsum = dec_bruteforce(&sk, &ctsum, bound).expect("decode x+y failed");

    assert_eq!(dx, x);
    assert_eq!(dy, y);
    assert_eq!(dsum, x + y);

    // Re-randomization check: Enc(x) + Enc(0) = Enc(x) (но с новой случайностью)
    let ct0 = enc(&pk, &h, 0);
    let ctx_rerand = add_ct(&ctx, &ct0);
    let dx_rerand = dec_bruteforce(&sk, &ctx_rerand, bound).expect("decode rerand failed");
    assert_eq!(dx_rerand, x);

    println!("OK: Dec(Enc(x)+Enc(y)) = {} and equals x+y = {}", dsum, x + y);
}