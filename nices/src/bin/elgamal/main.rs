//! The update relation of NICES with additively homomorphic ElGamal on Baby Jubjub in place of the Poseidon cipher, measured as `bench` measures R_upd^N.
//!
//! Constraints (R2), (R3) and (R6) are those of `nices::update`, copied.  (R1) proves knowledge of the ElGamal secret key x of the public key P = xG.  The balances are a public vector of N ciphertexts (rG, bG + rP).  (R4) decrypts the two affected balances b_k and b_j: b G = C2 - x C1.  (R5) adds to every slot a fresh encryption of its delta a e_l - s_l, with three scalar multiplications per slot (rG, delta G, rP), and encrypts the three audit tags (k, a, mu j) afresh.  The statement has 8N + 24 field elements: gid, t, sigma, P, mrootS, the old and the new ciphertext vectors, the three tag ciphertexts, the pool root, the nullifier, the two note commitments, the fee and the relayer.  Public points are not checked to be in the prime-order subgroup, which favours this design.
//!
//! Usage: elgamal <tier> <runs> prints one CSV row in the format of `bench`: relation, tier, public inputs, constraints, setup s, mean proving s, mean verification ms, proving key bytes, peak resident memory MiB.  elgamal export <dir> writes a Foundry project with the verifiers of the ElGamal and the NICES update relation of each tier and a test that logs the gas of each verification.

use ark_bn254::{Bn254, Fr};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ed_on_bn254::{constraints::EdwardsVar, EdwardsAffine as Point, EdwardsProjective as Proj, Fr as Scalar};
use ark_ff::{BigInteger, PrimeField, UniformRand};
use ark_groth16::Groth16;
use ark_r1cs_std::{fields::fp::FpVar, groups::CurveVar, prelude::*};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, SynthesisError};
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use nices::gadgets::*;
use nices::native::{fr_i, Group, Op, Pool};
use nices::params::{Tag, AMAX_BITS, B_BITS, MEMO_LEN, POOL_DEPTH, VALUE_BITS};
use nices::update::{UpdateCircuit, UpdateStatement, UpdateWitness};
use rand::{rngs::StdRng, SeedableRng};
use std::time::Instant;

mod sol;

const SCALAR_BITS: usize = Scalar::MODULUS_BIT_SIZE as usize;

/// An ElGamal ciphertext (C1, C2) = (rG, mG + rP).
type Ct = (Point, Point);

#[derive(Clone)]
struct EgStatement {
    gid: Fr,
    t: Fr,
    sigma: Fr,
    pk: Point,
    mroot_s: Fr,
    c_old: Vec<Ct>,
    c_new: Vec<Ct>,
    tags: Vec<Ct>,
    prt: Fr,
    nf: Fr,
    cm_out: Fr,
    cm_chg: Fr,
    fee: Fr,
    rel: Fr,
}

fn push_point(v: &mut Vec<Fr>, p: &Point) {
    v.push(p.x);
    v.push(p.y);
}

impl EgStatement {
    /// The public inputs, 8N + 24 field elements, in the order of allocation.
    fn inputs(&self) -> Vec<Fr> {
        let mut v = vec![self.gid, self.t, self.sigma];
        push_point(&mut v, &self.pk);
        v.push(self.mroot_s);
        for c in self.c_old.iter().chain(&self.c_new).chain(&self.tags) {
            push_point(&mut v, &c.0);
            push_point(&mut v, &c.1);
        }
        v.extend_from_slice(&[self.prt, self.nf, self.cm_out, self.cm_chg, self.fee, self.rel]);
        v
    }
}

#[derive(Clone)]
struct EgWitness {
    /// The witness of the Nices update for the shared constraints; its gk and c_old are not used.
    w: UpdateWitness,
    x: Scalar,
    b_k: i128,
    b_j: i128,
    r: Vec<Scalar>,
    r_tags: Vec<Scalar>,
}

#[derive(Clone)]
struct EgCircuit {
    tier: usize,
    x: EgStatement,
    w: EgWitness,
}

fn bits_of(s: &Scalar) -> Vec<bool> {
    let b = s.into_bigint();
    (0..SCALAR_BITS).map(|i| b.get_bit(i)).collect()
}

fn scalar_i(v: i128) -> Scalar {
    if v >= 0 {
        Scalar::from(v as u128)
    } else {
        -Scalar::from((-v) as u128)
    }
}

fn input_point(cs: &ConstraintSystemRef<Fr>, p: &Point) -> R<EdwardsVar> {
    EdwardsVar::new_variable_omit_prime_order_check(cs.clone(), || Ok(Proj::from(*p)), AllocationMode::Input)
}

fn input_ct(cs: &ConstraintSystemRef<Fr>, c: &Ct) -> R<(EdwardsVar, EdwardsVar)> {
    Ok((input_point(cs, &c.0)?, input_point(cs, &c.1)?))
}

fn fixed_mul(bits: &[Boolean<Fr>], bases: &[Proj]) -> R<EdwardsVar> {
    let mut acc = EdwardsVar::zero();
    acc.precomputed_base_scalar_mul_le(bits.iter().zip(bases.iter()))?;
    Ok(acc)
}

fn g_times(v: Fr) -> Proj {
    Point::generator() * Scalar::from_le_bytes_mod_order(&v.into_bigint().to_bytes_le())
}

impl ConstraintSynthesizer<Fr> for EgCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let n_tier = self.tier;
        let d = n_tier.trailing_zeros() as usize;
        assert_eq!(1 << d, n_tier);
        let (x, ew) = (&self.x, &self.w);
        let w = &ew.w;
        let cs = &cs;
        let zero = konst(0);
        let one = konst(1);
        let mut bases = Vec::with_capacity(SCALAR_BITS);
        let mut g = Point::generator().into_group();
        for _ in 0..SCALAR_BITS {
            bases.push(g);
            g = g + g;
        }

        // Statement.
        let _gid = input(cs, x.gid)?;
        let _t = input(cs, x.t)?;
        let sigma = input(cs, x.sigma)?;
        let pk = input_point(cs, &x.pk)?;
        let mroot_s = input(cs, x.mroot_s)?;
        let c_old = x.c_old.iter().map(|c| input_ct(cs, c)).collect::<R<Vec<_>>>()?;
        let c_new = x.c_new.iter().map(|c| input_ct(cs, c)).collect::<R<Vec<_>>>()?;
        let tags_ct = x.tags.iter().map(|c| input_ct(cs, c)).collect::<R<Vec<_>>>()?;
        let prt = input(cs, x.prt)?;
        let nf = input(cs, x.nf)?;
        let cm_out = input(cs, x.cm_out)?;
        let cm_chg = input(cs, x.cm_chg)?;
        let fee = input(cs, x.fee)?;
        let _rel = input(cs, x.rel)?;

        // (R1) Key: P = xG.
        let xbits = bits_of(&ew.x).into_iter().map(|b| Boolean::new_witness(cs.clone(), || Ok(b))).collect::<R<Vec<_>>>()?;
        fixed_mul(&xbits, &bases)?.enforce_equal(&pk)?;

        // (R2) Membership and slot binding, as in nices::update.
        let n = witness(cs, Fr::from(w.n as u64))?;
        let mroot = witness(cs, w.mroot)?;
        h(cs, Tag::Root, &[mroot.clone(), n.clone()])?.enforce_equal(&mroot_s)?;
        let onehot = |slot: usize| -> R<Vec<Boolean<Fr>>> {
            (0..n_tier).map(|l| Boolean::new_witness(cs.clone(), || Ok(l + 1 == slot))).collect()
        };
        let e = onehot(w.k)?;
        let f = onehot(w.j)?;
        let active = (0..n_tier)
            .map(|l| Boolean::new_witness(cs.clone(), || Ok(l < w.n)))
            .collect::<R<Vec<_>>>()?;
        let sum = |bs: &[Boolean<Fr>]| bs.iter().fold(konst(0), |acc, b| acc + FpVar::from(b.clone()));
        let index = |bs: &[Boolean<Fr>]| {
            bs.iter().enumerate().fold(konst(0), |acc, (l, b)| acc + FpVar::from(b.clone()) * Fr::from(l as u64 + 1))
        };
        sum(&e).enforce_equal(&one)?;
        sum(&f).enforce_equal(&one)?;
        sum(&active).enforce_equal(&n)?;
        for l in 1..n_tier {
            active[l - 1].conditional_enforce_equal(&Boolean::TRUE, &active[l])?;
        }
        let k = index(&e);
        let j = index(&f);
        range_check(cs, &(&n - &k), d + 1)?;
        range_check(cs, &(&n - &j), d + 1)?;

        let kbits = range_check(cs, &(&k - &one), d)?;
        let idv = witness(cs, w.idv)?;
        let addr_k = witness(cs, w.addr_k)?;
        let path_k = witnesses(cs, &w.path_k)?;
        let c_k = h(cs, Tag::Id, &[idv])?;
        let leaf_k = h(cs, Tag::Leaf, &[k.clone(), c_k, addr_k])?;
        merkle_root(cs, &leaf_k, &kbits, &path_k)?.enforce_equal(&mroot)?;

        let jbits = range_check(cs, &(&j - &one), d)?;
        let c_j = witness(cs, w.c_j)?;
        let addr_j = witness(cs, w.addr_j)?;
        let path_j = witnesses(cs, &w.path_j)?;
        let leaf_j = h(cs, Tag::Leaf, &[j.clone(), c_j, addr_j.clone()])?;
        merkle_root(cs, &leaf_j, &jbits, &path_j)?.enforce_equal(&mroot)?;

        // (R3) Operation, as in nices::update.
        let mu_b = Boolean::new_witness(cs.clone(), || Ok(w.mu))?;
        let mu = FpVar::from(mu_b);
        let not_mu = &one - &mu;
        (&sigma * (&sigma - &one)).enforce_equal(&zero)?;
        (&sigma * &not_mu).enforce_equal(&zero)?;

        let a = witness(cs, w.a)?;
        range_check(cs, &(&a - &one), B_BITS)?;
        range_check(cs, &(&not_mu * (&a - &one)), AMAX_BITS)?;
        assert_eq!(w.s.len(), n_tier);
        let s = witnesses(cs, &w.s)?;
        let mut s_sum = konst(0);
        for l in 0..n_tier {
            range_check(cs, &(&not_mu * &s[l]), AMAX_BITS + 1)?;
            (&s[l] * FpVar::from(!active[l].clone())).enforce_equal(&zero)?;
            let a_f = &a * FpVar::from(f[l].clone());
            (&mu * (&s[l] - a_f)).enforce_equal(&zero)?;
            s_sum += &s[l];
        }
        s_sum.enforce_equal(&a)?;
        let mut overlap = konst(0);
        for l in 0..n_tier {
            overlap += FpVar::from(e[l].clone()) * FpVar::from(f[l].clone());
        }
        (&mu * overlap).enforce_equal(&zero)?;

        // (R4) Balances: decrypt b_k and b_j from the public old ciphertexts, b G = C2 - x C1, with b + (B - 1) range-checked as the scalar.
        let select = |sel: &[Boolean<Fr>], pick: &dyn Fn(&(EdwardsVar, EdwardsVar)) -> EdwardsVar| -> EdwardsVar {
            let mut px = konst(0);
            let mut py = konst(0);
            for l in 0..n_tier {
                let p = pick(&c_old[l]);
                px += FpVar::from(sel[l].clone()) * &p.x;
                py += FpVar::from(sel[l].clone()) * &p.y;
            }
            EdwardsVar::new(px, py)
        };
        let boff = pow2(B_BITS) - Fr::from(1u64);
        let boff_g = EdwardsVar::constant(g_times(boff));
        let decrypt = |sel: &[Boolean<Fr>], b: i128| -> R<FpVar<Fr>> {
            let bv = witness(cs, fr_i(b))?;
            let bbits = range_check(cs, &(&bv + boff), B_BITS + 1)?;
            let c1 = select(sel, &|c| c.0.clone());
            let c2 = select(sel, &|c| c.1.clone());
            let rhs = c2 - c1.scalar_mul_le(xbits.iter())? + &boff_g;
            fixed_mul(&bbits, &bases)?.enforce_equal(&rhs)?;
            Ok(bv)
        };
        let b_k = decrypt(&e, ew.b_k)?;
        let b_j = decrypt(&f, ew.b_j)?;
        let bb = pow2(B_BITS);
        range_check(cs, &(&mu * (&b_k + (bb - Fr::from(1u64)))), B_BITS + 1)?;
        range_check(cs, &(&mu * ((&b_j * Fr::from(-1i64)) + (bb - Fr::from(1u64)))), B_BITS + 1)?;
        range_check(cs, &(&mu * ((&b_k * Fr::from(-1i64)) - &a)), B_BITS + 1)?;
        range_check(cs, &(&mu * (&b_j - &a)), B_BITS + 1)?;

        // (R5) New ciphertexts: slot l adds an encryption of a e_l - s_l, with delta + 2^B range-checked as the scalar; the tags (k, a, mu j) are encrypted afresh.
        let doff = pow2(B_BITS);
        let doff_g = EdwardsVar::constant(g_times(doff));
        let rbits = |r: &Scalar| -> R<Vec<Boolean<Fr>>> {
            bits_of(r).into_iter().map(|b| Boolean::new_witness(cs.clone(), || Ok(b))).collect()
        };
        for l in 0..n_tier {
            let delta = &a * FpVar::from(e[l].clone()) - &s[l];
            let dbits = range_check(cs, &(&delta + doff), B_BITS + 2)?;
            let rb = rbits(&ew.r[l])?;
            let c1 = &c_old[l].0 + fixed_mul(&rb, &bases)?;
            let c2 = &c_old[l].1 + fixed_mul(&dbits, &bases)? - &doff_g + pk.scalar_mul_le(rb.iter())?;
            c1.enforce_equal(&c_new[l].0)?;
            c2.enforce_equal(&c_new[l].1)?;
        }
        let tag_bits = [
            range_check(cs, &k, d + 1)?,
            range_check(cs, &a, B_BITS + 1)?,
            range_check(cs, &(&mu * &j), d + 1)?,
        ];
        for i in 0..3 {
            let rb = rbits(&ew.r_tags[i])?;
            fixed_mul(&rb, &bases)?.enforce_equal(&tags_ct[i].0)?;
            (fixed_mul(&tag_bits[i], &bases)? + pk.scalar_mul_le(rb.iter())?).enforce_equal(&tags_ct[i].1)?;
        }

        // (R6) Pool, as in nices::update; the payee nonce is derived from the secret key x in place of gk.
        let v = witness(cs, w.v)?;
        let nsk = witness(cs, w.nsk)?;
        let rho = witness(cs, w.rho)?;
        let pos = witness(cs, Fr::from(w.pos as u64))?;
        let pos_bits = range_check(cs, &pos, POOL_DEPTH)?;
        let path_in = witnesses(cs, &w.path_in)?;
        let addr = h(cs, Tag::Addr, &[nsk.clone()])?;
        let own = h(cs, Tag::Own, &[addr, rho.clone()])?;
        let cm = h(cs, Tag::Cm, &[v.clone(), own])?;
        merkle_root(cs, &cm, &pos_bits, &path_in)?.enforce_equal(&prt)?;
        h(cs, Tag::Nf, &[nsk, rho, pos])?.enforce_equal(&nf)?;
        let v_chg = witness(cs, w.v_chg)?;
        range_check(cs, &v_chg, VALUE_BITS)?;
        range_check(cs, &fee, VALUE_BITS)?;
        let t_out = &mu * &a;
        v.enforce_equal(&(&t_out + &fee + &v_chg))?;
        let xf = Boolean::le_bits_to_fp(&xbits)?;
        let rho_out = h(cs, Tag::Rho, &[xf, nf.clone()])?;
        let addr_out = witness(cs, w.addr_out)?;
        (&mu * (&addr_out - &addr_j)).enforce_equal(&zero)?;
        let own_out = h(cs, Tag::Own, &[addr_out, rho_out])?;
        h(cs, Tag::Cm, &[t_out, own_out])?.enforce_equal(&cm_out)?;
        let addr_chg = witness(cs, w.addr_chg)?;
        let rho_chg = witness(cs, w.rho_chg)?;
        let own_chg = h(cs, Tag::Own, &[addr_chg, rho_chg])?;
        h(cs, Tag::Cm, &[v_chg, own_chg])?.enforce_equal(&cm_chg)?;
        Ok(())
    }
}

fn enc(pk: &Point, m: Scalar, r: Scalar) -> Ct {
    let g = Point::generator();
    ((g * r).into_affine(), (g * m + *pk * r).into_affine())
}

/// The ElGamal counterpart of the repayment that `nices`'s bench measures: a full group of the tier, one expense by slot 1 split equally, then slot 2 repays 10 to slot 1.
fn make(tier: usize, rng: &mut StdRng) -> (EgCircuit, UpdateCircuit) {
    let mut pool = Pool::new();
    let n = tier.max(8);
    let mut g = Group::form(n, n, 1_000, rng);
    let mut notes: Vec<_> = (0..n).map(|l| pool.deposit(1_000_000, g.members[l].nsk, rng)).collect();
    while pool.pending() {
        pool.insert_batch();
    }
    let memo = [Fr::from(1u64); MEMO_LEN];
    let (_, _, chg, _) = g.update(&mut pool, 1, Op::Expense { a: n as u64 * 10, s: vec![10; n] }, &notes[0].clone(), 1, Fr::from(0u64), memo, rng);
    notes[0] = chg;
    pool.commit_note(&notes[1]);
    let b = g.balances();
    let relayer = Fr::rand(rng);
    let (k, j, a) = (2usize, 1usize, 10i128);
    let (c, _, _, _) = g.update(&mut pool, k, Op::Repay { j, a: a as u64 }, &notes[1].clone(), 1, relayer, memo, rng);
    let nc = c.clone();
    let UpdateStatement { gid, t, sigma, mroot_s, prt, nf, cm_chg, fee, rel, .. } = c.x;
    let mut w = c.w;

    let x = Scalar::rand(rng);
    let pk = (Point::generator() * x).into_affine();
    let c_old: Vec<Ct> = b.iter().map(|v| enc(&pk, scalar_i(*v), Scalar::rand(rng))).collect();
    let r: Vec<Scalar> = (0..tier).map(|_| Scalar::rand(rng)).collect();
    let c_new: Vec<Ct> = (0..tier)
        .map(|l| {
            let delta = if l + 1 == k { a } else { 0 } - if l + 1 == j { a } else { 0 };
            let add = enc(&pk, scalar_i(delta), r[l]);
            ((c_old[l].0 + add.0).into_affine(), (c_old[l].1 + add.1).into_affine())
        })
        .collect();
    let r_tags: Vec<Scalar> = (0..3).map(|_| Scalar::rand(rng)).collect();
    let tag_m = [k as u128, a as u128, j as u128];
    let tags: Vec<Ct> = (0..3).map(|i| enc(&pk, Scalar::from(tag_m[i]), r_tags[i])).collect();
    // The payee nonce is H_rho(x, nf), so the payee note commitment is recomputed from x.
    let xf = Fr::from_le_bytes_mod_order(&x.into_bigint().to_bytes_le());
    let rho_out = nices::hash::h(Tag::Rho, &[xf, nf]);
    let cm_out = nices::native::commit(a as u64, w.addr_out, rho_out);
    w.gk = xf;
    let x_stmt = EgStatement { gid, t, sigma, pk, mroot_s, c_old, c_new, tags, prt, nf, cm_out, cm_chg, fee, rel };
    (EgCircuit { tier, x: x_stmt, w: EgWitness { w, x, b_k: b[k - 1], b_j: b[j - 1], r, r_tags } }, nc)
}

fn peak_mib() -> f64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    s.lines()
        .find(|l| l.starts_with("VmHWM:"))
        .and_then(|l| l.split_whitespace().nth(1)?.parse::<f64>().ok())
        .map(|kb| kb / 1024.0)
        .unwrap_or(0.0)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let tier: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(8);
    let runs: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(5);
    if args.get(1).map(String::as_str) == Some("export") {
        export(args.get(2).expect("export <dir>"));
        return;
    }
    let mut rng = StdRng::seed_from_u64(7);
    let (c, _) = make(tier, &mut rng);
    let inputs = c.x.inputs();
    assert_eq!(inputs.len(), 8 * tier + 24);
    let cs = ConstraintSystem::<Fr>::new_ref();
    c.clone().generate_constraints(cs.clone()).unwrap();
    assert!(cs.is_satisfied().unwrap(), "unsatisfied: {:?}", cs.which_is_unsatisfied());
    let constraints = cs.num_constraints();
    let t0 = Instant::now();
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(c.clone(), &mut rng).unwrap();
    let setup = t0.elapsed().as_secs_f64();
    let pvk = Groth16::<Bn254>::process_vk(&vk).unwrap();
    let mut prove = 0.0;
    let mut verify = 0.0;
    for _ in 0..runs {
        let t0 = Instant::now();
        let proof = Groth16::<Bn254>::prove(&pk, c.clone(), &mut rng).unwrap();
        prove += t0.elapsed().as_secs_f64();
        let t0 = Instant::now();
        assert!(Groth16::<Bn254>::verify_with_processed_vk(&pvk, &inputs, &proof).unwrap());
        verify += t0.elapsed().as_secs_f64();
    }
    println!(
        "update-elgamal,{tier},{},{constraints},{setup:.2},{:.3},{:.2},{},{:.0}",
        inputs.len(),
        prove / runs as f64,
        1000.0 * verify / runs as f64,
        pk.compressed_size(),
        peak_mib()
    );
}

/// Writes a Foundry project to `dir`: the Groth16 verifiers of the ElGamal and the Nices update relation of each tier, generated as `nices`'s export generates them, and a test that calls each with a real proof and logs the gas of the call.
fn export(dir: &str) {
    use std::fmt::Write;
    let mut rng = StdRng::seed_from_u64(11);
    let mut sol = String::from(sol::VERIFIER_HEADER);
    let mut test = String::from("// SPDX-License-Identifier: GPL-3.0-or-later\npragma solidity ^0.8.24;\n\nimport \"forge-std/Test.sol\";\nimport \"../src/Verifiers.sol\";\n\ncontract Gas is Test {\n");
    for tier in [8usize, 16, 32, 64] {
        let (eg, nc) = make(tier, &mut rng);
        let cases: [(String, Vec<Fr>, ark_groth16::VerifyingKey<Bn254>, ark_groth16::Proof<Bn254>); 2] = [
            {
                let inputs = eg.x.inputs();
                let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(eg.clone(), &mut rng).unwrap();
                let p = Groth16::<Bn254>::prove(&pk, eg.clone(), &mut rng).unwrap();
                assert!(Groth16::<Bn254>::verify(&vk, &inputs, &p).unwrap());
                (format!("ElGamal{tier}"), inputs, vk, p)
            },
            {
                let inputs = nc.x.inputs();
                let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(nc.clone(), &mut rng).unwrap();
                let p = Groth16::<Bn254>::prove(&pk, nc.clone(), &mut rng).unwrap();
                assert!(Groth16::<Bn254>::verify(&vk, &inputs, &p).unwrap());
                (format!("Nices{tier}"), inputs, vk, p)
            },
        ];
        for (name, inputs, vk, p) in cases {
            sol.push_str(&sol::verifier_sol(&format!("Verifier{name}"), &vk));
            writeln!(test, "    function test_{name}() public {{\n        Verifier{name} v = new Verifier{name}();\n        uint256[] memory x = new uint256[]({});", inputs.len()).unwrap();
            for (i, v) in inputs.iter().enumerate() {
                writeln!(test, "        x[{i}] = {};", sol::d(*v)).unwrap();
            }
            writeln!(test, "        uint256[8] memory p = {};\n        uint256 g0 = gasleft();\n        bool ok = v.verify(x, p);\n        uint256 used = g0 - gasleft();\n        assertTrue(ok);\n        emit log_named_uint(\"{name} inputs {} verify gas\", used);\n    }}\n", sol::proof_words(&p), inputs.len()).unwrap();
        }
    }
    test.push_str("}\n");
    let d = std::path::Path::new(dir);
    std::fs::create_dir_all(d.join("src")).unwrap();
    std::fs::create_dir_all(d.join("test")).unwrap();
    std::fs::write(d.join("src/Verifiers.sol"), sol).unwrap();
    std::fs::write(d.join("test/Gas.t.sol"), test).unwrap();
}
