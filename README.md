# crypto-lab-bulletproofs

## What It Is

Bulletproofs are short non-interactive zero-knowledge proofs that a committed value lies in a given range, with no trusted setup and proof size logarithmic in the bit length of the range. They reduce to an inner-product argument over ristretto255. The security model is computational under the discrete log assumption; soundness is via Fiat-Shamir in the random oracle model.

## When to Use It

- **Confidential transactions** where you need to prove amounts are non-negative without revealing them — size beats naive OR-proofs by orders of magnitude.
- **Any protocol needing range proofs without a trusted setup ceremony** — unlike Groth16, there is no toxic waste.
- **Aggregated multi-value proofs** where the log-size benefit compounds — dozens of values in a single sub-kilobyte proof.
- **Do NOT use** when you need constant-size proofs — a Groth16 proof is three group elements regardless of circuit size, which is 192 bytes on BLS12-381 and 128 bytes on BN254 (compressed); the size of a Bulletproof grows with `log₂(bits per value × value count)`.
- **Do NOT use** when verifier time matters more than prover time — verification is O(n), not sublinear.
- **Do NOT use in production** — this is a from-scratch teaching implementation; it has not been audited, makes no constant-time guarantees, and must not be used to protect real assets.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-bulletproofs](https://systemslibrarian.github.io/crypto-lab-bulletproofs/)**

Users can commit a 64-bit value, generate a live range proof over ristretto255, verify it, inspect the Fiat-Shamir challenges and per-component proof sizes, run a *batched* multi-value flow, compare its size against the theoretical aggregated Bulletproof, and watch the cheat mode get rejected when the committed value is outside the legal range.

The demo is built as a guided journey — a live **Commit → Prove → Verify → Explore** stepper tracks where you are — and layers its explanation so both a first-time visitor and a working cryptographer get something. The **"What the Verifier Checks"** panel ramps from a plain-English claim, to "the value is the sum of its bits times powers of two", down to the two full verifier equations behind a *Show the algebra* toggle, with each symbol (`T₁`, `T₂`, `τₓ`, `μ`, `δ(y,z)`, `t̂`) carrying a hover gloss. A **"From bits to one inner product"** panel bridges the bit-grid to the folding view by deriving the real vectors `l(0) = a_L − z·1ⁿ` and `r(0)` from your value's live bits and challenges, making explicit *why* 64 bit-constraints collapse into a single inner product — `⟨l(0), r(0)⟩ = t₀ = z²·v + δ(y,z)` — and why the blinded `l(x)`, `r(x)` the prover actually sends are the ones whose inner product is `t̂`. The folding view then **animates** the log₂(64) = 6 rounds shrinking round by round.

### Scope notes

- The size chart estimates all selected values using a whole number of folding rounds. For seven 64-bit values, padding to eight slots gives an 864-byte estimate. The live demonstration rounds down to four values and verifies an 800-byte proof.
- The single-value range proof is the full Bünz et al. 2018 Protocol 2 with the `H' = y^{-i} H` basis change and a transcript-bound IPA.
- A **true aggregated Bulletproof** (Protocol 2 §4.3) is implemented for power-of-two batch sizes — one log-size proof for *m* values, e.g. 864 B for m=8 vs 5376 B batched.
- A **single-MSM batch verifier** is implemented alongside the reference verifier for both the single-value and the aggregated proof, and exposed in the UI as a second "Verify" button.
- Proofs can be **exported and re-verified** from hex bytes, demonstrating that Bulletproofs are non-interactive.
- A **deterministic seed mode** swaps in a SHA-512 counter PRNG so blinders and proofs are reproducible bit-for-bit (teaching/testing only).
- A **manual tampering panel** flips a bit in `t̂` and shows both verifiers reject.
- The **cheat panel** narrates its own logic: it shows side-by-side the commitment to your out-of-range value versus the commitment the prover could actually prove (`v mod 2⁶⁴`), with the differing hex nibbles highlighted, so the rejection reads as a binding failure rather than "the prover just refuses big numbers".
- The **bit-grid** marks which bits the 24-bit slider can reach versus the full 64-bit proof range, with a caption noting the proof always covers `[0, 2⁶⁴)`.
- A **benchmark panel** measures prove and verify times for the single-value proof and aggregates at *m* = 1, 2, 4, 8.
- All proof sizes shown for the single-value flow are measured from the actual serialized proof bytes, not from a formula.

## What Can Go Wrong

- A range proof only proves the committed value lies in range; it says nothing about *which* value or its meaning. Application logic must still bind the commitment to the right amount/account, or a valid proof can authorize the wrong thing.
- For a fixed bit length, verification work grows linearly with the number of values. Aggregated proof size grows logarithmically with the total bit length.
- Fiat-Shamir soundness depends on hashing the full transcript. A challenge not bound to every public input (generators, commitment, prior messages) opens the proof to forgery.
- Implementations are not automatically constant-time; leaking the blinding factor or a scalar through timing can compromise the hiding of the committed value.
- Weak or reused randomness for the blinders breaks the hiding and zero-knowledge properties.

## Real-World Usage

- Monero uses Bulletproofs (and Bulletproofs+) for confidential-transaction range proofs, hiding transaction amounts while proving they are non-negative.
- Mimblewimble-style chains such as Grin and Beam use range proofs without a trusted setup to keep amounts confidential.
- Proof-of-reserves and confidential-asset systems use range proofs to show balances are within valid bounds without disclosing the actual figures.
- More generally, any setting that must prove a hidden value lies in a valid range (ages, balances, limits) without revealing it is a candidate for Bulletproof range proofs.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-bulletproofs
cd crypto-lab-bulletproofs
npm install
npm run dev
```

## Testing

```bash
npm test         # crypto suite + serialization + aggregate + batch-verifier + headless UI smoke test
npm run build    # production build (type-checks, then bundles)
```

CI runs on every push and pull request: see [`.github/workflows/deploy.yml`](.github/workflows/deploy.yml).
Its `build` job runs `npm test`, `npm run build` and the Chromium accessibility gate, and
both the Pages deploy and the Dependabot auto-merge name that job in `needs:`.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Bulletproofs construction.** Benedikt Bünz, Jonathan Bootle, Dan Boneh, Andrew Poelstra, Pieter Wuille, Greg Maxwell. Bulletproofs: Short Proofs for Confidential Transactions and More. 2018 IEEE Symposium on Security and Privacy, pp. 315-334. [doi:10.1109/SP.2018.00020](https://doi.org/10.1109/SP.2018.00020). The DOI identifies the 2018 conference publication. The Master Catalog work entry points to the earlier 2017 preprint.
- **Techniques Bulletproofs build on.** Jonathan Bootle, Andrea Cerulli, Pyrros Chaidos, Jens Groth, Christophe Petit. Efficient Zero-Knowledge Arguments for Arithmetic Circuits in the Discrete Log Setting. Advances in Cryptology — EUROCRYPT 2016, LNCS 9666, pp. 327–357, 2016. [doi:10.1007/978-3-662-49896-5_12](https://doi.org/10.1007/978-3-662-49896-5_12). The Bulletproofs abstract names this EUROCRYPT 2016 paper as the source of the techniques Bulletproofs build on; it gives zero-knowledge arguments for arithmetic circuits in the discrete-log setting, the setting of this lab’s ristretto255 proofs, and is the background to the inner-product argument the Inner-product folding panel animates.
- **Pedersen commitment foundation.** Torben Pryds Pedersen. Non-Interactive and Information-Theoretic Secure Verifiable Secret Sharing. Advances in Cryptology — CRYPTO ’91, LNCS 576, pp. 129–140, 1992. [doi:10.1007/3-540-46766-1_9](https://doi.org/10.1007/3-540-46766-1_9). The original Pedersen construction supplies background for the hiding commitments beneath the range proof. Read this for the commitment layer and the Bulletproofs paper for the distinct inner-product range-proof protocol.
- **Pitfalls of the Fiat-Shamir heuristic.** David Bernhard, Olivier Pereira, Bogdan Warinschi. How Not to Prove Yourself: Pitfalls of the Fiat-Shamir Heuristic and Applications to Helios. Advances in Cryptology — ASIACRYPT 2012, pp. 626–643, 2012. [doi:10.1007/978-3-642-34961-4_38](https://doi.org/10.1007/978-3-642-34961-4_38). Studies pitfalls of the Fiat-Shamir heuristic, with Schnorr-style proofs and the Helios voting system as the application; read it as background to the weak Fiat-Shamir attacks on Bulletproofs in the next entry and to the Fiat-Shamir Transcript panel, which shows each message absorbed before each challenge.
- **Weak Fiat-Shamir attacks on Bulletproofs.** Quang Dao, Jim Miller, Opal Wright, Paul Grubbs. Weak Fiat-Shamir Attacks on Modern Proof Systems. 2023 IEEE Symposium on Security and Privacy, pp. 199–216, 2023. [doi:10.1109/sp46215.2023.10179408](https://doi.org/10.1109/sp46215.2023.10179408). Surveys open-source implementations of modern proof systems, finds 30 that use the weak Fiat-Shamir transformation across 12 proof systems, and gives knowledge-soundness attacks on four of them, Bulletproofs among them; in this lab the prover and the verifier both absorb the commitment V into the transcript before the first challenge, as the Fiat-Shamir Transcript panel shows.
- **ristretto255 group.** H. de Valence, J. Grigg, M. Hamburg, I. Lovecruft, G. Tankersley, F. Valsorda. The ristretto255 and decaf448 Groups. RFC 9496, RFC Editor, 2023. [doi:10.17487/RFC9496](https://doi.org/10.17487/RFC9496). Defines the group encoding and operations used by the library’s ristretto255 implementation.
- **SHA-256 function specification.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The SHA-2 specification includes SHA-512, used by the lab’s explicitly labeled deterministic seed mode. A reproducible counter stream is a teaching facility and does not establish unpredictable production blinding randomness.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Commit Gate](https://systemslibrarian.github.io/crypto-lab-commit-gate/)
- [ZK Proof Lab](https://systemslibrarian.github.io/crypto-lab-zk-proof-lab/)
- [Frozen Heart](https://systemslibrarian.github.io/crypto-lab-frozen-heart/)
- [SNARK Arena](https://systemslibrarian.github.io/crypto-lab-snark-arena/)
- [STARK Tower](https://systemslibrarian.github.io/crypto-lab-stark-tower/)
- [ZK Arena](https://systemslibrarian.github.io/crypto-lab-zk-arena/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
