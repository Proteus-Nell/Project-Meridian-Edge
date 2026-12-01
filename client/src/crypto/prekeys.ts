// Prekey generation and batch signing.
//
// The SPK is individually signed by the identity key. OPKs are batch-signed:
// root = SHA-512(leaf_0 ‖ ... ‖ leaf_n) with leaf_i = SHA-512(opk_pub_i).
// The server retains the leaf list, so a fetching client can verify any
// single OPK against the root signature.

import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { concatBytes } from "@noble/hashes/utils.js";

import { ML_DSA_65_PUBKEY_BYTES, ML_KEM_768_PUBKEY_BYTES } from "./constants";

/** ML-KEM modulus q (FIPS 203). */
const KYBER_Q = 3329;
/** The encoded vector t-hat; the trailing 32 bytes of the key are the seed rho. */
const KEM_VECTOR_BYTES = ML_KEM_768_PUBKEY_BYTES - 32;
const LEAF_BYTES = 64;

/** FIPS 203 encapsulation-key check: the right length, and every 12-bit
 * coefficient of the encoded vector reduced (below q). noble enforces the same
 * rule by throwing at encapsulation time, so a key that fails it has to be
 * refused where it arrives rather than discovered at the first send. */
export function isValidKemPublicKey(pk: Uint8Array): boolean {
  if (pk.length !== ML_KEM_768_PUBKEY_BYTES) {
    return false;
  }
  for (let i = 0; i < KEM_VECTOR_BYTES; i += 3) {
    const b0 = pk[i] ?? 0;
    const b1 = pk[i + 1] ?? 0;
    const b2 = pk[i + 2] ?? 0;
    if ((b0 | ((b1 & 0x0f) << 8)) >= KYBER_Q || ((b1 >> 4) | (b2 << 4)) >= KYBER_Q) {
      return false;
    }
  }
  return true;
}

export interface GeneratedSpk {
  readonly pub: Uint8Array;
  readonly sec: Uint8Array;
  readonly sig: Uint8Array;
}

export interface GeneratedOpkBatch {
  readonly pubs: readonly Uint8Array[];
  readonly secs: readonly Uint8Array[];
  readonly leaves: readonly Uint8Array[];
  readonly root: Uint8Array;
  readonly rootSig: Uint8Array;
}

export function generateSpk(ikSecret: Uint8Array): GeneratedSpk {
  const keys = ml_kem768.keygen();
  return {
    pub: keys.publicKey,
    sec: keys.secretKey,
    sig: ml_dsa65.sign(keys.publicKey, ikSecret),
  };
}

export function batchRoot(leaves: readonly Uint8Array[]): Uint8Array {
  return sha512(concatBytes(...leaves));
}

export function generateOpkBatch(ikSecret: Uint8Array, count: number): GeneratedOpkBatch {
  const pubs: Uint8Array[] = [];
  const secs: Uint8Array[] = [];
  const leaves: Uint8Array[] = [];
  for (let i = 0; i < count; i += 1) {
    const keys = ml_kem768.keygen();
    pubs.push(keys.publicKey);
    secs.push(keys.secretKey);
    leaves.push(sha512(keys.publicKey));
  }
  const root = batchRoot(leaves);
  return { pubs, secs, leaves, root, rootSig: ml_dsa65.sign(root, ikSecret) };
}

/** Shape checks come first: noble throws on a wrong-length identity key, and a
 * throw here would skip the caller's tampering alert instead of raising it. */
export function verifySpk(pub: Uint8Array, sig: Uint8Array, ikPub: Uint8Array): boolean {
  if (ikPub.length !== ML_DSA_65_PUBKEY_BYTES || !isValidKemPublicKey(pub)) {
    return false;
  }
  return ml_dsa65.verify(sig, pub, ikPub);
}

/** Verify one OPK against its batch: leaf matches, root signature valid. */
export function verifyOpkInBatch(
  opkPub: Uint8Array,
  index: number,
  leaves: readonly Uint8Array[],
  rootSig: Uint8Array,
  ikPub: Uint8Array,
): boolean {
  if (
    ikPub.length !== ML_DSA_65_PUBKEY_BYTES ||
    !isValidKemPublicKey(opkPub) ||
    leaves.some((l) => l.length !== LEAF_BYTES)
  ) {
    return false;
  }
  const leaf = Number.isInteger(index) ? leaves[index] : undefined;
  if (leaf === undefined) {
    return false;
  }
  const computed = sha512(opkPub);
  if (computed.length !== leaf.length || !computed.every((b, i) => b === leaf[i])) {
    return false;
  }
  return ml_dsa65.verify(rootSig, batchRoot(leaves), ikPub);
}
