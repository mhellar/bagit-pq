/* tslint:disable */
/* eslint-disable */

/**
 * Generate RFC 8493 bagit.txt + bag-info.txt + manifest texts (incl. legacy MD5/SHA-1) from entries JSON.
 */
export function build_bag_files_json(entries_json: string, bagging_date: string, source_org: string): string;

/**
 * Build a deterministic SHA3-512 Merkle manifest JSON from a JSON array of PayloadEntry objects.
 */
export function build_merkle_json(entries_json: string): string;

/**
 * Compute MD5, SHA-1, SHA-256, SHA-512, SHA3-512, BLAKE3, and CIDv1 in a single WASM pass.
 */
export function hash_bytes_json(data: Uint8Array | number[]): string;

/**
 * Generate a NIST FIPS 205 (slh-dsa-shake-256s) or FIPS 204 (ml-dsa-87) keypair in the browser.
 */
export function keygen_pqc_json(alg: string): string;

/**
 * Parse RFC 8493 folded bag-info.txt into a JSON array of [key, value] pairs.
 */
export function parse_bag_info_json(text: string): string;

/**
 * Parse RFC 8493 bagit.txt into JSON { version, encoding }.
 */
export function parse_bagit_txt_json(text: string): string;

/**
 * Parse RFC 8493 fetch.txt into JSON array of { url, length, path }.
 */
export function parse_fetch_txt_json(text: string): string;

/**
 * Parse an RFC 8493 manifest-*.txt string into a JSON map { path: hex_digest }.
 */
export function parse_manifest_json(manifest_text: string): string;

/**
 * Sign arbitrary bytes (e.g. pqc-merkle.json) with a PQC keypair JSON in the browser.
 */
export function sign_pqc_json(keypair_json: string, signed_file: string, message: Uint8Array | number[]): string;

/**
 * Verify a PQC signature JSON against message bytes and optional pinned base64 public key.
 */
export function verify_pqc(sig_json: string, message: Uint8Array | number[], expected_pubkey_b64?: string | null): boolean;

export function version(): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly build_bag_files_json: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly build_merkle_json: (a: number, b: number) => [number, number, number, number];
    readonly hash_bytes_json: (a: number, b: number) => [number, number, number, number];
    readonly keygen_pqc_json: (a: number, b: number) => [number, number, number, number];
    readonly parse_bag_info_json: (a: number, b: number) => [number, number, number, number];
    readonly parse_bagit_txt_json: (a: number, b: number) => [number, number, number, number];
    readonly parse_fetch_txt_json: (a: number, b: number) => [number, number, number, number];
    readonly parse_manifest_json: (a: number, b: number) => [number, number, number, number];
    readonly sign_pqc_json: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly verify_pqc: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number];
    readonly version: () => [number, number];
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
