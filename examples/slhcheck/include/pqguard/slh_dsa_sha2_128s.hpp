// SLH-DSA-SHA2-128s signature verification (NIST FIPS 205), header-only.
//
// Implements slh_verify (FIPS 205 Algorithm 24) and the algorithms it calls:
// slh_verify_internal (20), fors_pkFromSig (17), ht_verify (13), xmss_pkFromSig (11),
// wots_pkFromSig (8), chain (5), base_2b (4), toInt (2), with the SHA2 instantiation for
// security category 1 (FIPS 205 section 11.2.1) and compressed addresses (Figure 18, Table 3).
//
// Properties: C++17, no heap allocation, no exceptions, no aborts, no SHA-256 of its own. Every
// hash goes through the hash policy H (see `verify`). The signature is read in place; the
// largest local object is the 35 x 16 byte WOTS+ chain-end array.
//
// The public interface is documented alongside verify() below.

#pragma once

#include <cstddef>
#include <cstdint>

namespace pqguard::slh {

inline constexpr std::size_t pk_size  = 32;
inline constexpr std::size_t sig_size = 7856;

struct part { const std::uint8_t* data; std::size_t len; };

namespace detail {

// Parameter set SLH-DSA-SHA2-128s (FIPS 205 Table 2).
inline constexpr std::size_t n      = 16;
inline constexpr std::size_t h      = 63;
inline constexpr std::size_t d      = 7;
inline constexpr std::size_t hp     = 9;   // h' = h / d
inline constexpr std::size_t a      = 12;
inline constexpr std::size_t k      = 14;
inline constexpr std::size_t lg_w   = 4;
inline constexpr std::size_t m      = 30;
inline constexpr std::size_t w      = std::size_t{1} << lg_w;  // (5.1)
inline constexpr std::size_t len1   = 2 * n;                    // (5.2) for lg_w = 4
inline constexpr std::size_t len2   = 3;                        // (5.3) for lg_w = 4
inline constexpr std::size_t len    = len1 + len2;              // (5.4)

// Byte lengths of the digest fields (Algorithm 20, lines 9 to 11).
inline constexpr std::size_t md_bytes       = (k * a + 7) / 8;          // 21
inline constexpr std::size_t idx_tree_bytes = (h - h / d + 7) / 8;      // 7
inline constexpr std::size_t idx_leaf_bytes = (h + 8 * d - 1) / (8 * d);  // 2

// Signature layout (Algorithm 20, lines 5 to 7; Algorithm 13, line 10; Algorithm 11).
inline constexpr std::size_t fors_sig_bytes = k * (1 + a) * n;          // 2912
inline constexpr std::size_t xmss_sig_bytes = (len + hp) * n;           // 704
inline constexpr std::size_t ht_sig_bytes   = d * xmss_sig_bytes;       // 4928

static_assert(h == d * hp, "h' = h / d");
static_assert(md_bytes + idx_tree_bytes + idx_leaf_bytes == m, "digest length m");
static_assert((1 + k * (1 + a) + h + d * len) * n == sig_size, "signature size");
static_assert(n + fors_sig_bytes + ht_sig_bytes == sig_size, "signature layout");
static_assert(2 * n == pk_size, "public key size");
static_assert(h - h / d <= 64 && h / d <= 32, "indices fit their integer types");

// Address types (FIPS 205 section 4.2).
inline constexpr std::uint8_t WOTS_HASH  = 0;
inline constexpr std::uint8_t WOTS_PK    = 1;
inline constexpr std::uint8_t TREE       = 2;
inline constexpr std::uint8_t FORS_TREE  = 3;
inline constexpr std::uint8_t FORS_ROOTS = 4;

// toByte(0, 64 - n): the padding between PK.seed and ADRS^c in F, H and T_l (section 11.2.1).
inline constexpr std::uint8_t zero_pad[64 - n] = {};

// Compressed address ADRS^c (FIPS 205 Figure 18): layer (1) | tree (8) | type (1) | 12 bytes.
// Member functions as in Table 3.
struct adrs {
   std::uint8_t b[22];

   void put32(std::size_t at, std::uint32_t v) {
      b[at]     = static_cast<std::uint8_t>(v >> 24);
      b[at + 1] = static_cast<std::uint8_t>(v >> 16);
      b[at + 2] = static_cast<std::uint8_t>(v >> 8);
      b[at + 3] = static_cast<std::uint8_t>(v);
   }
   std::uint32_t get32(std::size_t at) const {
      return (std::uint32_t{b[at]} << 24) | (std::uint32_t{b[at + 1]} << 16) |
             (std::uint32_t{b[at + 2]} << 8) | std::uint32_t{b[at + 3]};
   }

   void clear() { for (auto& x : b) x = 0; }  // toByte(0, 32), compressed
   void set_layer_address(std::uint32_t l) { b[0] = static_cast<std::uint8_t>(l); }
   void set_tree_address(std::uint64_t t) {
      for (std::size_t i = 0; i < 8; ++i) b[1 + i] = static_cast<std::uint8_t>(t >> (56 - 8 * i));
   }
   void set_type_and_clear(std::uint8_t type) {
      b[9] = type;
      for (std::size_t i = 10; i < 22; ++i) b[i] = 0;
   }
   void set_key_pair_address(std::uint32_t i) { put32(10, i); }
   std::uint32_t get_key_pair_address() const { return get32(10); }
   void set_chain_address(std::uint32_t i) { put32(14, i); }
   void set_tree_height(std::uint32_t i) { put32(14, i); }
   void set_hash_address(std::uint32_t i) { put32(18, i); }
   void set_tree_index(std::uint32_t i) { put32(18, i); }
   std::uint32_t get_tree_index() const { return get32(18); }
};

inline void copy_n(std::uint8_t* dst, const std::uint8_t* src, std::size_t count) {
   for (std::size_t i = 0; i < count; ++i) dst[i] = src[i];
}

// Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRS^c || M)) with M given as one or two
// parts. Shared by F, H and T_l (FIPS 205 section 11.2.1).
template <class H>
bool thash(const std::uint8_t* pk_seed, const adrs& ad,
           const std::uint8_t* m0, std::size_t m0_len,
           const std::uint8_t* m1, std::size_t m1_len,
           std::uint8_t out[n]) {
   const part parts[5] = {
      {pk_seed, n}, {zero_pad, sizeof zero_pad}, {ad.b, sizeof ad.b}, {m0, m0_len}, {m1, m1_len},
   };
   std::uint8_t digest[32];
   if (!H::sha256(parts, m1_len != 0 ? 5 : 4, digest)) return false;
   copy_n(out, digest, n);
   return true;
}

// F(PK.seed, ADRS, M1)
template <class H>
bool f(const std::uint8_t* pk_seed, const adrs& ad, const std::uint8_t* m1, std::uint8_t out[n]) {
   return thash<H>(pk_seed, ad, m1, n, nullptr, 0, out);
}

// H(PK.seed, ADRS, left || right)
template <class H>
bool h2(const std::uint8_t* pk_seed, const adrs& ad, const std::uint8_t* left,
        const std::uint8_t* right, std::uint8_t out[n]) {
   return thash<H>(pk_seed, ad, left, n, right, n, out);
}

// Algorithm 4 base_2b(X, b, out_len).
inline void base_2b(const std::uint8_t* x, std::uint32_t b, std::size_t out_len,
                    std::uint32_t* baseb) {
   std::size_t in = 0;
   std::uint32_t bits = 0;
   std::uint32_t total = 0;
   const std::uint32_t mask = (std::uint32_t{1} << b) - 1;
   for (std::size_t out = 0; out < out_len; ++out) {
      while (bits < b) {
         total = (total << 8) + x[in];
         ++in;
         bits += 8;
      }
      bits -= b;
      baseb[out] = (total >> bits) & mask;
   }
}

// Algorithm 5 chain(X, i, s, PK.seed, ADRS), computed in place in x.
template <class H>
bool chain(std::uint8_t x[n], std::uint32_t i, std::uint32_t s, const std::uint8_t* pk_seed,
           adrs& ad) {
   for (std::uint32_t j = i; j < i + s; ++j) {
      ad.set_hash_address(j);
      if (!f<H>(pk_seed, ad, x, x)) return false;
   }
   return true;
}

// Algorithm 8 wots_pkFromSig(sig, M, PK.seed, ADRS).
template <class H>
bool wots_pk_from_sig(const std::uint8_t* sig, const std::uint8_t* msg_n,
                      const std::uint8_t* pk_seed, adrs& ad, std::uint8_t pk_out[n]) {
   std::uint32_t msg[len];
   std::uint32_t csum = 0;
   base_2b(msg_n, lg_w, len1, msg);
   for (std::size_t i = 0; i < len1; ++i) csum += static_cast<std::uint32_t>(w - 1) - msg[i];
   csum <<= (8 - ((len2 * lg_w) % 8)) % 8;
   constexpr std::size_t csum_bytes = (len2 * lg_w + 7) / 8;
   std::uint8_t csum_be[csum_bytes];
   for (std::size_t i = 0; i < csum_bytes; ++i)  // toByte(csum, csum_bytes)
      csum_be[csum_bytes - 1 - i] = static_cast<std::uint8_t>(csum >> (8 * i));
   base_2b(csum_be, lg_w, len2, msg + len1);

   std::uint8_t tmp[len * n];
   for (std::size_t i = 0; i < len; ++i) {
      ad.set_chain_address(static_cast<std::uint32_t>(i));
      copy_n(tmp + i * n, sig + i * n, n);
      if (!chain<H>(tmp + i * n, msg[i], static_cast<std::uint32_t>(w - 1) - msg[i], pk_seed, ad))
         return false;
   }
   adrs pk_ad = ad;
   pk_ad.set_type_and_clear(WOTS_PK);
   pk_ad.set_key_pair_address(ad.get_key_pair_address());
   return thash<H>(pk_seed, pk_ad, tmp, sizeof tmp, nullptr, 0, pk_out);
}

// Algorithm 11 xmss_pkFromSig(idx, SIG_XMSS, M, PK.seed, ADRS). `node` holds M on entry and the
// computed root on return.
template <class H>
bool xmss_pk_from_sig(std::uint32_t idx, const std::uint8_t* sig_xmss, std::uint8_t node[n],
                      const std::uint8_t* pk_seed, adrs& ad) {
   ad.set_type_and_clear(WOTS_HASH);
   ad.set_key_pair_address(idx);
   if (!wots_pk_from_sig<H>(sig_xmss, node, pk_seed, ad, node)) return false;

   const std::uint8_t* auth = sig_xmss + len * n;
   ad.set_type_and_clear(TREE);
   ad.set_tree_index(idx);
   for (std::uint32_t kk = 0; kk < hp; ++kk) {
      ad.set_tree_height(kk + 1);
      if (((idx >> kk) & 1) == 0) {
         ad.set_tree_index(ad.get_tree_index() / 2);
         if (!h2<H>(pk_seed, ad, node, auth + kk * n, node)) return false;
      } else {
         ad.set_tree_index((ad.get_tree_index() - 1) / 2);
         if (!h2<H>(pk_seed, ad, auth + kk * n, node, node)) return false;
      }
   }
   return true;
}

// Algorithm 13 ht_verify(M, SIG_HT, PK.seed, idx_tree, idx_leaf, PK.root).
template <class H>
bool ht_verify(const std::uint8_t* msg_n, const std::uint8_t* sig_ht, const std::uint8_t* pk_seed,
               std::uint64_t idx_tree, std::uint32_t idx_leaf, const std::uint8_t* pk_root) {
   adrs ad;
   ad.clear();
   ad.set_tree_address(idx_tree);
   std::uint8_t node[n];
   copy_n(node, msg_n, n);
   if (!xmss_pk_from_sig<H>(idx_leaf, sig_ht, node, pk_seed, ad)) return false;
   for (std::uint32_t j = 1; j < d; ++j) {
      idx_leaf = static_cast<std::uint32_t>(idx_tree & ((std::uint64_t{1} << hp) - 1));
      idx_tree >>= hp;
      ad.set_layer_address(j);
      ad.set_tree_address(idx_tree);
      if (!xmss_pk_from_sig<H>(idx_leaf, sig_ht + j * xmss_sig_bytes, node, pk_seed, ad))
         return false;
   }
   std::uint8_t diff = 0;
   for (std::size_t i = 0; i < n; ++i) diff |= static_cast<std::uint8_t>(node[i] ^ pk_root[i]);
   return diff == 0;
}

// Algorithm 17 fors_pkFromSig(SIG_FORS, md, PK.seed, ADRS).
template <class H>
bool fors_pk_from_sig(const std::uint8_t* sig_fors, const std::uint8_t* md,
                      const std::uint8_t* pk_seed, adrs& ad, std::uint8_t pk_out[n]) {
   std::uint32_t indices[k];
   base_2b(md, a, k, indices);
   std::uint8_t root[k * n];
   for (std::size_t i = 0; i < k; ++i) {
      const std::uint8_t* sk = sig_fors + i * (a + 1) * n;
      const std::uint8_t* auth = sk + n;
      std::uint8_t* node = root + i * n;
      ad.set_tree_height(0);
      ad.set_tree_index(static_cast<std::uint32_t>((i << a) + indices[i]));
      if (!f<H>(pk_seed, ad, sk, node)) return false;
      for (std::uint32_t j = 0; j < a; ++j) {
         ad.set_tree_height(j + 1);
         if (((indices[i] >> j) & 1) == 0) {
            ad.set_tree_index(ad.get_tree_index() / 2);
            if (!h2<H>(pk_seed, ad, node, auth + j * n, node)) return false;
         } else {
            ad.set_tree_index((ad.get_tree_index() - 1) / 2);
            if (!h2<H>(pk_seed, ad, auth + j * n, node, node)) return false;
         }
      }
   }
   adrs pk_ad = ad;
   pk_ad.set_type_and_clear(FORS_ROOTS);
   pk_ad.set_key_pair_address(ad.get_key_pair_address());
   return thash<H>(pk_seed, pk_ad, root, sizeof root, nullptr, 0, pk_out);
}

// H_msg(R, PK.seed, PK.root, M') with M' = toByte(0, 1) || toByte(|ctx|, 1) || ctx || M
// (Algorithm 24, line 4; section 11.2.1):
// MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M'), m).
template <class H>
bool h_msg(const std::uint8_t* r, const std::uint8_t* pk_seed, const std::uint8_t* pk_root,
           const std::uint8_t* ctx, std::size_t ctx_len,
           const std::uint8_t* msg, std::size_t msg_len, std::uint8_t out[m]) {
   const std::uint8_t prefix[2] = {0, static_cast<std::uint8_t>(ctx_len)};
   part parts[6] = {{r, n}, {pk_seed, n}, {pk_root, n}, {prefix, sizeof prefix}};
   std::size_t count = 4;
   if (ctx_len != 0) parts[count++] = {ctx, ctx_len};
   if (msg_len != 0) parts[count++] = {msg, msg_len};
   std::uint8_t inner[32];
   if (!H::sha256(parts, count, inner)) return false;

   // MGF1 (RFC 8017 B.2.1): m <= 32, so one block with counter 0 suffices.
   static_assert(m <= 32, "one MGF1 block");
   static constexpr std::uint8_t counter[4] = {0, 0, 0, 0};
   const part mgf[4] = {{r, n}, {pk_seed, n}, {inner, sizeof inner}, {counter, sizeof counter}};
   std::uint8_t block[32];
   if (!H::sha256(mgf, 4, block)) return false;
   copy_n(out, block, m);
   return true;
}

// Algorithm 20 slh_verify_internal, with M' passed as (ctx, msg).
template <class H>
bool verify_internal(const std::uint8_t* pk, const std::uint8_t* ctx, std::size_t ctx_len,
                     const std::uint8_t* msg, std::size_t msg_len, const std::uint8_t* sig) {
   const std::uint8_t* pk_seed = pk;
   const std::uint8_t* pk_root = pk + n;
   const std::uint8_t* r = sig;
   const std::uint8_t* sig_fors = sig + n;
   const std::uint8_t* sig_ht = sig_fors + fors_sig_bytes;

   std::uint8_t digest[m];
   if (!h_msg<H>(r, pk_seed, pk_root, ctx, ctx_len, msg, msg_len, digest)) return false;
   const std::uint8_t* md = digest;
   const std::uint8_t* tmp_idx_tree = digest + md_bytes;
   const std::uint8_t* tmp_idx_leaf = tmp_idx_tree + idx_tree_bytes;

   std::uint64_t idx_tree = 0;  // toInt(tmp_idx_tree, 7) mod 2^(h - h/d)
   for (std::size_t i = 0; i < idx_tree_bytes; ++i) idx_tree = (idx_tree << 8) | tmp_idx_tree[i];
   idx_tree &= (std::uint64_t{1} << (h - h / d)) - 1;
   std::uint32_t idx_leaf = 0;  // toInt(tmp_idx_leaf, 2) mod 2^(h/d)
   for (std::size_t i = 0; i < idx_leaf_bytes; ++i) idx_leaf = (idx_leaf << 8) | tmp_idx_leaf[i];
   idx_leaf &= (std::uint32_t{1} << (h / d)) - 1;

   adrs ad;
   ad.clear();
   ad.set_tree_address(idx_tree);
   ad.set_type_and_clear(FORS_TREE);
   ad.set_key_pair_address(idx_leaf);
   std::uint8_t pk_fors[n];
   if (!fors_pk_from_sig<H>(sig_fors, md, pk_seed, ad, pk_fors)) return false;
   return ht_verify<H>(pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root);
}

}  // namespace detail

// Hash policy H provides SHA-256 over the concatenation of `count` parts:
//   static bool sha256(const part* parts, std::size_t count, std::uint8_t out[32]);
// It returns false when it cannot hash the input (an on-chain policy that copies the parts
// into a bounded buffer for the one-shot intrinsic); verify then returns false.
// Every part the verifier passes has len > 0 and a non-null data pointer.
//
// FIPS 205 slh_verify (Algorithm 24) for SLH-DSA-SHA2-128s.
// The verifier cannot check buffer extents. The caller must ensure that a non-null pk points
// to pk_size readable bytes (PK.seed || PK.root) and that non-null msg, ctx and sig point to
// at least msg_len, ctx_len and sig_len readable bytes.
// verify returns false if pk or sig is null, if msg is null and msg_len != 0, if ctx is null
// and ctx_len != 0, if sig_len != sig_size or if ctx_len > 255. msg_len is not limited.
template <class H>
bool verify(const std::uint8_t* pk,
            const std::uint8_t* msg, std::size_t msg_len,
            const std::uint8_t* ctx, std::size_t ctx_len,
            const std::uint8_t* sig, std::size_t sig_len) {
   if (pk == nullptr || sig == nullptr) return false;
   if (sig_len != sig_size) return false;            // Algorithm 20, line 1
   if (ctx_len > 255) return false;                  // Algorithm 24, line 1
   if (ctx == nullptr && ctx_len != 0) return false;
   if (msg == nullptr && msg_len != 0) return false;
   return detail::verify_internal<H>(pk, ctx, ctx_len, msg, msg_len, sig);
}

}  // namespace pqguard::slh
