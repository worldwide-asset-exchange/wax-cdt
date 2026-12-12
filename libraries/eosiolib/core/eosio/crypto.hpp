/**
 *  @file
 *  @copyright defined in eos/LICENSE
 */
#pragma once

#include "check.hpp"
#include "fixed_bytes.hpp"
#include "varint.hpp"
#include "serialize.hpp"

#include <array>
#include <vector>

namespace eosio {

   /**
    *  @defgroup public_key Public Key Type
    *  @ingroup core
    *  @ingroup types
    *  @brief Specifies public key type
    */

   /**
    *  EOSIO ECC public key data
    *
    *  Fixed size representation of either a K1 or R1 compressed public key

    *  @ingroup public_key
    */
   using ecc_public_key = std::array<char, 33>;

   /**
    *  EOSIO WebAuthN public key
    *
    *  @ingroup public_key
    */
   struct webauthn_public_key {
      /**
       * Enumeration of the various results of a Test of User Presence
       * @see https://w3c.github.io/webauthn/#test-of-user-presence
       */
      enum class user_presence_t : uint8_t {
         USER_PRESENCE_NONE,
         USER_PRESENCE_PRESENT,
         USER_PRESENCE_VERIFIED
      };

      /**
       * The ECC key material
       */
      ecc_public_key     key;

      /**
       * expected result of the test of user presence for a valid signature
       * @see https://w3c.github.io/webauthn/#test-of-user-presence
       */
      user_presence_t    user_presence;

      /**
       * the Relying Party Identifier for WebAuthN
       * @see https://w3c.github.io/webauthn/#relying-party-identifier
       */
      std::string        rpid;

      /// @cond OPERATORS

      friend bool operator == ( const webauthn_public_key& a, const webauthn_public_key& b ) {
         return std::tie(a.key,a.user_presence,a.rpid) == std::tie(b.key,b.user_presence,b.rpid);
      }
      friend bool operator != ( const webauthn_public_key& a, const webauthn_public_key& b ) {
         return std::tie(a.key,a.user_presence,a.rpid) != std::tie(b.key,b.user_presence,b.rpid);
      }
      friend bool operator < ( const webauthn_public_key& a, const webauthn_public_key& b ) {
         return std::tie(a.key,a.user_presence,a.rpid) < std::tie(b.key,b.user_presence,b.rpid);
      }
      friend bool operator <= ( const webauthn_public_key& a, const webauthn_public_key& b ) {
         return std::tie(a.key,a.user_presence,a.rpid) <= std::tie(b.key,b.user_presence,b.rpid);
      }
      friend bool operator > ( const webauthn_public_key& a, const webauthn_public_key& b ) {
         return std::tie(a.key,a.user_presence,a.rpid) > std::tie(b.key,b.user_presence,b.rpid);
      }
      friend bool operator >= ( const webauthn_public_key& a, const webauthn_public_key& b ) {
         return std::tie(a.key,a.user_presence,a.rpid) >= std::tie(b.key,b.user_presence,b.rpid);
      }

      /// @cond
   };

   /**
    *  SLH-DSA-SHA2-128s public key, the 16-byte PK.seed followed by the 16-byte PK.root (FIPS 205)
    *
    *  The element type is unsigned so that keys of this type compare as unsigned bytes, matching
    *  the order of the host chain.
    *
    *  @ingroup public_key
    */
   using slh_dsa_public_key = std::array<uint8_t, 32>;

   /**
    *  ML-DSA-65 key commitment, the 32-byte SHA-256 digest of the 1952-byte ML-DSA-65 public key
    *
    *  The full public key travels inside each eosio::ml_dsa_signature. The element type is
    *  unsigned so that commitments compare as unsigned bytes, matching the order of the host chain.
    *
    *  @ingroup public_key
    */
   using ml_dsa_key_commitment = std::array<uint8_t, 32>;

   /**
    *  EOSIO Public Key
    *
    *  A public key is a variant of
    *   0 : an ECC K1 public key
    *   1 : an ECC R1 public key
    *   2 : a WebAuthn public key (requires the host chain to activate the WEBAUTHN_KEY consensus upgrade)
    *   3 : an SLH-DSA-SHA2-128s public key (requires the host chain to activate the SLH_DSA_KEY consensus upgrade)
    *   4 : an ML-DSA-65 key commitment (requires the host chain to activate the ML_DSA_KEY consensus upgrade)
    *
    *  The serialized form is the index as an unsigned_int, then the payload of the alternative.
    *  Indexes 3 and 4 have a fixed payload of 32 bytes without a length prefix.
    *
    *  Indexes 0 and 1 hold the same type, as do indexes 3 and 4. Construct, access and distinguish
    *  these alternatives by index, with std::in_place_index<3>, std::get<3> and index().
    *
    *  This library encodes and decodes every index regardless of activation. The features
    *  activated on the host chain decide where it accepts a key of a given index, such as in a
    *  permission.
    *
    *  @ingroup public_key
    */
   using public_key = std::variant<ecc_public_key, ecc_public_key, webauthn_public_key,
                                   slh_dsa_public_key, ml_dsa_key_commitment>;

   static_assert( sizeof(public_key) == sizeof(std::variant<ecc_public_key, ecc_public_key, webauthn_public_key>),
                  "the post-quantum alternatives must not enlarge eosio::public_key" );


   /// @cond IMPLEMENTATIONS

   /**
    *  Serialize an eosio::webauthn_public_key into a stream
    *
    *  @ingroup public_key
    *  @param ds - The stream to write
    *  @param pubkey - The value to serialize
    *  @tparam DataStream - Type of datastream buffer
    *  @return DataStream& - Reference to the datastream
    */
   template<typename DataStream>
   inline DataStream& operator<<(DataStream& ds, const eosio::webauthn_public_key& pubkey) {
      ds << pubkey.key << pubkey.user_presence << pubkey.rpid;
      return ds;
   }

   /**
    *  Deserialize an eosio::webauthn_public_key from a stream
    *
    *  @ingroup public_key
    *  @param ds - The stream to read
    *  @param pubkey - The destination for deserialized value
    *  @tparam DataStream - Type of datastream buffer
    *  @return DataStream& - Reference to the datastream
    */
   template<typename DataStream>
   inline DataStream& operator>>(DataStream& ds, eosio::webauthn_public_key& pubkey) {
      ds >> pubkey.key >> pubkey.user_presence >> pubkey.rpid;
      return ds;
   }

   /// @endcond

   /**
    *  @defgroup signature Signature
    *  @ingroup core
    *  @ingroup types
    *  @brief Specifies signature type
    */

   /**
    *  EOSIO ECC signature data
    *
    *  Fixed size representation of either a K1 or R1 ECC compact signature

    *  @ingroup signature
    */
   using ecc_signature = std::array<char, 65>;

   /**
    *  EOSIO WebAuthN signature
    *
    *  @ingroup signature
    */
   struct webauthn_signature {
      /**
       * The ECC signature data
       */
      ecc_signature                     compact_signature;

      /**
       * The Encoded Authenticator Data returned from WebAuthN ceremony
       * @see https://w3c.github.io/webauthn/#sctn-authenticator-data
       */
      std::vector<uint8_t>              auth_data;

      /**
       * the JSON encoded Collected Client Data from a WebAuthN ceremony
       * @see https://w3c.github.io/webauthn/#dictdef-collectedclientdata
       */
      std::string                       client_json;

      /// @cond OPERATORS

      friend bool operator == ( const webauthn_signature& a, const webauthn_signature& b ) {
         return std::tie(a.compact_signature,a.auth_data,a.client_json) == std::tie(b.compact_signature,b.auth_data,b.client_json);
      }
      friend bool operator != ( const webauthn_signature& a, const webauthn_signature& b ) {
         return std::tie(a.compact_signature,a.auth_data,a.client_json) != std::tie(b.compact_signature,b.auth_data,b.client_json);
      }

      /// @cond
   };

   /**
    *  Signature payload of a fixed number of bytes, stored on the heap
    *
    *  A post-quantum signature takes several kilobytes. Storing its bytes on the heap keeps
    *  eosio::signature as small as it was with the released alternatives, which matters on the
    *  small stack of a contract.
    *
    *  A default-constructed payload holds Size zero bytes. Copies hold their own bytes. The size of
    *  a moved-from payload is unspecified, and serializing it fails a check unless it holds Size
    *  bytes. Assign or deserialize it before reuse.
    *
    *  @ingroup signature
    *  @tparam Size - Length of the payload in bytes
    */
   template<std::size_t Size>
   class heap_signature_data {
   public:
      /**
       * Construct a payload of Size bytes, all zero
       */
      heap_signature_data() : _bytes(Size) {}

      uint8_t*       data()       { return _bytes.data(); }
      const uint8_t* data()const  { return _bytes.data(); }
      std::size_t    size()const  { return _bytes.size(); }

      /// @cond OPERATORS

      friend bool operator == ( const heap_signature_data& a, const heap_signature_data& b ) {
         return a._bytes == b._bytes;
      }
      friend bool operator != ( const heap_signature_data& a, const heap_signature_data& b ) {
         return a._bytes != b._bytes;
      }

      /// @endcond

      /**
       * Serialize exactly Size payload bytes into a stream, without a length prefix
       */
      template<typename DataStream>
      friend DataStream& operator << ( DataStream& ds, const heap_signature_data& sig ) {
         eosio::check( sig._bytes.size() == Size, "signature payload has been moved from" );
         ds.write( reinterpret_cast<const char*>(sig._bytes.data()), Size );
         return ds;
      }

      /**
       * Deserialize exactly Size payload bytes from a stream, without a length prefix
       */
      template<typename DataStream>
      friend DataStream& operator >> ( DataStream& ds, heap_signature_data& sig ) {
         sig._bytes.resize(Size);
         ds.read( sig._bytes.data(), Size );
         return ds;
      }

   private:
      std::vector<uint8_t> _bytes;
   };

   /**
    *  SLH-DSA-SHA2-128s signature payload of 7888 bytes, the 32-byte public key followed by the
    *  7856-byte FIPS 205 signature
    *
    *  @ingroup signature
    */
   using slh_dsa_signature = heap_signature_data<32 + 7856>;

   /**
    *  ML-DSA-65 signature payload of 5261 bytes, the 1952-byte public key followed by the
    *  3309-byte FIPS 204 signature
    *
    *  @ingroup signature
    */
   using ml_dsa_signature = heap_signature_data<1952 + 3309>;

   /**
    *  EOSIO Signature
    *
    *  A signature is a variant of
    *   0 : an ECC K1 signature
    *   1 : an ECC R1 signature
    *   2 : a WebAuthn signature (requires the host chain to activate the WEBAUTHN_KEY consensus upgrade)
    *   3 : an SLH-DSA-SHA2-128s signature (requires the host chain to activate the SLH_DSA_KEY consensus upgrade)
    *   4 : an ML-DSA-65 signature (requires the host chain to activate the ML_DSA_KEY consensus upgrade)
    *
    *  The serialized form is the index as an unsigned_int, then the payload of the alternative.
    *  Indexes 3 and 4 have a fixed payload of 7888 and 5261 bytes respectively, without a length
    *  prefix. Each carries its public key because these schemes have no key recovery.
    *
    *  The host chain verifies signatures of index 3 or 4 once it has activated the feature named
    *  above.
    *
    *  @ingroup signature
    */
   using signature = std::variant<ecc_signature, ecc_signature, webauthn_signature,
                                  slh_dsa_signature, ml_dsa_signature>;

   static_assert( sizeof(signature) == sizeof(std::variant<ecc_signature, ecc_signature, webauthn_signature>),
                  "the post-quantum alternatives must not enlarge eosio::signature, keep their payloads on the heap" );

   /// @cond IMPLEMENTATIONS

   /**
    *  Serialize an eosio::webauthn_signature into a stream
    *
    *  @param ds - The stream to write
    *  @param sig - The value to serialize
    *  @tparam DataStream - Type of datastream buffer
    *  @return DataStream& - Reference to the datastream
    */
   template<typename DataStream>
   inline DataStream& operator<<(DataStream& ds, const eosio::webauthn_signature& sig) {
      ds << sig.compact_signature << sig.auth_data << sig.client_json;
      return ds;
   }

   /**
    *  Deserialize an eosio::webauthn_signature from a stream
    *
    *  @param ds - The stream to read
    *  @param sig - The destination for deserialized value
    *  @tparam DataStream - Type of datastream buffer
    *  @return DataStream& - Reference to the datastream
    */
   template<typename DataStream>
   inline DataStream& operator>>(DataStream& ds, eosio::webauthn_signature& sig) {
      ds >> sig.compact_signature >> sig.auth_data >> sig.client_json;
      return ds;
   }

   /// @endcond

   /**
    *  @defgroup crypto Crypto
    *  @ingroup core
    *  @brief Defines API for calculating and checking hashes
    */

   /**
    *  Tests if the SHA256 hash generated from data matches the provided digest.
    *
    *  @ingroup crypto
    *  @param data - Data you want to hash
    *  @param length - Data length
    *  @param hash - digest to compare to
    *  @note This method is optimized to a NO-OP when in fast evaluation mode.
    */
   void assert_sha256( const char* data, uint32_t length, const eosio::checksum256& hash );

   /**
    *  Tests if the SHA1 hash generated from data matches the provided digest.
    *
    *  @ingroup crypto
    *  @param data - Data you want to hash
    *  @param length - Data length
    *  @param hash - digest to compare to
    *  @note This method is optimized to a NO-OP when in fast evaluation mode.
    */
   void assert_sha1( const char* data, uint32_t length, const eosio::checksum160& hash );

   /**
    *  Tests if the SHA512 hash generated from data matches the provided digest.
    *
    *  @ingroup crypto
    *  @param data - Data you want to hash
    *  @param length - Data length
    *  @param hash - digest to compare to
    *  @note This method is optimized to a NO-OP when in fast evaluation mode.
    */
   void assert_sha512( const char* data, uint32_t length, const eosio::checksum512& hash );

   /**
    *  Tests if the RIPEMD160 hash generated from data matches the provided digest.
    *
    *  @ingroup crypto
    *  @param data - Data you want to hash
    *  @param length - Data length
    *  @param hash - digest to compare to
    */
   void assert_ripemd160( const char* data, uint32_t length, const eosio::checksum160& hash );

   /**
    *  Hashes `data` using SHA256.
    *
    *  @ingroup crypto
    *  @param data - Data you want to hash
    *  @param length - Data length
    *  @return eosio::checksum256 - Computed digest
    */
   eosio::checksum256 sha256( const char* data, uint32_t length );

   /**
    *  Hashes `data` using SHA1.
    *
    *  @ingroup crypto
    *
    *  @param data - Data you want to hash
    *  @param length - Data length
    *  @return eosio::checksum160 - Computed digest
    */
   eosio::checksum160 sha1( const char* data, uint32_t length );

   /**
    *  Hashes `data` using SHA512.
    *
    *  @ingroup crypto
    *  @param data - Data you want to hash
    *  @param length - Data length
    *  @return eosio::checksum512 - Computed digest
    */
   eosio::checksum512 sha512( const char* data, uint32_t length );

   /**
    *  Hashes `data` using RIPEMD160.
    *
    *  @ingroup crypto
    *  @param data - Data you want to hash
    *  @param length - Data length
    *  @return eosio::checksum160 - Computed digest
    */
   eosio::checksum160 ripemd160( const char* data, uint32_t length );

   /**
    *  Verifies an RSA signature using SHA-256 hashing.
    *
    *  @ingroup crypto
    *  @param message - Pointer to the message data to be verified
    *  @param message_len - Length of the message data
    *  @param signature - RSA signature to verify
    *  @param exponent - RSA public key exponent
    *  @param modulus - RSA public key modulus
    *  @return bool - `true` if the signature is valid, `false` otherwise
    */
   bool verify_rsa_sha256_sig( const void* message,
                               uint32_t message_len,
                               std::string_view signature,
                               std::string_view exponent,
                               std::string_view modulus);

   /**
    *  Calculates the public key used for a given signature on a given digest.
    *
    *  @ingroup crypto
    *  @param digest - Digest of the message that was signed
    *  @param sig - Signature
    *  @return eosio::public_key - Recovered public key
    */
   eosio::public_key recover_key( const eosio::checksum256& digest, const eosio::signature& sig );

   /**
    *  Tests a given public key with the recovered public key from digest and signature.
    *
    *  @ingroup crypto
    *  @param digest - Digest of the message that was signed
    *  @param sig - Signature
    *  @param pubkey - Public key
    */
   void assert_recover_key( const eosio::checksum256& digest, const eosio::signature& sig, const eosio::public_key& pubkey );
}
