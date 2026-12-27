(ns dev.arkaitz.auth-base.passkey
  "What a browser posts after a passkey ceremony, verified (SPEC §19). Pure: no store,
  no clock, no request. `java.security` checks the signature; everything here decides
  what has to be true around it.

  The limited verification of WebAuthn Level 3 §5.8.1.2, which needs no JSON parser: the
  client data must begin, byte for byte, with the only text a browser may have written.
  No CBOR either: the browser hands the public key over as a SubjectPublicKeyInfo. With
  no attestation asked for, both are exactly as trustworthy as the attestation object
  they were copied from, which nothing signs.

  Every answer is a map: what was verified, or `{:ab/refused reason}`. The reason is for
  the log and the tests; whoever is signing in is told the same thing for all of them."
  (:require [clojure.string :as str])
  (:import [java.nio ByteBuffer]
           [java.nio.charset StandardCharsets]
           [java.security GeneralSecurityException KeyFactory MessageDigest ProviderException PublicKey Signature]
           [java.security.interfaces RSAPublicKey]
           [java.security.spec X509EncodedKeySpec]
           [java.util Arrays Base64 HexFormat]))

(def algorithms
  "The COSE algorithms a passkey may use, in the order the browser is offered them:
  ES256, which every platform makes, and RS256, which a Windows TPM may insist on."
  [-7 -257])

(def ^:private max-chars
  "The longest base64url each field may be. A credential id is at most 1023 bytes by the
  specification; the others are policy, several times what a browser sends."
  {:credential-id 1364 :client-data 4096 :authenticator-data 8192 :public-key 1024 :signature 1024 :user-handle 86})

(defn encode ^String [^bytes bs]
  (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) bs))

(defn decode
  "The bytes `s` spells in base64url, or nil unless it is a non-empty string of at most
  `max-length` characters in the one spelling `encode` gives: a second spelling of an id
  would be a second id to a store."
  ^bytes [s max-length]
  (when (and (string? s) (<= 1 (count s) max-length))
    (when-some [bs (try (.decode (Base64/getUrlDecoder) ^String s) (catch IllegalArgumentException _ nil))]
      (when (= s (encode bs)) bs))))

(defn credential-id?
  "Whether `s` could be a credential id, before a store is asked for it."
  [s]
  (some? (decode s (:credential-id max-chars))))

(defn sha-256 ^bytes [^bytes bs] (.digest (MessageDigest/getInstance "SHA-256") bs))

;; --- client data ---------------------------------------------------------------------

(defn- after
  "The index past `expected` when `text` holds it at `i`, or nil."
  [^String text i ^String expected]
  (when (.startsWith text expected (int i)) (+ i (count expected))))

(defn- client-data-refusal
  "Nil when `bs` is the client data a browser writes for this type, challenge and origin,
  or the reason. `crossOrigin` may be absent, as WebKit leaves it, but never true, and
  no `topOrigin` may come where one goes: nobody embeds this ceremony in a page of theirs."
  [^bytes bs type challenge origin]
  ;; One char per byte, so a byte that is not text cannot turn into something else.
  (let [text (String. bs StandardCharsets/ISO_8859_1)]
    (loop [i 0, [[reason frame value] & more] [[:type "{\"type\":\"" type]
                                               [:challenge ",\"challenge\":\"" challenge]
                                               [:origin ",\"origin\":\"" origin]]]
      (if reason
        (if-some [start (after text i frame)]
          (if-some [end (after text start (str value "\""))] (recur (long end) more) reason)
          :client-data-shape)
        (let [i (or (after text i ",\"crossOrigin\":false") i)]
          (cond
            (after text i ",\"crossOrigin\":") :cross-origin
            (after text i ",\"topOrigin\":")   :cross-origin
            (= i (dec (count text)))           (when-not (after text i "}") :client-data-shape)
            ;; Fields of the future, after the ones of today and only there.
            (and (after text i ",") (str/includes? (subs text 0 i) ",\"crossOrigin\":false")) nil
            :else :client-data-shape))))))

;; --- authenticator data --------------------------------------------------------------

(def ^:private header-length 37)

(defn- parse-authenticator-data [^bytes bs]
  (when (<= header-length (alength bs))
    (let [flags (bit-and 0xff (aget bs 32))]
      {:rp-id-hash (Arrays/copyOfRange bs 0 32)
       :present?   (bit-test flags 0)
       :verified?  (bit-test flags 2)
       :eligible?  (bit-test flags 3)
       :backed-up? (bit-test flags 4)
       :attested?  (bit-test flags 6)
       ;; Unsigned, four bytes: read as an int, the upper half would be negative.
       :sign-count (bit-and 0xffffffff (long (.getInt (ByteBuffer/wrap bs) 33)))})))

(defn- attested-credential-id
  "The credential id a registration's authenticator data carries after its header and the
  sixteen bytes that name the model, or nil when it is cut short."
  ^bytes [^bytes bs]
  (let [start (+ header-length 16 2)]
    (when (<= start (alength bs))
      (let [n (bit-and 0xffff (long (.getShort (ByteBuffer/wrap bs) (- start 2))))]
        (when (<= (+ start n) (alength bs))
          (Arrays/copyOfRange bs (int start) (int (+ start n))))))))

(defn- header-refusal [{:keys [rp-id-hash present? eligible? backed-up?]} ^String rp-id]
  (cond
    (not (MessageDigest/isEqual rp-id-hash (sha-256 (.getBytes rp-id StandardCharsets/UTF_8)))) :rp-id
    (not present?)                     :user-not-present
    (and backed-up? (not eligible?))   :backup-flags))

;; --- keys ----------------------------------------------------------------------------

(def ^:private p-256-prefix
  "How every P-256 SubjectPublicKeyInfo with an uncompressed point begins; the 64 bytes of
  the point follow. Compared whole, so no other curve gets in, whatever provider reads it."
  (.parseHex (HexFormat/of) "3059301306072a8648ce3d020106082a8648ce3d03010703420004"))

(defn- public-key
  "The key `bs` spells for `algorithm`, or nil: P-256 for ES256, and RSA of 2048 to 4096
  bits for RS256, with an exponent of at most 32 bits, as a TPM writes it: a signature is
  checked in time proportional to it, and whoever registers a key chooses it."
  ^PublicKey [algorithm ^bytes bs]
  (try
    (condp = algorithm
      -7   (when (Arrays/equals ^bytes p-256-prefix (Arrays/copyOf bs 27))
             (.generatePublic (KeyFactory/getInstance "EC") (X509EncodedKeySpec. bs)))
      -257 (let [^RSAPublicKey k (.generatePublic (KeyFactory/getInstance "RSA") (X509EncodedKeySpec. bs))]
             (when (and (<= 2048 (.bitLength (.getModulus k)) 4096)
                        (<= 2 (.bitLength (.getPublicExponent k)) 32))
               k))
      nil)
    (catch GeneralSecurityException _ nil)))

(defn- signed? [algorithm ^PublicKey k ^bytes authenticator-data ^bytes client-data ^bytes signature]
  (try
    (.verify (doto (Signature/getInstance (case (long algorithm) -7 "SHA256withECDSA" -257 "SHA256withRSA"))
               (.initVerify k)
               (.update authenticator-data)
               (.update (sha-256 client-data)))
             signature)
    ;; A signature that is not even one, or a point off the curve.
    (catch GeneralSecurityException _ false)
    (catch ProviderException _ false)))

;; --- the two ceremonies --------------------------------------------------------------

(defn- expected?
  "Whether there is something to compare with. An expectation that is missing would match
  an answer that left the same thing empty."
  [{:keys [rp-id origin challenge]}]
  (every? #(and (string? %) (seq %)) [rp-id origin challenge]))

(defn- fields
  "The posted fields `ks` decoded, or nil when any is absent, oversized or misspelt."
  [posted ks]
  (reduce (fn [m k] (if-some [bs (decode (get posted k) (max-chars k))] (assoc m k bs) (reduced nil))) {} ks))

(defn register
  "What a store keeps of a new passkey, from what `navigator.credentials.create` answered:
  `{:ab/credential-id :ab/public-key :ab/algorithm :ab/sign-count :ab/backup-eligible?
  :ab/backed-up?}`, or `{:ab/refused reason}`. `expected` is `{:rp-id :origin
  :challenge}`; `posted`, `{:credential-id :client-data :authenticator-data :public-key}`
  in base64url and `:algorithm`, a number."
  [{:keys [rp-id origin challenge] :as expected} {:keys [algorithm credential-id] :as posted}]
  (let [{:keys [client-data authenticator-data] :as fs}
        (fields posted [:credential-id :client-data :authenticator-data :public-key])
        parsed (some-> authenticator-data parse-authenticator-data)]
    (if-some [reason (cond
                       (not (expected? expected))              :nothing-expected
                       (nil? fs)                               :malformed
                       (nil? parsed)                           :malformed
                       (not (some #{algorithm} algorithms))    :algorithm
                       (nil? (public-key algorithm (:public-key fs))) :public-key
                       :else
                       (or (client-data-refusal client-data "webauthn.create" challenge origin)
                           (header-refusal parsed rp-id)
                           (cond
                             (not (:attested? parsed)) :no-credential
                             (not (Arrays/equals ^bytes (:credential-id fs) (attested-credential-id authenticator-data)))
                             :credential-id
                             (not (:verified? parsed)) :user-not-verified)))]
      {:ab/refused reason}
      {:ab/credential-id    credential-id
       :ab/public-key       (:public-key posted)
       :ab/algorithm        algorithm
       :ab/sign-count       (:sign-count parsed)
       :ab/backup-eligible? (:eligible? parsed)
       :ab/backed-up?       (:backed-up? parsed)})))

(defn authenticate
  "`{:ab/sign-count :ab/backed-up?}` when what `navigator.credentials.get` answered was
  signed by `passkey`, a row as `register` answered it, or `{:ab/refused reason}`.
  `expected` adds `:user-handle`, the bytes the passkey was made for, in base64url;
  `posted` is `{:client-data :authenticator-data :signature :user-handle}`. The algorithm
  is the row's: one the request could choose would let it choose how it is checked."
  [{:keys [rp-id origin challenge user-handle] :as expected} passkey posted]
  (let [{:keys [client-data authenticator-data signature] :as fs}
        (fields posted [:client-data :authenticator-data :signature :user-handle])
        parsed    (some-> authenticator-data parse-authenticator-data)
        algorithm (:ab/algorithm passkey)
        k         (some->> (decode (:ab/public-key passkey) (max-chars :public-key)) (public-key algorithm))]
    (if-some [reason (cond
                       (not (expected? expected))              :nothing-expected
                       (nil? fs)                                  :malformed
                       (nil? parsed)                              :malformed
                       (nil? k)                                   :public-key
                       (not= user-handle (:user-handle posted))   :user-handle
                       :else
                       (or (client-data-refusal client-data "webauthn.get" challenge origin)
                           (header-refusal parsed rp-id)
                           (cond
                             (not= (boolean (:ab/backup-eligible? passkey)) (:eligible? parsed)) :backup-flags
                             (not (signed? algorithm k authenticator-data client-data signature)) :signature
                             ;; Last, so a genuine passkey that skipped the fingerprint
                             ;; is told apart from a forgery in the log.
                             (not (:verified? parsed)) :user-not-verified)))]
      {:ab/refused reason}
      {:ab/sign-count (:sign-count parsed)
       :ab/backed-up? (:backed-up? parsed)})))
