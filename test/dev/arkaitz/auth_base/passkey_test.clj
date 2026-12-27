(ns dev.arkaitz.auth-base.passkey-test
  "The passkey verifier. Two kinds of input, and neither is enough alone.

  What others made — the W3C's vectors and what three browsers answered — says the bytes
  are read as the rest of the world writes them. An authenticator of this test's own says
  each check is there: it can make the one answer that is wrong in exactly one way. Every
  refusal stands beside the answer it was made from, accepted."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is]]
            [dev.arkaitz.auth-base.passkey :as passkey])
  (:import [java.math BigInteger]
           [java.nio ByteBuffer]
           [java.security AlgorithmParameters KeyFactory KeyPair KeyPairGenerator MessageDigest Signature]
           [java.security.spec ECGenParameterSpec ECParameterSpec ECPoint ECPublicKeySpec RSAPublicKeySpec]
           [java.util Base64]))

(def ^:private others
  (delay (edn/read-string (slurp (io/resource "dev/arkaitz/auth_base/webauthn_vectors.edn")))))

;; The JDK's own, so a mistake in `passkey/encode` is not repeated by what it is given.
(defn- b64 [^bytes bs] (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) bs))
(defn- unb64 ^bytes [^String s] (.decode (Base64/getUrlDecoder) s))

(defn- flip-last [s] (let [bs (unb64 s) i (dec (alength bs))] (aset-byte bs i (unchecked-byte (bit-xor 1 (aget bs i)))) (b64 bs)))

;; --- what others made ----------------------------------------------------------------

(defn- spki
  "The browser's `getPublicKey()` for a COSE key, made by the JDK from its numbers."
  [{:keys [x y n e]}]
  (let [number #(BigInteger. 1 (unb64 %))]
    (b64 (.getEncoded
          (if x
            (let [curve (.getParameterSpec (doto (AlgorithmParameters/getInstance "EC") (.init (ECGenParameterSpec. "secp256r1")))
                                           ECParameterSpec)]
              (.generatePublic (KeyFactory/getInstance "EC") (ECPublicKeySpec. (ECPoint. (number x) (number y)) curve)))
            (.generatePublic (KeyFactory/getInstance "RSA") (RSAPublicKeySpec. (number n) (number e))))))))

(defn- w3c [vector-name] (get-in @others [:w3c vector-name]))

(defn- w3c-create [vector-name]
  (let [{:keys [algorithm key create]} (w3c vector-name)]
    (passkey/register {:rp-id "example.org" :origin "https://example.org" :challenge (:challenge create)}
                      (assoc create :algorithm algorithm :public-key (spki key)))))

(defn- w3c-get [vector-name eligible? change]
  (let [{:keys [algorithm key get]} (w3c vector-name)]
    (passkey/authenticate {:rp-id "example.org" :origin "https://example.org" :challenge (:challenge get) :user-handle "aGk"}
                          {:ab/algorithm algorithm :ab/public-key (spki key) :ab/backup-eligible? eligible?}
                          (change (assoc get :user-handle "aGk")))))

(deftest the-W3Cs-vectors-are-read-as-the-W3C-wrote-them
  ;; Which bits each vector sets is the W3C's choice, and most leave user verification out,
  ;; which this library asks for. It is checked last, so that refusal says the rest passed.
  (is (= {:ab/sign-count 0 :ab/backed-up? false} (w3c-get :none-es256-long-credential-id true identity))
      "ES256, verified whole")
  (is (= {:ab/refused :user-not-verified} (w3c-get :none-es256 true identity)) "ES256: signature right, no fingerprint")
  (is (= {:ab/refused :user-not-verified} (w3c-get :packed-rs256 true identity)) "RS256: signature right, no fingerprint")
  (doseq [v [:none-es256-long-credential-id :none-es256 :packed-rs256]]
    (is (= {:ab/refused :signature} (w3c-get v true #(update % :signature flip-last)))
        (str v ": one bit of its signature changed")))
  (is (= {:ab/refused :cross-origin} (w3c-get :none-es256-crossOrigin false identity)) "crossOrigin true")
  (is (= {:ab/refused :cross-origin} (w3c-get :none-es256-topOrigin false identity)) "crossOrigin true with a topOrigin")
  (let [{:keys [create algorithm key]} (w3c :packed-rs256)]
    (is (= {:ab/credential-id (:credential-id create) :ab/public-key (spki key) :ab/algorithm algorithm
            :ab/sign-count 0 :ab/backup-eligible? true :ab/backed-up? true}
           (w3c-create :packed-rs256))
        "RS256, registered whole"))
  (is (= {:ab/refused :user-not-verified} (w3c-create :none-es256)) "ES256, with the fields of the future")
  (is (= {:ab/refused :user-not-verified} (w3c-create :none-es256-long-credential-id)) "a credential id of 1023 bytes")
  (is (= {:ab/refused :cross-origin} (w3c-create :none-es256-crossOrigin)))
  (is (= {:ab/refused :cross-origin} (w3c-create :none-es256-topOrigin))))

(deftest what-real-browsers-answered-registers-and-signs-in
  (is (= [:chrome :firefox :safari] (sort (keys (:browsers @others)))) "witness: the three are there")
  (doseq [[browser synced?] {:chrome false :firefox true :safari true}]
    (let [{:keys [algorithm create get]} (get-in @others [:browsers browser])
          expected (fn [answer] {:rp-id "localhost" :origin "http://localhost:3999" :challenge (:challenge answer)
                                 :user-handle (:user-handle answer)})
          row      (passkey/register (expected create) (assoc create :algorithm algorithm))]
      (is (= {:ab/credential-id (:credential-id create) :ab/public-key (:public-key create) :ab/algorithm -7
              :ab/sign-count (if synced? 0 1) :ab/backup-eligible? synced? :ab/backed-up? synced?}
             row)
          (str browser ": registered"))
      (is (= {:ab/sign-count (if synced? 0 2) :ab/backed-up? synced?} (passkey/authenticate (expected get) row get))
          (str browser ": signed in"))
      (is (= {:ab/refused :signature} (passkey/authenticate (expected get) row (update get :signature flip-last)))
          (str browser ": one bit of its signature changed")))))

;; --- an authenticator of this test's own ---------------------------------------------

(defn- key-pair ^KeyPair [algorithm size]
  (.generateKeyPair (doto (KeyPairGenerator/getInstance algorithm)
                      (as-> g (if (string? size) (.initialize g (ECGenParameterSpec. size)) (.initialize g (int size)))))))

(def ^:private es256 (delay (key-pair "EC" "secp256r1")))
(def ^:private rs256 (delay (key-pair "RSA" 2048)))
(defn- rsa-of
  "The spelling of an RSA key of exactly `bits` bits, which nobody holds the other half of."
  [bits & [exponent]]
  (b64 (.getEncoded (.generatePublic (KeyFactory/getInstance "RSA")
                                     (RSAPublicKeySpec. (.setBit BigInteger/ONE (dec bits)) (biginteger (or exponent 65537)))))))
(def ^:private public #(b64 (.getEncoded (.getPublic ^KeyPair %))))

(defn- sha [^String s] (.digest (MessageDigest/getInstance "SHA-256") (.getBytes s "UTF-8")))

(def ^:private challenge "Y2hhbGxlbmdl")
(def ^:private expected {:rp-id "x.test" :origin "https://x.test" :challenge challenge :user-handle "c3ViamVjdA"})

(defn- client-data [type tail] (str "{\"type\":\"" type "\",\"challenge\":\"" challenge "\",\"origin\":\"https://x.test\"" tail))

(defn- authenticator-data [flags sign-count ^bytes attested]
  (let [bb (ByteBuffer/allocate (+ 37 (alength attested)))]
    (.put bb ^bytes (sha "x.test")) (.put bb (unchecked-byte flags)) (.putInt bb (unchecked-int sign-count)) (.put bb attested)
    (.array bb)))

(defn- attested ^bytes [^bytes id claimed]
  (let [bb (ByteBuffer/allocate (+ 18 (alength id) 5))]
    (.position bb 16) (.putShort bb (unchecked-short (or claimed (alength id)))) (.put bb id) (.array bb)))

(defn- signs-in
  "What `authenticate` answers about a sign-in right in everything but what `over` changes.
  Whatever is signed is signed after the change, so nothing is refused for its signature
  unless that is the change."
  [{:keys [flags sign-count text client-text signed-text expect row posted algorithm cut trailing]
    :or   {flags 0x05 sign-count 7 algorithm -7}}]
  (let [pair (if (= -7 algorithm) @es256 @rs256)
        text (or text (client-data "webauthn.get" ",\"crossOrigin\":false}"))
        ad   (cond->> (authenticator-data flags sign-count (byte-array (or trailing 0))) cut (#(java.util.Arrays/copyOf ^bytes % (int cut))))
        sig  (.sign (doto (Signature/getInstance (if (= -7 algorithm) "SHA256withECDSA" "SHA256withRSA"))
                      (.initSign (.getPrivate pair)) (.update ^bytes ad) (.update ^bytes (sha (or signed-text text)))))]
    (passkey/authenticate (merge expected expect)
                          (merge {:ab/algorithm algorithm :ab/public-key (public pair) :ab/backup-eligible? false} row)
                          (let [p {:client-data (b64 (.getBytes ^String (or client-text text) "UTF-8")) :authenticator-data (b64 ad)
                                   :signature (b64 sig) :user-handle "c3ViamVjdA"}]
                            (if posted (posted p) p)))))

(defn- registers [{:keys [flags id data-id text expect posted cut claimed]
                   :or   {flags 0x45 id (.getBytes "credential-id-01")}}]
  (let [ad (authenticator-data flags 0 (attested (or data-id id) claimed))
        ad (if cut (java.util.Arrays/copyOf ^bytes ad (int cut)) ad)]
    (passkey/register (merge expected expect)
                      (merge {:credential-id (b64 id) :client-data (b64 (.getBytes ^String (or text (client-data "webauthn.create" "}")) "UTF-8"))
                              :authenticator-data (b64 ad) :public-key (public @es256) :algorithm -7}
                             posted))))

(deftest a-sign-in-wrong-in-one-thing-is-refused-for-that-thing
  (let [ok {:ab/sign-count 7 :ab/backed-up? false}]
    (is (= ok (signs-in {})) "witness: the answer every refusal below was made from is accepted")
    (is (= ok (signs-in {:algorithm -257})) "and with RS256")
    (is (= ok (signs-in {:text (client-data "webauthn.get" "}")})) "crossOrigin may be missing")
    (is (= ok (signs-in {:text (client-data "webauthn.get" ",\"crossOrigin\":false,\"new\":1}")})) "fields may follow the ones of today")
    (is (= ok (signs-in {:posted #(assoc % :algorithm -257)})) "the algorithm is the row's: the request's is not looked at")
    (is (= ok (signs-in {:row {:ab/backup-eligible? nil}})) "a row that says nothing of a backup is one that has none")
    (let [text (fn [n] (let [start (client-data "webauthn.get" ",\"crossOrigin\":false,\"new\":\"")]
                         (str start (apply str (repeat (- n (count start) 2) "x")) "\"}")))]
      (is (= ok (signs-in {:text (text 3072)})) "client data of 4096 characters in base64url, the most it may be")
      (is (= {:ab/refused :malformed} (signs-in {:text (text 3073)})) "and one byte more"))
    (is (= ok (signs-in {:trailing (- 6144 37)})) "authenticator data of 8192 characters, the most it may be")
    (is (= {:ab/refused :malformed} (signs-in {:trailing (- 6145 37)})) "and one byte more")
    (let [handle #(let [h (b64 (byte-array % (byte 7)))] {:expect {:user-handle h} :posted (fn [p] (assoc p :user-handle h))})]
      (is (= ok (signs-in (handle 64))) "a user handle of 64 bytes, the most it may be")
      (is (= {:ab/refused :malformed} (signs-in (handle 65))) "and one byte more")
      (is (= {:ab/refused :malformed} (signs-in (handle 0))) "and none, though none was expected"))
    (is (= {:ab/sign-count 2147483655 :ab/backed-up? false} (signs-in {:sign-count 0x80000007})) "a count past an int's sign")
    (is (= {:ab/sign-count 7 :ab/backed-up? true} (signs-in {:flags 0x1d :row {:ab/backup-eligible? true}})) "a synced passkey"))
  (doseq [[label reason change]
          [["made for a registration"             :type              {:text (client-data "webauthn.create" "}")}]
           ["for another challenge"               :challenge         {:expect {:challenge "b3Ryby"}}]
           ["for the beginning of the challenge"  :challenge         {:expect {:challenge (str challenge "A")}}]
           ["for a longer challenge"              :challenge         {:expect {:challenge (subs challenge 0 11)}}]
           ["made on another origin"              :origin            {:expect {:origin "https://y.test"}}]
           ["on an origin that begins like ours"  :origin            {:expect {:origin "https://x.tes"}}]
           ["on ours over http"                   :origin            {:expect {:origin "http://x.test"}}]
           ["inside a page of another origin"     :cross-origin      {:text (client-data "webauthn.get" ",\"crossOrigin\":true}")}]
           ["with a topOrigin"                    :cross-origin      {:text (client-data "webauthn.get" ",\"crossOrigin\":false,\"topOrigin\":\"https://y.test\"}")}]
           ["with a topOrigin and no crossOrigin" :cross-origin      {:text (client-data "webauthn.get" ",\"topOrigin\":\"https://y.test\"}")}]
           ["with a field where crossOrigin goes" :client-data-shape {:text (client-data "webauthn.get" ",\"new\":1}")}]
           ["with something after its end"        :client-data-shape {:text (client-data "webauthn.get" ",\"crossOrigin\":false}x")}]
           ["with another end"                    :client-data-shape {:text (client-data "webauthn.get" ",\"crossOrigin\":false]")}]
           ["with no end"                         :client-data-shape {:text (client-data "webauthn.get" ",\"crossOrigin\":false")}]
           ["with its fields in another order"    :client-data-shape {:text (str "{\"challenge\":\"" challenge "\",\"type\":\"webauthn.get\",\"origin\":\"https://x.test\"}")}]
           ["for another domain"                  :rp-id             {:expect {:rp-id "y.test"}}]
           ["with nobody present"                 :user-not-present  {:flags 0x04}]
           ["with nobody verified"                :user-not-verified {:flags 0x01}]
           ["backed up and not able to be"        :backup-flags      {:flags 0x15}]
           ["able to be backed up, now"           :backup-flags      {:flags 0x0d}]
           ["no longer able to be backed up"      :backup-flags      {:row {:ab/backup-eligible? true}}]
           ["of another person"                   :user-handle       {:expect {:user-handle "b3Ry"}}]
           ["with another passkey's key"          :signature         {:row {:ab/public-key (public (key-pair "EC" "secp256r1"))}}]
           ["with a key whose point is off the curve" :signature   {:row {:ab/public-key (flip-last (public @es256))}}]
           ["signed over other client data"       :signature         {:signed-text (client-data "webauthn.get" "}")}]
           ["whose authenticator data was changed after" :signature  {:posted #(update % :authenticator-data flip-last)}]
           ["whose signature is not one"          :signature         {:posted #(assoc % :signature "AAAA")}]
           ["whose signature is longer than any"  :malformed         {:posted #(assoc % :signature (b64 (byte-array 769)))}]
           ["with short authenticator data"       :malformed         {:cut 36}]
           ["with padding"                        :malformed         {:posted #(update % :user-handle str "==")}]
           ["with base64's own alphabet"          :malformed         {:posted #(assoc % :signature "++++")}]
           ["spelt a second way"                  :malformed         {:posted #(assoc % :user-handle "c3ViamVjdB")}]
           ["with no signature"                   :malformed         {:posted #(dissoc % :signature)}]
           ["with a field sent twice"             :malformed         {:posted #(update % :signature vector)}]
           ["against a row with no algorithm"     :public-key        {:row {:ab/algorithm nil}}]
           ["against a row with no key"           :public-key        {:row {:ab/public-key nil}}]
           ["against a row whose key is the other kind" :public-key  {:row {:ab/algorithm -257}}]]]
    (is (= {:ab/refused reason} (signs-in change)) (str "a sign-in " label))))

(deftest a-registration-wrong-in-one-thing-is-refused-for-that-thing
  (let [row {:ab/credential-id (b64 (.getBytes "credential-id-01")) :ab/public-key (public @es256) :ab/algorithm -7
             :ab/sign-count 0 :ab/backup-eligible? false :ab/backed-up? false}
        rsa (fn [bits] {:posted {:algorithm -257 :public-key (rsa-of bits)}})]
    (is (= row (registers {})) "witness: the answer every refusal below was made from is accepted")
    (is (= (assoc row :ab/algorithm -257 :ab/public-key (public @rs256))
           (registers {:posted {:algorithm -257 :public-key (public @rs256)}}))
        "and with RS256")
    (doseq [bits [2048 4096]]
      (is (= (assoc row :ab/algorithm -257 :ab/public-key (rsa-of bits)) (registers (rsa bits))) (str "with " bits " bits")))
    (is (= -257 (:ab/algorithm (registers {:posted {:algorithm -257 :public-key (rsa-of 2048 0xffffffff)}})))
        "with an exponent of 32 bits")
    (doseq [[label reason change]
            [["made for a sign-in"                :type              {:text (client-data "webauthn.get" "}")}]
             ["for another challenge"             :challenge         {:expect {:challenge "b3Ryby"}}]
             ["made on another origin"            :origin            {:expect {:origin "https://y.test"}}]
             ["inside a page of another origin"   :cross-origin      {:text (client-data "webauthn.create" ",\"crossOrigin\":true}")}]
             ["for another domain"                :rp-id             {:expect {:rp-id "y.test"}}]
             ["with nobody present"               :user-not-present  {:flags 0x44}]
             ["with nobody verified"              :user-not-verified {:flags 0x41}]
             ["backed up and not able to be"      :backup-flags      {:flags 0x55}]
             ["with no credential in it"          :no-credential     {:flags 0x05}]
             ["whose id is another's"             :credential-id     {:data-id (.getBytes "credential-id-02")}]
             ["cut short in the id"               :credential-id     {:cut (+ 37 18 8)}]
             ["cut short where the id is zeros"   :credential-id     {:id (byte-array 16) :cut (+ 37 18 8)}]
             ["cut short before the id's length"  :credential-id     {:cut (+ 37 17)}]
             ["whose id says it is as long as can be said" :credential-id {:claimed 0xffff}]
             ["with short authenticator data"     :malformed         {:cut 36}]
             ["with an id of 1024 bytes"          :malformed         {:id (byte-array 1024 (byte 1))}]
             ["with no public key"                :malformed         {:posted {:public-key nil}}]
             ["with a key on P-384"               :public-key        {:posted {:public-key (public (key-pair "EC" "secp384r1"))}}]
             ["with its curve's name misspelt"    :public-key
              {:posted {:public-key (let [bs (unb64 (public @es256))] (aset-byte bs 22 (byte 8)) (b64 bs))}}]
             ["with a key cut short"              :public-key        {:posted {:public-key "AAAA"}}]
             ["with something after its key"      :public-key        {:posted {:public-key (b64 (byte-array (concat (unb64 (public @es256)) [0])))}}]
             ["with an RSA key of 2047 bits"      :public-key        (rsa 2047)]
             ["with an RSA key of 4097 bits"      :public-key        (rsa 4097)]
             ["with an exponent of 33 bits"       :public-key        {:posted {:algorithm -257 :public-key (rsa-of 2048 0x100000001)}}]
             ["with a key longer than any"        :malformed         {:posted {:public-key (b64 (byte-array 769))}}]
             ["with a P-256 key called RS256"     :public-key        {:posted {:algorithm -257}}]
             ["with an RSA key called ES256"      :public-key        {:posted {:public-key (public @rs256)}}]
             ["with an algorithm nobody offered"  :algorithm         {:posted {:algorithm -8}}]
             ["with its algorithm as text"        :algorithm         {:posted {:algorithm "-7"}}]
             ["with no algorithm"                 :algorithm         {:posted {:algorithm nil}}]]]
      (is (= {:ab/refused reason} (registers change)) (str "a registration " label)))))

(deftest nothing-expected-is-never-a-match
  ;; An answer whose challenge is empty, against a session that has lost its own.
  (let [empty-challenge #(str/replace (client-data % "}") challenge "")]
    (doseq [k [:challenge :origin :rp-id], missing [nil ""]]
      (is (= {:ab/refused :nothing-expected}
             (signs-in (cond-> {:expect {k missing}} (= k :challenge) (assoc :text (empty-challenge "webauthn.get")))))
          (str "a sign-in with " k " " (pr-str missing)))
      (is (= {:ab/refused :nothing-expected}
             (registers (cond-> {:expect {k missing}} (= k :challenge) (assoc :text (empty-challenge "webauthn.create")))))
          (str "a registration with " k " " (pr-str missing))))))
