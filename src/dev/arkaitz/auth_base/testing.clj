(ns dev.arkaitz.auth-base.testing
  "For a host's tests, never for a request path: what every host of this library wrote
  for itself to drive the ceremony without a mailbox or a wall clock (since 0.8.0).

  - `clock` — a clock the test moves, for `:clock`: expiry exercised without sleeping.
  - `mailbox` and `deliver-into` — a `:deliver!` that keeps what it was handed, and
    `token-of` to read the token out of a link.
  - `recording` — a store that logs every question the ceremony asks it, since \"it
    returned nil for a known and an unknown address\" proves nothing unless the store
    can say it was never asked (SPEC §11).
  - `view-states` — the five states a login view receives, to render each in a test.
  - `authenticator`, `make-passkey` and `sign-with-passkey` — a fingerprint reader made of
    software (since 0.22.0), for a host with `:passkeys`.
  - `sign-in`, `open-link` and `sign-out` — the walk a person takes, over web-base's
    test browser, and `mailbox-reader`, what `sign-in` reads a link's token with (since
    0.9.0). A host on the JDBC store reads it with
    `#(auth-jdbc/latest-challenge-token ds (auth/normalise ceremony %))`: this namespace
    does not load next.jdbc."
  (:require [clojure.string :as str]
            [dev.arkaitz.auth-base.ceremony :as ceremony]
            [dev.arkaitz.auth-base.passkey :as passkey]
            [dev.arkaitz.auth-base.store :as store]
            [dev.arkaitz.web-base.testing :as wbt])
  (:import [java.nio ByteBuffer]
           [java.nio.charset StandardCharsets]
           [java.security KeyPair KeyPairGenerator Signature]
           [java.security.spec ECGenParameterSpec]))

(deftype Clock [now]
  clojure.lang.IFn
  (invoke [_] @now)
  (applyTo [this args] (clojure.lang.AFn/applyToHelper this args)))

(defn clock
  "A clock at `start-ms` epoch milliseconds that stands still until `advance!` moves
  it: `(clock 1000)` as the ceremony's `:clock`, and the in-memory store's."
  [start-ms]
  (->Clock (atom start-ms)))

(defn advance!
  "Moves `clock` on by `ms` and returns the new time."
  [^Clock clock ms]
  (swap! (.-now clock) + ms))

(defn mailbox
  "Where `deliver-into` puts what the ceremony delivers: a vector of
  `{:identifier … :link …}`, oldest first."
  []
  (atom []))

(defn deliver-into
  "A `:deliver!` that appends each delivery to `box`."
  [box]
  (fn [identifier link] (swap! box conj {:identifier identifier :link link})))

(defn token-of
  "The token a magic link carries: its last path segment."
  [link]
  (last (str/split link #"/")))

(defn last-link
  "The link most recently delivered to `identifier` in `box`, or nil."
  [box identifier]
  (:link (last (filter #(= identifier (:identifier %)) @box))))

(defn- without-peek
  "`recorder` as a store that does not implement `Peek`: a redemption asks which kind it
  has, and must be told what the store under the recorder would tell it. Nor `Passkeys`
  or `AttachAt`, which came no earlier: a store without `Peek` is taken to lack them."
  [recorder]
  (reify
    store/Store
    (put-challenge! [this token identifier expires-at]
      (store/put-challenge! recorder token identifier expires-at)
      this)
    (take-challenge! [_ token] (store/take-challenge! recorder token))
    (subject-for [_ identifier] (store/subject-for recorder identifier))
    (generation [_ subject] (store/generation recorder subject))
    (bump-generation! [_ subject] (store/bump-generation! recorder subject))

    store/Challenges
    (identifiers-of [_ subject] (store/identifiers-of recorder subject))
    (drop-challenges! [_ identifiers] (store/drop-challenges! recorder identifiers))

    store/Identifiers
    (attach-identifier! [_ subject identifier] (store/attach-identifier! recorder subject identifier))
    (detach-identifier! [_ subject identifier] (store/detach-identifier! recorder subject identifier))
    (primary-of [_ subject] (store/primary-of recorder subject))
    (put-attach-challenge! [this token subject generation identifier expires-at]
      (store/put-attach-challenge! recorder token subject generation identifier expires-at)
      this)
    (take-attach-challenge! [_ token subject generation]
      (store/take-attach-challenge! recorder token subject generation))
    (drop-attach-challenges! [_ subject] (store/drop-attach-challenges! recorder subject))))

(defn recording
  "`inner`, with every call appended to `log` as `[method & args]`. A method named in
  `forbid` records the call and *then* throws, so that a `catch` anywhere in the module
  hides nothing: the question still shows in the log."
  ([inner log] (recording inner log #{}))
  ([inner log forbid]
   (letfn [(note! [call]
             (swap! log conj call)
             (when (forbid (first call))
               (throw (ex-info (str "the test forbids " (first call)) {:call call}))))]
     (cond->
      (reify
       store/Store
       (put-challenge! [this token identifier expires-at]
         (note! [:put-challenge! token identifier expires-at])
         (store/put-challenge! inner token identifier expires-at)
         this)
       (take-challenge! [_ token]
         (note! [:take-challenge! token])
         (store/take-challenge! inner token))
       (subject-for [_ identifier]
         (note! [:subject-for identifier])
         (store/subject-for inner identifier))
       (generation [_ subject]
         (note! [:generation subject])
         (store/generation inner subject))
       (bump-generation! [_ subject]
         (note! [:bump-generation! subject])
         (store/bump-generation! inner subject))

       store/Peek
       (challenge-identifier [_ token]
         (note! [:challenge-identifier token])
         (store/challenge-identifier inner token))

       store/Challenges
       (identifiers-of [_ subject]
         (note! [:identifiers-of subject])
         (store/identifiers-of inner subject))
       (drop-challenges! [_ identifiers]
         (note! [:drop-challenges! identifiers])
         (store/drop-challenges! inner identifiers))

       ;; Forwarded whatever `inner` is: one that does not implement it throws at the
       ;; first call, naming the protocol, rather than the wrapper hiding the method.
       store/Identifiers
       (attach-identifier! [_ subject identifier]
         (note! [:attach-identifier! subject identifier])
         (store/attach-identifier! inner subject identifier))
       (detach-identifier! [_ subject identifier]
         (note! [:detach-identifier! subject identifier])
         (store/detach-identifier! inner subject identifier))
       (primary-of [_ subject]
         (note! [:primary-of subject])
         (store/primary-of inner subject))
       (put-attach-challenge! [this token subject generation identifier expires-at]
         (note! [:put-attach-challenge! token subject generation identifier expires-at])
         (store/put-attach-challenge! inner token subject generation identifier expires-at)
         this)
       (take-attach-challenge! [_ token subject generation]
         (note! [:take-attach-challenge! token subject generation])
         (store/take-attach-challenge! inner token subject generation))
       (drop-attach-challenges! [_ subject]
         (note! [:drop-attach-challenges! subject])
         (store/drop-attach-challenges! inner subject))

       ;; Over a store without it, the call `attach-at!` makes there, logged and forbidden
       ;; under its own name: the log says what reached the store.
       store/AttachAt
       (attach-identifier-at! [this subject generation identifier]
         (if (satisfies? store/AttachAt inner)
           (do (note! [:attach-identifier-at! subject generation identifier])
               (store/attach-identifier-at! inner subject generation identifier))
           (if (store/attach-identifier! this subject identifier) :attached :taken)))

       store/Passkeys
       (put-passkey-challenge! [this challenge subject generation expires-at]
         (note! [:put-passkey-challenge! challenge subject generation expires-at])
         (store/put-passkey-challenge! inner challenge subject generation expires-at)
         this)
       (take-passkey-challenge! [_ challenge subject generation]
         (note! [:take-passkey-challenge! challenge subject generation])
         (store/take-passkey-challenge! inner challenge subject generation))
       (add-passkey! [_ subject generation passkey]
         (note! [:add-passkey! subject generation passkey])
         (store/add-passkey! inner subject generation passkey))
       (passkey-by-id [_ credential-id]
         (note! [:passkey-by-id credential-id])
         (store/passkey-by-id inner credential-id))
       (passkeys-of [_ subject]
         (note! [:passkeys-of subject])
         (store/passkeys-of inner subject))
       (use-passkey! [_ subject credential-id sign-count backed-up?]
         (note! [:use-passkey! subject credential-id sign-count backed-up?])
         (store/use-passkey! inner subject credential-id sign-count backed-up?))
       (remove-passkeys! [_ subject]
         (note! [:remove-passkeys! subject])
         (store/remove-passkeys! inner subject)))
       (not (satisfies? store/Peek inner)) without-peek))))

(defn calls
  "The method names in `log`, in order."
  [log]
  (mapv first @log))

(defn view-states
  "The five states a login view is handed, as the handlers hand them with the default
  `:login-path` and `:field`: the form, sent, spent, limited, and a link's confirmation
  page, whose `:action` is the link itself. What a state may carry besides is not here:
  under a `:revoke-path`, render the form with `:already-signed-out? true` too."
  ([] (view-states {:login-path "/login" :field "identifier" :link "/login/redeem/TOKEN"}))
  ([{:keys [login-path field link]}]
   (let [form {:action login-path :field field}]
     [form
      (assoc form :sent? true)
      (assoc form :spent? true)
      (assoc form :limited? true)
      {:confirm? true :action link :field field}])))

;; --- an authenticator -----------------------------------------------------------

(defn authenticator
  "A device that holds passkeys, empty: what `make-passkey` puts them in and
  `sign-with-passkey` signs with. **It proves the wiring and not the verification**: it
  and what checks it come from this library, and would share a mistake."
  []
  (atom []))

(defn- client-data [{:keys [origin]} type challenge]
  (.getBytes (str "{\"type\":\"" type "\",\"challenge\":\"" challenge "\",\"origin\":\"" origin "\",\"crossOrigin\":false}")
             StandardCharsets/UTF_8))

(defn- authenticator-data
  "Present, verified, and backed up as a phone's passkeys are, over `flags`."
  [{:keys [^String rp-id]} flags sign-count ^bytes attested]
  (let [bb (ByteBuffer/allocate (+ 37 (alength attested)))]
    (.put bb ^bytes (passkey/sha-256 (.getBytes rp-id StandardCharsets/UTF_8)))
    (.put bb (unchecked-byte (bit-or 0x1d (int flags))))
    (.putInt bb (unchecked-int sign-count))
    (.put bb attested)
    (.array bb)))

(defn make-passkey
  "Makes a passkey for `subject` on `authenticator` and answers what the browser posts to
  add it, as `auth/add-passkey!` takes it."
  [authenticator {:keys [passkeys]} subject challenge]
  (let [^KeyPair pair (.generateKeyPair (doto (KeyPairGenerator/getInstance "EC") (.initialize (ECGenParameterSpec. "secp256r1"))))
        id   (.getBytes (str (random-uuid)) StandardCharsets/US_ASCII)
        bb   (doto (ByteBuffer/allocate (+ 18 (alength id))) (.position 16) (.putShort (short (alength id))) (.put id))]
    (swap! authenticator conj {:id (passkey/encode id) :pair pair :user-handle (ceremony/user-handle subject)})
    {:challenge          challenge
     :credential-id      (passkey/encode id)
     :client-data        (passkey/encode (client-data passkeys "webauthn.create" challenge))
     :authenticator-data (passkey/encode (authenticator-data passkeys 0x40 0 (.array bb)))
     :public-key         (passkey/encode (.getEncoded (.getPublic pair)))
     :algorithm          -7}))

(defn sign-with-passkey
  "What the browser posts to sign in with the passkey made last on `authenticator`, as
  `auth/redeem-passkey!` takes it. `sign-count` is what the device's counter says; 0,
  which most of them always answer, by default."
  ([authenticator ceremony challenge] (sign-with-passkey authenticator ceremony challenge 0))
  ([authenticator {:keys [passkeys]} challenge sign-count]
   (let [{:keys [id ^KeyPair pair user-handle]} (or (peek @authenticator)
                                                    (throw (ex-info "auth-base testing: that authenticator holds no passkey" {})))
         cd  ^bytes (client-data passkeys "webauthn.get" challenge)
         ad  ^bytes (authenticator-data passkeys 0 sign-count (byte-array 0))
         sig (.sign (doto (Signature/getInstance "SHA256withECDSA")
                      (.initSign (.getPrivate pair)) (.update ad) (.update ^bytes (passkey/sha-256 cd))))]
     {:challenge          challenge
      :credential-id      id
      :client-data        (passkey/encode cd)
      :authenticator-data (passkey/encode ad)
      :signature          (passkey/encode sig)
      :user-handle        user-handle})))

;; --- the walk ---------------------------------------------------------------------

(def ^:private walk-defaults
  {:login-path "/login" :field "identifier" :redeem-path "/login/redeem" :logout-path "/logout"})

(defn mailbox-reader
  "What `sign-in` reads a token with, over a `mailbox`: the token of the newest link
  delivered to `identifier` as `ceremony` spells it — so a test that types an address as
  a person would still finds its link — or nil."
  [ceremony box]
  (fn [identifier]
    (some-> (last-link box (ceremony/normalise ceremony identifier)) token-of)))

(defn open-link
  "The browser `b` after opening the link that carries `token` and pressing the
  confirmation page's button, as a person does: a GET, which spends nothing, and the
  POST that redeems, as the page sends it — with its CSRF token when the session holds
  one, checked by origin when it holds none. `opts` names `:redeem-path` when it is not
  \"/login/redeem\"."
  ([b token] (open-link b token {}))
  ([b token opts]
   (let [link (str (:redeem-path (merge walk-defaults opts)) "/" token)]
     (-> b (wbt/visit :get link) (wbt/visit :post link)))))

(defn sign-in
  "The browser `b` signed in as `identifier`: the login page, the form posted, the token
  read with `(read-token identifier)`, and the link opened with `open-link`. It lands
  where the redemption sends it.

  A token that cannot be read throws, naming the identifier and where the form landed,
  with its status, and so does a link whose redemption signs nobody in — an address the
  ceremony has no subject for is sent one all the same, and a subject function that answers nobody lands there too — rather than walking on signed out: an address the ceremony knows
  nobody by, one the limit refused, or a reader that looks under another spelling
  would otherwise turn every assertion after it into one about an anonymous visitor.
  `opts`: `:login-path`, `:field`, `:redeem-path`."
  ([b identifier read-token] (sign-in b identifier read-token {}))
  ([b identifier read-token opts]
   (let [{:keys [login-path field]} (merge walk-defaults opts)
         page   (wbt/visit b :get login-path)
         _      (when-not (= 200 (get-in page [:response :status]))
                  (throw (ex-info (str "auth-base testing: the login page " login-path " answered "
                                       (get-in page [:response :status]) " — is the plugin mounted there?")
                                  {:identifier identifier :path login-path
                                   :status (get-in page [:response :status])})))
         asked  (wbt/visit page :post login-path {field identifier})
         landed [(:path asked) (get-in asked [:response :status])]]
     (if-let [token (read-token identifier)]
       (let [b (open-link asked token opts)]
         ;; The ceremony sends a link to any address, known or not, so that the form
         ;; says nothing about who has an account; the redemption is where an unknown
         ;; one fails — back on the login page with a query — and the walk must not go on
         ;; signed out from there. So must a subject function that answers nobody, which
         ;; the gate sends back with `?next=`. The login page without a query is a
         ;; landing a host may choose as its `:after-login`, and is not refused.
         (if (str/starts-with? (:path b) (str login-path "?"))
           (throw (ex-info (str "auth-base testing: the link issued to " (pr-str identifier) " signed nobody"
                                " in — the redemption landed on " (:path b))
                           {:identifier identifier :path (:path b)}))
           b))
       (throw (ex-info (str "auth-base testing: no link was issued to " (pr-str identifier) " — the form"
                            " landed on " (first landed) " with " (second landed))
                       {:identifier identifier :path (first landed) :status (second landed)}))))))

(defn sign-out
  "The browser `b` after pressing sign out — or, with `{:everywhere? true}`, sign out
  everywhere, which posts to `:revoke-path`. A page carrying the form must have been the
  last one visited, as it is after `sign-in`."
  ([b] (sign-out b {}))
  ([b {:keys [everywhere? logout-path revoke-path] :or {logout-path "/logout"}}]
   (when (and everywhere? (nil? revoke-path))
     (throw (ex-info "auth-base testing: signing out everywhere needs the :revoke-path" {})))
   (wbt/visit b :post (if everywhere? revoke-path logout-path))))

(def ^:private attach-defaults
  {:identifiers-path "/addresses" :attach-path "/addresses/confirm" :field "identifier"})

(defn attach
  "The browser `b`, signed in, after adding `identifier` to its subject the way a person
  does: the addresses page, the form posted, the attach link read with
  `(read-token identifier)` and opened — a GET that spends nothing, then the POST that
  attaches. It lands on the addresses page saying the address was added; any other
  landing throws, naming it, and so does a token that cannot be read: a test about two
  addresses must not go on with one. `opts`: `:identifiers-path`, `:attach-path`,
  `:field`."
  ([b identifier read-token] (attach b identifier read-token {}))
  ([b identifier read-token opts]
   (let [{:keys [identifiers-path attach-path field]} (merge attach-defaults opts)
         asked (-> b (wbt/visit :get identifiers-path) (wbt/visit :post identifiers-path {field identifier}))
         token (read-token identifier)]
     (when-not token
       (throw (ex-info (str "auth-base testing: no attach link was issued to " (pr-str identifier)
                            " — the form landed on " (:path asked))
                       {:identifier identifier :path (:path asked)})))
     (let [link (str attach-path "/" token)
           done (-> asked (wbt/visit :get link) (wbt/visit :post link))]
       (when-not (= (str identifiers-path "?ab=added") (:path done))
         (throw (ex-info (str "auth-base testing: " (pr-str identifier) " was not added — the link landed on "
                              (:path done))
                         {:identifier identifier :path (:path done)})))
       done))))
