(ns dev.arkaitz.auth-base.passkey-ceremony-test
  "The passkey acts of the ceremony (SPEC §19), with the authenticator of `testing`: what
  the bytes prove is `passkey-test`'s, and what a store promises, `jdbc-test`'s. Here, what
  the acts do with both: what is spent, who is asked, who is told, and what a revocation or
  a removal that lands in the middle leaves behind.

  Those are forced by acting between two calls the ceremony makes to its store: a watch on
  `testing/recording`'s log runs before the call it sees recorded reaches the store."
  (:require [clojure.test :refer [deftest is]]
            [clojure.tools.logging.test :as lt]
            [dev.arkaitz.auth-base :as auth]
            [dev.arkaitz.auth-base.ceremony :as ceremony]
            [dev.arkaitz.auth-base.store :as store]
            [dev.arkaitz.auth-base.testing :as abt]))

(def ^:private ada "ada@x.test")
(def ^:private eve "eve@x.test")

(defn- config [st extra]
  (merge {:store st :deliver! (fn [_ _]) :notify! (fn [_ _ _]) :link {:base-url "https://x.test" :redeem-path "/r"}
          :passkeys {:name "Shop"}}
         extra))

(defn- world
  "A ceremony over a store with two accounts, one of them with a second address, and an
  authenticator. `:notes` holds every message as `[address message request]`."
  []
  (let [clock (abt/clock 1000)
        inner (store/in-memory {:subjects {ada :ada eve :eve} :clock clock})
        log   (atom [])
        notes (atom [])
        st    (abt/recording inner log)]
    (store/attach-identifier! inner :ada "ada@y.test")
    {:clock clock :inner inner :log log :notes notes :device (abt/authenticator)
     :c (auth/ceremony (config st {:clock clock :notify! (fn [& note] (swap! notes conj (vec note)))}))}))

(defn- adds! [{:keys [c device]} subject]
  (auth/add-passkey! c subject 0 (abt/make-passkey device c subject (auth/issue-passkey-challenge! c subject 0)) nil))

(defn- signed [{:keys [c device]}] (abt/sign-with-passkey device c (auth/issue-passkey-challenge! c)))

(defn- during
  "Runs `act` once, when the ceremony has asked for the store's `method` and before the
  store does it."
  [{:keys [log]} method act]
  (let [done (atom false)]
    (add-watch log ::during (fn [_ _ _ calls]
                              (when (and (= method (first (peek calls))) (compare-and-set! done false true)) (act))))
    done))

(defn- logged [f]
  (lt/with-log (let [answer (f)] [answer (mapv (juxt :level :message) (lt/the-log))])))

(defn- refused-by [cfg]
  (try (auth/ceremony cfg) :accepted (catch clojure.lang.ExceptionInfo e (:config-key (ex-data e)))))

;; --- construction ----------------------------------------------------------------------

(deftest passkeys-are-refused-at-construction-where-no-browser-would-make-one
  (let [st (store/in-memory)
        at (fn [url] (:passkeys (auth/ceremony (config st {:link {:base-url url :redeem-path "/r"}}))))]
    (is (nil? (:passkeys (auth/ceremony (dissoc (config st {}) :passkeys)))) "absent, there are none")
    (doseq [[url rp-id origin] [["https://x.test" "x.test" "https://x.test"]
                                ["https://Shop.X.test:443" "shop.x.test" "https://shop.x.test"]
                                ["https://x.test:8443" "x.test" "https://x.test:8443"]
                                ["http://localhost:3000" "localhost" "http://localhost:3000"]
                                ["http://localhost:80" "localhost" "http://localhost"]
                                ["http://app.localhost" "app.localhost" "http://app.localhost"]
                                ["https://4shop.test" "4shop.test" "https://4shop.test"]
                                ["https://x.test:80" "x.test" "https://x.test:80"]]]
      (is (= {:name "Shop" :rp-id rp-id :origin origin} (at url)) (str url ": as a browser spells it")))
    (doseq [url ["http://x.test" "http://notlocalhost" "https://127.0.0.1" "http://127.0.0.1:3000" "https://[::1]" "https://x.test."
                 "https://127.1" "https://ada@x.test" "https://x.test?a" "https://x.test#a" "https://tienda-ñ.test" "https://x_y.test"]]
      (is (= [:link :base-url] (refused-by (config st {:link {:base-url url :redeem-path "/r"}}))) (str url " is refused"))
      (is (= :accepted (refused-by (dissoc (config st {:link {:base-url url :redeem-path "/r"}}) :passkeys)))
          (str url ": control — and only for passkeys"))))
  (doseq [bad [true {} {:name ""} {:name :shop} {:name "Shop" :rp-id "x.test"}]]
    (is (= [:passkeys] (refused-by (config (store/in-memory) {:passkeys bad}))) (pr-str bad)))
  (is (= [:notify!] (refused-by (config (store/in-memory) {:notify! nil}))) "nobody to tell of a new way in")
  (is (= [:store] (refused-by (config (reify store/Store store/Challenges store/Identifiers) {}))) "a store without them")
  (is (= [:store] (refused-by (config (reify store/Store store/Challenges store/Passkeys) {}))) "or without a subject's addresses")
  (let [off (auth/ceremony (dissoc (config (store/in-memory) {}) :passkeys))]
    (is (= [] (auth/passkeys-of off :ada)))
    (doseq [[act f] {"issue" #(auth/issue-passkey-challenge! off) "redeem" #(auth/redeem-passkey! off {})
                     "add" #(auth/add-passkey! off :ada 0 {} nil) "remove" #(auth/remove-passkeys! off :ada nil)}]
      (is (= [:passkeys] (try (f) (catch clojure.lang.ExceptionInfo e (:config-key (ex-data e))))) (str act " names the missing option")))))

;; --- signing in ------------------------------------------------------------------------

(deftest a-passkey-signs-its-subject-in-at-their-generation--each-challenge-once
  (let [{:keys [c inner] :as w} (world)]
    (store/bump-generation! inner :eve)
    (is (true? (adds! w :ada)) "witness: it was added")
    (let [posted (signed w)]
      (is (= {:ab/subject :ada :ab/generation 0 :ab/registered? false} (auth/redeem-passkey! c posted)))
      (is (nil? (auth/redeem-passkey! c posted)) "and not twice with one challenge"))
    (store/bump-generation! inner :ada)
    (is (= {:ab/subject :ada :ab/generation 1 :ab/registered? false} (auth/redeem-passkey! c (signed w)))
        "a revocation leaves the passkey, which signs in at the generation of now")))

(deftest a-challenge-is-spent-before-the-answer-is-judged--and-only-one-minted-for-signing-in-will-do
  (let [{:keys [c clock] :as w} (world)]
    (adds! w :ada)
    (let [posted (signed w)]
      (is (nil? (auth/redeem-passkey! c (assoc posted :signature "AAAA"))) "a bad signature")
      (is (nil? (auth/redeem-passkey! c posted)) "and the right one afterwards comes too late"))
    (is (nil? (auth/redeem-passkey! c (abt/sign-with-passkey (:device w) c (auth/issue-passkey-challenge! c :ada 0))))
        "one minted to add a passkey signs nobody in")
    (doseq [[ms answer] [[(dec (* 5 60 1000)) :ada] [(* 5 60 1000) nil]]]
      (let [posted (signed w)]
        (abt/advance! clock ms)
        (is (= answer (:ab/subject (auth/redeem-passkey! c posted))) (str "after " ms " ms"))))
    (doseq [bad [nil "" "short" ["a" "b"]]]
      (is (nil? (auth/redeem-passkey! c (assoc (signed w) :challenge bad))) (str "a challenge that is " (pr-str bad))))))

(deftest what-no-passkey-of-a-living-account-signed-signs-nobody-in
  (let [{:keys [c inner log] :as w} (world)]
    (adds! w :ada)
    (doseq [bad [nil "" "a b" (apply str (repeat 1368 "Q"))]]
      (reset! log [])
      (is (nil? (auth/redeem-passkey! c (assoc (signed w) :credential-id bad))))
      (is (= [:put-passkey-challenge! :take-passkey-challenge!] (abt/calls log)) "the store is not asked for what is no id"))
    (is (nil? (auth/redeem-passkey! c (assoc (signed w) :credential-id "QUFB"))) "an id nobody holds")
    (is (nil? (auth/redeem-passkey! c (assoc (signed w) :user-handle (ceremony/user-handle :eve)))) "somebody else's handle")
    (is (= :ada (:ab/subject (auth/redeem-passkey! c (signed w)))) "witness: until here it signs in")
    ;; What a host that deletes an account leaves: the row of the passkey, and nobody behind it.
    (swap! (.-state ^dev.arkaitz.auth_base.store.InMemoryStore inner) assoc :subjects {eve :eve})
    (is (nil? (auth/redeem-passkey! c (signed w))) "and once the account is gone, nobody"))
  (let [{:keys [c inner] :as w} (world)
        _    (adds! w :ada)
        done (during w :subject-for #(swap! (.-state ^dev.arkaitz.auth_base.store.InMemoryStore inner) assoc-in [:subjects ada] :eve))]
    (is (nil? (auth/redeem-passkey! c (signed w))) "nor once her address signs in somebody else")
    (is (true? @done) "witness: it did, after her primary was read")))

(deftest a-revocation-or-a-removal-in-the-middle-of-a-sign-in-has-the-last-word
  (doseq [[what act] [["a revocation" (fn [{:keys [inner]}] (store/bump-generation! inner :ada))]
                      ["a removal" (fn [{:keys [inner]}] (store/remove-passkeys! inner :ada))]]
          moment     [:primary-of :use-passkey!]]
    (let [{:keys [c inner] :as w} (world)]
      (adds! w :ada)
      (let [done   (during w moment #(act w))
            answer (auth/redeem-passkey! c (signed w))]
        (is (true? @done) (str what " at " moment ": it did land"))
        (is (or (nil? answer) (< (:ab/generation answer) (store/generation inner :ada))
                (and (= "a revocation" what) (= :primary-of moment)))
            (str what " at " moment ": no session, or one already ended: " (pr-str answer)))
        (when (and (= "a revocation" what) (= :primary-of moment))
          (is (= 1 (:ab/generation answer)) "a revocation before the generation is read came before the sign-in"))))))

(deftest a-counter-that-does-not-move-on-is-an-operators-warning--and-signs-in-all-the-same
  (doseq [[before now warned?] [[0 0 false] [0 1 false] [4 5 false] [5 5 true] [5 4 true] [5 0 true]]]
    (let [{:keys [c device] :as w} (world)
          sign-in #(auth/redeem-passkey! c (abt/sign-with-passkey device c (auth/issue-passkey-challenge! c) %))]
      (adds! w :ada)
      (sign-in before)
      (let [[answer lines] (logged #(sign-in now))]
        (is (= :ada (:ab/subject answer)) (str before " then " now ": signed in"))
        (is (= (if warned? [[:warn "auth-base: a passkey's signature counter did not move on: it may have been copied"]] []) lines)
            (str before " then " now))
        (is (= [now] (map :ab/sign-count (auth/passkeys-of c :ada))) (str before " then " now ": and the count is kept"))))))

(deftest a-refusal-is-logged-by-its-reason-and-never-by-what-was-posted
  (let [{:keys [c] :as w} (world)]
    (adds! w :ada)
    (let [[_ bad]     (logged #(auth/redeem-passkey! c (assoc (signed w) :signature "AAAA")))
          [_ unknown] (logged #(auth/redeem-passkey! c (assoc (signed w) :client-data "bm90IGpzb24")))]
      (is (= [[:info "auth-base: a passkey was refused: signature"]] bad))
      (is (= [[:warn "auth-base: a passkey was refused because its client data has an unknown shape"]] unknown)
          "a browser that writes what this version does not know is for the operator to see"))))

;; --- adding ----------------------------------------------------------------------------

(deftest a-passkey-is-added-by-the-session-that-asked--and-every-address-hears-of-it
  (let [{:keys [c device notes clock] :as w} (world)
        make #(abt/make-passkey device c :ada (auth/issue-passkey-challenge! c %1 %2))]
    (is (false? (auth/add-passkey! c :ada 0 (make :eve 0) nil)) "a challenge of another subject")
    (is (false? (auth/add-passkey! c :ada 1 (make :ada 0) nil)) "of another generation")
    (is (false? (auth/add-passkey! c :ada 0 (make nil nil) nil)) "or minted for signing in")
    (is (false? (auth/add-passkey! c :ada 0 (assoc (make :ada 0) :algorithm nil) nil)) "an answer that does not verify")
    (let [posted (make :ada 0)]
      (abt/advance! clock (* 5 60 1000))
      (is (false? (auth/add-passkey! c :ada 0 posted nil)) "one that came too late"))
    (is (= [[] []] [(auth/passkeys-of c :ada) @notes]) "nothing was added, and nobody told")
    (let [posted (make :ada 0) at @(.-now ^dev.arkaitz.auth_base.testing.Clock clock)]
      (is (true? (auth/add-passkey! c :ada 0 posted {:the :request})))
      (is (= [[(:credential-id posted) :ada at]] (map (juxt :ab/credential-id :ab/subject :ab/created-at) (auth/passkeys-of c :ada)))
          "it is theirs, with the moment it was added")
      (is (= #{[ada {:ab/kind :passkey-added :ab/passkeys 1} {:the :request}]
               ["ada@y.test" {:ab/kind :passkey-added :ab/passkeys 1} {:the :request}]}
             (set @notes))
          "both of their addresses, and nobody else's")
      (is (= 2 (count @notes)))
      (is (false? (auth/add-passkey! c :eve 0 (assoc (abt/make-passkey device c :eve (auth/issue-passkey-challenge! c :eve 0))
                                                     :credential-id (:credential-id posted)) nil))
          "an id that is another's"))))

(deftest a-session-revoked-while-it-adds-a-passkey-leaves-none
  (doseq [moment [:take-passkey-challenge! :add-passkey!]]
    (let [{:keys [c inner notes] :as w} (world)
          done (during w moment #(store/bump-generation! inner :ada))]
      (is (false? (adds! w :ada)) (str "revoked at " moment))
      (is (true? @done) (str "witness: the revocation landed at " moment))
      (is (= [[] []] [(auth/passkeys-of c :ada) @notes]) (str "revoked at " moment ": nothing added and nobody told")))))

(deftest an-identity-with-no-account-has-no-passkeys
  (let [{:keys [c device log]} (world)
        root {:ab/bootstrap? true :ab/identifier "root@x.test"}]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"bootstrap identity has none" (auth/issue-passkey-challenge! c root 0)))
    (is (false? (auth/add-passkey! c root 0 (abt/make-passkey device c root (auth/issue-passkey-challenge! c)) nil)))
    (is (= [:put-passkey-challenge!] (abt/calls log)) "and no store is asked about a subject that is a map, which no column holds")
    (is (false? (auth/add-passkey! c nil nil (abt/make-passkey device c nil (auth/issue-passkey-challenge! c)) nil))
        "nor does nobody, whose challenge anyone may ask for")
    (reset! log [])
    (is (= [[] []] [(auth/passkeys-of c root) (auth/passkeys-of c nil)]))
    (is (= [] @log) "none, without asking")
    (is (= {:ab/subject root :ab/generation 1} (auth/remove-passkeys! c root nil)) "and removing them only revokes")
    (is (not-any? #{:remove-passkeys!} (abt/calls log)))))

;; --- removing --------------------------------------------------------------------------

(deftest removing-ends-every-passkey-and-session-of-the-subject-and-tells-their-addresses
  (let [{:keys [c inner notes] :as w} (world)]
    (adds! w :eve) (adds! w :ada) (adds! w :ada)
    (reset! notes [])
    (is (= {:ab/subject :ada :ab/generation 1} (auth/remove-passkeys! c :ada {:the :request})) "it answers the move")
    (is (= [0 1 1] [(count (auth/passkeys-of c :ada)) (count (auth/passkeys-of c :eve)) (store/generation inner :ada)]))
    (is (= [[ada {:ab/kind :passkeys-removed} {:the :request}]
            ["ada@y.test" {:ab/kind :passkeys-removed} {:the :request}]]
           (sort-by first @notes)))
    (reset! notes [])
    (is (= {:ab/subject :ada :ab/generation 2} (auth/remove-passkeys! c :ada nil)) "with none left it still revokes")
    (is (= [] @notes) "and tells nobody of what did not happen")))

(deftest a-passkey-added-while-they-are-being-removed-goes-too--and-is-told-of
  (let [{:keys [c inner notes] :as w} (world)
        late  {:ab/credential-id "late" :ab/sign-count 0 :ab/created-at 0}
        done  (during w :remove-passkeys! #(store/add-passkey! inner :ada 0 late))
        moved (auth/remove-passkeys! c :ada nil)]
    (is (true? @done) "witness: one was added once the removal had begun")
    (is (= [[] 2 {:ab/subject :ada :ab/generation 1}] [(auth/passkeys-of c :ada) (count @notes) moved]))))

(deftest a-removal-that-fails-removes-nothing--and-one-that-fails-at-something-else-is-still-told-of
  (let [boom (ex-info "the store is down" {})
        fail (fn [method]
               (let [{:keys [c inner notes] :as w} (world)]
                 (adds! w :ada)
                 (reset! notes [])
                 (during w method #(throw boom))
                 [(identical? boom (try (auth/remove-passkeys! c :ada nil) (catch Throwable t t)))
                  (count (store/passkeys-of inner :ada)) (store/generation inner :ada) (sort (map first @notes))]))]
    (is (= [true 1 0 []] (fail :remove-passkeys!)) "the removal itself")
    (is (= [true 0 1 [ada "ada@y.test"]] (fail :drop-challenges!)) "the links it drops first: the passkeys go all the same")))

(deftest an-interrupted-notice-leaves-the-thread-interrupted
  (let [{:keys [c inner] :as w} (world)
        c     (assoc c :notify! (fn [_ _ _] (throw (InterruptedException.))))
        [answer lines] (logged #(try [(adds! (assoc w :c c) :ada) (Thread/interrupted)] (finally (Thread/interrupted))))]
    (is (= [true true] answer) "it was added, and the interrupt is still there for whoever waits next")
    (is (= 1 (count (store/passkeys-of inner :ada))))
    (is (= (for [domain ["x.test" "y.test"]] [:warn (str "auth-base: delivery interrupted for an address at " domain)]) (sort-by second lines)) "one per address")))

(deftest what-has-been-done-is-answered-though-its-notice-cannot-be-composed
  (doseq [[method told logged-as] [[:passkeys-of [{:ab/kind :passkey-added} {:ab/kind :passkey-added}] "auth-base: a notice goes without the number of passkeys"]
                                   [:identifiers-of [] "auth-base: a notice about passkeys was not sent"]]]
    (let [{:keys [c inner notes] :as w} (world)
          _ (during w method #(throw (ex-info "down" {})))
          [added? lines] (logged #(adds! w :ada))]
      (is (= [true 1] [added? (count (store/passkeys-of inner :ada))]) (str method ": it was added, and says so"))
      (is (= told (map second @notes)) (str method ": the notices"))
      (is (= [[:warn logged-as]] lines)))))

(deftest removing-an-address-says-how-many-passkeys-still-sign-in--when-there-can-be-any
  (doseq [[on? expected] [[true {:ab/kind :detached :ab/identifier "ada@y.test" :ab/passkeys 1}]
                          [false {:ab/kind :detached :ab/identifier "ada@y.test"}]]]
    (let [{:keys [inner notes c] :as w} (world)]
      (adds! w :ada)
      (reset! notes [])
      (let [c (auth/ceremony (cond-> (config inner {:notify! (:notify! c) :link {:base-url "https://x.test" :redeem-path "/r" :attach-path "/a"}})
                               (not on?) (dissoc :passkeys)))]
        (is (some? (auth/detach! c :ada "ada@y.test" nil)))
        (is (= [[ada expected nil]] @notes) (str "passkeys " (if on? "on" "off")))
        (is (= 1 (count (store/passkeys-of inner :ada))) "and they stay")))))
