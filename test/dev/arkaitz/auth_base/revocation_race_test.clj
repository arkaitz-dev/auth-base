(ns dev.arkaitz.auth-base.revocation-race-test
  "A revocation that lands inside a redemption (SPEC §10), at each point of it.

  Nothing is parked and no thread is started: the store the redemption uses runs a whole
  `revoke!`, once, at a named point of the redemption's own calls. The revocation goes
  through the real store underneath, so the log holds the redemption's calls alone. What
  is observed is the session the real `:redeem` handler answered, read by the real
  `subject-fn` — never a session built here."
  (:require [clojure.java.io :as io]
            [clojure.test :refer [deftest is]]
            [dev.arkaitz.auth-base :as auth]
            [dev.arkaitz.auth-base.ceremony :as ceremony]
            [dev.arkaitz.auth-base.handlers :as handlers]
            [dev.arkaitz.auth-base.jdbc :as aj]
            [dev.arkaitz.auth-base.session :as session]
            [dev.arkaitz.auth-base.store :as store]
            [dev.arkaitz.auth-base.testing :as abt]
            [next.jdbc :as jdbc]))

(def ^:private ada "ada@x.test")
(def ^:private now 1000)

(defn- interrupted
  "`inner`, logging each call's name into `log` and running `(act)` once at `point`:
  `[:before method]` or `[:after method]`."
  [inner log point act]
  (let [fired (atom 0)
        fire! (fn [here] (when (and (= here point) (= 1 (swap! fired inc))) (act)))
        call  (fn [method f]
                (swap! log conj method)
                (fire! [:before method])
                (let [answer (f)] (fire! [:after method]) answer))]
    {:fired fired
     :store (reify
              store/Store
              (put-challenge! [this t i e] (store/put-challenge! inner t i e) this)
              (take-challenge! [_ t] (call :take-challenge! #(store/take-challenge! inner t)))
              (subject-for [_ i] (call :subject-for #(store/subject-for inner i)))
              (generation [_ s] (call :generation #(store/generation inner s)))
              (bump-generation! [_ s] (store/bump-generation! inner s))
              store/Challenges
              (identifiers-of [_ s] (store/identifiers-of inner s))
              (drop-challenges! [_ ids] (store/drop-challenges! inner ids))
              store/Peek
              (challenge-identifier [_ t] (call :challenge-identifier #(store/challenge-identifier inner t))))}))

(defn- without-peek
  "The store as one written before 0.22.0: neither `Peek` nor, later, `AttachAt`."
  [with-peek]
  (reify
    store/Store
    (put-challenge! [this t i e] (store/put-challenge! with-peek t i e) this)
    (take-challenge! [_ t] (store/take-challenge! with-peek t))
    (subject-for [_ i] (store/subject-for with-peek i))
    (generation [_ s] (store/generation with-peek s))
    (bump-generation! [_ s] (store/bump-generation! with-peek s))
    store/Challenges
    (identifiers-of [_ s] (store/identifiers-of with-peek s))
    (drop-challenges! [_ ids] (store/drop-challenges! with-peek ids))
    store/Identifiers
    (attach-identifier! [_ s i] (store/attach-identifier! with-peek s i))
    (detach-identifier! [_ s i] (store/detach-identifier! with-peek s i))
    (primary-of [_ s] (store/primary-of with-peek s))
    (put-attach-challenge! [this t s g i e] (store/put-attach-challenge! with-peek t s g i e) this)
    (take-attach-challenge! [_ t s g] (store/take-attach-challenge! with-peek t s g))
    (drop-attach-challenges! [_ s] (store/drop-attach-challenges! with-peek s))))

(defn- on-stores
  "`(f label store register!)` over each store this library ships, empty;
  `(register! address)` makes an account there and answers its subject."
  [f]
  (let [memory (store/in-memory {:clock (constantly now)})]
    (f "in-memory" memory (fn [address]
                            (swap! (.-state memory) assoc-in [:subjects address] {:id address})
                            {:id address})))
  (let [file   (java.io.File/createTempFile "auth-base-race-" ".db")
        jdbc-on (fn [label ds]
                  (doseq [s aj/ddl] (jdbc/execute! ds [s]))
                  (f label (aj/store ds) #(aj/register! ds %)))]
    (try
      (jdbc-on "H2" (doto (org.h2.jdbcx.JdbcDataSource.)
                      (.setURL (str "jdbc:h2:mem:race-" (random-uuid) ";DB_CLOSE_DELAY=-1"))))
      (jdbc-on "SQLite" (doto (org.sqlite.SQLiteDataSource.) (.setUrl (str "jdbc:sqlite:" (.getAbsolutePath file)))))
      (finally (io/delete-file file true)))))

(defn- redeemed
  "Issues a link for Ada, redeems it through the handler with `revoke!` landing at
  `point`, and answers what a browser and an operator could then see."
  [inner point {:keys [wrap on-unknown late] :or {wrap identity}}]
  (let [log       (atom [])
        box       (abt/mailbox)
        config    {:deliver! (abt/deliver-into box) :clock (constantly now)
                   :link {:base-url "https://x.test" :redeem-path "/entrar"}}
        plain     (ceremony/ceremony (assoc config :store inner))
        revoke    #(ceremony/revoke! plain (store/subject-for inner ada))
        {:keys [store fired]} (interrupted inner log point revoke)
        c         (ceremony/ceremony (cond-> (assoc config :store (wrap store)) on-unknown (assoc :on-unknown on-unknown)))
        redeem    (:redeem (handlers/handlers c {:view (constantly "") :login-path "/login" :after-login "/home"}))
        _         (ceremony/issue! plain ada)
        response  (redeem {:uri (str "/entrar/" (abt/token-of (abt/last-link box ada))) :request-method :get :session {}})
        calls     @log
        _         (when late (revoke))
        subject   (store/subject-for inner ada)
        session   (:session response)]
    {:calls      calls
     :fired      @fired
     :location   (get-in response [:headers "Location"])
     :carries    (:ab/generation session)
     :generation (store/generation inner subject)
     :signed-in  (let [who ((session/subject-fn plain) {:session session})]
                    (cond (nil? who) nil (= subject who) :ada :else :somebody-else))}))

(def ^:private whole [:challenge-identifier :subject-for :generation :take-challenge!])
(def ^:private spent-link {:fired 1 :location "/login?ab=spent" :carries nil :generation 1 :signed-in nil})

(deftest a-revocation-landing-anywhere-in-a-redemption-leaves-no-live-session
  (on-stores
   (fn [label inner register!]
     (register! ada)
     (is (= {:calls whole :fired 0 :location "/home" :carries 0 :generation 0 :signed-in :ada}
            (redeemed inner nil {}))
         (str label ": witness: with no revocation the link signs Ada in, or every nil below is vacuous"))))
  (doseq [[point expected why]
          [[[:before :challenge-identifier] (assoc spent-link :calls [:challenge-identifier :take-challenge!])
            "before the link is looked at: the link is gone"]
           [[:before :generation] (assoc spent-link :calls whole)
            "before the generation is read: the link is gone"]
           [[:before :take-challenge!] (assoc spent-link :calls whole)
            "before the link is taken: the link is gone"]
           [[:after :take-challenge!] {:calls whole :fired 1 :location "/home" :carries 0 :generation 1 :signed-in nil}
            "after the link is taken: the session carries the generation the revocation ended"]]]
    (on-stores
     (fn [label inner register!]
       (register! ada)
       (is (= expected (redeemed inner point {})) (str label ": a revocation " why)))))
  (on-stores
   (fn [label inner register!]
     (register! ada)
     (is (= {:calls whole :fired 0 :location "/home" :carries 0 :generation 1 :signed-in nil}
            (redeemed inner nil {:late true}))
         (str label ": a revocation after the redemption ended ends its session as ever")))))

(deftest a-revocation-landing-once-a-new-accounts-generation-is-read-ends-its-session--and-before-that-does-not
  ;; The last row is the code as it is, not a promise: a revocation between the hook making
  ;; the account and the first read of its generation is not noticed (SPEC §10).
  (doseq [[point fired carries generation signed-in] [[nil 0 0 0 :ada]
                                                      [[:after :generation] 1 0 1 nil]
                                                      [[:before :generation] 1 1 1 :ada]]]
    (on-stores
     (fn [label inner register!]
       (is (= {:calls [:challenge-identifier :subject-for :take-challenge! :subject-for :subject-for :generation]
               :fired fired :location "/home" :carries carries :generation generation :signed-in signed-in}
              (redeemed inner point {:on-unknown register!}))
           (str label ": registering, with a revocation at " (pr-str point)))))))

(deftest an-account-somebody-else-made-meanwhile-is-not-signed-in-at-a-generation-nobody-read-in-time
  (on-stores
   (fn [label inner register!]
     (let [asked (atom 0)
           ;; The account appears the moment the link is taken: another link to the same
           ;; new address, or a host's own registration.
           racing (reify
                    store/Store
                    (put-challenge! [this t i e] (store/put-challenge! inner t i e) this)
                    (take-challenge! [_ t] (let [row (store/take-challenge! inner t)] (register! ada) row))
                    (subject-for [_ i] (store/subject-for inner i))
                    (generation [_ s] (store/generation inner s))
                    (bump-generation! [_ s] (store/bump-generation! inner s))
                    store/Challenges
                    (identifiers-of [_ s] (store/identifiers-of inner s))
                    (drop-challenges! [_ ids] (store/drop-challenges! inner ids))
                    store/Peek
                    (challenge-identifier [_ t] (store/challenge-identifier inner t)))
           box    (abt/mailbox)
           c      (ceremony/ceremony {:store racing :deliver! (abt/deliver-into box) :clock (constantly now)
                                      :link {:base-url "https://x.test" :redeem-path "/entrar"}
                                      :on-unknown (fn [_] (swap! asked inc) nil)})
           issue  #(do (ceremony/issue! c ada) (abt/token-of (abt/last-link box ada)))
           token  (issue)]
       (is (= [nil 0] [(ceremony/redeem! c token) @asked])
           (str label ": nobody is signed in, and the hook is not asked for an account that exists"))
       (is (nil? (ceremony/redeem! c token)) (str label ": and the link is spent"))
       (is (= {:ab/subject (store/subject-for inner ada) :ab/generation 0 :ab/registered? false} (auth/redeem-detail! c (issue)))
           (str label ": witness: the account is there, and the next link signs it in"))))))

(deftest a-store-without-Peek-keeps-that-session-alive--under-this-harness
  (on-stores
   (fn [label inner register!]
     (register! ada)
     (is (not (satisfies? store/Peek (without-peek inner))) "witness: the control's store has no Peek")
     (is (= {:calls [:take-challenge! :subject-for :generation]
             :fired 1 :location "/home" :carries 1 :generation 1 :signed-in :ada}
            (redeemed inner [:after :take-challenge!] {:wrap without-peek}))
         (str label ": the hole Peek closes. If this stops signing Ada in, the harness fires nowhere"
              " and the rows above prove nothing")))))

;; --- a removal, which revokes and keeps the browser that asked (SPEC §18, §19) ---------

(def ^:private bob "bob@x.test")
(def ^:private landed-back "When Ada signed in, 400 ms before the removal." 1000)

(defn- revoking-at
  "`inner` recorded into `log`, running `(act)` once, as the `nth` call of `method` is
  about to reach it. `point` is `[method nth]`, or nil for never."
  [inner log [method nth-call :as point] act fired]
  (add-watch log ::act (fn [_ _ _ calls]
                         (when (and point (= method (first (peek calls)))
                                    (= nth-call (count (filter #{method} (map first calls)))))
                           (swap! fired inc)
                           (act))))
  (abt/recording inner log))

(defn- removal
  "Ada, signed in at generation 0 with a second address and a passkey, posts `act` — a key
  of the handlers — 400 ms later, with a whole `revoke!` landing at `point`, or `landing`:
  a function of a ceremony, Ada and the token of a link that would attach the address
  again. Answers what her browser and an operator could then see, and in its metadata how
  many sign-in links were sent and whose are still good."
  [inner register! act point & [landing]]
  (let [ada-s   (register! ada)
        clock   (atom landed-back)
        fired   (atom 0)
        link    (atom nil)
        sent    (atom [])
        config  {:deliver! (fn [_ url] (swap! sent conj (abt/token-of url))) :clock #(deref clock) :passkeys {:name "Shop"}
                 :notify! (fn [_ message _] (when-let [url (:ab/link message)] (reset! link (abt/token-of url))))
                 :link {:base-url "https://x.test" :redeem-path "/entrar" :attach-path "/sumar"}}
        plain   (ceremony/ceremony (assoc config :store inner))
        landing (or landing (fn [c who _] (ceremony/revoke! c who)))
        c       (ceremony/ceremony (assoc config :store (revoking-at inner (atom []) point #(landing plain ada-s @link) fired)))
        _       (store/attach-identifier! inner ada-s bob)
        _       (ceremony/issue-attach! plain ada-s bob nil)
        _       (store/add-passkey! inner ada-s 0 {:ab/credential-id "Y3JlZC0x" :ab/public-key "a2V5" :ab/algorithm -7 :ab/sign-count 0
                                                   :ab/backup-eligible? false :ab/backed-up? false :ab/created-at 1})
        ;; As a session store hands it back: with no rotation mark of its own.
        session (with-meta (:session (session/establish plain {} ada-s)) nil)
        _       (swap! clock + 400)
        answer  ((act (handlers/handlers c {:view (constantly "") :login-path "/login" :after-login "/home" :identifiers-path "/addresses"
                                              :identifiers-view (constantly "")}))
                 {:request-method :post :session session :form-params {"identifier" bob}})]
    ^{:sent (count @sent) :good (vec (keep #(store/challenge-identifier inner %) @sent))}
    {:fired      @fired
     :location   (get-in answer [:headers "Location"])
     ;; The entry and not the value: a response that says nothing about the session leaves
     ;; it alone, and nil ends it.
     :session    (when-some [[_ written] (find answer :session)]
                   (if (nil? written) :ends [:writes (dissoc written :ab/subject)]))
     :rotated    (:recreate (meta (:session answer)))
     :generation (store/generation inner ada-s)
     :left       [(vec (store/identifiers-of inner ada-s)) (count (store/passkeys-of inner ada-s))]
     :signed-in  (= ada-s ((session/subject-fn plain) {:session (:session answer)}))}))

(def ^:private removals
  "Each removal the page offers: where it lands, what is left after it, and every point of
  its own calls between the live check and the move."
  {:remove          ["/addresses?ab=removed" [[ada] 1]
                     [[:generation 2] [:detach-identifier! 1] [:drop-challenges! 1] [:identifiers-of 1]
                      [:drop-challenges! 2] [:drop-attach-challenges! 1] [:bump-generation! 1]]]
   :passkeys-remove ["/addresses?ab=passkeys-removed" [[ada bob] 0]
                     [[:generation 2] [:identifiers-of 1] [:drop-challenges! 1] [:drop-attach-challenges! 1]
                      [:remove-passkeys! 1]]]})

(deftest a-removal-with-no-revocation-in-it-keeps-the-browser-that-asked--no-more-recent-than-it-was
  (doseq [[act [location left _]] removals]
    (on-stores
     (fn [label inner register!]
       (is (= {:fired 0 :location location :session [:writes {:ab/generation 1 :ab/signed-in-at landed-back}] :rotated true
               :generation 1 :left left :signed-in true}
              (removal inner register! act nil))
           (str label ", " act ": or every ended session below is vacuous"))))))

(deftest a-revocation-landing-anywhere-between-a-removals-live-check-and-its-move-ends-that-session-too
  (doseq [[act [location left points]] removals
          point                        points]
    (on-stores
     (fn [label inner register!]
       (is (= {:fired 1 :location location :session :ends :rotated nil :generation 2 :left left :signed-in false}
              (removal inner register! act point))
           (str label ", " act ": revoked as the removal was about to call " (pr-str point)
                "; the session was already over when the removal moved the generation"))))))

(deftest an-address-confirmed-again-while-it-is-being-removed-is-removed-all-the-same
  ;; Its link was issued while the address was still hers and no session has ended yet, so
  ;; the link is good until the removal moves the generation or drops it.
  (doseq [[point session generation signed-in]
          [[[:detach-identifier! 1] [:writes {:ab/generation 1 :ab/signed-in-at landed-back}] 1 true]
           [[:drop-challenges! 1] :ends 2 false]
           [[:identifiers-of 1] :ends 2 false]
           [[:drop-challenges! 2] :ends 2 false]
           [[:drop-attach-challenges! 1] :ends 2 false]]]
    (on-stores
     (fn [label inner register!]
       (let [answered (atom [])
             seen     (removal inner register! :remove point
                               (fn [c who token]
                                 (swap! answered conj (ceremony/redeem-attach! c who token nil))
                                 (run! #(ceremony/issue! c % nil) [ada bob])))]
         (is (= {:sent 2 :good []} (meta seen))
             (str label ", " (pr-str point) ": the sign-in links asked for meanwhile, for either address, are dropped"))
         (is (= {:fired 1 :location "/addresses?ab=removed" :session session :rotated (when signed-in true)
                 :generation generation :left [[ada] 1] :signed-in signed-in}
                seen)
             (str label ": confirmed as the removal was about to call " (pr-str point)
                  "; once it was gone, whoever put it back is signed out with everybody else"))
         (is (= [:attached] @answered) (str label ", " (pr-str point) ": witness: it was hers again at that moment"))))))
  (on-stores
   (fn [label inner register!]
     (let [answered (atom [])]
       (is (= [[[ada] 1] 1 [nil]]
              [(:left (removal inner register! :remove [:bump-generation! 1]
                               (fn [c who token] (swap! answered conj (ceremony/redeem-attach! c who token nil)))))
               (store/generation inner (store/subject-for inner ada)) @answered])
           (str label ": after the links are dropped there is none to confirm")))))
  (on-stores
   (fn [label inner register!]
     (is (= "the drop failed"
            (try (removal inner register! :remove [:drop-challenges! 1]
                          (fn [c who token] (ceremony/redeem-attach! c who token nil) (throw (ex-info "the drop failed" {}))))
                 (catch clojure.lang.ExceptionInfo e (ex-message e))))
         (str label ": a failure reaches the caller"))
     (let [ada-s (store/subject-for inner ada)]
       (is (= [[ada] 2] [(vec (store/identifiers-of inner ada-s)) (store/generation inner ada-s)])
           (str label ": and the address that came back just before it was removed, and everybody signed out, all the same"))))))

(deftest a-revocation-before-the-live-check-leaves-nothing-to-remove
  (doseq [act (keys removals)]
    (on-stores
     (fn [label inner register!]
       (is (= {:fired 1 :location "/login?next=%2Faddresses" :session nil :rotated nil :generation 1 :left [[ada bob] 1] :signed-in false}
              (removal inner register! act [:generation 1]))
           (str label ", " act ": sent to sign in, and nothing was removed"))))))

;; --- an address being attached (SPEC §18) ----------------------------------------------

(defn- attaching
  "Ada, at generation 0, confirms the link that attaches `bob`, with a whole `revoke!`
  landing at `point`. `wrap` is what the ceremony is given in place of the store."
  [inner register! wrap point]
  (let [ada-s  (register! ada)
        fired  (atom 0)
        log    (atom [])
        sent   (atom [])
        config {:deliver! (fn [_ _]) :notify! (fn [to message _] (swap! sent conj [to message])) :clock (constantly now)
                :link {:base-url "https://x.test" :redeem-path "/entrar" :attach-path "/sumar"}}
        plain  (ceremony/ceremony (assoc config :store inner))
        c      (ceremony/ceremony (assoc config :store (revoking-at (wrap inner) log point #(ceremony/revoke! plain ada-s) fired)))
        _      (ceremony/issue-attach! plain ada-s bob nil)
        token  (abt/token-of (:ab/link (second (peek @sent))))
        _      (reset! sent [])
        answer (ceremony/redeem-attach! c ada-s token nil)
        calls  (abt/calls log)]
    {:answer     answer
     :fired      @fired
     :calls      calls
     :holder     (cond (nil? (store/subject-for inner bob)) nil (= ada-s (store/subject-for inner bob)) :ada :else :somebody-else)
     :generation (store/generation inner ada-s)
     :told       (mapv (fn [[to m]] [to (:ab/kind m)]) @sent)
     :again      (ceremony/redeem-attach! plain ada-s token nil)}))

(deftest a-revocation-landing-once-an-attach-link-is-taken-leaves-the-address-unattached
  (on-stores
   (fn [label inner register!]
     (is (= {:answer :attached :fired 0 :calls [:generation :take-attach-challenge! :attach-identifier-at! :primary-of]
             :holder :ada :generation 0 :told [[ada :attached]] :again nil}
            (attaching inner register! identity nil))
         (str label ": witness: with no revocation it is attached, and the primary told"))))
  (doseq [[point calls why] [[[:take-attach-challenge! 1] [:generation :take-attach-challenge!] "before it is taken: the link is gone"]
                             [[:attach-identifier-at! 1] [:generation :take-attach-challenge! :attach-identifier-at!]
                              "once it is taken: the session that asked is over, and its address is not written"]]]
    (on-stores
     (fn [label inner register!]
       (is (= {:answer nil :fired 1 :calls calls :holder nil :generation 1 :told [] :again nil}
              (attaching inner register! identity point))
           (str label ": a revocation " why)))))
  (on-stores
   (fn [label inner register!]
     (is (= {:answer :attached :fired 1 :calls [:generation :take-attach-challenge! :attach-identifier-at! :primary-of]
             :holder :ada :generation 1 :told [[ada :attached]] :again nil}
            (attaching inner register! identity [:primary-of 1]))
         (str label ": one that lands after the write finds it attached: an address survives it, and the primary is told")))))

(deftest a-store-without-AttachAt-attaches-it-all-the-same--under-this-harness
  (on-stores
   (fn [label inner register!]
     (is (not (satisfies? store/AttachAt (without-peek inner))) "witness: the control's store has no AttachAt")
     (is (= {:answer :attached :fired 1 :calls [:generation :take-attach-challenge! :attach-identifier! :primary-of]
             :holder :ada :generation 1 :told [[ada :attached]] :again nil}
            (attaching inner register! without-peek [:attach-identifier! 1]))
         (str label ": the hole AttachAt closes. If this stops attaching, the harness fires nowhere"
              " and the rows above prove nothing")))))
