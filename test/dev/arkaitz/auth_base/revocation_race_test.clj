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

(defn- without-peek [with-peek]
  (reify
    store/Store
    (put-challenge! [this t i e] (store/put-challenge! with-peek t i e) this)
    (take-challenge! [_ t] (store/take-challenge! with-peek t))
    (subject-for [_ i] (store/subject-for with-peek i))
    (generation [_ s] (store/generation with-peek s))
    (bump-generation! [_ s] (store/bump-generation! with-peek s))
    store/Challenges
    (identifiers-of [_ s] (store/identifiers-of with-peek s))
    (drop-challenges! [_ ids] (store/drop-challenges! with-peek ids))))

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
