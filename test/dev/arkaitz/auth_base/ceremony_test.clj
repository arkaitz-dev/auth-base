(ns dev.arkaitz.auth-base.ceremony-test
  "The ceremony's tests. Nothing here sleeps: the clock is an atom shared by
  the ceremony and the store, so expiry is exercised by moving it.

  The load-bearing fixture is `abt/recording`, a store that logs every call
  and can be told to refuse one — see that namespace for why it has to exist.

  **What these tests do not prove: timing equality.** It is not measured, and
  a test over wall-clock deltas is a flake generator. What stands in its place
  is stronger where it can be: `issue!` provably has no branch on knowledge,
  because the store records every question and there is none. The remaining
  timing is `deliver!`'s, and that is the host's."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.tools.logging.test :as lt]
            [dev.arkaitz.auth-base :as auth]
            [dev.arkaitz.auth-base.ceremony :as ceremony]
            [dev.arkaitz.auth-base.store :as store]
            [dev.arkaitz.auth-base.testing :as abt])
  (:import [clojure.lang ExceptionInfo]
           [java.util Locale]
           [java.util.concurrent CountDownLatch TimeUnit]
           [java.util.concurrent.atomic AtomicBoolean]))

(defn- without-peek
  "`inner` as a store written before 0.22.0: the two required protocols, and no `Peek`."
  [inner]
  (reify
    store/Store
    (put-challenge! [this t i e] (store/put-challenge! inner t i e) this)
    (take-challenge! [_ t] (store/take-challenge! inner t))
    (subject-for [_ i] (store/subject-for inner i))
    (generation [_ s] (store/generation inner s))
    (bump-generation! [_ s] (store/bump-generation! inner s))
    store/Challenges
    (identifiers-of [_ s] (store/identifiers-of inner s))
    (drop-challenges! [_ ids] (store/drop-challenges! inner ids))))

(defn- fixture
  "A ceremony over a recording store, with the clock, the log and the
  deliveries the test reads. Non-default values throughout, so a handler or a
  ceremony that ignored its configuration could not coincide with the test."
  [{:keys [subjects bootstrap forbid deliver! deliver-with-request! ttl-ms normalise on-unknown registers old-store?]}]
  (let [clock      (atom 1000)
        log        (atom [])
        deliveries (atom [])
        inner      (store/in-memory {:subjects subjects :clock #(deref clock)})
        recorder   (abt/recording (if old-store? (without-peek inner) inner) log (or forbid #{}))]
    {:clock      clock
     :log        log
     :deliveries deliveries
     :inner      inner
     :ceremony   (ceremony/ceremony
                  (cond-> {:store     recorder
                           :deliver!  (when-not deliver-with-request!
                                        (or deliver! (fn [id link] (swap! deliveries conj [id link]))))
                           :deliver-with-request! deliver-with-request!
                           :link      {:base-url "https://x.test" :redeem-path "/entrar"}
                           :ttl-ms    (or ttl-ms 500)
                           :clock     #(deref clock)
                           :bootstrap (or bootstrap [])}
                    normalise (assoc :normalise normalise)
                    ;; Into the SAME log the store writes to, and recorded before it
                    ;; answers, for `abt/recording`'s own reason: a hook that throws
                    ;; must still show that it was asked. One ordered log is what lets a
                    ;; test say the hook was asked *last*, rather than only that it was
                    ;; asked — and what makes an exact vector equality refuse an extra
                    ;; entry in any position.
                    on-unknown (assoc :on-unknown
                                      (fn [identifier]
                                        (swap! log conj [:on-unknown identifier])
                                        (on-unknown identifier)))
                    ;; A hook that does what the contract asks: it writes the account
                    ;; into the store and answers what the store will answer from then on.
                    (some? registers) (assoc :on-unknown
                                             (fn [identifier]
                                               (swap! log conj [:on-unknown identifier])
                                               (swap! (.-state inner) assoc-in [:subjects identifier] registers)
                                               registers))))}))


;; What a redemption asks, in order and in full (since 0.22.0): whose link it is and that
;; subject's generation while the link is still there, then the link itself.

(defn- signs-in [token identifier subject]
  [[:challenge-identifier token] [:subject-for identifier] [:generation subject] [:take-challenge! token]])

(defn- finds-nobody [token identifier]
  [[:challenge-identifier token] [:subject-for identifier] [:take-challenge! token] [:subject-for identifier]])

(defn- registers-as [token identifier subject]
  (conj (finds-nobody token identifier) [:on-unknown identifier] [:subject-for identifier] [:generation subject]))

(defn- finds-no-link [token]
  [[:challenge-identifier token] [:take-challenge! token]])

;; --- construction ---------------------------------------------------------

(defn- refused [config]
  (try (ceremony/ceremony config)
       (catch ExceptionInfo e [(:config-key (ex-data e)) (:value (ex-data e))])))

(def ^:private valid
  {:store    (store/in-memory)
   :deliver! (fn [_ _])
   :link     {:base-url "https://x.test" :redeem-path "/entrar"}})

(deftest ceremony-names-the-key-of-every-malformed-option
  (is (map? (ceremony/ceremony valid))
      "precondition: the baseline is valid, so each failure below is the key it mutated")
  (doseq [[label bad expected]
          [["a store that is not one"        {:store "nope"}          [[:store] java.lang.String]]
           ["a deliver! that is not a fn"    {:deliver! "mail"}       [[:deliver!] "mail"]]
           ["a link that is not a map"       {:link "https://x.test"} [[:link] "https://x.test"]]
           ["a base-url with a trailing /"   {:link {:base-url "https://x.test/" :redeem-path "/entrar"}}
                                             [[:link :base-url] "https://x.test/"]]
           ["a base-url with no scheme"      {:link {:base-url "x.test" :redeem-path "/entrar"}}
                                             [[:link :base-url] "x.test"]]
           ["a redeem-path with no leading /" {:link {:base-url "https://x.test" :redeem-path "entrar"}}
                                             [[:link :redeem-path] "entrar"]]
           ["a redeem-path with a trailing /" {:link {:base-url "https://x.test" :redeem-path "/entrar/"}}
                                             [[:link :redeem-path] "/entrar/"]]
           ["a ttl of zero"                  {:ttl-ms 0}              [[:ttl-ms] 0]]
           ["a negative ttl"                 {:ttl-ms -1}             [[:ttl-ms] -1]]
           ["a fractional ttl"               {:ttl-ms 1.5}            [[:ttl-ms] 1.5]]
           ["a clock that is not a fn"       {:clock 5}               [[:clock] 5]]
           ;; The mistake CLAUDE.md names: a library that knows a file name
           ;; can look for it, and then the working directory decides who is
           ;; an administrator. A string is a collection of characters, so
           ;; without this check every one-letter address is a bootstrap.
           ["a bootstrap that is a filename" {:bootstrap "admins.edn"} [[:bootstrap] "admins.edn"]]
           ["a normalise that is not a fn"   {:normalise 5}           [[:normalise] 5]]
           ;; The value is pinned, not only the key: a `:value` of nil here would
           ;; mean the *unknown-option* guard fired instead, i.e. :on-unknown had
           ;; fallen out of `ceremony-keys` — a different defect wearing the same
           ;; key. `5` rather than a keyword, because `ifn?` accepts keywords,
           ;; maps and sets, exactly as the :normalise row above relies on.
           ["an on-unknown that is not a fn" {:on-unknown 5}          [[:on-unknown] 5]]
           ["an option nobody reads"         {:rate-limit {:limit 5}} [[:rate-limit] nil]]]]
    (is (= expected (refused (merge valid bad)))
        (str "refused, naming the key: " label)))
  ;; The rows above all use 5, which `fn?` and `ifn?` both reject — so without
  ;; this one, narrowing either guard to `fn?` would pass the whole table. A map
  ;; is a function of its keys and is an idiomatic :on-unknown, exactly the
  ;; latitude :normalise and :clock are given.
  (is (map? (ceremony/ceremony (assoc valid :on-unknown {"ada@x.test" {:id 1}})))
      "a map is accepted as :on-unknown: the guard is ifn?, not fn?")
  (is (map? (ceremony/ceremony (assoc valid :normalise {"ada@x.test" "ada@x.test"})))
      "and the same for :normalise, whose row above this one relies on the same latitude"))

(deftest a-map-is-called-as-:on-unknown-and-as-:normalise--not-merely-accepted-as-one
  ;; Accepting an `ifn?` at construction and then calling it behind a `fn?`
  ;; test is the same defect moved one line further in, and the two assertions
  ;; above cannot see it: a host that configures a map would get a hook that is
  ;; silently inert and this library's canon in place of its own. Both values
  ;; here are maps and the ceremony is built directly, because the fixture wraps
  ;; every hook in a function and would hide exactly what this is for.
  (let [log      (atom [])
        inner    (store/in-memory {})
        token    (str/join (repeat 43 "C"))
        ceremony (ceremony/ceremony
                  {:store      (abt/recording inner log)
                   :deliver!   (fn [_ _])
                   :link       {:base-url "https://x.test" :redeem-path "/entrar"}
                   :clock      (constantly 1000)
                   :normalise  {"  Ada@X.test " "canon"}
                   :on-unknown {"canon" {:id :from-a-map}}})]
    (store/put-challenge! inner token "  Ada@X.test " 1500)
    (reset! log [])
    ;; A map cannot write the account it answers with, so the check that follows a
    ;; hook's answer refuses it — and the refusal is the proof the map WAS called: a
    ;; hook that answered nothing is never checked.
    (is (= {:config-key [:on-unknown]}
           (try (ceremony/redeem! ceremony token) nil (catch ExceptionInfo e (ex-data e))))
        "the map answered as the hook, so the call site asks ifn? of it and not fn?")
    (is (= (conj (finds-nobody token "canon") [:subject-for "canon"]) @log)
        (str "and the store was asked under the map's own canon — the library's default would "
             "have spelled it \"ada@x.test\", which is the other half of the same narrowing"))))

;; --- issue ----------------------------------------------------------------

(deftest issue!-asks-the-store-nothing-about-the-identifier--known-or-unknown
  (let [{:keys [ceremony log deliveries]}
        (fixture {:subjects {"known@x.test" {:id 1}}
                  :forbid   #{:subject-for :generation}})]
    (testing "the recorder really does record — without this an empty call list
              below is what a recorder that logs nothing would produce"
      (is (nil? (ceremony/issue! ceremony "known@x.test")))
      (is (= [:put-challenge!] (abt/calls log))))
    (let [known-calls (abt/calls log)
          known-args  (first @log)]
      (reset! log [])
      (is (nil? (ceremony/issue! ceremony "unknown@x.test"))
          "an unknown identifier is answered with nothing at all, like a known one")
      (let [unknown-calls (abt/calls log)]
        ;; The invariant. `subject-for` and `generation` would also THROW here,
        ;; so a module that asked and swallowed the answer still shows the
        ;; question.
        (is (= [:put-challenge!] unknown-calls)
            "the store was asked to record a challenge and nothing else")
        (is (= known-calls unknown-calls)
            "and it was asked exactly the same thing for the known identifier")
        (is (= 2 (count @deliveries))
            "both identifiers were delivered to — so the comparison above is not
             a comparison of two nothings")
        (is (= [1500 1500] [(nth known-args 3) (nth (first @log) 3)])
            "both challenges expire at the clock plus the ttl, one number, no branch")
        (is (= [["known@x.test" (str "https://x.test/entrar/" (nth known-args 1))]
                ["unknown@x.test" (str "https://x.test/entrar/" (nth (first @log) 1))]]
               @deliveries)
            "and the link delivered carries the token that was stored")))))

(deftest issue!-refuses-an-identifier-that-is-not-a-non-blank-string--before-anything-is-minted-or-sent
  ;; The two shapes that arrive from a real form are first, because they are the
  ;; reason this check exists: `wrap-params` gives nil for an absent field and a
  ;; vector for a repeated one, and the default `normalise` would put both
  ;; through `str`. The store would then hold a challenge keyed on nil or on the
  ;; printed spelling of two addresses, `deliver!` would be handed the same, and
  ;; `:on-unknown` would be asked to make an account out of it.
  (let [{:keys [ceremony log deliveries]} (fixture {})]
    (doseq [[label value] [["nil, as an absent form field arrives"       nil]
                           ["the empty string, as an empty field does"   ""]
                           ["whitespace, which normalises to nothing"    "   "]
                           ["a vector, as a repeated field arrives"      ["ada@x.test" "someone@else.test"]]
                           ["a number"                                   5]
                           ["a keyword"                                  :ada]]]
      (reset! log [])
      (is (thrown-with-msg? ExceptionInfo #"issue! takes an identifier that is a non-blank string"
                            (ceremony/issue! ceremony value))
          (str "refused: " label))
      (is (= [] @log)
          (str "and refused before the store was touched, so no challenge row exists for it: " label))
      (is (= [] @deliveries)
          (str "and before anything was handed to deliver!: " label)))
    (is (nil? (ceremony/issue! ceremony "ada@x.test"))
        "control: an ordinary string still issues, so the refusals above are about the type")
    (is (= [:put-challenge!] (abt/calls log))
        "and that one did reach the store, which is what makes every empty log above mean something")))

(deftest issue!-refuses-a-control-character-or-a-line-separator--before-anything-is-stored-or-sent
  (let [{:keys [ceremony log deliveries]} (fixture {:subjects {"ada@x.test" {:id 1}}})]
    (doseq [id ["victim@x.test\r\nBcc: a@evil.test" "a@x.test\u0000" "a\tb@x.test" "a@x.test\u0085" "a@x.test\u009b"
                "a@x.test\u2028b" "a@x.test\u2029"]]
      (is (= "auth-base: issue! takes an identifier with no control characters"
             (try (ceremony/issue! ceremony id) nil (catch ExceptionInfo e (ex-message e))))
          (str (pr-str id) ": refused")))
    (is (= [[] []] [@log @deliveries]) "and nothing reached the store or the delivery")
    (ceremony/issue! ceremony "ada@x.test")
    (is (= [1 [:put-challenge!]] [(count @deliveries) (abt/calls log)]) "control: an ordinary address is issued")))

(deftest the-default-rule-lower-cases-the-same-on-every-jvm-locale
  ;; The JVM's default locale is process-wide, so it is set and restored around the one
  ;; call, and asserted to be doing what makes the case matter before the invariant is.
  (let [ceremony (:ceremony (fixture {}))
        before   (Locale/getDefault)]
    (try
      (Locale/setDefault (Locale. "tr" "TR"))
      (is (= "ı" (str/lower-case "I"))
          "precondition: under this default locale the plain lower-case of I is a dotless ı")
      (is (= "ada@ix.test" (ceremony/normalise ceremony "  ADA@IX.TEST "))
          "the ceremony's normal form is the same as on any other JVM: an i with its dot")
      (finally (Locale/setDefault before)))))

(deftest issue!-normalises-the-identifier-and-the-host-can-replace-the-rule
  (let [{:keys [ceremony log deliveries]} (fixture {:subjects {"ada@x.test" {:id 1}}})]
    (ceremony/issue! ceremony "  Ada@X.test ")
    (is (= "ada@x.test" (nth (first @log) 2))
        "the store was given the canonical form, not what was typed")
    (is (= {:id 1} (ceremony/redeem! ceremony (abt/token-of (second (first @deliveries)))))
        "so the link redeems to the account that already existed")
    (is (= [[:subject-for "ada@x.test"]] (filter #(= :subject-for (first %)) @log))
        "and the lookup used the canonical form too — normalised once, at both ends")
    ;; `subject-of` is public and a host may call it with whatever a person
    ;; typed. Through `redeem!` the identifier is already canonical — it was
    ;; normalised on the way in — so this is the only place a normalisation
    ;; missing there is visible at all.
    (reset! log [])
    (is (= {:id 1} (ceremony/subject-of ceremony "  Ada@X.test "))
        "and asking for a subject directly normalises what was typed too")
    (is (= [[:subject-for "ada@x.test"]] @log)
        "the store was asked about the canonical form, not the raw one"))
  (let [{:keys [ceremony log deliveries]} (fixture {:subjects {"ada@x.test" {:id 1}}
                                                    :normalise identity})]
    (ceremony/issue! ceremony "  Ada@X.test ")
    (is (= "  Ada@X.test " (nth (first @log) 2))
        "a host that passes :normalise identity gets exactly what was typed")
    (is (nil? (ceremony/redeem! ceremony (abt/token-of (second (first @deliveries)))))
        "which is a different account from ada@x.test, and there is none")))

(deftest a-delivery-that-throws-an-exception-is-logged-at-warn-by-domain-and-is-not-an-authentication-failure
  (let [thrown (ex-info "boom" {})
        {:keys [ceremony log]} (fixture {:subjects {"ada@x.test" {:id 1}}
                                         :deliver! (fn [_ _] (throw thrown))})
        err (java.io.StringWriter.)
        out (java.io.StringWriter.)]
    (lt/with-log
      (let [returned (binding [*err* err *out* out]
                       (ceremony/issue! ceremony "ada@x.test"))
            entries  (lt/the-log)]
        (is (nil? returned) "the caller is told nothing")
        (is (= [:put-challenge!] (abt/calls log))
            "and the challenge was recorded before delivery was attempted")
        (is (= [[:warn "dev.arkaitz.auth-base.ceremony" thrown "auth-base: delivery failed for an address at x.test"]]
               (mapv (juxt :level (comp str :logger-ns) :throwable :message) entries))
            "the operator is told once, at WARN, through tools.logging, with the exception as its cause")
        (is (not-any? #(str/includes? (str (:message %)) "ada") entries)
            "by the address's domain, never its local part")
        (is (= ["" ""] [(str err) (str out)]) "and nothing is printed around the host's logging")))
    (is (= {:id 1} (ceremony/redeem! ceremony (nth (first @log) 1)))
        "the link still works, because the failure was the transport's")))

(deftest a-delivery-failure-names-no-part-of-an-address-but-its-last-domain
  ;; The ceremony takes any string as an identifier, so the log line must hold for one
  ;; with no @, and for one with two, whose middle is still a local part.
  (doseq [[identifier expected] [["a@b@x.test" "auth-base: delivery failed for an address at x.test"]
                                 ["+34600000000" "auth-base: delivery failed for an identifier with no domain"]]]
    (let [{:keys [ceremony]} (fixture {:deliver! (fn [_ _] (throw (ex-info "boom" {})))})]
      (lt/with-log
        (ceremony/issue! ceremony identifier)
        (is (= [expected] (mapv :message (lt/the-log))) (pr-str identifier))))))

(deftest an-error-in-delivery-is-not-caught
  ;; SPEC §8, amended 2026-09-28: an Error is not a delivery failing — it propagates,
  ;; as it does through the other two libraries of this set.
  (let [thrown (AssertionError. "boom")
        {:keys [ceremony log]} (fixture {:subjects {"ada@x.test" {:id 1}}
                                         :deliver! (fn [_ _] (throw thrown))})]
    (lt/with-log
      (is (identical? thrown (try (ceremony/issue! ceremony "ada@x.test") ::returned
                                  (catch Throwable t t)))
          "the Error reaches the caller untouched")
      (is (= [] (lt/the-log)) "and is not logged as a delivery failure"))
    (is (= [:put-challenge!] (abt/calls log)) "the challenge had been recorded before")))

;; --- redeem ---------------------------------------------------------------

(deftest redeem!-yields-the-subject-once-and-a-malformed-token-never-reaches-the-store
  (let [{:keys [ceremony log deliveries]} (fixture {:subjects {"ada@x.test" {:id 1}}})]
    (ceremony/issue! ceremony "ada@x.test")
    (let [token (abt/token-of (second (first @deliveries)))]
      (is (= {:id 1} (ceremony/redeem! ceremony token))
          "the first redemption yields the subject — the witness for every nil below")
      (is (nil? (ceremony/redeem! ceremony token))
          "and the second yields nothing, however soon it comes")
      (reset! log [])
      (is (nil? (ceremony/redeem! ceremony (str/join (repeat 43 "A"))))
          "a well-formed token the store never held yields nothing")
      (is (= [:challenge-identifier :take-challenge!] (abt/calls log))
          "control: a well-formed token does reach the store, so an empty log below means something")
      (doseq [[label value]
              [["nil"                    nil]
               ["the empty string"       ""]
               ["a word"                 "not-a-token"]
               ["one character short"    (subs token 1)]
               ["one character long"     (str token "A")]
               ["base64's own alphabet"  (str (subs token 1) "+")]
               ["a path separator"       (str token "/x")]
               ["a vector, as wrap-params yields for a repeated parameter" [token token]]]]
        (reset! log [])
        (is (nil? (ceremony/redeem! ceremony value))
            (str "refused: " label))
        (is (= [] @log)
            (str "and it never reached the store, which is entitled to bounded keys: " label))))))

(deftest redeem!-refuses-at-expires-at--and-the-ceremony-and-the-store-draw-the-same-line
  (let [{:keys [ceremony clock log deliveries]} (fixture {:subjects {"ada@x.test" {:id 1}}})
        ;; Always issued at 1000, so every token's boundary is the same 1500.
        ;; Issuing at whatever the clock happens to hold is how a boundary test
        ;; quietly stops testing the boundary.
        issue-at-1000 (fn [] (reset! clock 1000)
                        (ceremony/issue! ceremony "ada@x.test")
                        (abt/token-of (second (last @deliveries))))
        a (issue-at-1000)]
    (is (= 1500 (nth (first @log) 3))
        "precondition: issued at 1000 with a ttl of 500, so the boundary is 1500")
    (reset! clock 1499)
    (is (= {:id 1} (ceremony/redeem! ceremony a))
        "one millisecond before the boundary the link works")
    (let [b (issue-at-1000)]
      (reset! clock 1500)
      (reset! log [])
      (is (nil? (ceremony/redeem! ceremony b))
          "and at the boundary itself it does not: a challenge lives *until* expires-at")
      (is (= (signs-in b "ada@x.test" {:id 1}) @log)
          "the store still handed the row over — the refusal is the ceremony's policy, not the store's")
      (reset! clock 1499)
      (is (nil? (ceremony/redeem! ceremony b))
          "and the expired attempt consumed it, so winding the clock back changes nothing"))
    ;; The two sides must agree, or at exactly one millisecond a token is
    ;; 'valid' to the ceremony and 'gone' to the store.
    (let [c (issue-at-1000)]
      (reset! clock 1499)
      (ceremony/issue! ceremony "someone@else.test")   ; any put prunes
      (is (= {:id 1} (ceremony/redeem! ceremony c))
          "at 1499 the store keeps the row and the ceremony accepts it"))
    (let [d (issue-at-1000)]
      (reset! clock 1500)
      (ceremony/issue! ceremony "someone@else.test")
      (is (nil? (ceremony/redeem! ceremony d))
          "at 1500 the store has pruned it, and the ceremony would have refused it anyway"))))

;; --- on-unknown -----------------------------------------------------------

(def ^:private minted-by-hook
  "A shape no seeded subject and no bootstrap identity can produce, so a
  redemption that answers with it could only have been answered by the hook."
  {:id :minted-by-hook})

(deftest redeem!-asks-:on-unknown-only-when-it-is-configured--and-with-the-canonical-identifier
  ;; The raw spelling is planted straight onto the store rather than issued,
  ;; and that arrangement is the whole test. `issue!` normalises before it
  ;; writes, so a row that arrived through it already holds the canonical form
  ;; and `redeem!`'s own normalise call is idempotent on that path — it could
  ;; be deleted with every other test still green. The row is the store's word,
  ;; and the store is a port this library does not write alone.
  (let [token (str/join (repeat 43 "A"))
        raw   "  Ada@X.test "]
    (testing "absent, an identifier with no record is nobody, exactly as before the key existed"
      (let [{:keys [ceremony log inner]} (fixture {:bootstrap []})]
        (store/put-challenge! inner token raw 1500)
        (reset! log [])
        (is (nil? (ceremony/redeem! ceremony token))
            "no hook, no answer: the redemption yields nothing")
        (is (= (finds-nobody token "ada@x.test") @log)
            "and nobody else was asked: the store, before the link was taken and after")))
    (testing "present, its answer is the subject — asked once, after the store, canonically, and checked against the store"
      (let [{:keys [ceremony log inner]}
            (fixture {:bootstrap [] :registers minted-by-hook})]
        (store/put-challenge! inner token raw 1500)
        (reset! log [])
        (is (= minted-by-hook (ceremony/redeem! ceremony token))
            "what the host's hook answered is what the redemption yields")
        (is (= (registers-as token "ada@x.test" minted-by-hook) @log)
            (str "asked after the store had its say, and with \"ada@x.test\" rather than the "
                 (pr-str raw) " the row holds: a hook handed the raw spelling registers a "
                 "second account for the same person the next time they type it differently"))))
    (testing "and canonical means the HOST's rule, not this library's default"
      ;; Without this block both readings agree — no other fixture here sets
      ;; :normalise, so the configured rule *is* the default and swapping one
      ;; for the other changes nothing observable. The invariant is not "the
      ;; hook gets the default canon", it is "the hook gets the same string
      ;; `subject-for` was asked about", and only a non-default rule can say so.
      (let [{:keys [ceremony log inner]}
            (fixture {:bootstrap  []
                      :normalise  (fn [id] (str "host:" (str/trim (str id))))
                      :registers minted-by-hook})]
        (store/put-challenge! inner token raw 1500)
        (reset! log [])
        (is (= minted-by-hook (ceremony/redeem! ceremony token))
            "the host's rule does not change who answers")
        (is (= (registers-as token "host:Ada@X.test" minted-by-hook)
               @log)
            (str "and the hook is handed exactly what the store was asked about — a hook given "
                 "this library's default while the store was asked the host's form would look for "
                 "one person and register another"))))))

(deftest redeem!-never-asks-:on-unknown-when-a-subject-exists--a-record--false--or-a-bootstrap-identity
  (let [{:keys [ceremony log deliveries]}
        (fixture {:subjects   {"ada@x.test" {:id 1} "f@x.test" false}
                  :bootstrap  ["admin@x.test"]
                  :registers minted-by-hook})
        redeem (fn [identifier]
                 (ceremony/issue! ceremony identifier)
                 (let [token (abt/token-of (second (last @deliveries)))]
                   (reset! log [])
                   [(ceremony/redeem! ceremony token) token]))]
    ;; First, and in this same fixture with this same hook: without a witness
    ;; that [:on-unknown …] can reach this log at all, every empty tail below is
    ;; precisely what a wrapper that recorded nothing would produce.
    (let [[subject token] (redeem "nobody@x.test")]
      (is (= minted-by-hook subject)
          "control: with no record and no bootstrap entry, the hook is asked and its answer stands")
      (is (= (registers-as token "nobody@x.test" minted-by-hook) @log)
          "control: and the call shows in this log, so an absence below is an absence"))
    (let [[subject token] (redeem "ada@x.test")]
      (is (= {:id 1} subject)
          "a record wins")
      (is (= (signs-in token "ada@x.test" {:id 1}) @log)
          "and the hook is not asked at all — not asked and its answer discarded, not asked"))
    (let [[subject token] (redeem "f@x.test")]
      (is (false? subject)
          "false is a subject like any other, and it comes back as false")
      (is (= (signs-in token "f@x.test" false) @log)
          (str "and the hook is not asked: an `if-let` where `if-some` belongs would read this "
               "existing account as nobody and hand the host a second one to create")))
    (let [[subject token] (redeem "admin@x.test")]
      (is (= {:ab/identifier "admin@x.test" :ab/bootstrap? true} subject)
          "a bootstrap identity is a subject too (SPEC §12)")
      (is (= (signs-in token "admin@x.test" subject) @log)
          "and it is settled before the hook is reached"))))

(deftest redeem!-yields-nothing-when-:on-unknown-declines--and-the-challenge-is-still-spent
  (let [{:keys [ceremony log inner deliveries]}
        (fixture {:bootstrap [] :on-unknown (constantly nil)})]
    (ceremony/issue! ceremony "nobody@x.test")
    (let [token (abt/token-of (second (last @deliveries)))]
      (reset! log [])
      (is (nil? (ceremony/redeem! ceremony token))
          "a host that declines to register anyone is answered with nothing")
      (is (= (conj (finds-nobody token "nobody@x.test") [:on-unknown "nobody@x.test"]) @log)
          (str "and the hook WAS asked — without this entry the nil above is indistinguishable "
               "from the feature not being there at all"))
      ;; The clock is not touched anywhere in this test, so the nil below is a
      ;; spent challenge and never an expiry; this read is what says so from the
      ;; store's own side rather than inferring it from a log.
      (is (nil? (get-in (deref (.-state inner)) [:challenges token]))
          "and the challenge is gone: declining to register is not a reason to leave a link alive")
      (reset! log [])
      (is (nil? (ceremony/redeem! ceremony token))
          "so a second attempt on the same link yields nothing")
      (is (= (finds-no-link token) @log)
          "and stops at the store, which has no row to hand over and no hook to ask"))))

(deftest redeem!-never-asks-:on-unknown-for-a-redemption-that-failed
  ;; No :subjects at all: with a record for this address the hook would be
  ;; unreachable by every path below and every absence would be vacuous.
  (let [{:keys [ceremony clock log inner deliveries]}
        (fixture {:bootstrap [] :registers minted-by-hook})
        never-held (str/join (repeat 43 "B"))]
    (ceremony/issue! ceremony "nobody@x.test")
    (let [control (abt/token-of (second (last @deliveries)))]
      (reset! log [])
      (is (= minted-by-hook (ceremony/redeem! ceremony control))
          "control: a valid token for this identifier does reach the hook")
      (is (= (registers-as control "nobody@x.test" minted-by-hook) @log)
          "control: so every absence below is an absence"))
    (reset! clock 1000)
    ;; Another address: the control has just registered the first one.
    (ceremony/issue! ceremony "late@x.test")
    (let [expired (abt/token-of (second (last @deliveries)))]
      ;; Checked before the index below, so a shorter entry — which is what a hook
      ;; called from somewhere it should not be would append — reds saying the log
      ;; holds something else, rather than throwing IndexOutOfBounds under a
      ;; message about a ttl.
      (is (= :put-challenge! (first (last @log)))
          "precondition: the last thing the log saw is the issue above")
      (is (= 1500 (nth (last @log) 3))
          "precondition: issued at 1000 with a ttl of 500, so the boundary is 1500")
      (reset! clock 1500)
      (is (some? (get-in (deref (.-state inner)) [:challenges expired]))
          (str "precondition: the row is still there at the moment of the attempt — the store"
               " prunes only on a put, and a row already gone would produce the very same log"
               " below without ever entering the branch this case is about"))
      (reset! log [])
      (is (nil? (ceremony/redeem! ceremony expired))
          "an expired link yields nothing")
      (is (= [[:challenge-identifier expired] [:subject-for "late@x.test"] [:take-challenge! expired]] @log)
          "and registers nobody: the hook sits behind the expiry, not beside it")
      (reset! clock 1499)
      (reset! log [])
      (is (nil? (ceremony/redeem! ceremony expired))
          "and the expired attempt spent it, so winding the clock back changes nothing")
      (is (= (finds-no-link expired) @log)
          "still no hook, and now not even a row"))
    (reset! log [])
    (is (nil? (ceremony/redeem! ceremony never-held))
        "a well-formed token the store never held yields nothing")
    (is (= (finds-no-link never-held) @log)
        (str "and registers nobody: a hook reached on a token the store never vouched for is"
             " an account for anyone who can type 43 characters"))
    (doseq [[label value] [["a word" "not-a-token"] ["nil" nil]]]
      (reset! log [])
      (is (nil? (ceremony/redeem! ceremony value))
          (str "refused: " label))
      (is (= [] @log)
          (str "and reached neither the store nor the hook: " label)))))

(deftest issue!-never-asks-:on-unknown--the-oldest-rule-here-survives-the-newest-key
  ;; SPEC §11, and the first thing this namespace's own docstring says: `issue!`
  ;; never asks whether an identifier is known, not once, because a branch there
  ;; is an oracle for whoever can type addresses into a login form. A key that
  ;; let `issue!` acquire one would put the enumeration back exactly where the
  ;; ceremony took it out — and every other test in this section clears the log
  ;; AFTER issuing, so without this one that hook would leave no trace any of
  ;; them could read. The pre-existing anti-enumeration test cannot see it
  ;; either: it configures no hook at all.
  (let [{:keys [ceremony log]}
        (fixture {:subjects {"known@x.test" {:id 1}} :registers minted-by-hook})]
    ;; Spelled raw, so the canonical assertion below is not comparing a string
    ;; with itself: normalising is a no-op on an address that already arrived
    ;; canonical, and `issue!` losing its `normalise` call would be invisible here.
    (doseq [[label identifier expected] [["a known address" "  Known@X.test " "known@x.test"]
                                         ["an unknown one"  "  Nobody@X.test " "nobody@x.test"]]]
      (reset! log [])
      (is (nil? (ceremony/issue! ceremony identifier))
          (str "issuing answers nothing, as it always did: " label))
      ;; The method names, not the whole entry: reading the token back out of the
      ;; log to put it in the expected value would compare it with itself, and
      ;; the claim here is about which questions were asked, not which token.
      (is (= [:put-challenge!] (abt/calls log))
          (str "and it asks one thing only — it looks nobody up and it registers nobody: " label))
      (is (= expected (nth (first @log) 2))
          (str "under the canonical spelling, as it always did: " label)))))

;; --- one mailbox, one account (0.17.0) ------------------------------------------
;; Every expected value is a literal: computing it through Normalizer or lower-case would
;; compare the rule with itself. The NFD spelling is built with explicit combining marks,
;; and its witness says it differs from the NFC literal before anything normalises it.

(def ^:private nfc-ana "ana@\u00f1and\u00fa.es")
(def ^:private nfd-ana "ana@n\u0303andu\u0301.es")

(deftest one-mailbox-is-one-account--two-mailboxes-stay-two--end-to-end
  (is (and (not= nfd-ana nfc-ana) (= [14 12] [(count nfd-ana) (count nfc-ana)]))
      "witness: the decomposed spelling is not the composed one as typed")
  (doseq [[label seed typed id delivered]
          [["a decomposed domain" {nfc-ana {:id 1}} nfd-ana 1 nfc-ana]
           ["the domain typed in punycode, upper-cased" {nfc-ana {:id 1}} "ANA@XN--AND-6MA2C.ES" 1 nfc-ana]
           ["control: plain ASCII" {"ada@x.test" {:id 7}} "Ada@X.test" 7 "ada@x.test"]
           ;; Two mailboxes a provider may keep apart: each typed spelling reaches its own.
           ["\u00df is not ss" {"a@fass.de" {:id 2} "a@fa\u00df.de" {:id 3}} "A@Fa\u00df.de" 3 "a@fa\u00df.de"]
           ["the \ufb01 ligature is not fi" {"file@x.test" {:id 4} "\ufb01le@x.test" {:id 5}} "\ufb01le@x.test" 5 "\ufb01le@x.test"]
           ;; IDNA2003 cannot round-trip this label, so it stays as typed (lower-cased).
           ["an undecodable label" {"a@fa\u00df.de" {:id 3} "a@xn--fa-hia.de" {:id 6}} "a@XN--FA-HIA.de" 6 "a@xn--fa-hia.de"]]]
    (let [{:keys [ceremony deliveries]} (fixture {:subjects seed})]
      (ceremony/issue! ceremony typed)
      (let [[to link] (peek @deliveries)]
        (is (= delivered to) (str label ": the link went to the canonical spelling"))
        (is (= [{:id id} {:id id}] [(ceremony/redeem! ceremony (abt/token-of link)) (ceremony/subject-of ceremony typed)])
            (str label ": redeemed and looked up as the account seeded under " (pr-str delivered)))))))

(deftest the-default-rule-is-this-table--and-idempotent
  (let [{:keys [ceremony]} (fixture {})]
    (doseq [[typed expected] [["  Ana@\u00d1and\u00fa.ES " nfc-ana]
                              [nfd-ana nfc-ana]
                              ["ANA@XN--AND-6MA2C.ES" nfc-ana]
                              ["a@xn--and-6ma2c.es" "a@\u00f1and\u00fa.es"]
                              ["a@b@xn--and-6ma2c.es" "a@b@\u00f1and\u00fa.es"]
                              ["a@xn--and-6ma2c.xn--and-6ma2c.es" "a@\u00f1and\u00fa.\u00f1and\u00fa.es"]
                              ["a@xn--and-6ma2c.es." "a@\u00f1and\u00fa.es."]
                              ;; Only the domain: a local part, or no `@` at all, is never decoded.
                              ["xn--and-6ma2c.b@x.test" "xn--and-6ma2c.b@x.test"]
                              ["xn--and-6ma2c" "xn--and-6ma2c"]
                              ["a@x..y" "a@x..y"]
                              ["a@" "a@"]
                              ;; The "never" side: a casefold, NFKC or raw-decode mutant reds here.
                              ["a@xn--fa-hia.de" "a@xn--fa-hia.de"]
                              ["a@fa\u00df.de" "a@fa\u00df.de"]
                              ["\ufb01le@x.test" "\ufb01le@x.test"]
                              ["plain" "plain"]]]
      (let [out (auth/normalise ceremony typed)]
        (is (= expected out) (str (pr-str typed) " is " (pr-str expected)))
        (is (= out (auth/normalise ceremony out)) (str (pr-str typed) ": normalising its form again changes nothing"))))))

(deftest subject-of-never-asks-:on-unknown--registering-belongs-to-redemption-and-to-nothing-else
  ;; `subject-of` is public, and the whole safety argument for this key is that
  ;; it is asked at the one moment a secret only its holder could hold has
  ;; already vouched for the address. A hook reachable through here would mint
  ;; an account for anything a stranger types into a form — no token, nothing
  ;; attested — and would do it while producing the very same log the redemption
  ;; tests expect, which is why reading those is not enough to rule it out.
  (let [{:keys [ceremony log]}
        (fixture {:subjects {"known@x.test" {:id 1}} :registers minted-by-hook})]
    (is (= {:id 1} (ceremony/subject-of ceremony "known@x.test"))
        "control: subject-of does answer, in this fixture, with this hook configured")
    (reset! log [])
    (is (nil? (ceremony/subject-of ceremony "nobody@x.test"))
        "and an address with no record is nobody — it does not become somebody by being asked about")
    (is (= [[:subject-for "nobody@x.test"]] @log)
        "which the log says outright: the store was asked, the hook was not")))

(deftest redeem!-carries-:on-unknown's-answer-back-unchanged--false-included--and-never-swallows-its-throw
  (let [redeem-with (fn [options]
                      (let [{:keys [ceremony deliveries]} (fixture (assoc options :bootstrap []))]
                        (ceremony/issue! ceremony "nobody@x.test")
                        (ceremony/redeem! ceremony (abt/token-of (second (last @deliveries))))))]
    (is (= minted-by-hook (redeem-with {:registers minted-by-hook}))
        "control: an ordinary answer comes back, so the false below is not a nil wearing a costume")
    (is (false? (redeem-with {:registers false}))
        (str "false is a subject on the way out as well as on the way in: this suite insists on it "
             "when the STORE says false, and a `when-let` around the hook would drop it just as "
             "quietly on this side"))
    (is (thrown-with-msg? ExceptionInfo #"the host's registration failed"
                          (redeem-with {:on-unknown (fn [_] (throw (ex-info "the host's registration failed" {})))}))
        (str "and a hook that throws throws: a registration that hit a constraint must reach the "
             "host as a failure, never be caught here and answered as nobody"))))

(deftest redeem!-does-not-turn-a-store-failure-into-a-registration
  ;; A `try` around the store's answer would read a transient outage as "this
  ;; person does not exist" and ask the host to create them again — duplicate
  ;; accounts out of a blip, with nothing anywhere saying why.
  (let [{:keys [ceremony log deliveries inner]}
        (fixture {:subjects   {"ada@x.test" {:id 1}}
                  :forbid     #{:subject-for}
                  :registers minted-by-hook})]
    (ceremony/issue! ceremony "ada@x.test")
    (let [token (abt/token-of (second (last @deliveries)))]
      (reset! log [])
      (is (thrown-with-msg? ExceptionInfo #"the test forbids :subject-for"
                            (ceremony/redeem! ceremony token))
          "the store's failure reaches the caller rather than being answered around")
      (is (= [[:challenge-identifier token] [:subject-for "ada@x.test"]] @log)
          "and the hook was never asked: the question shows in the log, a registration does not")
      (is (some? (get-in (deref (.-state inner)) [:challenges token]))
          "and the link is not spent on the outage: it works once the store does"))))

(deftest a-store-written-before-Peek-signs-in-registers-and-fails-as-it-did
  (let [redeem (fn [{:keys [ceremony log deliveries]} identifier]
                 (ceremony/issue! ceremony identifier)
                 (let [token (abt/token-of (second (last @deliveries)))]
                   (reset! log [])
                   [(try (ceremony/redeem-detail! ceremony token) (catch ExceptionInfo e (ex-message e)))
                    (map #(if (= token (second %)) (first %) %) @log)]))
        config {:old-store? true
                :subjects   {"ada@x.test" {:id 1} "f@x.test" false}
                :bootstrap  ["admin@x.test"]
                :registers  minted-by-hook}
        admin  {:ab/identifier "admin@x.test" :ab/bootstrap? true}]
    (doseq [[identifier subject] [["ada@x.test" {:id 1}] ["f@x.test" false] ["admin@x.test" admin]]]
      (is (= [{:ab/subject subject :ab/generation 0 :ab/registered? false}
              [:take-challenge! [:subject-for identifier] [:generation subject]]]
             (redeem (fixture config) identifier))
          (str identifier ": signed in, and the hook not asked")))
    (is (= [{:ab/subject minted-by-hook :ab/generation 0 :ab/registered? true}
            [:take-challenge! [:subject-for "new@x.test"] [:on-unknown "new@x.test"] [:subject-for "new@x.test"]
             [:generation minted-by-hook]]]
           (redeem (fixture config) "new@x.test"))
        "an unknown address is registered")
    (is (= ["the test forbids :subject-for" [:take-challenge! [:subject-for "ada@x.test"]]]
           (redeem (fixture (assoc config :forbid #{:subject-for})) "ada@x.test"))
        "a store that fails is a failure, never a registration")))

;; --- bootstrap ------------------------------------------------------------

(deftest bootstrap-enters-with-no-row--only-when-there-is-no-record--and-after-normalisation
  (let [{:keys [ceremony inner deliveries]}
        ;; Seeded with somebody else on purpose: an implementation that read
        ;; "the table is empty" rather than "this address has no record" works
        ;; once for the first administrator and never again.
        (fixture {:subjects {"other@x.test" {:id 2}} :bootstrap ["  Admin@X.test "]})]
    (is (= #{"admin@x.test"} (:bootstrap ceremony))
        "the list is normalised when the ceremony is built, not compared raw")
    (ceremony/issue! ceremony "ADMIN@x.test")
    (is (= {:ab/identifier "admin@x.test" :ab/bootstrap? true}
           (ceremony/redeem! ceremony (abt/token-of (second (last @deliveries)))))
        "an administrator with no record anywhere enters, and says what they are")
    (is (nil? (store/subject-for inner "admin@x.test"))
        "and still has no record: entering created nothing (SPEC §12)")
    (is (= {"other@x.test" {:id 2}} (:subjects (deref (.-state inner))))
        "and the only account in the store is still the unrelated one it was seeded with")
    (ceremony/issue! ceremony "nobody@x.test")
    (is (nil? (ceremony/redeem! ceremony (abt/token-of (second (last @deliveries)))))
        "and an address that is neither known nor listed is nobody"))
  (let [{:keys [ceremony deliveries]}
        (fixture {:subjects {"admin@x.test" {:id 7}} :bootstrap ["admin@x.test"]})]
    (ceremony/issue! ceremony "admin@x.test")
    (is (= {:id 7} (ceremony/redeem! ceremony (abt/token-of (second (last @deliveries)))))
        "a record wins over the list: the absence of a record is the signal, not the list")))

;; --- revoke ---------------------------------------------------------------

(deftest revoke!-answers-the-move-and-moves-only-that-subjects-generation-on
  (let [{:keys [ceremony]} (fixture {})]
    (doseq [[label subject]
            [["an ordinary subject" {:id 1}]
             ["a bootstrap identity, which has no row anywhere"
              {:ab/identifier "admin@x.test" :ab/bootstrap? true}]]]
      (is (= 0 (ceremony/generation ceremony subject))
          (str "before anything, generation 0: " label))
      (is (= {:ab/subject subject :ab/generation 1} (ceremony/revoke! ceremony subject))
          (str "revoke! answers the move: this subject, at the generation it moved to: " label))
      (is (= 1 (ceremony/generation ceremony subject))
          (str "and the generation moved on by one: " label))
      (is (= 0 (ceremony/generation ceremony {:id 99}))
          (str "while another subject's did not — the counter is per subject: " label))
      (is (= [{:ab/subject subject :ab/generation 2} {:ab/subject subject :ab/generation 3}]
             [(ceremony/revoke! ceremony subject) (ceremony/revoke! ceremony subject)])
          (str "and each revocation answers the one it made: " label))
      (is (= 3 (ceremony/generation ceremony subject))
          (str "and each revocation advances by exactly one: " label)))))

(defn- link!
  "Issues a link for `identifier` through the fixture and answers its token."
  [{:keys [ceremony deliveries]} identifier]
  (ceremony/issue! ceremony identifier)
  (abt/token-of (second (peek @deliveries))))

(defn- rows [{:keys [inner]}] (set (keys (:challenges @(.-state inner)))))

(deftest revoke!-ends-the-subjects-pending-links-and-no-others
  (let [{:keys [ceremony] :as f} (fixture {:subjects {"ada@x.test" {:id 1} "ada@y.test" {:id 1} "bo@x.test" {:id 2}}})
        a0 (link! f "ada@x.test")
        a1 (link! f "ada@x.test")
        a2 (link! f "ada@x.test")
        y1 (link! f "ada@y.test")
        b1 (link! f "bo@x.test")]
    (is (= {:id 1} (ceremony/redeem! ceremony a0)) "witness: a link of the subject signs in before the revocation")
    (is (= #{a1 a2 y1 b1} (rows f)) "witness: four links wait, two identifiers of one subject and another subject's")
    (is (= {:ab/subject {:id 1} :ab/generation 1} (ceremony/revoke! ceremony {:id 1})) "revoke! answers the move of this subject alone")
    (is (= #{b1} (rows f)) "every link of the subject is gone, both identifiers', and the other subject's stays")
    (is (= [nil nil nil] (mapv #(ceremony/redeem! ceremony %) [a1 a2 y1])) "none of them signs in")
    (is (= {:id 2} (ceremony/redeem! ceremony b1)) "the other subject's still does")
    (is (= {:id 1} (ceremony/redeem! ceremony (link! f "ada@x.test"))) "a link asked for after the revocation signs in")
    (is (= [1 0] [(ceremony/generation ceremony {:id 1}) (ceremony/generation ceremony {:id 2})])
        "and the subject's generation moved by exactly one, the other's not at all"))
  (let [{:keys [ceremony log] :as f} (fixture {:subjects {"  Ada@X.test " {:id 1}}})]
    (link! f "ada@x.test")
    (reset! log [])
    (ceremony/revoke! ceremony {:id 1})
    (is (= [[:identifiers-of {:id 1}] [:drop-challenges! ["ada@x.test"]] [:drop-attach-challenges! {:id 1}] [:bump-generation! {:id 1}]] @log)
        "an identifier the store holds as it was typed is dropped in the ceremony's normal form, the one challenges are stored in")
    (is (= #{} (rows f)) "so its link is gone")))

(deftest revoke!-of-a-bootstrap-subject-drops-its-own-link-and-never-asks-the-store-who-it-is
  (let [{:keys [ceremony log] :as f} (fixture {:bootstrap ["  Admin@X.test "] :forbid #{:identifiers-of}})
        admin {:ab/identifier "admin@x.test" :ab/bootstrap? true}]
    (is (= ["the test forbids :identifiers-of" [[:identifiers-of {:id 9}]]]
           (try (ceremony/revoke! ceremony {:id 9}) nil (catch ExceptionInfo e [(ex-message e) (take 1 @log)])))
        "control: an ordinary subject's revocation asks, so the forbid is armed and recorded")
    (reset! log [])
    (is (= ["the test forbids :identifiers-of" [[:identifiers-of {:ab/identifier "admin@x.test"}]]]
           (try (ceremony/revoke! ceremony {:ab/identifier "admin@x.test"}) nil
                (catch ExceptionInfo e [(ex-message e) (take 1 @log)])))
        "control: a map carrying an identifier but not the bootstrap flag is asked about like any subject")
    (let [l (link! f "ADMIN@x.test")]
      (is (= admin (ceremony/subject-of ceremony "admin@x.test")) "witness: the address is a bootstrap identity")
      (reset! log [])
      (is (= {:ab/subject admin :ab/generation 1} (ceremony/revoke! ceremony admin))
          "revoking it does not throw — the store is never asked who it is — and the move's subject is the bootstrap identity as the caller named it")
      (is (= [[:drop-challenges! ["admin@x.test"]] [:bump-generation! admin]] @log)
          "its own identifier is dropped, and then its generation moves")
      (is (= [#{} nil] [(rows f) (ceremony/redeem! ceremony l)]) "its link is gone and does not sign in")
      (is (= 1 (ceremony/generation ceremony admin)) "its sessions end")
      (is (= admin (ceremony/redeem! ceremony (link! f "admin@x.test"))) "and a new link works"))))

(deftest revoke!-drops-before-it-bumps--and-a-drop-that-fails-still-bumps-and-throws
  (let [{:keys [ceremony log] :as f} (fixture {:subjects {"ada@x.test" {:id 1}}})]
    (link! f "ada@x.test")
    (reset! log [])
    (ceremony/revoke! ceremony {:id 1})
    (is (= [[:identifiers-of {:id 1}] [:drop-challenges! ["ada@x.test"]] [:drop-attach-challenges! {:id 1}] [:bump-generation! {:id 1}]] @log)
        "asked who, dropped the links, then moved the generation: once each, in that order"))
  (let [{:keys [ceremony log] :as f} (fixture {:subjects {"ada@x.test" {:id 1}} :forbid #{:drop-challenges!}})
        l (link! f "ada@x.test")]
    (reset! log [])
    (is (= ["the test forbids :drop-challenges!" {:call [:drop-challenges! ["ada@x.test"]]}]
           (try (ceremony/revoke! ceremony {:id 1}) nil (catch ExceptionInfo e [(ex-message e) (ex-data e)])))
        "a drop that fails reaches the caller as the store threw it")
    (is (= [[:identifiers-of {:id 1}] [:drop-challenges! ["ada@x.test"]] [:bump-generation! {:id 1}]] @log)
        "and the generation still moved, after it")
    (is (= 1 (ceremony/generation ceremony {:id 1})) "so every session of the subject ends")
    (is (= {:id 1} (ceremony/redeem! ceremony l)) "witness: the drop really did not happen — the link survived it")))

(deftest ceremony-refuses-a-store-that-implements-Store-but-not-Challenges--naming-:store-and-the-protocol
  (let [store-only (reify store/Store
                     (put-challenge! [this _ _ _] this)
                     (take-challenge! [_ _] nil)
                     (subject-for [_ _] nil)
                     (generation [_ _] 0)
                     (bump-generation! [_ _] 1))
        both       (reify
                     store/Store
                     (put-challenge! [this _ _ _] this)
                     (take-challenge! [_ _] nil)
                     (subject-for [_ _] nil)
                     (generation [_ _] 0)
                     (bump-generation! [_ _] 1)
                     store/Challenges
                     (identifiers-of [_ _] [])
                     (drop-challenges! [_ _] 0))]
    (is (= [(str "auth-base ceremony: :store must implement dev.arkaitz.auth-base.store/Challenges too (since 0.8.0),"
                 " so a revocation can end the links its subject has not used")
            [:store] (class store-only)]
           (try (ceremony/ceremony (assoc valid :store store-only)) nil
                (catch ExceptionInfo e [(ex-message e) (:config-key (ex-data e)) (:value (ex-data e))])))
        "a Store without Challenges is refused, naming the protocol it lacks")
    (is (map? (ceremony/ceremony (assoc valid :store both))) "control: the same store with Challenges builds")))

(defn- parked-after-first-write
  "`inner`, whose first `drop-challenges!` or `bump-generation!` completes and is then
  held until `:release` (or a ten-second guard; `:exit` says which): the first act of a
  revocation done, the second not begun."
  [inner]
  (let [fired    (AtomicBoolean. false)
        released (CountDownLatch. 1)
        arrived  (promise)
        exit     (promise)
        hold!    (fn [] (when (.compareAndSet fired false true)
                          (deliver arrived true)
                          (deliver exit (if (.await released 10 TimeUnit/SECONDS) :released :guard-expired))))]
    {:store   (reify
                store/Store
                (put-challenge! [this t i e] (store/put-challenge! inner t i e) this)
                (take-challenge! [_ t] (store/take-challenge! inner t))
                (subject-for [_ i] (store/subject-for inner i))
                (generation [_ s] (store/generation inner s))
                (bump-generation! [_ s] (let [g (store/bump-generation! inner s)] (hold!) g))
                store/Challenges
                (identifiers-of [_ s] (store/identifiers-of inner s))
                (drop-challenges! [_ ids] (let [n (store/drop-challenges! inner ids)] (hold!) n)))
     :arrived arrived
     :exit    exit
     :release #(.countDown released)}))

(defn- revoke-race
  "Runs `(revoke ceremony {:id 1})` parked between its two acts, and meanwhile the two
  reads a sign-in makes — redeem the link issued before, then read the generation the
  new session would carry."
  [revoke]
  (let [log        (atom [])
        inner      (store/in-memory {:subjects {"ada@x.test" {:id 1}} :clock (constantly 1000)})
        {:keys [store arrived exit release]} (parked-after-first-write (abt/recording inner log))
        box        (abt/mailbox)
        c          (ceremony/ceremony {:store store :deliver! (abt/deliver-into box) :clock (constantly 1000)
                                       :link {:base-url "https://x.test" :redeem-path "/entrar"}})
        _          (ceremony/issue! c "ada@x.test")
        l          (abt/token-of (abt/last-link box "ada@x.test"))
        _          (reset! log [])
        revoking   (future (revoke c {:id 1}))
        parked?    (not= ::hang (deref arrived 10000 ::hang))
        redemption (when parked? (try [:ok (ceremony/redeem! c l)] (catch Throwable t [:threw t])))
        generation (when parked? (ceremony/generation c {:id 1}))]
    (release)
    {:parked?    parked?
     :exit       (deref exit 1000 ::none)
     :revoked    (deref revoking 20000 ::hang)
     :redemption redemption
     :generation generation
     :token      l
     :log        @log}))

(deftest a-redemption-that-starts-between-the-drop-and-the-bump-finds-no-link
  ;; A redemption already under way when the revocation begins is revocation_race_test's.
  (let [{:keys [parked? exit revoked redemption generation token log]} (revoke-race ceremony/revoke!)]
    (is (and parked? (= :released exit)) (str "witness: the revocation was held between its acts and let go: " exit))
    (is (= {:ab/subject {:id 1} :ab/generation 1} revoked) "and finished, answering the move its own bump made")
    (is (= [[:identifiers-of {:id 1}] [:drop-challenges! ["ada@x.test"]] [:take-challenge! token] [:generation {:id 1}]
            [:bump-generation! {:id 1}]]
           log)
        "witness: the redemption ran between the drop and the bump")
    (is (= [[:ok nil] 0] [redemption generation]) "and found no link, so no session was born to outlive the bump")))

(deftest the-other-order-lets-that-redemption-sign-in-with-the-new-generation--under-this-harness
  (let [naive (fn [c subject]
                (let [st (:store c)]
                  (store/bump-generation! st subject)
                  (store/drop-challenges! st (map (:normalise c) (store/identifiers-of st subject)))))
        {:keys [parked? exit redemption generation]} (revoke-race naive)]
    (is (and parked? (= :released exit)) "the harness parked and released")
    (is (= [[:ok {:id 1}] 1] [redemption generation])
        (str "bump then drop: the link signs in and the session would carry the generation the revocation just set,"
             " so no revocation ends it — if this ever goes to nil, the harness holds nowhere and the test above means nothing"))))

(deftest normalise-answers-the-exact-form-the-store-and-the-hook-are-handed--default-and-host-rule--through-the-facade
  ;; The oracle is what the store and the hook were handed, never `normalise` compared
  ;; with itself or with the rule it was configured with: a host stores an address this
  ;; way so that it matches what the ceremony will ask the store for, and only the store
  ;; can say what that was.
  (let [raw   "  Ada@X.test "
        token (apply str (repeat 43 "T"))]
    (doseq [[rule normalise expected] [["the default" nil "ada@x.test"]
                                       ["a host's own rule" (fn [id] (str (str/trim (str id)) "#host")) "Ada@X.test#host"]]]
      (let [{:keys [ceremony log inner]} (fixture {:subjects {} :normalise normalise
                                                   :registers "minted-by-hook"})
            n (auth/normalise ceremony raw)]
        (is (= expected n) (str rule ": normalise, through the facade"))
        (auth/issue! ceremony raw)
        (is (= n (nth (first @log) 2)) (str rule ": issue! stored the challenge under exactly that form"))
        (reset! log [])
        (auth/subject-of ceremony raw)
        (is (= [[:subject-for n]] @log) (str rule ": subject-of asked the store for exactly that form"))
        (store/put-challenge! inner token raw 1500)
        (reset! log [])
        (auth/redeem! ceremony token)
        (is (= (registers-as token n "minted-by-hook") @log)
            (str rule ": redeeming a raw row asked the store and the hook for exactly that form"))))))

;; --- :on-unknown's answer is checked -------------------------------------------

(deftest a-hook-whose-answer-the-store-does-not-give-back-is-refused-by-name
  ;; The contract, enforced: what the hook returns is frozen into the session, and a
  ;; revocation moves the generation of what `subject-for` answers. Values that print
  ;; alike and are not `=` are the realistic way to break it.
  (let [id (random-uuid)]
    (doseq [[label answers stores] [["a UUID against its text" id (str id)]
                                    ["a map against the id inside it" {:id 7} 7]
                                    ["a hook that wrote nothing" {:id 8} nil]]]
      (let [box (atom nil)
            {:keys [ceremony log inner deliveries]}
            (fixture {:bootstrap  []
                      :on-unknown (fn [identifier]
                                    (when (some? stores)
                                      (swap! (.-state @box) assoc-in [:subjects identifier] stores))
                                    answers)})]
        (reset! box inner)
        (ceremony/issue! ceremony "nobody@x.test")
        (let [token (abt/token-of (second (last @deliveries)))
              e     (try (ceremony/redeem! ceremony token) nil (catch ExceptionInfo e e))]
          (is (= {:config-key [:on-unknown]} (ex-data e)) (str label ": refused, naming the key"))
          (is (str/includes? (str (ex-message e)) "could never be revoked") (str label ": and why"))
          (is (not-any? #(str/includes? (pr-str [(ex-message e) (ex-data e)]) %)
                        ["nobody@x.test" (str id) ":id"])
              (str label ": echoing neither the address nor either subject"))
          (is (nil? (get-in (deref (.-state inner)) [:challenges token]))
              (str label ": and the link is spent all the same — the refusal fails closed")))))))

(deftest an-ordinary-sign-in-never-pays-the-check
  (let [{:keys [ceremony log deliveries]} (fixture {:subjects {"ada@x.test" {:id 1}} :registers minted-by-hook})]
    (ceremony/issue! ceremony "ada@x.test")
    (let [token (abt/token-of (second (last @deliveries)))]
      (reset! log [])
      (is (= {:id 1} (ceremony/redeem! ceremony token)))
      (is (= (signs-in token "ada@x.test" {:id 1}) @log)
          "one question about who it is: the second is asked at registration only"))))

(deftest a-ttl-longer-than-the-clock-has-left-saturates-the-expiry--and-issue!-still-works
  ;; Every value `ceremony` accepts must be one `issue!` can use: a sum that overflowed
  ;; made every login a 500 with the configuration looking perfectly valid.
  (let [{:keys [ceremony clock log deliveries]} (fixture {:subjects {"ada@x.test" {:id 1}}
                                                          :ttl-ms   Long/MAX_VALUE})]
    (is (nil? (ceremony/issue! ceremony "ada@x.test"))
        "issued at 1000 with a ttl of Long/MAX_VALUE, and issue! returned — it did not throw")
    (is (= 1 (count @deliveries)) "the link was delivered")
    (let [token (abt/token-of (second (first @deliveries)))]
      (is (= [[:put-challenge! token "ada@x.test" Long/MAX_VALUE]] @log)
          "one challenge, stored under the delivered token, expiring at the last instant a long holds")
      (reset! clock (dec Long/MAX_VALUE))
      (is (= {:id 1} (ceremony/redeem! ceremony token))
          "and it is still good one millisecond before that instant")))
  (let [{:keys [ceremony log]} (fixture {:ttl-ms (- Long/MAX_VALUE 1001)})]
    (ceremony/issue! ceremony "ada@x.test")
    (is (= (dec Long/MAX_VALUE) (nth (first @log) 3))
        (str "a ttl that still fits is summed exactly — 1000 + (MAX - 1001) is MAX - 1 — so the"
             " ceiling is reached only by a sum that would overflow"))))

;; --- :deliver-with-request! ---------------------------------------------------------

(deftest issue!-hands-deliver-with-request-its-request--and-nil-when-called-without-one
  (let [deliveries (atom [])
        {:keys [ceremony log]} (fixture {:subjects {"ada@x.test" {:id 1}}
                                         :deliver-with-request! (fn [& args] (swap! deliveries conj (vec args)))})
        marker {:marker 1}]
    (lt/with-log
      (ceremony/issue! ceremony "ada@x.test")
      (ceremony/issue! ceremony "ada@x.test" marker)
      (is (= [] (lt/the-log)) "nothing was logged"))
    (let [[[id1 link1 r1] [id2 _ r2]] @deliveries]
      (is (= [2 "ada@x.test" "ada@x.test"] [(count @deliveries) id1 id2]) "two deliveries, each with the identifier")
      (is (str/starts-with? link1 "https://x.test/entrar/") "and the link")
      (is (= [3 3] (mapv count @deliveries)) "each delivery got three arguments")
      (is (nil? r1) "issue! with no request hands nil as the third")
      (is (identical? marker r2) "and with one, that very value"))
    (is (= [:put-challenge! :put-challenge!] (abt/calls log)) "the store was asked for nothing else")))

(deftest a-two-arity-deliver!-is-called-with-two-arguments-and-nothing-is-logged
  (let [deliveries (atom [])
        {:keys [ceremony]} (fixture {:subjects {"ada@x.test" {:id 1}}
                                     :deliver! (fn [id link] (swap! deliveries conj [id link]))})]
    (lt/with-log
      (ceremony/issue! ceremony "ada@x.test" {:any :request})
      (is (= [] (mapv (juxt :level :message (comp type :throwable)) (lt/the-log)))
          "no WARN: a third argument passed to it would be an ArityException swallowed as a delivery failure"))
    (is (= ["ada@x.test"] (mapv first @deliveries))
        "delivered once — a function of two arguments, which a third would have made throw")))

(deftest deliver!-and-deliver-with-request!-are-exclusive--and-each-is-checked
  (let [message (fn [config] (try (ceremony/ceremony config) nil (catch ExceptionInfo e (ex-message e))))]
    (is (= [[:deliver-with-request!] nil] (refused (assoc valid :deliver-with-request! (fn [_ _ _]))))
        "both is refused, naming the new key")
    (is (re-find #"not both" (str (message (assoc valid :deliver-with-request! (fn [_ _ _])))))
        "as a choice to make, not as an unknown option")
    (is (= [[:deliver-with-request!] 5] (refused (-> valid (dissoc :deliver!) (assoc :deliver-with-request! 5)))))
    (is (= [[:deliver!] nil] (refused (dissoc valid :deliver!))) "neither is the old refusal")
    (is (= [[:deliver!] nil] (refused (assoc valid :deliver! nil :deliver-with-request! nil))))
    (is (map? (ceremony/ceremony (-> valid (dissoc :deliver!) (assoc :deliver-with-request! (fn [_ _ _])))))
        "the new key alone builds, so the refusal of both is not an unknown-option refusal")
    (is (map? (ceremony/ceremony (assoc valid :deliver-with-request! nil))) "an explicit nil is the absent key")))

(deftest a-deliver-with-request-that-throws-is-logged-by-domain--and-an-error-propagates
  (let [thrown (ex-info "boom" {})
        {:keys [ceremony]} (fixture {:subjects {"ada@x.test" {:id 1}} :deliver-with-request! (fn [_ _ _] (throw thrown))})]
    (lt/with-log
      (is (nil? (ceremony/issue! ceremony "ada@x.test" {})) "the caller is told nothing")
      (is (= [[:warn thrown "auth-base: delivery failed for an address at x.test"]]
             (mapv (juxt :level :throwable :message) (lt/the-log))))))
  (let [thrown (AssertionError. "boom")
        {:keys [ceremony]} (fixture {:subjects {"ada@x.test" {:id 1}} :deliver-with-request! (fn [_ _ _] (throw thrown))})]
    (is (identical? thrown (try (ceremony/issue! ceremony "ada@x.test" {}) ::returned (catch Throwable t t)))
        "an Error still reaches the caller")))
