(ns dev.arkaitz.auth-base.passkey-web-test
  "Passkeys through a real web-base host (SPEC §19): the requests `/ab/passkey.js` makes,
  made by hand with a software authenticator, and where each lands — the sessions the host
  stores, the passkeys the store holds, the messages `:notify!` was handed. What the script
  does in a browser is walked in Chrome, outside this suite."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is]]
            [dev.arkaitz.auth-base :as auth]
            [dev.arkaitz.auth-base.ceremony :as ceremony]
            [dev.arkaitz.auth-base.handlers :as handlers]
            [dev.arkaitz.auth-base.session :as session]
            [dev.arkaitz.auth-base.store :as store]
            [dev.arkaitz.auth-base.testing :as abt]
            [dev.arkaitz.auth-base.web :as web]
            [dev.arkaitz.web-base :as wb]
            [dev.arkaitz.web-base.render :as render]
            [dev.arkaitz.web-base.testing :as wbt]
            [ring.middleware.session.memory :as memory])
  (:import [clojure.lang ExceptionInfo]))

(def ^:private ada {:id 1})

(defn- host
  "A web-base host with passkeys, its sessions in `sessions` and every call to auth-base's
  store in `log`."
  ([] (host {}))
  ([plugin-opts] (host plugin-opts {}))
  ([plugin-opts ceremony-opts]
   (let [clock    (abt/clock 1000000)
         box      (abt/mailbox)
         sent     (atom [])
         log      (atom [])
         sessions (atom {})
         inner    (store/in-memory {:subjects {"ada@x.test" ada} :clock clock})
         c        (auth/ceremony (merge {:store     (abt/recording inner log)
                                         :deliver!  (abt/deliver-into box)
                                         :notify!   (fn [to message _] (swap! sent conj [to message]))
                                         :bootstrap ["root@x.test"]
                                         :clock     clock
                                         :passkeys  {:name "Shop"}
                                         :link      {:base-url "https://x.test" :redeem-path "/login/redeem" :attach-path "/sumar"}}
                                        ceremony-opts))
         plugin   (web/plugin c (merge {:after-login "/private" :identifiers-path "/addresses" :rate-limit {:limit 50 :window-ms 60000}}
                                       plugin-opts))]
     {:ceremony c :box box :sent sent :log log :inner inner :clock clock :sessions sessions :plugin plugin :device (abt/authenticator)
      :app (wb/handler {:session {:store (memory/memory-store sessions)}
                        :i18n    {:default-locale :en}
                        :routes  [["/private" {:wb/gate wb/subject-present? :get (fn [_] {:status 200 :body [:p "in"]})}]
                                  ["/report" {:wb/gate wb/subject-present? :get (fn [_] {:status 200 :body [:p "report"]})}]
                                  ["/lang" {:get (fn [_] {:status 200 :body "ok" :session {:lang :es :junk 1}})}]]
                        :plugins [plugin]})})))

(defn- signed-in
  "A browser signed in and on the addresses page, whose forms carry its CSRF token."
  [{:keys [app ceremony box]} identifier]
  (wbt/visit (abt/sign-in (wbt/browser app) identifier (abt/mailbox-reader ceremony box)) :get "/addresses"))

(defn- post
  "The browser after posting `params` to `path` with the CSRF token of its session, if it
  has one, as the script does."
  [b path params]
  (wbt/visit b :post path params {:follow? false}))

(defn- answered [b] [(get-in b [:response :status]) (get-in b [:response :headers "Location"])])
(defn- body [b] (str (get-in b [:response :body])))
(defn- landed [b path] (let [b (wbt/visit b :get path)] [(get-in b [:response :status]) (:path b)]))
(defn- text [posted] (into {} (map (fn [[k v]] [(name k) (str v)])) posted))

(def ^:private sign-in-challenge "/login/passkey/challenge")
(def ^:private add-challenge "/addresses/passkeys/challenge")

(defn- challenge
  "What `path` answers `b`, which has to be a challenge."
  [b path]
  (let [b (post b path {})]
    (is (= 200 (get-in b [:response :status])) (str "witness: " path " answered a challenge"))
    (body b)))

(defn- add
  "`b` after adding a passkey made on the device."
  [{:keys [ceremony device]} b]
  (post b "/addresses/passkeys/add" (text (abt/make-passkey device ceremony ada (challenge b add-challenge)))))

(defn- signature [{:keys [ceremony device]} b]
  (text (abt/sign-with-passkey device ceremony (challenge b sign-in-challenge))))

(defn- with-a-passkey
  "A host whose ada holds a passkey, and the browser that added it."
  [& args]
  (let [h (apply host args) b (signed-in h "ada@x.test") added (add h b)]
    (is (= [303 "/addresses?ab=passkey-added"] (answered added)) "witness: it was added")
    (assoc h :browser b)))

(defn- held [{:keys [inner]}] (count (store/passkeys-of inner ada)))
(defn- hers [{:keys [sessions]}] (filter (comp #{ada} :ab/subject val) @sessions))

(deftest a-passkey-signs-in-with-a-new-session-of-its-subject
  (let [{:keys [app sessions] :as h} (with-a-passkey {:keep-session #{:lang}})
        b      (wbt/visit (wbt/browser app) :get "/lang")
        _      (wbt/visit b :get "/login")
        before @sessions
        asked  (post b sign-in-challenge {})]
    (is (= [200 "text/plain; charset=utf-8" "no-store"]
           [(get-in asked [:response :status]) (get-in asked [:response :headers "Content-Type"]) (get-in asked [:response :headers "Cache-Control"])]))
    (is (re-matches #"[\w-]{43}" (body asked)) "the challenge and nothing else: the script checks this very shape")
    (is (= before @sessions) "asking writes no session")
    (let [in      (post b "/login/passkey/sign-in" (signature h b))
          [[k v]] (seq (apply dissoc @sessions (keys before)))
          old     (keys (filter (comp :junk val) before))]
      (is (= [[303 "/private"] "no-store"] [(answered in) (get-in in [:response :headers "Cache-Control"])]))
      (is (= 1 (count old)) "witness: the session it arrived with was stored")
      (is (= {:ab/subject ada :ab/generation 0 :ab/signed-in-at 1000000 :lang :es}
             (dissoc v :ring.middleware.anti-forgery/anti-forgery-token)) "the new one is hers, and keeps what the host named alone")
      (is (not-any? #{k} old) "under another key")
      (is (nil? (@sessions (first old))) "and the one it arrived with is gone")
      (is (= [200 "/private"] (landed in "/private"))))))

(deftest a-refused-page-is-returned-to--and-only-a-local-one
  (doseq [[asked-for expected] [[nil "/private"] ["/report" "/report"] ["https://evil.test" "/private"]]]
    (let [{:keys [app sessions] :as h} (with-a-passkey)
          b (wbt/visit (wbt/browser app) :get "/login?next=%2Freport")]
      ;; What `next` may hold is checked on the way in and here again on the way out.
      (swap! sessions update-vals (fn [s] (cond-> (dissoc s :ab/return-to)
                                            (and asked-for (:ab/return-to s)) (assoc :ab/return-to asked-for))))
      (is (= [303 expected] (answered (post b "/login/passkey/sign-in" (signature h b)))) (pr-str asked-for)))))

(deftest every-failure-to-sign-in-is-one-same-answer--and-leaves-no-session
  (let [vary {"an id nobody holds"        (fn [_ p] (assoc p "credential-id" "QUFB"))
              "another device's signature" (fn [{:keys [ceremony]} p]
                                             (let [other (abt/authenticator)]
                                               (abt/make-passkey other ceremony ada "C")
                                               (assoc p "signature" (:signature (abt/sign-with-passkey other ceremony (p "challenge"))))))
              "somebody else's handle"     (fn [_ p] (assoc p "user-handle" (ceremony/user-handle {:id 2})))
              "an expired challenge"       (fn [{:keys [clock]} p] (abt/advance! clock (* 5 60 1000)) p)
              "a field missing"            (fn [_ p] (dissoc p "signature"))
              "nothing at all"             (fn [_ _] {})
              "a field given twice"        (fn [_ p] (update p "signature" #(vector % %)))
              "a passkey removed since"    (fn [{:keys [inner]} p] (store/remove-passkeys! inner ada) p)}
        shape (fn [b] (-> (:response b) (select-keys [:status :headers :body]) (update :headers dissoc "X-Request-Id" "Set-Cookie")
                          (update :body str)))
        try-it (fn [h f]
                 (let [b    (wbt/browser (:app h))
                       good (signature h b)
                       n    (count (hers h))
                       out  (post b "/login/passkey/sign-in" (f h good))]
                   [out (- (count (hers h)) n)]))]
    (let [[in more] (try-it (with-a-passkey) (fn [_ p] p))]
      (is (= [[303 "/private"] 1] [(answered in) more]) "control: unvaried, it signs in"))
    (let [[model _] (try-it (with-a-passkey) (fn [_ p] (assoc p "credential-id" "QUFB")))]
      (is (= [303 "/login?ab=passkey-failed"] (answered model)))
      (doseq [[what f] vary
              :let [[out more] (try-it (with-a-passkey) f)]]
        (is (= (shape model) (shape out)) what)
        (is (= 0 more) (str what ": no session")))
      (let [h     (with-a-passkey)
            token (challenge (:browser h) add-challenge)
            out   (post (wbt/browser (:app h)) "/login/passkey/sign-in" (text (abt/sign-with-passkey (:device h) (:ceremony h) token)))]
        (is (= (shape model) (shape out)) "a challenge issued for adding one"))
      (let [h    (with-a-passkey)
            b    (wbt/browser (:app h))
            good (signature h b)]
        (is (= [303 "/private"] (answered (post b "/login/passkey/sign-in" good))) "witness: used once")
        (is (= (shape model) (shape (post (wbt/browser (:app h)) "/login/passkey/sign-in" good))) "and once only")))))

(deftest challenges-are-limited-by-source--apart-from-the-links
  (let [{:keys [app log ceremony]} (host {:rate-limit {:limit 2 :window-ms 60000}})
        b      (wbt/visit (wbt/browser app) :get "/login")
        asked  (vec (repeatedly 3 #(post b sign-in-challenge {})))]
    (is (= [200 200 429] (map (comp first answered) asked)))
    (is (= ["" "60" "no-store"] [(body (peek asked)) (get-in (peek asked) [:response :headers "Retry-After"])
                                 (get-in (peek asked) [:response :headers "Cache-Control"])]))
    (is (= 2 (count (filter #{:put-passkey-challenge!} (abt/calls log)))) "the refused one wrote nothing")
    (is (= [[303 "/login?ab=sent"] [303 "/login?ab=sent"] [429 nil]] (repeatedly 3 #(answered (post b "/login" {"identifier" "ada@x.test"}))))
        "links have the whole of their own allowance"))
  (let [{:keys [app]} (host {:rate-limit {:limit 1 :window-ms 60000}})
        b (wbt/visit (wbt/browser app) :get "/login")]
    (is (= [303 429] (repeatedly 2 #(first (answered (post b "/login" {"identifier" "ada@x.test"}))))) "witness: links used up")
    (is (= 200 (first (answered (post b sign-in-challenge {})))) "and a challenge is still answered"))
  (let [h (host {:rate-limit {:limit 1 :window-ms 60000}}) b (signed-in h "ada@x.test")]
    (is (= [200 429] [(first (answered (post b add-challenge {}))) (first (answered (post b add-challenge {})))]) "one for adding is limited too")))

(deftest adding-needs-a-live-and-recent-session-of-an-account
  (let [cases {"signed in just now" [(fn [_]) 200 "/addresses?ab=passkey-added" 1]
               "no longer recent"   [(fn [{:keys [clock]}] (abt/advance! clock 60001)) 403 "/addresses" 0]
               "revoked since"      [(fn [{:keys [inner]}] (store/bump-generation! inner ada)) 403 "/login?next=%2Faddresses" 0]}]
    (doseq [[what [change status landing n]] cases]
      (let [{:keys [ceremony device sent] :as h} (host {:recent-ms 60000})
            b      (signed-in h "ada@x.test")
            posted (text (abt/make-passkey device ceremony ada (challenge b add-challenge)))
            other  (signed-in h "ada@x.test")]
        (change h)
        (is (= status (first (answered (post b add-challenge {})))) (str what ": another challenge"))
        (is (= [303 landing] (answered (post other "/addresses/passkeys/add" posted))) (str what ": the passkey"))
        (is (= [n n] [(held h) (count @sent)]) (str what ": what is held, and who was told")))))
  (let [{:keys [app] :as h} (host) b (wbt/visit (wbt/browser app) :get "/login")]
    (is (= [[403 nil] [303 "/login?next=%2Faddresses"] [303 "/login?next=%2Faddresses"]]
           (map #(answered (post b % {})) [add-challenge "/addresses/passkeys/add" "/addresses/passkeys/remove"])) "nobody signed in")
    (is (= 0 (held h)))))

(deftest a-passkey-is-added-at-the-sessions-own-generation--not-the-one-of-that-moment
  ;; Revoked once the handler has found the session live and recent: from there on only the
  ;; session knows the generation it was given.
  (let [{:keys [log inner sent device ceremony] :as h} (host)
        b       (signed-in h "ada@x.test")
        posted  (text (abt/make-passkey device ceremony ada (challenge b add-challenge)))
        recent? session/recent?]
    (reset! log [])
    (with-redefs [session/recent? (fn [& args] (let [answer (apply recent? args)] (store/bump-generation! inner ada) answer))]
      (is (= [303 "/addresses?ab=passkey-failed"] (answered (post b "/addresses/passkeys/add" posted)))))
    (is (= 1 (store/generation inner ada)) "witness: revoked in the middle, once")
    (is (= [[:take-passkey-challenge! ada 0] [:add-passkey! ada 0]]
           (keep (fn [[method & more]] (case method
                                         :take-passkey-challenge! (into [method] (rest more))
                                         :add-passkey!            (into [method] (take 2 more))
                                         nil)) @log)))
    (is (= [0 []] [(held h) @sent]))))

(deftest removing-them-keeps-this-browser-signed-in--ends-every-other-session--and-tells-her
  (let [{:keys [app sent clock] :as h} (with-a-passkey)
        here  (signed-in h "ada@x.test")
        there (signed-in h "ada@x.test")]
    (is (= [200 "/private"] (landed there "/private")) "witness: the other browser is in")
    (reset! sent [])
    (abt/advance! clock 1000)
    (let [gone (post here "/addresses/passkeys/remove" {})]
      (is (= [303 "/addresses?ab=passkeys-removed"] (answered gone)))
      (is (= 0 (held h)))
      (is (= [["ada@x.test" {:ab/kind :passkeys-removed}]] @sent))
      (is (= [200 "/private"] (landed gone "/private")) "this one stays")
      (is (= [200 "/login?next=%2Fprivate"] (landed there "/private")) "the other does not")
      (is (= [[1 1000000]] (map (comp (juxt :ab/generation :ab/signed-in-at) val) (filter (comp #{1} :ab/generation val) (hers h))))
          "at the generation it moved to, and no more recent than it was")
      (let [b (wbt/browser app)]
        (is (= [303 "/login?ab=passkey-failed"] (answered (post b "/login/passkey/sign-in" (signature h b)))) "and the passkey signs nobody in"))
      (abt/advance! clock (* 15 60 1000))
      (is (= [303 "/addresses"] (answered (post (wbt/visit gone :get "/login") "/addresses/passkeys/remove" {}))) "no longer recent, nothing is removed")
      (is (= 1 (store/generation (:inner h) ada)) "nor revoked"))))

(deftest a-sign-out-everywhere-from-a-session-already-over-does-nothing-and-says-so
  ;; Whoever took over the account ends the owner's session first, by removing the
  ;; passkeys; the owner then presses \"sign out everywhere\" on the page still open.
  (let [{:keys [app ceremony box sessions inner] :as h} (with-a-passkey {:revoke-path "/everywhere"})
        there    (signed-in h "ada@x.test")
        owner    (signed-in h "ada@x.test")
        k        (get-in owner [:jar "ring-session"])
        in?      (landed owner "/private")
        intruder (post there "/addresses/passkeys/remove" {}) ; its answer changes its cookie
        says     (fn [b] (mapv second (re-seq #"<p class=\"ab-notice ab-notice-error\" role=\"alert\"><strong>([^<]*)</strong></p>" (body b))))
        notice   ["You were already signed out here, so nothing else was done. To be sure every other session is ended, sign in to the same account and choose “Sign out everywhere” again."]]
    (is (= [[200 "/private"] [303 "/addresses?ab=passkeys-removed"]] [in? (answered intruder)])
        "witness: the owner was in, and the other browser put them out")
    (is (= [1 0 true] [(store/generation inner ada) (:ab/generation (@sessions k)) (some? (:token owner))])
        "witness: the owner's session is still stored, over, with the token of its page")
    (let [pressed (post owner "/everywhere" {})
          page    (wbt/visit pressed :get (wbt/location (:response pressed)))]
      (is (= [303 "/login?ab=already-signed-out"] (answered pressed)))
      (is (= [1 false] [(store/generation inner ada) (contains? @sessions k)]) "nobody was revoked, and the dead session is gone")
      (is (= [200 "/private"] (landed intruder "/private")) "the other browser is still in")
      (is (= notice (says page)) "which is what the page must not let the owner overlook")
      (let [in  (abt/sign-in page "ada@x.test" (abt/mailbox-reader ceremony box))
            _   (is (= [] (says (wbt/visit in :get "/login?ab=already-signed-out"))) "nobody signed in is told they are out")
            out (wbt/visit (wbt/visit in :get "/addresses") :post "/everywhere")]
        (is (= [200 "/login" []] [(get-in out [:response :status]) (:path out) (says out)]) "signed in again, it is an ordinary sign-out")
        (is (= [2 [200 "/login?next=%2Fprivate"]] [(store/generation inner ada) (landed intruder "/private")]) "and the other browser is out")))
    ;; A tab left open after an ordinary sign-out: no session, and the token of the old one.
    (let [out (abt/sign-out (signed-in h "ada@x.test"))]
      (is (= [true nil] [(some? (:token out)) (@sessions (get-in out [:jar "ring-session"]))]) "witness: a stale token, and no session")
      (is (= [303 "/login?ab=already-signed-out"] (answered (post out "/everywhere" {}))))
      (is (= 403 (get-in (wbt/visit out :post "/everywhere" {} {:follow? false :headers {"sec-fetch-site" "cross-site"}}) [:response :status]))
          "control: the same press from another site is refused, so the check is on"))))

(deftest a-bootstrap-identity-has-no-passkeys--and-is-never-a-500
  (let [{:keys [log] :as h} (host) b (signed-in h "root@x.test")
        page (wbt/visit b :get "/addresses")]
    (reset! log [])
    (is (= [200 false] [(get-in page [:response :status]) (str/includes? (body page) "ab-passkeys")]))
    (is (= [[403 nil] [303 "/addresses"] [303 "/addresses"]]
           ;; Its addresses page has no form, and so no token: the sign-in page has one.
           (map #(answered (post (wbt/visit b :get "/login") % {})) [add-challenge "/addresses/passkeys/add" "/addresses/passkeys/remove"])))
    (is (= [] (filterv #{:put-passkey-challenge! :add-passkey! :remove-passkeys! :passkeys-of :bump-generation!} (abt/calls log))))))

(deftest without-passkeys-in-the-ceremony-nothing-of-them-is-there
  (let [{:keys [app plugin]} (host {} {:passkeys nil})
        seen  (atom [])
        shows (fn [app path] (body (wbt/visit (wbt/browser app) :get path)))]
    (is (= #{:wb.plugin/name :routes :assets :stylesheets :i18n :subject-fn :login-path} (set (keys plugin))))
    (is (= ["/login" "/login/redeem/:token" "/logout" "/addresses" "/addresses/remove" "/sumar/:token"]
           (map first (rest (rest (first (:routes plugin)))))))
    (is (= [404 404 404] (map #(first (answered (post (wbt/browser app) % {}))) [sign-in-challenge "/login/passkey/sign-in" add-challenge])))
    (is (= (shows app "/login") (shows app "/login?ab=passkey-failed")) "a flag of theirs says nothing")
    (is (not (str/includes? (shows app "/login") "passkey")))
    (let [page (body (signed-in (host {} {:passkeys nil}) "ada@x.test"))]
      (is (= [true false] (map #(str/includes? page %) ["ab-list" "passkey"])) "nor of the addresses page"))
    (let [{:keys [app]} (host {:view (fn [_ state] (swap! seen conj state) [:p "mine"])} {:passkeys nil})]
      (wbt/visit (wbt/browser app) :get "/login?ab=passkey-failed")
      (is (= [{:action "/login" :field "identifier"}] @seen) "and a host's view is handed what it always was")))
  (let [{:keys [app plugin]} (host)]
    (is (= ["/ab/passkey.js"] (:scripts plugin)) "control: with them, the script")
    (is (= 200 (get-in (wbt/visit (wbt/browser app) :get "/ab/passkey.js") [:response :status])) "which is served")
    (is (str/includes? (body (wbt/visit (wbt/browser app) :get "/login?ab=passkey-failed")) "The passkey did not sign you in"))))

(deftest passkeys-need-the-page-they-are-added-on
  (let [{:keys [ceremony]} (host)
        opts {:view (fn [_ _] "") :login-path "/login"}
        e    (try (handlers/handlers ceremony opts) (catch ExceptionInfo e e))]
    (is (= ["auth-base handlers: the ceremony's :passkeys need an :identifiers-path, where they are added and removed"
            {:config-key [:identifiers-path] :value nil}] [(ex-message e) (ex-data e)]))
    (let [{:keys [passkey-challenge passkey-sign-in]} (handlers/handlers ceremony (assoc opts :identifiers-path "/a" :identifiers-view (fn [_ _] "")))]
      (is (= ["no-store" "no-store"] (map #(get-in (% {:remote-addr "1.2.3.4"}) [:headers "Cache-Control"]) [passkey-challenge passkey-sign-in]))
          "with one it is built, and under a bare Ring host nothing of it is cached"))))

(deftest the-notices-say-how-many-passkeys-sign-in--when-that-is-known
  (let [said (fn [message] (:text (web/mail {} message)))
        gone (said {:ab/kind :detached :ab/identifier "b@x.test"})]
    (is (str/ends-with? (said {:ab/kind :passkey-added :ab/passkeys 2}) "\n\nPasskeys that can sign in to your account now: 2\n"))
    (is (not (str/includes? (said {:ab/kind :passkey-added}) "Passkeys that")) "a count that could not be read is not written as none")
    (is (str/ends-with? gone "\n\nb@x.test\n") "an address removed, with passkeys off")
    (is (= gone (said {:ab/kind :detached :ab/identifier "b@x.test" :ab/passkeys 0})) "or with none")
    (is (= (str gone "\nPasskeys that can sign in to your account now: 1\n") (said {:ab/kind :detached :ab/identifier "b@x.test" :ab/passkeys 1})))))

(defn- forms
  "The attributes of each passkey form in the page `path` shows `b`, but its own markup."
  [b path]
  (mapv #(into {} (map (fn [[_ k v]] [k v])) (re-seq #"([\w-]+)(?:=\"([^\"]*)\")?" %))
        (map second (re-seq #"<form ([^>]*data-ab-passkey[^>]*)>" (body (wbt/visit b :get path))))))

(deftest the-forms-carry-what-the-browser-is-asked-with--and-arrive-hidden
  (let [{:keys [app inner clock] :as h} (host)
        b     (signed-in h "ada@x.test")
        common {"class" "ab-passkey" "method" "post" "hidden" nil "data-rp-id" "x.test"}
        create (fn [exclude] (merge common {"action" "/addresses/passkeys/add" "data-challenge" add-challenge "data-ab-passkey" "create"
                                            "data-name" "Shop" "data-user-handle" (ceremony/user-handle ada)
                                            "data-user-name" "ada@x.test" "data-exclude" exclude}))
        hidden (fn [form] (update form "hidden" (constantly nil)))]
    (is (= [(merge common {"action" "/login/passkey/sign-in" "data-challenge" sign-in-challenge "data-ab-passkey" "get"})]
           (map hidden (forms (wbt/browser app) "/login"))))
    (is (every? #(contains? % "hidden") (concat (forms (wbt/browser app) "/login") (forms b "/addresses"))) "without the script they stay hidden")
    (is (= [(create "")] (map hidden (forms b "/addresses"))))
    (add h b) (abt/advance! clock 1) (add h b)
    (let [ids (map :ab/credential-id (store/passkeys-of inner ada))]
      (is (= 2 (count ids)) "witness: two are held")
      (is (= [(create (str/join " " ids))] (map hidden (forms b "/addresses"))) "a device that holds one of these is told so"))
    (abt/advance! clock (* 15 60 1000))
    (is (= [] (forms b "/addresses")) "no longer recent, there is nothing to press")
    (is (= 2 (count (re-seq #"<time" (body (wbt/visit b :get "/addresses"))))) "though they are listed")))

(defn- inside
  "What is in the form of class `class` on the page `path` shows `b`: its action, its CSRF
  token, the types of its buttons, and each notice's class with whether it is hidden."
  [b path class]
  (let [[_ attributes markup] (re-find (re-pattern (str "(?s)<form ([^>]*class=\"" class "\"[^>]*)>(.*?)</form>"))
                                       (body (wbt/visit b :get path)))]
    {:action  (second (re-find #"action=\"([^\"]*)\"" (str attributes)))
     :token   (wbt/csrf-token {:body (str markup)})
     :buttons (map second (re-seq #"<button[^>]*type=\"([^\"]*)\"" (str markup)))
     :notices (for [[_ attributes] (re-seq #"<p ([^>]*ab-notice[^>]*)>" (str markup))]
                [(second (re-find #"(ab-passkey-[a-z]+)" attributes)) (str/includes? attributes "hidden")])}))

(deftest each-form-holds-what-the-script-and-the-server-need-of-it
  ;; The other tests post by hand with the browser's token, whatever the form holds.
  (let [{:keys [sessions] :as h} (with-a-passkey)
        b       (signed-in h "ada@x.test")
        tokens  (set (keep :ring.middleware.anti-forgery/anti-forgery-token (vals @sessions)))
        notices [["ab-passkey-failed" true] ["ab-passkey-limited" true]]]
    (doseq [[path class action notices] [["/addresses" "ab-passkey" "/addresses/passkeys/add" notices]
                                         ["/addresses" "ab-remove-all" "/addresses/passkeys/remove" []]
                                         ["/login" "ab-passkey" "/login/passkey/sign-in" notices]]]
      (let [form (inside b path class)]
        (is (contains? tokens (:token form)) (str path " " class ": the token of a session, or its POST is refused"))
        (is (= {:action action :buttons ["submit"] :notices notices} (dissoc form :token)) (str path " " class))))))

(deftest every-state-that-draws-the-sign-in-form-offers-the-passkey
  (let [{:keys [app]} (host {:rate-limit {:limit 1 :window-ms 60000}})
        b       (wbt/browser app)
        limited (do (post b "/login" {"identifier" "ada@x.test"}) (post b "/login" {"identifier" "ada@x.test"}))]
    (is (= 429 (get-in limited [:response :status])) "witness: refused")
    (doseq [[what page] (into {"limited" (body limited)}
                              (for [q ["" "?ab=sent" "?ab=spent" "?ab=passkey-failed"]] [q (body (wbt/visit b :get (str "/login" q)))]))]
      (is (= [1 1] (map #(count (re-seq % page)) [#"id=\"ab-identifier\"" #"data-ab-passkey=\"get\""])) (str "one of each: " what)))))

(deftest a-page-of-the-hosts-own-draws-the-button-with-one-part
  (is (nil? (web/passkey-button {} {:action "/login" :field "identifier"})) "nothing where there are none")
  (is (str/includes? (render/html (web/passkey-button {} {:passkey {:action "/a" :challenge "/c" :rp-id "x.test"}})) "Sign in with a passkey")))
