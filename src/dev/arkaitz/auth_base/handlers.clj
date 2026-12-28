(ns dev.arkaitz.auth-base.handlers
  "Ring handlers over the ceremony, and the same handlers as reitit route data
  for a host that wants them mounted rather than wired.

  The host supplies **one** view for signing in. It is called with the request and one of
  five states — `{}`, `{:sent? true}`, `{:spent? true}`, `{:limited? true}`,
  `{:confirm? true}` — and returns whatever that host's renderer accepts as a `:body`:
  Hiccup under web-base, a string under plain Ring. With an `:identifiers-path`, a second
  one, `:identifiers-view`, is called with the other three: `{:identifiers? true …}`,
  `{:attach-confirm? true …}` and `{:attach-elsewhere? true}` (since 0.13.0; a view of
  their own since 0.19.0). They are two because a sign-in view that draws its form for any
  state it does not know would draw it on the addresses page, posting to that page — a
  form that mails an attach link to whatever is typed. That is the whole of what this
  module knows about pages.
  `:limited?` is the sign-in form refused by the rate limit, answered with status 429
  and the page, so the person sees the form and a reason rather than a browser's own
  error page. `:confirm?` is what opening a link shows: one button, a form posting to
  `:action`, which is the link's own address (since 0.8.0).

  Every state also carries `:action`, the path the form must post to — the login path,
  or under `:confirm?` the link's address — and `:field`, the
  name its identifier input must have — the `:login-path` and `:field` these handlers
  were given. A view that spells them itself can disagree with the configuration, and
  the disagreement is silent: the form posts where nothing listens, or the POST finds
  no identifier and answers the ordinary page, and nobody can sign in.

  With `:passkeys` in the ceremony (since 0.22.0, SPEC §19) no state is added: the four
  that draw the sign-in form carry `:passkey`, what a passkey form needs, and
  `:passkey-failed? true` after one that signed nobody in; the addresses page's carries
  `:passkey` and `:passkeys`. A view that reads neither is the page it was.

  Under a `:revoke-path` the form's state carries `:already-signed-out? true` (since
  0.24.0) after a \"sign out everywhere\" pressed from a session that was already over: it
  revoked nobody, and a view of the host's own has to say so. It is
  never there for somebody signed in.

  Three details are security, not ergonomics:

  **No GET redeems, and the page that carries the token sends no Referer.** Opening a
  link shows a page with one button (`:confirm?`), which posts back to the link's own
  address; only that POST redeems, and a host's CSRF protection is what makes it
  somebody's own click (since 0.8.0: a GET used to redeem, so a mail scanner spent
  links, and an attacker's link opened in a victim's browser signed the victim in as the
  attacker). A link opened from a page carries its URL to whatever that page loads
  next, so a token in a `Referer` would reach every third party the landing page
  touches: the confirmation page and the redemption both say
  `Referrer-Policy: no-referrer` and `no-store`, and the redemption answers `303` and
  nothing else.

  **The token is read from the URI**, not from a router's path parameters. It
  means a host mounts these handlers under any router or none, and it means
  there is no naming convention to get wrong.

  **The POST does the same work whatever the address is** — it cannot do
  otherwise, because `issue!` never asks whether the address is known — and
  answers the same `303` either way (SPEC §11)."
  (:require [clojure.string :as str]
            [clojure.tools.logging :as log]
            [dev.arkaitz.auth-base.ceremony :as ceremony]
            [dev.arkaitz.auth-base.rate-limit :as rate-limit]
            [dev.arkaitz.auth-base.session :as session]
            [dev.arkaitz.auth-base.store :as store]
            [dev.arkaitz.auth-base.token :as token]
            [ring.util.codec :as codec]
            [ring.util.response :as response]))

(def ^:private default-field "identifier")

(def ^:private handler-keys
  #{:view :identifiers-view :login-path :logout-path :revoke-path :after-login :after-logout :field :rate-limit :keep-session
    :on-logout :on-revoke :identifiers-path :recent-ms :welcome?})

(def ^:private default-recent-ms
  "How recent a sign-in must be to change how the subject signs in (SPEC §18): long
  enough to add an address and open its link, short enough that a session left open is
  not enough."
  (* 15 60 1000))

(defn- fail! [message config-key value]
  (throw (ex-info (str "auth-base handlers: " message)
                  {:config-key config-key :value value})))

(defn- no-store
  "A page or a redirect that depends on who is asking must not be cached, and
  its shape depends on the session cookie."
  [response]
  (response/header response "Cache-Control" "no-store"))

(defn- flag
  "The one query parameter this module owns, decoded from the query string
  rather than from `:query-params`, so the handlers do not depend on where in
  the host's stack `wrap-params` sits."
  [request]
  (get (some-> (:query-string request) codec/form-decode) "ab"))

(defn- local-path
  "`p` when it is a path of this site — one leading `/`, not `//` or `/\\`, no control
  character, space or backslash, bounded — and nil otherwise. What a sign-in returns to
  came from a query string anybody can write, and `//evil.test` is another site's
  address: this check sits where the Location is written, so no host can forget it."
  [p]
  (when (and (string? p) (<= 1 (count p) 2048) (str/starts-with? p "/") (not (str/starts-with? p "//"))
             (not (re-find #"[\\\s\p{Cc}\u2028\u2029]" p)))
    p))

(defn- next-of
  "The page a refused navigation asked for, as web-base's gate names it: `next` in the
  login page's query, read from the query string as `flag` is."
  [request]
  (local-path (get (some-> (:query-string request) codec/form-decode) "next")))

(defn- state-of [request]
  (case (flag request)
    "sent"  {:sent? true}
    "spent" {:spent? true}
    {}))

(def ^:private identifiers-flags
  "What `?ab=` may say on the identifiers page, each a state key `:identifiers-view` reads."
  {"sent" :sent? "added" :added? "taken" :taken? "removed" :removed? "spent" :spent? "welcome" :welcome?})

(def ^:private passkeys-flags
  "The same, only with `:passkeys` in the ceremony."
  {"passkey-added" :passkey-added? "passkeys-removed" :passkeys-removed? "passkey-failed" :passkey-failed?})

(defn- token-of
  "The path segment after the redemption path, or nil. Percent-decoding is not
  needed and not done: every character a token can hold is unreserved, so a
  token that arrived encoded did not come from `mint`."
  [redeem-path uri]
  (let [prefix (str redeem-path "/")]
    (when (and uri (str/starts-with? uri prefix))
      (not-empty (subs uri (count prefix))))))

(defn- limiter
  "`:rate-limit` is either a limiter the host wrote — any `(fn [key] boolean)` —
  or the configuration for the one that ships here. Either way the answer is a
  map with `:allowed?`, and only the one that ships here adds `:retry-after-ms`:
  a host's limiter says whether, never when, so its refusals carry no delay
  rather than an invented one. A host's answer is read for truth, as it always
  was, so nil refuses.

  The ceremony's clock is the limiter's default. A host injects a clock so
  expiry is testable without waiting (SPEC §5), and a limiter that went on
  reading the wall clock would make the window the one thing in the module
  that could still only be tested by sleeping."
  [ceremony rate-limit]
  (cond
    (nil? rate-limit) (constantly {:allowed? true})
    (map? rate-limit) (rate-limit/fixed-window-decider (merge {:clock (:clock ceremony)} rate-limit))
    ;; A host's function may answer as `fixed-window-decider` does, a map, and then its
    ;; `:retry-after-ms` reaches the header. A map is truthy on every answer, so one
    ;; without a boolean `:allowed?` is refused rather than read as a yes.
    (ifn? rate-limit) (fn [key]
                        (let [answer (rate-limit key)]
                          (if (map? answer)
                            (if (and (boolean? (:allowed? answer))
                                     (or (nil? (:retry-after-ms answer)) (nat-int? (:retry-after-ms answer))))
                              answer
                              (throw (ex-info (str "auth-base handlers: a :rate-limit function answered a map"
                                                   " without a boolean :allowed?, or with a :retry-after-ms that is"
                                                   " not a whole number of milliseconds")
                                              {:config-key [:rate-limit]})))
                            {:allowed? answer})))
    :else (fail! ":rate-limit must be a map of options or a function of one key"
                 [:rate-limit] rate-limit)))

(def ^:private max-identifier-length
  "The longest identifier the form takes, as the ceremony will store it: the width of
  `login_challenge.identifier` in `auth-jdbc/ddl`. Beyond it the JDBC store's insert is
  refused by the engine — a 500 — on every engine but SQLite, which stores it whole;
  bounded here, it is the same answer everywhere, and no address that works in mail is
  that long."
  320)

(defn- submitted?
  "Whether the form field holds something `issue!` will accept. Deliberately not
  shared with the ceremony's own check, though the two agree: that one guards a
  contract and refuses, this one decides what to render, and folding them
  together would make a page's wording a reason to loosen a library's rule."
  [v]
  (and (string? v) (not (str/blank? v)) (not (re-find #"[\p{Cc}\u2028\u2029]" v))))

(defn- fits?
  "Whether `identifier`, normalised as the ceremony will store it, is within
  `max-identifier-length`. Normalised first, because that is the value the column holds
  and lower-casing can lengthen a string — \"İ\" is two characters lower-cased — as can
  NFC (U+0958 is two once composed), while trimming, and writing a punycode domain in
  Unicode, can shorten one (corrected 2026-09-28: 0.5.0 counted what was typed).
  Counted as Java counts a String, which never undercounts a VARCHAR."
  [ceremony identifier]
  (<= (count (ceremony/normalise ceremony identifier)) max-identifier-length))

(defn- check-path! [k p]
  ;; A query or fragment would be mounted as part of a path no request ever matches,
  ;; and a form would post to it: nobody could sign in, and nothing says why.
  (when-not (and (string? p) (str/starts-with? p "/") (not (re-find #"[?#]" p)))
    (fail! (str k " must be a path starting with \"/\", with no query or fragment") [k] p)))

(def ^:private max-causes
  "How deep the walk for a wrapped interrupt goes: policy, far past any chain a program
  builds (the JVM's own nest a handful deep), and short of one built to never end."
  64)

(defn- caused-by-interrupt?
  "Whether `t`'s cause chain holds an `InterruptedException`. Everything an exception
  answers is the host's code — `getCause`, `equals`, `hashCode` — so the walk is by
  identity, stops at a cause it has seen (Java lets a chain close on itself), stops after
  `max-causes` (a `getCause` may mint a new one on every call), and answers false if
  `getCause` throws: a question about a failed hook must never fail the sign-out."
  [^Throwable t]
  (let [seen (java.util.IdentityHashMap.)]
    (try
      (loop [^Throwable t t depth 0]
        (cond (nil? t)                            false
              (<= max-causes depth)               false
              (.containsKey seen t)               false
              (instance? InterruptedException t)  true
              :else                               (do (.put seen t true) (recur (.getCause t) (inc depth)))))
      (catch Exception _ false))))

(defn- run-hook!
  "Calls a host's hook that runs after the security act is done — the sign-out, the
  revocation — so that its failure costs the host's own record and never that act:
  logged with its stack and nothing from the request, which carries the cookie, and
  swallowed. An interrupt and an Error are not failures of the hook and pass; an
  interrupt the hook wrapped in its own exception is still the thread's, and its flag
  is put back for whoever reads it next. The backend renders the host's exception — its
  causes, its message — and that is host code too, so a failure there is logged by the
  exception's class alone. `consequence` says, in the log line, what happened instead.
  Answers what the hook answered, or nil when it failed."
  [hook-name consequence f]
  (try (f)
       (catch InterruptedException e (throw e))
       (catch Exception e
         (when (caused-by-interrupt? e)
           (.interrupt (Thread/currentThread)))
         (try (log/warn e (str "auth-base: " hook-name " failed; " consequence))
              (catch Exception _
                (log/warn (str "auth-base: " hook-name " failed with " (.getName (class e))
                               ", which could not be logged; " consequence))))
         nil)))

(def ^:private passkey-fields
  [:challenge :credential-id :client-data :authenticator-data :public-key :signature :user-handle])

(defn- posted-passkey
  "What the script posts, as the ceremony's acts take it. Bounded and decoded there."
  [request]
  (let [params (:form-params request)]
    (assoc (into {} (map (juxt identity #(get params (name %)))) passkey-fields)
           :algorithm (let [a (get params "algorithm")] (when (string? a) (parse-long a))))))

(defn- challenge-response [challenge]
  (-> (response/response challenge) (response/content-type "text/plain; charset=utf-8") no-store))

(defn- refused [status] (-> (response/response "") (response/status status) no-store))

(defn handlers
  "The handlers, as a map — the redemption path's GET is `:confirm`, its POST
  `:redeem`, and `:revoke` is there only under a `:revoke-path`. Mount them yourself,
  or hand the same options to `routes`.

    :view          (fn [request state]) → a `:body` (required), called with the five
                   sign-in states only; every state carries `:action` and `:field`, see
                   the namespace docstring
    :identifiers-view
                   (fn [request state]) → a `:body`, called with the three states of the
                   addresses page and its attach link (since 0.19.0); required under
                   an `:identifiers-path`
    :login-path    where the form lives (required)
    :logout-path   where the logout POST goes (default \"/logout\")
    :revoke-path   where a POST signs the subject out everywhere — `revoke!`, then this
                   session ended — landing on `:after-logout` (default: no such route).
                   From a session that names nobody any more it revokes nothing and
                   lands on the sign-in page, whose state says so with
                   `:already-signed-out? true` (since 0.24.0)
    :after-login   where a redeemed link lands (default \"/\") — except the sign-in that
                   registers an account under an `:identifiers-path`, which lands on the
                   welcome below unless `:welcome?` says otherwise
    :after-logout  where a logout lands (default `:login-path`)
    :field         the form field holding the identifier (default \"identifier\")
    :keep-session  a set of keys of the session the redemption arrives with that the
                   signed-in session keeps — a language chosen before signing in, a
                   page to return to. Everything else is dropped with the old session;
                   this module's own `:ab/` keys and the CSRF token are refused. What is
                   kept was written before anyone signed in, possibly by whoever planted
                   the session: check it where it is used, and keep nothing that grants
                   authority
    :rate-limit    `{:limit n :window-ms n}`, or a `(fn [key] boolean)`, or
                   absent for no limit. The key is the request's `:remote-addr`,
                   which is a proxy's address unless the host is told to trust
                   `X-Forwarded-For`. The map inherits the ceremony's clock
                   unless it names its own. A refusal is a `429`; under the map
                   it carries `Retry-After`, the whole seconds until that
                   source's window reopens, rounded up — never earlier than
                   the truth, and later only when a full table forgets the
                   source and lets it back in sooner. Under a host's function
                   it carries none, because that function says whether and
                   never when.
    :on-logout     `(fn [request])`, called with the logout's request, whose
                   `:session/key` and session name the session the logout deletes: the
                   host's own record of this device goes in the same act. Its answer is
                   ignored, and an exception it throws is logged and the session ended
                   all the same (since 0.10.0) — named by its class alone when the
                   logging backend cannot render it. An Error passes, whether the hook
                   or the backend's rendering of the hook's exception raises it. A session store that itself fails still
                   leaves the logout unfinished: that is the base's 500
    :identifiers-path
                   where a signed-in subject sees and changes the addresses it signs in
                   with (SPEC §18): a GET page, its POST adding one — through the same
                   limit as the sign-in — and `<path>/remove`. Absent, none of it exists.
                   It needs the ceremony's `:notify!`, `:link :attach-path` and a store
                   implementing `Identifiers`, and is refused here without them. The
                   attach link's GET and POST are then mounted under `:attach-path`, and
                   the sign-in that registers an account lands here, `?ab=welcome`, asking
                   for another way in. `:identifiers-view` is handed
                   `{:identifiers? true …}` for the page and `{:attach-confirm? true …}` /
                   `{:attach-elsewhere? true}` for a link opened in a browser signed in,
                   or not
    :welcome?      `(fn [return-to])`, asked once a sign-in has registered an account,
                   with the local path it was going to (or nil): truthy — the default —
                   lands on the welcome above, falsy goes straight to `return-to` (since
                   0.18.0). A shop keeps the welcome and skips it for a first sign-in on
                   the way to its checkout. It is advice and not a control, so it is
                   asked after the link is spent and an exception it throws is logged,
                   like the hooks', and welcomes
    :recent-ms     how recent the sign-in must be to add or remove an address
                   (default fifteen minutes)
    :on-revoke     `(fn [request subject])`, called after `revoke!` has moved the
                   subject's generation — so a host's failure there never leaves a
                   revocation undone — and before this session is ended. Its return
                   is ignored, and an exception it throws is treated as `:on-logout`'s
                   is (since 0.11.0): logged, and this session ended all the same. A
                   `revoke!` that fails is not the hook's, and still fails the request.
                   It runs on that POST only — never on a `revoke!` the host calls
                   itself, nor on a removal's — and `subject` is whoever this session
                   names, a bootstrap identity's map included: guard a query with
                   `auth/account?`

  With `:passkeys` in the ceremony, an `:identifiers-path` is required — it is where they
  are added and removed — and five POSTs more are mounted: `<login-path>/passkey/challenge`
  and `/passkey/sign-in`, `<identifiers-path>/passkeys/challenge`, `/passkeys/add` and
  `/passkeys/remove`. A challenge is counted by the same `:rate-limit` as a link and apart
  from it: its key is `\"passkey \"` and the source.

  The POST handler reads `:form-params`, so the host's stack must have parsed
  the body — `ring.middleware.params/wrap-params`, which web-base already
  applies. CSRF is the host's too, for the same reason: web-base has it, and a
  bare Ring host must bring it."
  [ceremony {:keys [view identifiers-view login-path logout-path revoke-path after-login after-logout field rate-limit
                    keep-session on-logout on-revoke identifiers-path recent-ms welcome?]
             :as   opts}]
  (when-let [unknown (not-empty (remove handler-keys (keys opts)))]
    (fail! (str "unknown option" (when (next unknown) "s") ": " (pr-str (vec (sort unknown)))
                " — the handlers take " (pr-str (vec (sort handler-keys))))
           (vec (sort unknown)) nil))
  (when-not (ifn? view)
    (fail! ":view must be a function of [request state]" [:view] view))
  (when-not (or (nil? identifiers-view) (ifn? identifiers-view))
    (fail! ":identifiers-view must be a function of [request state]" [:identifiers-view] identifiers-view))
  (check-path! :login-path login-path)
  (some->> logout-path (check-path! :logout-path))
  (some->> revoke-path (check-path! :revoke-path))
  (when identifiers-path
    (check-path! :identifiers-path identifiers-path)
    (when (nil? identifiers-view)
      (fail! ":identifiers-path needs an :identifiers-view, a function of [request state]"
             [:identifiers-view] nil))
    ;; Every piece the acts need, refused at boot rather than at somebody's click.
    (ceremony/attaching! ceremony))
  (when (and (:passkeys ceremony) (nil? identifiers-path))
    (fail! "the ceremony's :passkeys need an :identifiers-path, where they are added and removed"
           [:identifiers-path] nil))
  (when-not (or (nil? recent-ms) (pos-int? recent-ms))
    (fail! ":recent-ms must be a positive whole number of milliseconds" [:recent-ms] recent-ms))
  (doseq [k [:on-logout :on-revoke :welcome?]]
    (when-not (or (nil? (get opts k)) (ifn? (get opts k)))
      (fail! (str k " must be a function") [k] (get opts k))))
  ;; A key under :ab/ carried over would be a subject or a generation the session was
  ;; not established with: the redemption decides those, never the session before it.
  ;; ring-anti-forgery's token, carried over, would hand whoever planted the session
  ;; before the login the signed-in session's CSRF token — what rotating it prevents.
  (when-not (or (nil? keep-session)
                (and (set? keep-session) (every? keyword? keep-session)
                     (not-any? #(= "ab" (namespace %)) keep-session)
                     (not (contains? keep-session :ring.middleware.anti-forgery/anti-forgery-token))))
    (fail! ":keep-session must be a set of keywords, none of them under :ab/ nor the CSRF token"
           [:keep-session] keep-session))
  (let [logout-path  (or logout-path "/logout")
        after-login  (or after-login "/")
        after-logout (or after-logout login-path)
        field        (or field default-field)
        welcome?     (or welcome? (constantly true))
        decide       (limiter ceremony rate-limit)
        redeem-path  (get-in ceremony [:link :redeem-path])
        subject-of   (session/subject-fn ceremony)
        signed-out   (fn [] (no-store (session/end (response/redirect after-logout :see-other))))
        sent         (no-store (response/redirect (str login-path "?ab=sent") :see-other))
        spent        (no-store (response/redirect (str login-path "?ab=spent") :see-other))
        blank        (no-store (response/redirect login-path :see-other))
        passkeys     (:passkeys ceremony)
        sign-in-with (str login-path "/passkey/sign-in")
        challenge-at (str login-path "/passkey/challenge")
        render       (fn [request state]
                       (view request (cond-> (assoc state :action login-path :field field)
                                       passkeys (assoc :passkey {:action    sign-in-with
                                                                 :challenge challenge-at
                                                                 :rp-id     (:rp-id passkeys)}))))
        ;; A challenge writes a row for anybody who asks, as a link does. Counted apart from
        ;; the links, so that asking for one does not use up the other.
        challenge    (fn [request mint]
                       (let [{:keys [allowed? retry-after-ms]} (decide (str "passkey " (rate-limit/source-key (:remote-addr request))))]
                         (if allowed?
                           (challenge-response (mint))
                           (cond-> (refused 429)
                             retry-after-ms (response/header "Retry-After" (str (rate-limit/retry-after-seconds retry-after-ms)))))))
        signed-in    (fn [request {:ab/keys [subject generation]} landing]
                       (session/establish ceremony
                                          (cond-> (response/redirect landing :see-other)
                                            (seq keep-session) (assoc :session (select-keys (:session request) keep-session)))
                                          subject generation))
        recent-ms    (or recent-ms default-recent-ms)
        attach-path  (get-in ceremony [:link :attach-path])
        remove-path  (some-> identifiers-path (str "/remove"))
        to-page      (fn [flag] (no-store (response/redirect (cond-> identifiers-path flag (str "?ab=" flag)) :see-other)))
        reauth-path  (some->> identifiers-path codec/url-encode (str login-path "?next="))
        to-login     (fn [] (no-store (response/redirect reauth-path :see-other)))
        ;; A bootstrap identity has no account to attach to (SPEC §12, §18): to every act
        ;; here it is a session with nothing to change, never a request that fails.
        recent?      (fn [request] (and (not (:ab/bootstrap? (subject-of request)))
                                        (session/recent? ceremony (:session request) recent-ms)))
        page-state   (fn [request subject extra]
                       (let [store      (:store ceremony)
                             ;; A bootstrap identity has no record: the store is not asked
                             ;; about a key it never holds.
                             bootstrap? (boolean (:ab/bootstrap? subject))]
                         (merge {:identifiers? true
                                 :identifiers  (if bootstrap? [] (store/identifiers-of store subject))
                                 :primary      (when-not bootstrap? (store/primary-of store subject))
                                 :recent?      (boolean (recent? request))
                                 :action       identifiers-path
                                 :remove       remove-path
                                 :login        reauth-path
                                 :skip         (or (next-of request) after-login)
                                 :field        field}
                                (when passkeys
                                  {:passkeys (ceremony/passkeys-of ceremony subject)
                                   :passkey  (when-not bootstrap?
                                               {:action      (str identifiers-path "/passkeys/add")
                                                :challenge   (str identifiers-path "/passkeys/challenge")
                                                :remove      (str identifiers-path "/passkeys/remove")
                                                :rp-id       (:rp-id passkeys)
                                                :name        (:name passkeys)
                                                :user-handle (ceremony/user-handle subject)})})
                                (some-> ((cond-> identifiers-flags passkeys (merge passkeys-flags)) (flag request)) (hash-map true))
                                extra)))]
    (cond->
    {:paths {:login login-path :logout logout-path :redeem (str redeem-path "/:token")}

     :form
     (fn [request]
       (let [page (no-store (response/response (render request (cond-> (state-of request)
                                                                 (and passkeys (= "passkey-failed" (flag request)))
                                                                 (assoc :passkey-failed? true)
                                                                 (and revoke-path (= "already-signed-out" (flag request))
                                                                      ;; Untrue for whoever has signed in since.
                                                                      (nil? (subject-of request)))
                                                                 (assoc :already-signed-out? true)))))]
         ;; Remembered in the session the sign-in continues in, so the redemption can
         ;; return there: an `:ab/` key, which `:keep-session` never carries past it.
         ;; A live session keeps it too: signing in again, for the recency the addresses
         ;; page asks for, must land back on that page. Never in a session that names a
         ;; subject it no longer yields: a revoked one is `wrap-revoked`'s to delete —
         ;; written back here, it would outlive its revocation until it expired. The cost,
         ;; accepted: a revoked visitor the host's gate sends here lands on `:after-login`
         ;; (one refused by this plugin's own pages arrives with the row already deleted).
         (if-let [back (when-not (and (contains? (:session request) :ab/subject) (nil? (subject-of request)))
                         (next-of request))]
           (assoc page :session (assoc (:session request) :ab/return-to back))
           page)))

     :issue
     (fn [request]
       ;; Keyed by source, never by address: a limit counted per address would
       ;; answer differently for one that somebody had just asked about, and
       ;; would let anyone lock a known user out of their own login by spending
       ;; their allowance.
       (let [{:keys [allowed? retry-after-ms]} (decide (rate-limit/source-key (:remote-addr request)))]
         (if-not allowed?
           (cond-> (response/status (response/response (render request {:limited? true})) 429)
             retry-after-ms (response/header "Retry-After" (str (rate-limit/retry-after-seconds retry-after-ms)))
             true           no-store)
         (let [identifier (get (:form-params request) field)]
           (if (and (submitted? identifier) (fits? ceremony identifier))
             (do (ceremony/issue! ceremony identifier request)
                 sent)
             ;; Nobody typed anything, the field was never there — a POST made
             ;; by hand, or a `:field` that does not match the form — or its
             ;; normal form is longer than the column that stores it. Back to the
             ;; page in its ordinary state: `issue!` refuses the first shapes, and
             ;; letting that throw would turn an empty submission into a 500; the
             ;; length it does not check, so it is refused here. No new view state
             ;; is invented for it, because there is nothing to tell the person that
             ;; the empty form does not.
             blank)))))

     :confirm
     ;; What a GET of the link answers: a page with one button, which posts back to the
     ;; same address. A GET consumes nothing — a mail scanner that fetches every link
     ;; used to spend it before its reader clicked — and nobody is signed in by a link
     ;; they did not press a button on: an attacker's own link, sent to a victim, no
     ;; longer signs the victim in as the attacker. The page carries the token in its
     ;; address, so it sends no Referer, and is never cached. A token `mint` could not
     ;; have made is a spent link here too, so the page never echoes an arbitrary path.
     (fn [request]
       (if (some-> (token-of redeem-path (:uri request)) token/well-formed?)
         (-> (response/response (view request {:confirm? true :action (:uri request) :field field}))
             (response/header "Referrer-Policy" "no-referrer")
             no-store)
         spent))

     :redeem
     (fn [request]
       (let [return-to (local-path (get-in request [:session :ab/return-to]))
             {registered? :ab/registered? :as redeemed}
             (some->> (token-of redeem-path (:uri request))
                      (ceremony/redeem-detail! ceremony))]
         (-> (if (some? redeemed)
               (signed-in request redeemed (cond
                                                               ;; The sign-in that made the account: ask for another
                                                               ;; way in, once, with a way past it (SPEC §18).
                                                               (and registered? identifiers-path
                                                                    ;; Advice, never a control: a predicate that
                                                                    ;; fails welcomes, as 0.17.0 always did.
                                                                    (not (false? (run-hook! ":welcome?" "the account is welcomed, as by default"
                                                                                            #(boolean (welcome? return-to))))))
                                                               (str identifiers-path "?ab=welcome"
                                                                    (some->> return-to codec/url-encode (str "&next=")))
                                                               :else (or return-to after-login)))
               spent)
             (response/header "Referrer-Policy" "no-referrer")
             no-store)))

     :logout
     (fn [request]
       ;; The person asked to leave, and leaving is the security act: a host's hook that
       ;; fails costs its own record of the device, never the sign-out (since 0.10.0).
       (when on-logout (run-hook! ":on-logout" "the session is ended all the same" #(on-logout request)))
       (signed-out))}

      identifiers-path
      (-> (update :paths assoc :identifiers identifiers-path :remove remove-path :attach (str attach-path "/:token"))
          (assoc
           :identifiers
           ;; The subject is `subject-fn`'s, every time: a revoked session names nobody.
           (fn [request]
             (if-some [subject (subject-of request)]
               (no-store (response/response (identifiers-view request (page-state request subject {}))))
               (to-login)))

           :add
           (fn [request]
             (if-some [subject (subject-of request)]
               (if-not (recent? request)
                 (to-page nil)
                 ;; The sign-in's own limit, by source: a signed-in person must not mail
                 ;; any address at will.
                 (let [{:keys [allowed? retry-after-ms]} (decide (rate-limit/source-key (:remote-addr request)))]
                   (if-not allowed?
                     (cond-> (response/status (response/response (identifiers-view request (page-state request subject {:limited? true}))) 429)
                       retry-after-ms (response/header "Retry-After" (str (rate-limit/retry-after-seconds retry-after-ms)))
                       true           no-store)
                     (let [identifier (get (:form-params request) field)]
                       (if (and (submitted? identifier) (fits? ceremony identifier))
                         (do (ceremony/issue-attach! ceremony subject identifier request)
                             (to-page "sent"))
                         (to-page nil))))))
               (to-login)))

           :remove
           (fn [request]
             (if-some [subject (subject-of request)]
               (let [moved (when (recent? request)
                             (ceremony/detach! ceremony subject (get (:form-params request) field) request))]
                 (if moved
                   ;; This browser stays signed in at the generation the removal moved to,
                   ;; unless somebody else had revoked the subject by then; every other
                   ;; session of the subject has ended.
                   (session/re-establish (to-page "removed") (:session request) moved)
                   (to-page nil)))
               (to-login)))

           :attach-confirm
           ;; A GET spends nothing, as the sign-in link's does; the page names the account
           ;; the address would join, so a person tricked into signing in as somebody else
           ;; sees whose account it is before pressing anything.
           (fn [request]
             (let [subject (subject-of request)]
               (-> (cond
                     (not (some-> (token-of attach-path (:uri request)) token/well-formed?))
                     (if subject (to-page "spent") spent)

                     (and (some? subject) (not (:ab/bootstrap? subject)))
                     (response/response (identifiers-view request {:attach-confirm? true :action (:uri request)
                                                       :account (store/primary-of (:store ceremony) subject)}))

                     :else
                     (response/response (identifiers-view request {:attach-elsewhere? true :login login-path})))
                   (response/header "Referrer-Policy" "no-referrer")
                   no-store)))

           :attach
           (fn [request]
             (-> (if-some [subject (subject-of request)]
                   (if-not (recent? request)
                     (to-page nil)
                     (case (ceremony/redeem-attach! ceremony subject (token-of attach-path (:uri request)) request)
                       :attached (to-page "added")
                       :taken    (to-page "taken")
                       (to-page "spent")))
                   (to-login))
                 (response/header "Referrer-Policy" "no-referrer")))))

      passkeys
      (-> (update :paths assoc
                  :passkey-challenge challenge-at :passkey-sign-in sign-in-with
                  :passkeys-challenge (str identifiers-path "/passkeys/challenge")
                  :passkeys-add (str identifiers-path "/passkeys/add")
                  :passkeys-remove (str identifiers-path "/passkeys/remove"))
          (assoc
           :passkey-challenge
           (fn [request] (challenge request #(ceremony/issue-passkey-challenge! ceremony)))

           :passkey-sign-in
           ;; One answer for every failure: whether a passkey is known is nobody's business.
           (fn [request]
             (no-store
              (if-some [redeemed (ceremony/redeem-passkey! ceremony (posted-passkey request))]
                (signed-in request redeemed (or (local-path (get-in request [:session :ab/return-to])) after-login))
                (response/redirect (str login-path "?ab=passkey-failed") :see-other))))

           :passkeys-challenge
           (fn [request]
             (let [subject (subject-of request)]
               ;; Read by the script and not by a person, so a refusal and not a redirect.
               (if (and (ceremony/account? subject) (recent? request))
                 (challenge request #(ceremony/issue-passkey-challenge! ceremony subject (get-in request [:session :ab/generation])))
                 (refused 403))))

           :passkeys-add
           (fn [request]
             (if-some [subject (subject-of request)]
               (if-not (recent? request)
                 (to-page nil)
                 (to-page (if (ceremony/add-passkey! ceremony subject (get-in request [:session :ab/generation])
                                                     (posted-passkey request) request)
                            "passkey-added"
                            "passkey-failed")))
               (to-login)))

           :passkeys-remove
           (fn [request]
             (if-some [subject (subject-of request)]
               (if-not (recent? request)
                 (to-page nil)
                 (session/re-establish (to-page "passkeys-removed") (:session request)
                                       (ceremony/remove-passkeys! ceremony subject request)))
               (to-login)))))

      revoke-path
      (-> (assoc-in [:paths :revoke] revoke-path)
          (assoc :revoke
                 ;; The subject this session names, asked of the store as every request
                 ;; asks it: a session already revoked names nobody, and revoking again
                 ;; would end every session the subject has opened since. Nothing was done,
                 ;; so the answer is not a sign-out's: whoever pressed it believes everybody
                 ;; is out, and the sign-in page is where they can make it so.
                 (fn [request]
                   (if-some [subject (subject-of request)]
                     (do (ceremony/revoke! ceremony subject)
                         (when on-revoke (run-hook! ":on-revoke" "the session is ended all the same" #(on-revoke request subject)))
                         (signed-out))
                     (no-store (session/end (response/redirect (str login-path "?ab=already-signed-out") :see-other))))))))))

(defn routes
  "The same handlers as reitit route data, so a host composes them with
  `(into (auth/routes ceremony opts) my-routes)`. This is data — vectors and
  maps — and costs no dependency: reitit is the host's, not this module's."
  [ceremony opts]
  (let [{:keys [paths form issue confirm redeem logout revoke identifiers add remove attach-confirm attach] :as hs}
        (handlers ceremony opts)]
    (cond-> [[(:login paths)  {:get {:handler form} :post {:handler issue}}]
             ;; The token is the path's last segment: web-base 0.9.0 and later log this route by
             ;; its template instead. An earlier web-base, or any other reitit host, ignores it.
             [(:redeem paths) {:wb/log-path :template :get {:handler confirm} :post {:handler redeem}}]
             [(:logout paths) {:post {:handler logout}}]]
      revoke      (conj [(:revoke paths) {:post {:handler revoke}}])
      identifiers (into [[(:identifiers paths) {:get {:handler identifiers} :post {:handler add}}]
                         [(:remove paths) {:post {:handler remove}}]
                         [(:attach paths) {:wb/log-path :template :get {:handler attach-confirm} :post {:handler attach}}]])
      (:passkey-sign-in hs)
      (into (for [k [:passkey-challenge :passkey-sign-in :passkeys-challenge :passkeys-add :passkeys-remove]]
              [(paths k) {:post {:handler (hs k)}}])))))

(defn unauthorized
  "The `401` SPEC §14 asks this module for. web-base declines to emit one
  because a proper `401` carries `WWW-Authenticate` and only whoever
  authenticates knows the scheme — so here it is, named after the ceremony
  rather than after a password. A host mounting these handlers for an API
  answers with this instead of redirecting a browser that isn't there.

  `challenge` overrides the default for a host whose clients expect another."
  ([ceremony] (unauthorized ceremony nil))
  ([ceremony challenge]
   (-> (response/response "")
       (response/status 401)
       (response/header "WWW-Authenticate"
                        (or challenge
                            (str "Session realm=\"" (get-in ceremony [:link :base-url]) "\"")))
       no-store)))

(def ^:private bearer-credentials
  "RFC 6750's `Bearer` and one token68 (RFC 7235 §2.1), the scheme case-insensitive as
  HTTP's are. A header repeated and joined with a comma, or a token with a character
  token68 lacks, does not match: two credentials are none."
  #"(?i)bearer +([A-Za-z0-9\-._~+/]+=*)[ \t]*")

(defn bearer-token
  "The token an `Authorization: Bearer …` header carries, or nil — for a host's API,
  beside `unauthorized` (since 0.16.0). It reads; whether the token opens anything is the
  host's store to say."
  [request]
  (let [header (get-in request [:headers "authorization"])]
    (when (string? header)
      (second (re-matches bearer-credentials header)))))
