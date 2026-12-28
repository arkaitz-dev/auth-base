(ns dev.arkaitz.auth-base.web
  "auth-base as a web-base plugin: the standard sign-in and sign-out, one line of the
  host's config (since 0.9.0).

      (wb/handler {:plugins [(auth-web/plugin ceremony {:layouts [views/shell-layout]})]
                   :i18n    {:default-locale :en}
                   :session {:key …}
                   :routes  my-routes})

  `plugin` answers a value web-base merges into the config: the ceremony's routes with
  this namespace's `view`, `/ab/ab.css`, a dictionary of every string in English and
  Spanish, the subject function and the login path. The host's own keys win over
  everything it brings.

  **Branding, from the lightest touch to the heaviest:**
  - web-base's `--wb-*` custom properties, which the `--ab-*` ones default to;
  - the `--ab-*` properties, and the `ab-*` classes, in the host's own `:stylesheets`,
    which are linked after `ab.css`;
  - any `:ab/…` string, per locale, in the host's `:i18n :dict`, which web-base merges
    over this one key by key — `:ab/sent-detail` and `:ab/note` are empty until a host
    fills them;
  - the host's layouts, under `:layouts`: the pages render inside them;
  - `:view`, a whole sign-in view of the host's, handed the five sign-in states, which
    may call the parts below for the states it does not redraw — `(if (:confirm? state)
    (mine request state) (web/view request state))` — and `:identifiers-view`, the same
    for the addresses page's three states. Each defaults to `view`.

  The markup is a contract: `section.ab.ab-state-<state>` with `data-ab-state`, the state
  being `form`, `sent`, `spent`, `limited` or `confirm` — or `identifiers`,
  `attach-confirm` and `attach-elsewhere` for a second identifier, whose page adds
  `.ab-identifiers`, `.ab-list`, `.ab-item`, `.ab-identifier`, `.ab-primary`, `.ab-remove`,
  `.ab-reauth`, `.ab-skip` and `.ab-account`, and whose link in `sign-out` is
  `.ab-addresses` — and inside it
  `.ab-title`, `.ab-notice` (`.ab-notice-ok`, `.ab-notice-error`), `.ab-form`,
  `.ab-label`, `.ab-input`, `.ab-submit` and `.ab-note`; with passkeys (since 0.22.0),
  `.ab-passkey`, the form `/ab/passkey.js` reveals, `.ab-passkey-failed` and
  `.ab-passkey-limited` in it, and on the addresses page `.ab-passkeys`, `.ab-subtitle`
  and `.ab-remove-all`; `.ab-sign-out` with
  `.ab-everywhere`, and `.ab-sign-in`. No inline style, so a CSP's `style-src 'self'`
  refuses nothing.

  The ceremony itself never loads this namespace: `ceremony`, `handlers`, `session`,
  `store` and `jdbc` run under any Ring host, which the harness proves."
  (:refer-clojure :exclude [identity])
  (:require [clojure.string :as str]
            [dev.arkaitz.auth-base.handlers :as handlers]
            [dev.arkaitz.auth-base.session :as session]
            [dev.arkaitz.web-base.security :as security])
  (:import [java.time Instant LocalDate ZoneOffset]))

(def dict
  "Every string the standard pages show, under `:ab`, per locale. Tempura reads
  `:ab/title` as `[:ab :title]`, so a host overrides one with
  `{:es {:ab {:title \"Acceso\"}}}` in its own dictionary."
  {:en {:ab {:title               "Sign in"
             :label               "Email address"
             :submit              "Send me a link"
             :sent                "If that address can sign in, a link is on its way."
             :sent-detail         ""
             :spent               "That link no longer works."
             :spent-detail        "A link works once, and only for a few minutes. Ask for another below."
             :limited             "Too many attempts from here."
             :limited-detail      "Wait a few minutes and try again."
             :confirm             "Press the button to finish signing in."
             :confirm-submit      "Sign in"
             :note                ""
             :sign-in             "Sign in"
             :sign-out            "Sign out"
             :sign-out-everywhere "Sign out everywhere"
             :already-signed-out  "You were already signed out here, so nothing else was done. To be sure every other session is ended, sign in to the same account and choose “Sign out everywhere” again."
             :mail-subject        "Your sign-in link"
             :mail-body           "Open this link to sign in. It works once, for a few minutes. If you did not ask for it, nobody can use it without this mailbox: ignore this message."
             :addresses           "Addresses"
             :addresses-title     "Your sign-in addresses"
             :addresses-primary   "main"
             :addresses-remove    "Remove"
             :addresses-label     "Add another address"
             :addresses-submit    "Send it a link"
             :addresses-welcome   "Add another way to sign in, in case you lose access to this one."
             :addresses-skip      "Not now"
             :addresses-sent      "If that address can be added, a link is on its way to it."
             :addresses-added     "Address added."
             :addresses-taken     "That address could not be added."
             :addresses-removed   "Address removed. Every other session has been signed out."
             :addresses-spent     "That link no longer works."
             :addresses-reauth    "To change your addresses, sign in again first."
             :attach-confirm      "Press the button to add this address to the account signed in as"
             :attach-submit       "Add it"
             :attach-elsewhere    "Open this link in the browser where you are signed in to the account it adds to."
             :mail-attach-subject "Add this address to your account"
             :mail-attach-body    "Somebody signed in to an account asked to add this address to it. Open this link from that account to confirm. It does not sign you in, and it works once, for a few minutes. If you did not ask for it, ignore this message."
             :mail-attached-subject "An address was added to your account"
             :mail-attached-body  "This address can now sign in to your account. If it was not you, sign in and remove it:"
             :mail-detached-subject "An address was removed from your account"
             :mail-detached-body  "This address can no longer sign in to your account. If it was not you, sign in, check your addresses and sign out everywhere:"
             :passkey             "Sign in with a passkey"
             :passkey-failed      "The passkey did not sign you in. Try again, or ask for a link."
             :passkey-limited     "Too many attempts from here. Wait a few minutes and try again."
             :passkeys-title      "Passkeys"
             :passkeys-none       "Sign in with your fingerprint, your face or a security key instead of waiting for a link."
             :passkeys-added-on   "Added on"
             :passkeys-add        "Add a passkey"
             :passkeys-remove     "Remove all the passkeys"
             :passkeys-remove-note "Every other session is signed out too. You will have to add again the ones you still use."
             :passkeys-added      "Passkey added."
             :passkeys-removed    "Passkeys removed. Every other session has been signed out."
             :passkeys-failed     "No passkey was added. This device may already hold one for this account."
             :mail-passkeys       "Passkeys that can sign in to your account now:"
             :mail-passkey-added-subject "A passkey was added to your account"
             :mail-passkey-added-body "Whoever holds it can sign in without a link. If it was not you, sign in, open the page of your addresses and remove all the passkeys: it signs out every other session too."
             :mail-passkeys-removed-subject "The passkeys of your account were removed"
             :mail-passkeys-removed-body "From now on only a link signs in to your account. If it was not you, sign in, check your addresses and sign out everywhere."}}
   :es {:ab {:title               "Entrar"
             :label               "Dirección de correo"
             :submit              "Enviarme un enlace"
             :sent                "Si esa dirección puede entrar, el enlace va de camino."
             :sent-detail         ""
             :spent               "Ese enlace ya no vale."
             :spent-detail        "Un enlace sirve una sola vez y solo durante unos minutos. Pide otro abajo."
             :limited             "Demasiados intentos desde aquí."
             :limited-detail      "Espera unos minutos y vuelve a intentarlo."
             :confirm             "Pulsa el botón para terminar de entrar."
             :confirm-submit      "Entrar"
             :note                ""
             :sign-in             "Entrar"
             :sign-out            "Salir"
             :sign-out-everywhere "Salir en todas partes"
             :already-signed-out  "Aquí ya no tenías la sesión abierta, así que no se ha hecho nada más. Para asegurarte de que se cierran todas las demás, entra en la misma cuenta y vuelve a pulsar «Salir en todas partes»."
             :mail-subject        "Tu enlace para entrar"
             :mail-body           "Abre este enlace para entrar. Sirve una sola vez y durante unos minutos. Si no lo has pedido, nadie puede usarlo sin este buzón: ignora este mensaje."
             :addresses           "Direcciones"
             :addresses-title     "Tus direcciones para entrar"
             :addresses-primary   "principal"
             :addresses-remove    "Quitar"
             :addresses-label     "Añadir otra dirección"
             :addresses-submit    "Enviarle un enlace"
             :addresses-welcome   "Añade otra forma de entrar, por si pierdes el acceso a esta."
             :addresses-skip      "Ahora no"
             :addresses-sent      "Si esa dirección se puede añadir, el enlace va de camino."
             :addresses-added     "Dirección añadida."
             :addresses-taken     "Esa dirección no se pudo añadir."
             :addresses-removed   "Dirección quitada. Se han cerrado las demás sesiones."
             :addresses-spent     "Ese enlace ya no vale."
             :addresses-reauth    "Para cambiar tus direcciones, vuelve a entrar primero."
             :attach-confirm      "Pulsa el botón para añadir esta dirección a la cuenta en la que has entrado como"
             :attach-submit       "Añadirla"
             :attach-elsewhere    "Abre este enlace en el navegador donde has entrado en la cuenta a la que se añade."
             :mail-attach-subject "Añade esta dirección a tu cuenta"
             :mail-attach-body    "Alguien que ha entrado en una cuenta ha pedido añadirle esta dirección. Abre este enlace desde esa cuenta para confirmarlo. No te hace entrar, y sirve una sola vez y durante unos minutos. Si no lo has pedido, ignora este mensaje."
             :mail-attached-subject "Se ha añadido una dirección a tu cuenta"
             :mail-attached-body  "Esta dirección ya puede entrar en tu cuenta. Si no has sido tú, entra y quítala:"
             :mail-detached-subject "Se ha quitado una dirección de tu cuenta"
             :mail-detached-body  "Esta dirección ya no puede entrar en tu cuenta. Si no has sido tú, entra, revisa tus direcciones y sal en todas partes:"
             :passkey             "Entrar con una llave de acceso"
             :passkey-failed      "La llave de acceso no te ha hecho entrar. Vuelve a intentarlo o pide un enlace."
             :passkey-limited     "Demasiados intentos desde aquí. Espera unos minutos y vuelve a intentarlo."
             :passkeys-title      "Llaves de acceso"
             :passkeys-none       "Entra con tu huella, tu cara o una llave de seguridad en vez de esperar un enlace."
             :passkeys-added-on   "Añadida el"
             :passkeys-add        "Añadir una llave de acceso"
             :passkeys-remove     "Quitar todas las llaves de acceso"
             :passkeys-remove-note "También se cierran las demás sesiones. Tendrás que volver a añadir las que sigas usando."
             :passkeys-added      "Llave de acceso añadida."
             :passkeys-removed    "Llaves de acceso quitadas. Se han cerrado las demás sesiones."
             :passkeys-failed     "No se ha añadido ninguna llave de acceso. Puede que este dispositivo ya tenga una de esta cuenta."
             :mail-passkeys       "Llaves de acceso que ahora pueden entrar en tu cuenta:"
             :mail-passkey-added-subject "Se ha añadido una llave de acceso a tu cuenta"
             :mail-passkey-added-body "Quien la tenga puede entrar sin enlace. Si no has sido tú, entra, abre la página de tus direcciones y quita todas las llaves de acceso: también se cierran las demás sesiones."
             :mail-passkeys-removed-subject "Se han quitado las llaves de acceso de tu cuenta"
             :mail-passkeys-removed-body "Desde ahora solo un enlace hace entrar en tu cuenta. Si no has sido tú, entra, revisa tus direcciones y sal en todas partes."}}})

(defn- t
  "The string `k` names, in the request's language, or else in English: outside
  web-base's i18n — a view rendered by a test — and in a locale this dictionary lacks.
  Tempura falls back to the host's `:default-locale`, not to English, so a host whose
  default is French would otherwise get a page with no words on it."
  [request k]
  (or (some-> (:wb/tr request) (apply [(keyword "ab" (name k))]))
      (get-in dict [:en :ab k])))

(defn sign-in-mail
  "The standard sign-in email for `link`, in `request`'s language — English without one,
  as when `issue!` runs outside a request: `{:subject s :text t}`, for a host's mailer.

      :deliver-with-request! (fn [identifier link request]
                               (mail/send! mailer (assoc (auth-web/sign-in-mail request link) :to identifier)))

  Its words are `:ab/mail-subject` and `:ab/mail-body`, overridden per locale like every
  other string. The link is set on a line of its own and never passed through the
  translator, whose formatting would read a token's `_` or `%` as its own."
  [request link]
  {:subject (t request :mail-subject)
   :text    (str (t request :mail-body) "\n\n" link "\n")})

(defn- how-many
  "The line that says how many passkeys there are, or nothing when there are none or their
  number could not be read."
  [request passkeys]
  (when (pos? (or passkeys 0))
    (str "\n" (t request :mail-passkeys) " " passkeys "\n")))

(defn mail
  "The standard text of a message the ceremony's `:notify!` hands over (SPEC §18), in
  `request`'s language: `{:subject s :text t}`, for a host's mailer.

      :notify! (fn [identifier message request]
                 (mail/send! mailer (assoc (auth-web/mail request message) :to identifier)))

  An attach link is set on a line of its own, as the sign-in link is; a notice names the
  address that was added or removed, on its own line too, never through the translator.
  A notice about passkeys, or about an address removed from an account that has any, says
  how many still sign in: they outlive both (SPEC §19)."
  [request {:ab/keys [kind link identifier passkeys]}]
  (case kind
    :passkey-added    {:subject (t request :mail-passkey-added-subject)
                       :text    (str (t request :mail-passkey-added-body) "\n" (how-many request passkeys))}
    :passkeys-removed {:subject (t request :mail-passkeys-removed-subject)
                       :text    (str (t request :mail-passkeys-removed-body) "\n")}
    :attach-link {:subject (t request :mail-attach-subject)
                  :text    (str (t request :mail-attach-body) "\n\n" link "\n")}
    :attached    {:subject (t request :mail-attached-subject)
                  :text    (str (t request :mail-attached-body) "\n\n" identifier "\n")}
    :detached    {:subject (t request :mail-detached-subject)
                  :text    (str (t request :mail-detached-body) "\n\n" identifier "\n"
                                (how-many request passkeys))}))

(defn- state-name [{:keys [sent? spent? limited? confirm? identifiers? attach-confirm? attach-elsewhere?]}]
  (cond identifiers? "identifiers" attach-confirm? "attach-confirm" attach-elsewhere? "attach-elsewhere"
        sent? "sent" spent? "spent" limited? "limited" confirm? "confirm" :else "form"))

(defn notice
  "The line a state has to say above its form, or nil: `.ab-notice-ok` for a sent
  link, `.ab-notice-error` for a spent one, a refusal, or a \"sign out everywhere\" that
  found its session already over (since 0.24.0). An error is `role=alert`, so a
  screen reader announces it."
  [request state]
  (when-let [[kind k] (cond (:sent? state)    [:ok :sent]
                            (:spent? state)   [:error :spent]
                            (:passkey-failed? state) [:error :passkey-failed]
                            (:already-signed-out? state) [:error :already-signed-out]
                            (:limited? state) [:error :limited])]
    [:p {:class (str "ab-notice ab-notice-" (name kind)) :role (if (= :ok kind) "status" "alert")}
     [:strong (t request k)]
     (when-let [detail (when-not (#{:passkey-failed :already-signed-out} k) (not-empty (t request (keyword (str (name k) "-detail")))))]
       (list " " detail))]))

(defn sign-in-form
  "The form that asks for a link: posts to the state's `:action`, names its input the
  state's `:field`, and carries the CSRF token when the session holds one — an anonymous
  one holds none, and web-base checks its POST by origin. `maxlength` is the ceremony's
  bound."
  [request {:keys [action field]}]
  [:form.ab-form {:method "post" :action action}
   (security/csrf-field request)
   [:label.ab-label {:for "ab-identifier"} (t request :label)]
   [:input.ab-input {:id "ab-identifier" :type "email" :name field :required true :autofocus true
                     :autocomplete "email" :maxlength 320}]
   [:button.ab-submit {:type "submit"} (t request :submit)]])

(defn confirm-form
  "What opening a link shows: one button posting to the link itself. Only that POST
  signs in, so a mail scanner that fetches the link spends nothing."
  [request {:keys [action]}]
  [:form.ab-form {:method "post" :action action}
   (security/csrf-field request)
   [:p.ab-note (t request :confirm)]
   [:button.ab-submit {:type "submit"} (t request :confirm-submit)]])

(defn- passkey-form
  "A form `/ab/passkey.js` reveals where the browser has passkeys, and submits once the
  person has used one: `data` is what the browser is asked with. Without the script it
  stays hidden, and the page is the one without passkeys."
  [request {:keys [action challenge rp-id]} data label failed]
  [:form (merge {:class "ab-passkey" :method "post" :action action :hidden true
                 :data-challenge challenge :data-rp-id rp-id}
                data)
   (security/csrf-field request)
   [:button.ab-submit {:type "submit"} (t request label)]
   [:p.ab-notice.ab-notice-error.ab-passkey-failed {:role "alert" :hidden true} (t request failed)]
   [:p.ab-notice.ab-notice-error.ab-passkey-limited {:role "alert" :hidden true} (t request :passkey-limited)]])

(defn passkey-button
  "Signing in with a passkey, for a sign-in view that draws its own page (since 0.22.0):
  nothing unless `state` carries `:passkey`, as every state with the sign-in form does
  when the ceremony has `:passkeys`. `view` draws it under the form."
  [request {:keys [passkey]}]
  (when passkey
    (passkey-form request passkey {:data-ab-passkey "get"} :passkey :passkey-failed)))

(defn- identifiers-notice
  "The line the identifiers page carries for what just happened, or nil."
  [request state]
  (when-let [[kind k] (cond (:welcome? state) [:ok :addresses-welcome]
                            (:sent? state)    [:ok :addresses-sent]
                            (:added? state)   [:ok :addresses-added]
                            (:removed? state) [:ok :addresses-removed]
                            (:passkey-added? state)    [:ok :passkeys-added]
                            (:passkeys-removed? state) [:ok :passkeys-removed]
                            (:passkey-failed? state)   [:error :passkeys-failed]
                            (:taken? state)   [:error :addresses-taken]
                            (:spent? state)   [:error :addresses-spent]
                            (:limited? state) [:error :limited])]
    [:p {:class (str "ab-notice ab-notice-" (name kind)) :role (if (= :ok kind) "status" "alert")}
     [:strong (t request k)]]))

(defn passkeys-section
  "The passkeys of the addresses page: each by the day it was added, in UTC, and, after a
  recent sign-in, a button that adds one and another that removes them all. Nothing unless
  the ceremony has `:passkeys`."
  [request {:keys [passkeys passkey primary recent?]}]
  (when passkey
    [:section.ab-passkeys
     [:h2.ab-subtitle (t request :passkeys-title)]
     (if (seq passkeys)
       [:ul.ab-list
        (for [{:ab/keys [created-at]} passkeys
              :let [day (str (LocalDate/ofInstant (Instant/ofEpochMilli created-at) ZoneOffset/UTC))]]
          [:li.ab-item [:span (t request :passkeys-added-on) " " [:time {:datetime day} day]]])]
       [:p.ab-note (t request :passkeys-none)])
     (when recent?
       (list
        (passkey-form request passkey
                      {:data-ab-passkey  "create"
                       :data-name        (:name passkey)
                       :data-user-handle (:user-handle passkey)
                       :data-user-name   primary
                       ;; So a device that holds one says so, instead of replacing it.
                       :data-exclude     (str/join " " (map :ab/credential-id passkeys))}
                      :passkeys-add :passkeys-failed)
        (when (seq passkeys)
          [:form.ab-remove-all {:method "post" :action (:remove passkey)}
           (security/csrf-field request)
           [:p.ab-note (t request :passkeys-remove-note)]
           [:button.ab-submit {:type "submit"} (t request :passkeys-remove)]])))]))

(defn identifiers-page
  "The page of a subject's sign-in addresses: each listed, the primary marked and the
  others removable, and a form adding another — both only after a recent sign-in, and
  otherwise a way to sign in again (SPEC §18)."
  [request {:keys [identifiers primary recent? action remove login skip field] :as state}]
  [:div.ab-identifiers
   (identifiers-notice request state)
   [:ul.ab-list
    (for [identifier identifiers]
      [:li.ab-item
       [:span.ab-identifier identifier]
       (if (= identifier primary)
         [:span.ab-primary (t request :addresses-primary)]
         (when recent?
           [:form.ab-remove {:method "post" :action remove}
            (security/csrf-field request)
            [:input {:type "hidden" :name field :value identifier}]
            [:button.ab-submit {:type "submit"} (t request :addresses-remove)]]))])]
   (if recent?
     [:form.ab-form {:method "post" :action action}
      (security/csrf-field request)
      [:label.ab-label {:for "ab-identifier"} (t request :addresses-label)]
      [:input.ab-input {:id "ab-identifier" :type "email" :name field :required true
                        :autocomplete "email" :maxlength 320}]
      [:button.ab-submit {:type "submit"} (t request :addresses-submit)]]
     [:p.ab-note [:a.ab-reauth {:href login} (t request :addresses-reauth)]])
   (passkeys-section request state)
   (when (:welcome? state)
     [:p.ab-note [:a.ab-skip {:href skip} (t request :addresses-skip)]])])

(defn attach-confirm-form
  "What opening an attach link shows in a browser signed in: the account it adds to,
  named, and one button posting to the link itself."
  [request {:keys [action account]}]
  [:form.ab-form {:method "post" :action action}
   (security/csrf-field request)
   [:p.ab-note (t request :attach-confirm) " " [:strong.ab-account account]]
   [:button.ab-submit {:type "submit"} (t request :attach-submit)]])

(defn view
  "The standard view auth-base's handlers call with one of their states."
  [request state]
  (let [named (state-name state)]
    [:section {:class (str "ab ab-state-" named) :data-ab-state named}
     ;; The page's own heading: the shell's header is a bar of links, which holds no h1.
     [:h1.ab-title (t request (if (or (:identifiers? state) (:attach-confirm? state) (:attach-elsewhere? state))
                                :addresses-title
                                :title))]
     (cond
       (:identifiers? state)      (identifiers-page request state)
       (:attach-confirm? state)   (attach-confirm-form request state)
       (:attach-elsewhere? state) [:p.ab-note (t request :attach-elsewhere)]
       :else (list (notice request state)
                   (if (:confirm? state)
                     (confirm-form request state)
                     (list (sign-in-form request state) (passkey-button request state)))))
     (when-let [note (not-empty (t request :note))]
       [:p.ab-note note])]))

(def ^:private defaults
  {:login-path  "/login"
   :logout-path "/logout"
   :rate-limit  {:limit 5 :window-ms (* 15 60 1000)}})

(defn- paths
  "The three paths, an explicit nil counting as absent, as the handlers count it: a
  nil `:logout-path` mounts the logout at /logout, so the button must post there."
  [opts]
  (merge (select-keys defaults [:login-path :logout-path])
         (into {} (remove (comp nil? val)) (select-keys opts [:login-path :logout-path :revoke-path :identifiers-path]))))

(defn sign-out
  "A sign-out form for a signed-in page, posting to `:logout-path`; with a
  `:revoke-path`, a second button signs out everywhere, and with an `:identifiers-path`,
  a link to the addresses page. `opts` are the ones given to
  `plugin`, of which only the paths are read: hand it the same map, kept in one var,
  since web-base calls no plugin and this form cannot ask where the routes were mounted.
  With the default paths, `(sign-out request)`."
  ([request] (sign-out request {}))
  ([request opts]
   (let [{:keys [logout-path revoke-path identifiers-path]} (paths opts)]
     [:form.ab-sign-out {:method "post" :action logout-path}
      (security/csrf-field request)
      (when identifiers-path
        [:a.ab-addresses {:href identifiers-path} (t request :addresses)])
      [:button.ab-submit {:type "submit"} (t request :sign-out)]
      (when revoke-path
        [:button.ab-submit.ab-everywhere {:type "submit" :formaction revoke-path}
         (t request :sign-out-everywhere)])])))

(defn identity
  "For web-base's shell `:identity` slot: `sign-out` when the request has a subject, a
  link to the login page when it has none — a link and not a form, since an anonymous
  visitor has nothing to post. `opts` as for `sign-out`."
  ([request] (identity request {}))
  ([request opts]
   (if (some? (:wb/subject request))
     (sign-out request opts)
     [:a.ab-sign-in {:href (:login-path (paths opts))} (t request :sign-in)])))

(defn plugin
  "The plugin value for web-base's `:plugins`. `opts` are the handlers' own —
  `:login-path` (default \"/login\"), `:logout-path` (\"/logout\"), `:revoke-path`,
  `:identifiers-path`, `:recent-ms` and `:welcome?` (a second identifier, SPEC §18),
  `:after-login`, `:after-logout`, `:keep-session`, `:on-logout`, `:on-revoke`, `:view`
  and `:identifiers-view` (both default `view`; the first is handed the five sign-in
  states, the second the addresses page's three) and `:rate-limit` (default five links per source every fifteen
  minutes; an explicit nil sets none) — and `:layouts`, the host's layouts the pages
  render inside, which a plugin's routes do not inherit from the host's.

  **The paths are given here, never in the host's config.** The plugin supplies
  `:login-path` to web-base, and a host's own `:login-path` would win over it while the
  routes stayed where this one mounts them: the gate would send people to a page nobody
  serves. Hand the same map to `identity` and `sign-out`, so their buttons post where the
  routes are; with the default paths, none. The rate limit's table is this process's: N
  instances allow N times `:limit`, unless `:rate-limit` is `auth-jdbc/rate-limiter`,
  which every instance shares.

  With `:passkeys` in the ceremony it also brings their routes and `/ab/passkey.js`, and
  needs an `:identifiers-path` (since 0.22.0, SPEC §19).

  The routes also carry `wrap-revoked`, so a revoked session's cookie is thrown away at
  the login page; the host's own routes take it as route middleware if it wants the
  same there."
  [ceremony {:keys [layouts] :as opts}]
  (when-not (or (nil? layouts) (and (vector? layouts) (every? #(or (fn? %) (var? %)) layouts)))
    (throw (ex-info "auth-base web: :layouts must be a vector of layout functions"
                    {:config-key [:layouts] :value layouts})))
  (let [opts (merge defaults {:view view :identifiers-view view} (dissoc opts :layouts))]
    (cond->
    {:wb.plugin/name :auth-base
     :routes         [(into ["" (cond-> {:middleware [[session/wrap-revoked ceremony]]}
                                  (seq layouts) (assoc :wb/layouts layouts))]
                            (handlers/routes ceremony opts))]
     :assets         {:path "/ab/" :root "dev/arkaitz/auth_base/public"}
     :stylesheets    ["/ab/ab.css"]
     :i18n           {:dict dict}
     :subject-fn     (session/subject-fn ceremony)
     :login-path     (:login-path opts)}
      (:passkeys ceremony) (assoc :scripts ["/ab/passkey.js"]))))
