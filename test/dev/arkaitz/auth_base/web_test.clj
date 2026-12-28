(ns dev.arkaitz.auth-base.web-test
  "The standard pages, held to what makes them standard: every word from the dictionary,
  every class styled, installed by one line of web-base's config, and replaceable by a
  host at each rung of the branding ladder."
  (:require [clojure.java.io :as io]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [dev.arkaitz.auth-base :as auth]
            [dev.arkaitz.auth-base.testing :as abt]
            [dev.arkaitz.auth-base.web :as web]
            [dev.arkaitz.web-base :as wb]
            [dev.arkaitz.web-base.render :as render]
            [dev.arkaitz.web-base.shell :as shell]
            [dev.arkaitz.web-base.testing :as wbt])
  (:import [clojure.lang ExceptionInfo]))

(def ^:private ab-keys (set (keys (get-in web/dict [:en :ab]))))

(defn- text-of
  "The words a person reads in `markup`: its text, and the attributes a browser shows or
  reads aloud — `placeholder`, `title`, `alt`, `aria-label` and a button's `value`."
  [markup]
  (let [html (render/html markup)]
    (->> (concat [(str/replace html #"<[^>]*>" " ")]
                 (map second (re-seq #"\b(?:placeholder|title|alt|aria-label)=\"([^\"]*)\"" html))
                 (map second (re-seq #"<(?:button|input)[^>]*type=\"(?:submit|button)\"[^>]*value=\"([^\"]*)\"" html)))
         (mapcat #(str/split % #"\s+"))
         (remove str/blank?))))

(def ^:private sentinel-tr
  "A translator that answers each id spelt as a sentinel, empty ones included, so a word
  not from the dictionary stands out and an empty key still shows it is read."
  (fn [id] (str "⟦" (name id) "⟧")))

(defn- sentinel? [word] (boolean (re-matches #"⟦[a-z-]+⟧" word)))

(def ^:private signed-in {:wb/subject {:id 1} :wb/tr sentinel-tr :anti-forgery-token "T"})
(def ^:private anonymous {:wb/tr sentinel-tr :anti-forgery-token "T"})

(def ^:private identifiers-states
  "The identifiers page in each state it is handed — after each act, signed in recently
  and not — and an attach link opened signed in and not (SPEC §18)."
  (let [page {:identifiers? true :identifiers ["a@x.test" "b@x.test"] :primary "a@x.test"
              :action "/addresses" :remove "/addresses/remove" :login "/login" :skip "/" :field "identifier"}]
    (concat (for [flag [nil :welcome? :sent? :added? :removed? :taken? :spent? :limited?]
                  recent? [true false]]
              (cond-> (assoc page :recent? recent?) flag (assoc flag true)))
            [{:attach-confirm? true :action "/sumar/T" :account "a@x.test"}
             {:attach-elsewhere? true :login "/login"}])))

(def ^:private passkey-pages
  "The pages passkeys change (SPEC §19): the sign-in form with the button and after one
  that signed nobody in, and the addresses page with and without passkeys, recent or not."
  (let [passkey   {:action "/a" :challenge "/c" :remove "/r" :rp-id "x.test" :name "Shop" :user-handle "H"}
        addresses (first identifiers-states)]
    (concat (for [state [{} {:passkey-failed? true}]]
              (assoc state :action "/login" :field "identifier" :passkey passkey))
            (for [flag [nil :passkey-added? :passkeys-removed? :passkey-failed?]
                  recent? [true false]
                  held [[] [{:ab/credential-id "ID" :ab/created-at 86400000}]]]
              (cond-> (assoc addresses :recent? recent? :passkey passkey :passkeys held) flag (assoc flag true))))))

(def ^:private already-signed-out
  "The sign-in form after a \"sign out everywhere\" from a session already over."
  {:action "/login" :field "identifier" :already-signed-out? true})

(def ^:private addresses #{"a@x.test" "b@x.test" "https://x.test/link" "1970-01-02" "3"})

(deftest every-word-of-every-standard-page-comes-from-the-dictionary
  (let [pages (concat (map #(web/view anonymous %) (abt/view-states))
                      [(web/view anonymous already-signed-out)]
                      (map #(web/view signed-in %) identifiers-states)
                      (map #(web/view signed-in %) passkey-pages)
                      [(web/identity signed-in {:revoke-path "/everywhere" :identifiers-path "/addresses"})
                       (web/identity anonymous)])
        mails (into [(web/sign-in-mail anonymous "https://x.test/link")]
                    (map #(web/mail anonymous %) [{:ab/kind :attach-link :ab/link "https://x.test/link"}
                                                  {:ab/kind :attached :ab/identifier "b@x.test"}
                                                  {:ab/kind :detached :ab/identifier "b@x.test" :ab/passkeys 3}
                                                  {:ab/kind :passkey-added :ab/passkeys 3}
                                                  {:ab/kind :passkeys-removed}]))
        words (remove addresses
                      (concat (mapcat text-of pages)
                              (mapcat #(str/split (:subject %) #"\s+") mails)
                              (mapcat #(str/split (:text %) #"\s+") mails)))]
    (is (< 20 (count words)) (str "witness: the pages have words to check: " (count words)))
    (is (= [] (vec (remove sentinel? words)))
        "no word is spelt in the markup: each one is a key a host can translate or replace")
    (is (= ab-keys (set (map #(keyword (subs % 1 (dec (count %)))) (distinct words))))
        "and every key of the dictionary is shown somewhere, so none is dead")))

(deftest the-text-extraction-reads-shown-attributes-too
  (is (= ["⟦a⟧" "loose"] (text-of [:p "⟦a⟧" [:input {:placeholder "loose"}]]))
      "control: a word in a placeholder is a word the page shows"))

(deftest the-form-says-what-the-ceremony-enforces-and-an-error-is-announced
  (let [page (render/html (web/view anonymous {:action "/login" :field "identifier" :spent? true}))]
    (is (str/includes? page "maxlength=\"320\"") "the input's bound is the handlers' own")
    (is (str/includes? page "class=\"ab-notice ab-notice-error\" role=\"alert\"")
        "an error is role=alert, so a screen reader announces it"))
  (is (str/includes? (render/html (web/view anonymous {:action "/login" :field "identifier" :sent? true}))
                     "class=\"ab-notice ab-notice-ok\" role=\"status\"")
      "and a sent link is a status"))

(deftest sign-out-posts-where-the-plugin-mounted-the-logout
  (let [action (fn [opts] (second (re-find #"<form action=\"([^\"]*)\" class=\"ab-sign-out\""
                                           (render/html (web/sign-out signed-in opts)))))]
    (is (= ["/logout" "/salir" "/logout"] [(action {}) (action {:logout-path "/salir"}) (action {:logout-path nil})])
        "the default, the path given, and an explicit nil, which the handlers mount at /logout too"))
  (is (str/includes? (render/html (web/identity (assoc signed-in :wb/subject false))) "ab-sign-out")
      "a subject of false is signed in, and is offered the sign-out"))

(deftest the-dictionary-has-every-key-in-every-locale
  (is (= #{:en :es} (set (keys web/dict))))
  (is (= ab-keys (set (keys (get-in web/dict [:es :ab])))) "Spanish has exactly the English keys")
  (is (every? string? (mapcat #(vals (get-in web/dict [% :ab])) [:en :es]))))

(deftest outside-web-bases-i18n-the-view-speaks-english
  (let [words (text-of (web/view {} {:action "/login" :field "identifier" :spent? true}))]
    (is (= ["Sign" "in" "That" "link" "no" "longer" "works."] (take 7 words))
        "a request with no :wb/tr reads the English dictionary")))

(defn- classes-in [markup]
  (set (mapcat #(str/split % #"\s+") (map second (re-seq #"class=\"([^\"]*)\"" (render/html markup))))))

(def ^:private stylesheet (slurp (io/resource "dev/arkaitz/auth_base/public/ab.css")))

(deftest every-class-the-pages-emit-is-styled--and-every-styled-class-is-emitted
  (let [emitted (apply set/union (map classes-in (concat (map #(web/view anonymous %) (abt/view-states))
                                                         (map #(web/view signed-in %) identifiers-states)
                                                         (map #(web/view signed-in %) passkey-pages)
                                                         [(web/identity signed-in {:revoke-path "/r" :identifiers-path "/addresses"})
                                                          (web/identity anonymous)])))
        styled  (set (map second (re-seq #"\.(ab(?:-[a-z-]+)?)\b" stylesheet)))]
    (is (contains? emitted "ab-notice-error") "witness: the scan reads classes out of the markup")
    (is (= #{} (set/difference (set (remove #(str/starts-with? % "ab-state-") emitted)) styled
                                 #{"ab-identifiers" "ab-identifier" "ab-account" "ab-reauth" "ab-skip" "ab-addresses"}))
        "every class a page carries is styled, but the state names and these, which are hooks for a host")
    (is (= #{} (set/difference styled emitted)) "and nothing is styled that no page carries")))

(deftest the-stylesheet-spells-no-colour--only-tokens-that-default-to-web-bases
  (is (nil? (re-seq #"#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(" stylesheet)) "no literal colour")
  (is (= #{"--ab-bg" "--ab-text" "--ab-muted" "--ab-border" "--ab-accent" "--ab-danger" "--ab-gap"}
         (set (map second (re-seq #"(--ab-[a-z]+): var\(--wb-" stylesheet))))
      "each colour and the spacing default to web-base's own, so rebranding it reaches these"))

;; --- installed ---------------------------------------------------------------------

(def ^:private session-key (byte-array (range 16)))

(defn- host
  "A web-base host with the plugin as its only sign-in: its own layout, stylesheet and
  dictionary override. `opts` go to the plugin."
  ([] (host {}))
  ([opts]
   (let [box      (abt/mailbox)
         ceremony (auth/ceremony {:store    (auth/in-memory-store {:subjects {"ada@x.test" {:id 1}}})
                                  :deliver! (abt/deliver-into box)
                                  :link     {:base-url "https://x.test" :redeem-path "/login/redeem"}})
         layout   (fn [{:keys [content request]}]
                    (shell/page {:request  request
                                 :identity (web/identity request opts)
                                 :content  [:div#host-layout content]}))]
     {:box box
      :app (wb/handler {:session     {:key session-key}
                        :i18n        {:default-locale :en :locales [:en :es] :dict {:es {:ab {:title "Acceso"}}}}
                        :stylesheets ["/host.css"]
                        :routes      [["/" {:get (fn [_] {:status 200 :body [:p "home"]})}]]
                        :plugins     [(web/plugin ceremony (merge {:layouts [layout]} opts))]})})))

(deftest a-sign-out-everywhere-that-did-nothing-is-announced-in-the-readers-language
  (let [{:keys [app]} (host {:revoke-path "/everywhere"})]
    (is (= {"en" ["You were already signed out here, so nothing else was done. To be sure every other session is ended, sign in to the same account and choose “Sign out everywhere” again."]
            "es" ["Aquí ya no tenías la sesión abierta, así que no se ha hecho nada más. Para asegurarte de que se cierran todas las demás, entra en la misma cuenta y vuelve a pulsar «Salir en todas partes»."]}
           (into {} (for [lang ["en" "es"]
                          :let [page (wbt/visit (wbt/browser app) :get "/login?ab=already-signed-out" nil {:headers {"accept-language" lang}})]]
                      [lang (mapv second (re-seq #"<p class=\"ab-notice ab-notice-error\" role=\"alert\"><strong>([^<]*)</strong></p>"
                                                 (str (get-in page [:response :body]))))]))))))

(deftest the-sign-in-email-speaks-the-requests-language-and-carries-the-link-verbatim
  ;; A link whose token holds what Tempura would read as formatting: `_`, `%1`, `**`.
  (let [link "https://x.test/login/redeem/a_b%1**c__d"]
    ;; A host composing the email as a real one does, through :deliver-with-request!.
    (let [box      (atom [])
          ceremony (auth/ceremony {:store (auth/in-memory-store {:subjects {"ada@x.test" {:id 1}}})
                                   :deliver-with-request! (fn [id link request]
                                                            (swap! box conj (assoc (web/sign-in-mail request link) :to id)))
                                   :link {:base-url "https://x.test" :redeem-path "/login/redeem"}})
          app      (wb/handler {:session {:key session-key}
                                :i18n    {:default-locale :en :locales [:en :es]}
                                :routes  [["/" {:get (fn [_] {:status 200 :body [:p "home"]})}]]
                                :plugins [(web/plugin ceremony {})]})]
      (doseq [[lang subject] [["es" "Tu enlace para entrar"] ["en" "Your sign-in link"]]]
        (let [b (wbt/visit (wbt/browser app) :get "/login" nil {:headers {"accept-language" lang}})
              _ (wbt/visit b :post "/login" {"identifier" "ada@x.test"} {:headers {"accept-language" lang}})
              m (last @box)]
          (is (= "ada@x.test" (:to m)) (str lang ": witness: the ceremony delivered"))
          (is (= subject (:subject m)) (str lang ": the subject in the request's language"))
          (is (str/starts-with? (:text m) (get-in web/dict [(keyword lang) :ab :mail-body]))
              (str lang ": the body too"))
          (is (re-find #"\n\nhttps://x\.test/login/redeem/[A-Za-z0-9_-]{43}\n$" (:text m))
              (str lang ": and the link the ceremony minted, alone on its last line: " (pr-str (:text m)))))))
    (is (= {:subject "Your sign-in link"
            :text    (str (get-in web/dict [:en :ab :mail-body]) "\n\n" link "\n")}
           (web/sign-in-mail nil link))
        "outside a request it is English, and the link is exactly as given")
    (is (= (str (get-in web/dict [:es :ab :mail-body]) "\n\n" link "\n")
           (:text (web/sign-in-mail {:wb/tr (fn [id] (get-in web/dict [:es :ab (keyword (name id))]))} link)))
        "through a translator, the words are translated and the link is not")))

(defn- hrefs [html] (mapv second (re-seq #"<link[^>]*href=\"([^\"]+)\"" html)))

(deftest one-line-installs-the-sign-in-inside-the-hosts-layout-with-its-stylesheet
  (let [{:keys [app]} (host)
        page (:response (wbt/visit (wbt/browser app) :get "/login"))]
    (is (= 200 (:status page)))
    (is (str/includes? (:body page) "<div id=\"host-layout\"><section class=\"ab ab-state-form\" data-ab-state=\"form\">")
        "the plugin's page renders inside the host's own layout")
    (is (= ["/wb/wb.css" "/ab/ab.css" "/host.css"] (hrefs (:body page)))
        "ab.css after web-base's, and before the host's, whose cascade wins")
    (is (str/includes? (:body page) "<a class=\"ab-sign-in\" href=\"/login\">Sign in</a>")
        "and the identity slot offers the login to an anonymous page"))
  (let [{:keys [app]} (host)
        css (app {:request-method :get :uri "/ab/ab.css" :headers {}})]
    (is (= [200 stylesheet nil] [(:status css) (slurp (:body css)) (get-in css [:headers "Set-Cookie"])])
        "the stylesheet is served from the jar, before any session is opened")))

(deftest the-hosts-dictionary-wins-key-by-key-and-locale-by-locale
  (let [{:keys [app]} (host)
        title (fn [lang] (second (re-find #"<h1 class=\"ab-title\">([^<]*)</h1>"
                                          (:body (:response (wbt/visit (wbt/browser app) :get "/login" nil
                                                                       {:headers {"accept-language" lang}}))))))
        label (fn [lang] (second (re-find #"<label class=\"ab-label\"[^>]*>([^<]*)</label>"
                                          (:body (:response (wbt/visit (wbt/browser app) :get "/login" nil
                                                                       {:headers {"accept-language" lang}}))))))]
    (is (= ["Sign in" "Acceso" "Email address" "Dirección de correo"] [(title "en") (title "es") (label "en") (label "es")])
        "the host's Spanish title replaces the plugin's; its other Spanish strings and the English title stay")))

(deftest the-default-limit-is-five-links-per-source--the-sixth-is-a-429-with-the-reason
  (let [{:keys [app box]} (host)
        form   (wbt/visit (wbt/browser app) :get "/login")
        posts  (reductions (fn [b _] (wbt/visit (wbt/visit b :get "/login") :post "/login" {"identifier" "ada@x.test"}
                                                {:follow? false}))
                           form (range 6))
        status (mapv #(get-in % [:response :status]) (rest posts))]
    (is (= [303 303 303 303 303 429] status))
    (is (= 5 (count @box)) "five links were sent, and the sixth request sent none")
    (is (str/includes? (:body (:response (last posts))) "data-ab-state=\"limited\"")
        "the 429 is the standard page in its limited state")))

(deftest an-english-only-host-signs-a-spanish-browser-in-in-english
  ;; Found live on the first host on both plugins, and fixed in web-base 0.12.0: the
  ;; plugin's Spanish must not become a language of a site that did not list it.
  (let [ceremony (auth/ceremony {:store (auth/in-memory-store) :deliver! (fn [_ _])
                                 :link  {:base-url "https://x.test" :redeem-path "/login/redeem"}})
        layout   (fn [{:keys [content request]}] (shell/page {:request request :content content}))
        app  (wb/handler {:session {:key session-key} :i18n {:default-locale :en}
                          :plugins [(web/plugin ceremony {:layouts [layout]})]})
        body (:body (:response (wbt/visit (wbt/browser app) :get "/login" nil {:headers {"accept-language" "es"}})))]
    (is (= ["en" "Sign in"] [(second (re-find #"<html lang=\"([^\"]*)\"" body))
                             (second (re-find #"<h1 class=\"ab-title\">([^<]*)</h1>" body))]))))

(deftest a-host-whose-default-locale-the-dictionary-lacks-reads-english-not-nothing
  (let [ceremony (auth/ceremony {:store (auth/in-memory-store) :deliver! (fn [_ _])
                                 :link  {:base-url "https://x.test" :redeem-path "/login/redeem"}})
        app  (wb/handler {:session {:key session-key}
                          :i18n    {:default-locale :fr :dict {:fr {:host {:x "y"}}}}
                          :plugins [(web/plugin ceremony {})]})
        body (:body (:response (wbt/visit (wbt/browser app) :get "/login")))]
    (is (str/includes? body "<h1 class=\"ab-title\">Sign in</h1>")
        "a French host gets the English page until it translates it, never an empty one")))

(deftest the-standard-pages-title-is-its-one-h1
  ;; Inside web-base's shell, whose header holds no heading of its own: the page's h1 is
  ;; auth-base's title, and there is no other.
  (let [ceremony (auth/ceremony {:store (auth/in-memory-store) :deliver! (fn [_ _])
                                 :link  {:base-url "https://x.test" :redeem-path "/login/redeem"}})
        layout   (fn [{:keys [content request]}] (shell/page {:request request :content content}))
        app  (wb/handler {:session {:key session-key} :i18n {:default-locale :en}
                          :plugins [(web/plugin ceremony {:layouts [layout]})]})
        body (:body (:response (wbt/visit (wbt/browser app) :get "/login")))]
    (is (str/includes? body "data-ab-state=") "witness: the standard page was rendered")
    (is (= ["<h1 class=\"ab-title\">Sign in</h1>"] (re-seq #"<h1\b[^>]*>[^<]*</h1>" body))
        (str "the title is the page's one h1: " body))))

(deftest the-confirmation-form-posts-to-the-link-itself
  (let [{:keys [app]} (host)
        link (str "/login/redeem/" (apply str (repeat 43 "A")))
        body (get-in (wbt/visit (wbt/browser app) :get link) [:response :body])]
    (is (str/includes? body (str "<form action=\"" link "\" class=\"ab-form\" method=\"post\">"))
        "the button posts to the link, where the redemption listens")))

(deftest a-host-view-replaces-the-standard-one--and-may-call-its-parts
  (let [{:keys [app]} (host {:view (fn [request state]
                                     (if (:confirm? state)
                                       [:p#mine "mine"]
                                       (web/view request state)))})
        b (wbt/visit (wbt/browser app) :get "/login")]
    (is (str/includes? (get-in b [:response :body]) "data-ab-state=\"form\"") "the states it does not redraw are standard")
    (is (str/includes? (get-in (wbt/visit b :get (str "/login/redeem/" (apply str (repeat 43 "A")))) [:response :body])
                       "<p id=\"mine\">mine</p>")
        "and the one it does is the host's")))

(defn- var-layout [{:keys [content]}] [:div#var-layout content])

(deftest a-layout-may-be-a-var--as-web-base-takes-it
  (let [ceremony (auth/ceremony {:store (auth/in-memory-store) :deliver! (fn [_ _])
                                 :link  {:base-url "https://x.test" :redeem-path "/login/redeem"}})
        app (wb/handler {:session {:key session-key} :i18n {:default-locale :en}
                         :plugins [(web/plugin ceremony {:layouts [#'var-layout]})]})]
    (is (str/includes? (:body (:response (wbt/visit (wbt/browser app) :get "/login"))) "<div id=\"var-layout\">"))))

(deftest the-plugin-refuses-layouts-that-are-not-a-vector-of-functions
  (let [ceremony (auth/ceremony {:store (auth/in-memory-store) :deliver! (fn [_ _])
                                 :link  {:base-url "https://x.test" :redeem-path "/login/redeem"}})]
    (doseq [bad ["x" [1] (list identity) [:content]]]
      (is (= [:layouts] (try (web/plugin ceremony {:layouts bad}) nil
                             (catch ExceptionInfo e (:config-key (ex-data e)))))
          (str "refused: " (pr-str bad))))
    (is (map? (web/plugin ceremony {})) "control: no layouts is a plugin")))
