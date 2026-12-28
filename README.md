# auth-base

[![Clojars Project](https://img.shields.io/clojars/v/dev.arkaitz/auth-base.svg)](https://clojars.org/dev.arkaitz/auth-base)

**The ceremony by which someone becomes a subject, and nothing else.**

It issues a challenge against an identifier, redeems that challenge at most once, and
hands back a subject. It establishes the session that carries the subject, and it can
end that subject's access everywhere. That is the whole of it.

It is a **library you call**, not a framework that calls you, and it is a
**[web-base](https://github.com/arkaitz-dev/web-base) plugin** (since 0.9.0): one line
of web-base's config installs the standard sign-in and sign-out pages, brandable and
restylable, in English and Spanish. The ceremony underneath needs only Ring — a handler,
a request map, a session map and a store protocol — and a host without web-base mounts
its handlers with a view of its own.

## The two rules

**1 · It authenticates; it never authorises.** Whether a subject may do a thing is
never this module's judgement. It arrives from the host and is obeyed.

**2 · The membership test.** Would a bicycle rental and a clinic's appointment book
need this, unchanged? Both need someone to prove they control an address and stay
logged in. Neither has a *comunidad*, a *cargo* or a *junta*. Anything that fails the
test belongs in the host.

`SPEC.md` says what to build and why every boundary sits where it sits.

## Coordinates

```clojure
;; deps.edn — from Clojars
dev.arkaitz/auth-base {:mvn/version "0.24.0"}

;; or straight from git, to track a commit
dev.arkaitz/auth-base {:git/url "https://github.com/arkaitz-dev/auth-base"
                       :git/sha "<commit>"}
```

The badge at the top is the version actually published.

What reaches your classpath is web-base and what it brings (since 0.9.0), `ring-core`,
Integrant for the optional key below, and `tools.logging` — never a database driver. A
test resolves the real classpath a consumer of this library gets and refuses any jar
that has not been decided by name, with its reason. Only `dev.arkaitz.auth-base.web` and
`.testing` load web-base; another scan says so.

## Quick start

Under web-base, with db-base for the database: the tables come from this jar, the
pages from the plugin, and the one thing you write is how a link reaches its owner.

```clojure
;; config.edn, db-base's key: auth-base's tables, migrated before yours
:libraries [{:dir "dev/arkaitz/auth_base/migrations" :table "auth_base_migrations" :lock-wait-ms 5000}]

;; at boot, `db` being what db-base's start returned
(require '[dev.arkaitz.auth-base :as auth] '[dev.arkaitz.auth-base.jdbc :as auth-jdbc]
         '[dev.arkaitz.auth-base.web :as auth-web] '[dev.arkaitz.db-base.web :as db-web]
         '[dev.arkaitz.web-base :as wb])
(def ds (auth-jdbc/check! (:datasource db)))
(def ceremony (auth/ceremony {:store      (auth-jdbc/store ds)
                              :deliver!   my-mailer   ; (fn [identifier link])
                              :link       {:base-url "https://example.com" :redeem-path "/login/redeem"}
                              :on-unknown #(auth-jdbc/register! ds %)}))
(wb/handler {:plugins [(db-web/plugin db {:session {:lifetime-ms (* 14 24 3600 1000)}})
                       (auth-web/plugin ceremony {:layouts [my-layout]})]
             :i18n    {:default-locale :en}
             :routes  my-routes})

;; in your layout, sign out or a link to sign in
(auth-web/identity request)
```

A route with `:wb/gate` now sends a visitor to `/login` and back. The rest of this file is
what each of those lines means and what to change.

## What it gives you

- **Three calls.** `issue!`, `redeem!`, `revoke!`. The method — magic links by email —
  is implementation one and not the contract: a password, a passkey or a single-use
  code fit the same three.
- **Handlers**, as a map you mount yourself or as reitit route data. The token is read
  out of the URI, so they work under any router or none.
- **A session** carrying the subject, marked for rotation in the same act that sets it.
- **Revocation that reaches every session**, over any store including a signed cookie.
- **Anti-enumeration**: the same answer, and the same work, for a known and an unknown
  address.
- **Rate limiting**, keyed by source, with a bounded table.
- **A bootstrap list**: identities that exist before any data does, passed in as data.
- **A store port** with an in-memory implementation, so nothing needs infrastructure.
- **A `401` with `WWW-Authenticate`**, for a host mounting it behind an API.
- **Passkeys** beside the link, for a host that turns them on (since 0.22.0).
- **Standard pages** as a web-base plugin: sign in, the link sent, spent or refused,
  the confirmation, sign out and sign out everywhere — every word a dictionary key,
  every colour a token.

What it does not do: authorise, send mail, persist, or know your domain.

## A host, in full

Under web-base, `auth-web/plugin` does all of this for you — see the next section. This
is the ceremony mounted by hand, which is also what the plugin does inside.

```clojure
(require '[dev.arkaitz.auth-base :as auth])

(def ceremony
  (auth/ceremony
   {:store     (auth/in-memory-store {:subjects {"ada@example.test" {:id 1}}})
    :deliver!  (fn [identifier link] (mail/send! identifier link))
    :link      {:base-url "https://example.test" :redeem-path "/entrar"}
    :ttl-ms    (* 15 60 1000)
    :bootstrap ["root@example.test"]}))

(def auth-routes
  (auth/routes ceremony
               {:view         views/login          ; the one view you write
                :login-path   "/entrar"
                :logout-path  "/salir"
                :after-login  "/"
                :rate-limit   {:limit 5 :window-ms (* 15 60 1000)}}))
```

`:view` is called with the request and one of five states — `{}`, `{:sent? true}`,
`{:spent? true}`, `{:limited? true}`, `{:confirm? true}` — and returns whatever your
renderer accepts as a `:body`: Hiccup under web-base, a string under plain Ring. Those
five are all it is ever handed (since 0.19.0). With an `:identifiers-path` (a second way
in, below), `:identifiers-view` is handed the other three: `{:identifiers? true …}` for
the addresses page — `:limited? true` too when adding is refused by the rate limit —
`{:attach-confirm? true …}` for an attach link opened by the account it would join, and
`{:attach-elsewhere? true}` for one opened anywhere else. They are two views so that a
sign-in view like the one below, which draws its form for whatever it does not
recognise, can never draw it on the addresses page, where it would post an address to
add. That is the whole of what this module knows about pages. `{:limited? true}` is the
form refused by the rate limit, answered with status 429: give it a sentence, or the
person sees the ordinary form and no reason. Under a `:revoke-path` the form's state may
also carry `:already-signed-out? true` (since 0.24.0): a "sign out everywhere" that did
nothing, which needs its sentence too; see "Signing out", below.

`{:confirm? true}` is what opening a link shows (since 0.8.0): one button, whose POST
signs in. **No GET redeems**, because a GET is what a mail gateway's link scanner sends
before the person clicks, and what a page elsewhere can make a browser send — which
signed the victim in as the attacker who requested the link. Its form posts to
`:action`, the link itself, with your CSRF field; the page is sent with `no-store` and
`Referrer-Policy: no-referrer`, since its address is the token.

Every state also carries `:action`, the path your form posts to (`:login-path`), and
`:field`, the name its input must have (`:field`, default `"identifier"`). Use them
instead of spelling either by hand: a form that posts elsewhere, or names its input
otherwise, signs nobody in and raises no error.

```clojure
(defn login [request {:keys [sent? spent? limited? confirm? action field]}]
  (if confirm?
    [:form {:method "post" :action action}
     (security/csrf-field request)
     [:button {:type "submit"} "Sign in"]]
    (list
     (when sent?    [:p "If that address has an account, the link is on its way."])
     (when spent?   [:p "That link no longer works: it is single use and it expires."])
     (when limited? [:p "Too many attempts from here. Wait a little and ask again."])
     [:form {:method "post" :action action}
      (security/csrf-field request)                 ; web-base's; see below
      [:input {:type "email" :name field :required true}]
      [:button {:type "submit"} "Send me a link"]])))
```

**Back to the page that asked.** When the login page is reached with `?next=/a/page` —
web-base's gate adds it (since 0.10.0) — the page is remembered in the session and the
redemption lands there instead of `:after-login` (since 0.8.0). Only a local path is
taken, checked when it is stored and again when it is used: `//evil.test`, `/\evil.test`,
a scheme, a control character or anything over 2048 characters is ignored, and the
landing is `:after-login`. A session still signed in keeps it too (since 0.16.0), so
signing in again for the addresses page's recency lands back on that page — whose own
link to sign in again carries `?next=`. A session whose subject was revoked is never
written back, so a revoked visitor the host's gate sends here lands on `:after-login`;
one refused by a page of this plugin's, whose `wrap-revoked` has already deleted the
row, reaches the login page as a new visitor and is returned.

Then `(auth/subject-fn ceremony)` is your `request → subject-or-nil`, and it is also
where revocation takes effect.

Your stack must have parsed the body — `ring.middleware.params/wrap-params` — because
the POST reads `:form-params`. **CSRF is yours too**: the token lives in the session,
which belongs to your stack, so your login view emits the field.

## Installed in web-base: the standard pages

```clojure
{:deps {dev.arkaitz/web-base  {:mvn/version "0.37.0"}
        dev.arkaitz/auth-base {:mvn/version "0.24.0"}}}
```

```clojure
(require '[dev.arkaitz.auth-base.web :as auth-web])

(wb/handler
 {:plugins [(auth-web/plugin ceremony {:layouts     [views/shell-layout]
                                       :revoke-path "/logout/everywhere"})]
  :i18n    {:default-locale :en}
  :session {:key …}
  :routes  my-routes})
```

That line brings the login routes with the standard view rendered inside your
`:layouts`, `/ab/ab.css`, a dictionary of every string in English and Spanish, the
`:subject-fn` and the `:login-path`. web-base merges it as data and calls nothing of it
on its own; `(wb/expand config)` shows the result. **Give the paths to the plugin, never
to your own config**: a `:login-path` of yours would win over the plugin's while its
routes stayed where it mounted them, and the gate would send people to a page nobody
serves. With the default paths there is nothing to repeat: `(auth-web/identity
request)`. With your own — a `:revoke-path` for "sign out everywhere" — keep them in one
map and hand that same map to `identity` and `sign-out`: web-base calls no plugin, so
the buttons on your pages cannot ask the plugin where it mounted its routes. `:i18n :default-locale` is required once a plugin brings a dictionary: the
language is yours to choose, and so are the others — the pages speak English and Spanish,
but a site serves only the languages it lists in `:i18n :locales` (web-base 0.12.0), the
default alone when it lists none. `{:default-locale :en :locales [:en :es]}` serves both. The plugin takes the handlers' options below, defaulting
`:login-path` to `/login` and `:rate-limit` to five links per source every fifteen
minutes (an explicit nil sets none), plus `:layouts`.

Put the identity in your shell's slot, and a signed-in page shows sign out — and sign
out everywhere, under a `:revoke-path` — while an anonymous one shows a link to sign in:

```clojure
(shell/page {:request request :identity (auth-web/identity request auth-opts) :content …})
```

**Branding, lightest first:**

- web-base's `--wb-*` custom properties: the `--ab-*` ones default to them, so a site
  rebranded once is rebranded here too;
- `--ab-*` properties and the `ab-*` classes in your own `:stylesheets`, linked after
  `ab.css`. The markup is `section.ab.ab-state-<state>` with `data-ab-state` (`form`,
  `sent`, `spent`, `limited`, `confirm`, and `identifiers`, `attach-confirm`,
  `attach-elsewhere` under an `:identifiers-path`) holding `h1.ab-title` (the page's one h1, since 0.20.0), `.ab-notice`
  (`-ok`/`-error`), `.ab-form`, `.ab-label`, `.ab-input`, `.ab-submit` and `.ab-note`;
  `.ab-sign-out` with `.ab-everywhere`, and `.ab-sign-in`. No inline style, so a CSP's
  `style-src 'self'` refuses nothing;
- any string, per locale, in your dictionary: `{:es {:ab {:title "Acceso"}}}` replaces
  that one and keeps the rest. `:ab/sent-detail` and `:ab/note` are empty until you
  fill them — where the link went in development, why the answer never says whether an
  address has an account. The keys are `auth-web/dict`. A string your locale lacks —
  a whole language the dictionary does not have, or one you translated in part — is
  shown in English, never left blank;
- `:view`, a view of your own for the five sign-in states, which may call the standard
  parts for the states it does not redraw — the addresses page's three go to
  `:identifiers-view`, which defaults to the standard `auth-web/view` as `:view` does,
  so a sign-in view never needs to know they exist:

```clojure
(auth-web/plugin ceremony {:view (fn [request state]
                                   (if (:confirm? state)
                                     (my-confirm-page request state)
                                     (auth-web/view request state)))})
```

`notice`, `sign-in-form` and `confirm-form` are the view's parts, public for the same
reason.

**In a native image** nothing is yours to add (since 0.11.0): the jar carries
`META-INF/native-image/dev.arkaitz/auth-base/reachability-metadata.json`, which registers
the stylesheet and the migrations — files and their directory, which db-base lists —
and GraalVM reads it from the classpath on its own. It is data, never flags.

**The sign-in email** is standard too (since 0.12.0): `(auth-web/sign-in-mail request
link)` answers `{:subject … :text …}` in the request's language — English outside one —
with the link alone on its last line, never passed through the translator. Its words are
`:ab/mail-subject` and `:ab/mail-body`, overridden like any other. A host hands it to its
mailer:

```clojure
:deliver-with-request! (fn [identifier link request]
                         (mail/send! mailer (assoc (auth-web/sign-in-mail request link) :to identifier)))
```

**Signing out**: `:on-logout (fn [request])` is handed the logout's request, whose
`:session/key` names the session being deleted — where a host forgets its record of the
device. `:revoke-path` is a POST that signs the subject out everywhere: `revoke!`, then
`:on-revoke (fn [request subject])`, then this session ended. `:on-revoke` runs on that
POST **only**: a page of yours that calls `revoke!` — removing a member of staff — runs
its cleanup beside the call, because the hook does not run there, nor when removing an
address ends a subject's other sessions. Its `subject` is whoever the session names, a
bootstrap identity's map `{:ab/identifier … :ab/bootstrap? true}` included, so a hook that
queries your tables guards with `(auth/account? subject)`. Either hook that throws is
logged, with its stack and nothing from the request, and the session is ended all the
same (`:on-logout` since 0.10.0, `:on-revoke` since 0.11.0): the sign-out and the
revocation are the security acts, and a host's record of a device is not. An interrupt
and an `Error` pass, and a `revoke!` that fails still fails the request.

**"Sign out everywhere" from a session that was already over signs out nobody.** That
session names nobody any more, and one that could still revoke would let whoever holds an
old cookie sign the person out for ever. The browser then lands on the sign-in page, and
not on `:after-logout`, with `:already-signed-out? true` in the view's state (since
0.24.0): whoever ended that session may still have theirs, so the person has to sign in and
press again, and the standard page says so. **A view of your own** calls
`(auth-web/notice request state)` or gives the flag a sentence, or that person believes
everybody is out. The sentence says "the same account" because an address removed from it
no longer signs in to it: where `:on-unknown` registers, it opens a new, empty one, and
pressing there ends nothing of the first. A double click may show it too, after a first
press that worked.

### Wiring it with Integrant

Optional, and used rather than imposed. `dev.arkaitz.auth-base.integrant` ships **one**
key, `:dev.arkaitz.auth-base/ceremony`, and requiring that namespace is what installs it:

```clojure
(require '[dev.arkaitz.auth-base.integrant]   ; installs the key
         '[dev.arkaitz.auth-base.jdbc :as auth-jdbc]
         '[dev.arkaitz.db-base.integrant])      ; db-base's key, if that is your database

(defmethod ig/init-key :my/auth-config [_ {:keys [db]}]
  (let [ds (auth-jdbc/check! (:datasource db))]
    {:store      (auth-jdbc/store ds)
     :on-unknown #(auth-jdbc/register! ds %)
     :deliver!   send-the-link!
     :link       {:base-url "https://host" :redeem-path "/entrar"}}))

{:dev.arkaitz.db-base/database   {…}
 :my/auth-config                 {:db #ig/ref :dev.arkaitz.db-base/database}
 :dev.arkaitz.auth-base/ceremony #ig/ref :my/auth-config}
```

A store of your own goes in the same place: `:my/auth-config` refers to whatever key
builds it.

Three of the ceremony's entries are functions and one is a protocol implementation, and
functions do not live in EDN — so you build the map in a key of your own and refer to
it, exactly as web-base's handler key is fed. `routes` and `handlers` stay ordinary
function calls: a ceremony without routes is a host mounting its own handlers, while
routes without a ceremony cannot exist, and a second key would hand you a router
opinion this module does not have.

#### One port, two readers

In development the link's origin and the server's port are one fact, and it is easy to
move one without the other: every link then points at a door nobody is standing at.
auth-base cannot take a ref to web-base's server key — the server serves the handler,
the handler closes over the ceremony, so that ref would be a cycle. Give the fact a key
of your own and let both read it:

```clojure
(defmethod ig/init-key :my/port [_ port] port)   ; Integrant needs a method even for a value

(defmethod ig/init-key :my/auth-config [_ {:keys [port store]}]
  {:store    store
   :deliver! send-the-link!
   :link     {:base-url (str "http://localhost:" port) :redeem-path "/entrar"}})

{:my/port                        3000
 :my/auth-config                 {:port #ig/ref :my/port :store #ig/ref :my/store}
 :dev.arkaitz.auth-base/ceremony #ig/ref :my/auth-config
 :dev.arkaitz.web-base/server    {:handler #ig/ref :dev.arkaitz.web-base/handler
                                  :port    #ig/ref :my/port}}
```

In production the public origin is usually a different fact — a proxy's name — and
belongs in configuration of its own; the pattern is for the case where they coincide.

There is **no `halt-key!`**, and the absence is deliberate: a ceremony owns no socket,
no pool and no thread. It closes over your store, whose lifetime is yours.

Then the wiring:

```clojure
(require '[dev.arkaitz.web-base :as wb])

(wb/handler
 {:routes     [["" {:wb/layouts [views/shell]}
                (into auth-routes my-routes)]]
  :subject-fn (auth/subject-fn ceremony)
  :login-path "/entrar"
  :session    {:key (env "SESSION_KEY")}})
```

Five lines, and `demo/` is that application, running:

```
AUTH_DEMO_SESSION_KEY=$(openssl rand -base64 16) clojure -M:demo
```

It prints the link it would have emailed, so you can walk the whole ceremony in a
browser with nothing installed.

Four things worth knowing, all of them proved by the demo's tests:

- **Nesting, not concatenation.** `auth/routes` returns a flat vector. SPEC §3 shows
  `(into auth-routes my-routes)`, and that is right — but a host that wants its own
  shell on the login page nests the lot under a parent carrying `:wb/layouts`, as
  above. That is reitit's composition; neither module has to agree to it.
- **Your view emits the CSRF field.** `(security/csrf-field request)` inside the login
  view. Since web-base 0.21.0 it renders nothing for an anonymous visitor, whose session
  holds no token: web-base checks that POST by the browser's `Sec-Fetch-Site` or
  `Origin` instead, and refuses one from another site — the confirmation page's POST,
  login CSRF, included — before this module ever runs. A signed-in session holds a
  token from its rotation and needs it, as before.
- **The gate is web-base's.** `:wb/gate wb/subject-present?` on the parent of your
  private routes — `["" {:wb/gate wb/subject-present?} ["/" …] ["/tasks" …]]` — so a
  route added there later is gated without saying so, and the public ones, auth's
  included, live outside it. This module never decides whether a subject may see a page.
- **Rotation happens once.** `auth/establish` sets Ring's `:recreate` metadata, which
  is exactly what `wb/session/rotate` wraps. Do not call both.

A host that has never heard of web-base mounts `(auth/handlers ceremony opts)` under
its own router — or under none, as `harness/` does with a `case` over the URI.

## The three acts

```clojure
(auth/issue!  ceremony identifier)   ; => nil, always, whatever the address is
(auth/issue!  ceremony identifier request)   ; the same, handing a :deliver-with-request! its request
(auth/redeem! ceremony token)        ; => a subject, or nil
(auth/redeem-detail! ceremony token) ; => {:ab/subject s :ab/generation g :ab/registered? b}, or nil
(auth/revoke! ceremony subject)      ; => the move, and every session of theirs dies
```

`issue!` returns nothing **on purpose**, and never asks the store whether the address
is known. That is not an optimisation of the anti-enumeration rule, it is the whole of
it: there is no branch to time, because the question is only asked at redemption, when
the answer is already in the hands of whoever holds the secret. A return value that
distinguished the two would put the enumeration back one layer up.

**The identifier must be a string.** `wrap-params` gives you nil for a form field that
was absent and a vector for one that was sent twice, and both would otherwise be stored
as a challenge, handed to your `deliver!`, and — once you configure `:on-unknown` —
offered to you as somebody to create an account for. `issue!` refuses them. That is a
fact about the type, asks the store nothing, and leaves the rule above intact.

**A delivery failure is not an authentication failure.** If your `deliver!` throws, the
caller is told nothing — telling them would tell them something about the address — the
challenge still stands, and the failure is logged at WARN through `clojure.tools.logging`
— the facade web-base logs through, so the line carries the request id and reaches your
backend — naming only the address's domain, with the exception as its cause. An `Error`
is not a delivery failing, and propagates.

## Revocation

Ring's session store is keyed by session id and cannot enumerate a subject's sessions,
by design, because the same protocol has to describe a signed cookie. So revocation
does not live in the store: **it lives on the subject.**

The store keeps a generation per subject; the session carries the generation it was
born with; `subject-fn` compares them on every request. `revoke!` moves the number on
and every session of that subject stops yielding a subject at its next request — in
this browser and in any other, with any store, including the cookie. It also drops the
links issued for that subject and not used yet (since 0.8.0): after a mailbox is
recovered, those are exactly what its intruder holds. A link asked for before "sign out
everywhere" no longer works after it; ask for another.

A link being redeemed at that very moment is covered too (since 0.22.0), by the handlers
and over a store that implements `store/Peek`, as both shipped ones do; the instant in
which a redemption registers a new account is the one exception. If you sign people
in yourself, establish with the generation the redemption read, not with a later one:

```clojure
(when-some [{:ab/keys [subject generation]} (auth/redeem-detail! ceremony token)]
  (auth/establish ceremony response subject generation))
```

`revoke!` answers the move, `{:ab/subject subject :ab/generation g}` (since 0.18.0).
`(auth/re-establish response (:session request) move)` keeps the browser that asked
signed in at that generation, while every other session ends: the "sign out my other
devices" a host builds for a subject's own sessions (the plugin's `:revoke-path` is "sign
out everywhere", this browser included). When somebody else revoked the subject first, so
that the move does not follow the session's own generation, it ends the session instead
(since 0.23.0): it had been signed out already. Two revocations in one request are
therefore chained, the second over `(:session response)`, never over the request's session
twice. It refuses a move of another subject.
Generations are counters per subject, so another subject's number could be this
session's own next one, and the session would outlive its own revocation.

**Revocation ends a person, never a role.** It is for a mailbox that was lost, and it
ends every session, the person's cart included. To take a role away — a staff member
removed — delete what grants the role and check it on every request; the person stays
signed in as whatever else they are.

Its cost is one store read per signed-in request — an indexed read, measured at 9.7 µs
on SQLite, after the one your session store already makes — and its bound is that
revocation takes effect on the next request rather than instantly. A cache would move
that bound to "when the cache expires", which is a different revocation.

`(auth/wrap-revoked handler ceremony)` is optional and additionally throws the dead
session away. **Handler first**, unlike every other function here, which takes the
ceremony first: it is middleware, so it threads with `->` and sits in reitit's
`[[auth/wrap-revoked ceremony]]` as written below. The other order is refused. Under web-base, put it in the route data, where reitit runs it inside the
session layer:

```clojure
:routes [["" {:middleware [[auth/wrap-revoked ceremony]]}
          ["/"   …]
          ["/me" …]]]
```

After `revoke!`, the next request through those routes deletes the session (the row,
with a server-side store). Routes outside the router — the default 404, and web-base's
`:sessionless` routes — are not covered; a revoked session there still yields no
subject, and its row goes when it expires. Nor is a gated route: web-base's gate
runs before route middleware and answers a revoked session with its refusal first, so
the row goes at the next request through a route with no gate that carries the
middleware — the login page, when it is mounted under it.

Under web-base a live session costs nothing more: a `:wb/subject` that is not nil is
taken as live, so the generation is read once per request, not twice; a nil one, or
none, asks the store as before. It judges the request as it arrived, so a revocation
made while the handler runs deletes the session at the next request. A `:subject-fn`
composed over `auth/subject-fn` must answer nil when there is no live subject: any
`:subject-fn` that answers something for a revoked session — a guest, a subject read
straight from the session — leaves its row to expire rather than go.

## A second way in (since 0.13.0)

A subject who signed in by email can add another address and sign in by either. The
new address proves itself by a link of its own, opened in the browser that asked, by the
same subject, within fifteen minutes of a sign-in (SPEC §18). Under the plugin it is one
key, and the ceremony's two:

```clojure
(auth/ceremony {… :notify! (fn [identifier message request]
                            (mail/send! mailer (assoc (auth-web/mail request message) :to identifier)))
                  :link    {:base-url origin :redeem-path "/login/redeem" :attach-path "/addresses/confirm"}})

(auth-web/plugin ceremony {… :identifiers-path "/addresses"})
```

`/addresses` lists the subject's addresses — the first one marked as the main one, which
cannot be removed — with a form to add one and a button to remove each other. Adding
sends a link to the address, **whoever holds it**: whether an address has an account is
never answered by timing, so the person who opens it learns that it could not be added,
and nobody else does. Opening the link names the account it would join before anything
is pressed. Adding tells the main address, and so does removing: an address survives
"sign out everywhere", and one planted by a stolen session would otherwise be a way back
in that nobody sees. Removing an address ends every other session of the subject and
keeps the browser that removed it, unless a "sign out everywhere", or another removal,
got in first: then that browser signs in again too (since 0.23.0). The sign-in that creates an account lands on the page
with `?ab=welcome`, asking for another way in, with a link past it. The page and the
attach link's two pages are drawn by `:identifiers-view`, `auth-web/view` unless you
give one; your `:view` never sees them (since 0.19.0). One of your own is handed, for the
page, `:identifiers` (every address), `:primary`, `:recent?` (whether adding and removing
are open), `:action` (where the add form posts), `:remove` (where a removal posts),
`:login` (signing in again, back to the page), `:skip` (the way past the welcome) and
`:field`, plus what just happened — `:welcome?`, `:sent?`, `:added?`, `:removed?`,
`:taken?`, `:spent?` or `:limited?`. Some of those are spelled as sign-in states are, so
a sign-in view is never the answer here: `auth-web/identifiers-page` draws the page's
body. An attach link's pages are `{:attach-confirm? true :action … :account …}`, whose
button posts to `:action`, and `{:attach-elsewhere? true :login …}`.

`:notify!` is handed `{:ab/kind :attach-link :ab/link url}`, then `:attached` or
`:detached` with `:ab/identifier`; `auth-web/mail` writes each in the request's language,
from the `:ab/mail-attach-*`, `:ab/mail-attached-*` and `:ab/mail-detached-*` keys. A store
of your own needs `store/Identifiers`, and wants `store/AttachAt` (see
[The store port](#the-store-port)); `auth-jdbc/store` and the in-memory one have both,
and migrations 007-011 bring its tables. A host matching something against a person — an
invitation to an address — asks `(auth/identifiers-of ceremony subject)`, every address
the subject signs in with; `identifier-for` names the main one alone. `(auth/account?
subject)` says whether the subject is an account a host's tables can refer to, rather
than a bootstrap identity (since 0.15.0).

In a host's tests, `(testing/attach browser "bob@x.test" read-token)` adds an address the
way a person does — the page, the form, the link opened and pressed — and throws, naming
where it landed, unless the address was added.

## Passkeys (since 0.22.0)

A person with an account adds a passkey — a fingerprint, a face, a security key — and
signs in with it from then on, without waiting for a mail. One key on the ceremony turns
them on; they need the addresses page of the section above, where they are added:

```clojure
(auth/ceremony {… :passkeys {:name "Shop"}      ; what the device shows
                  :notify!  …                   ; as above: every address hears of one added
                  :link     {:base-url "https://shop.example" …}})

(auth-web/plugin ceremony {… :identifiers-path "/addresses"})

(auth-jdbc/check! ds)
(auth-jdbc/check-passkeys! ds)                  ; at boot, beside it
```

The plugin brings the routes, the button under the sign-in form, the section of the
addresses page and `/ab/passkey.js`. There is no new dependency: the verification is this
library's, over the JVM's own `Signature`, for ES256 and RS256.

**What it is, and what it is not.** It is a quicker way in, and one that cannot be
phished: a browser signs for your domain and for no other. **It is not a second factor**:
the link by mail stays, so an account is still worth what its mailbox is worth. Nobody
registers with one, and it always asks for the person — the PIN, the finger — and not only
for the device.

**What ends one.** Passkeys outlive "sign out everywhere" and the removal of an address:
somebody who lost a mailbox still gets in. The page lists them by the day they were added,
and one button removes them all and ends every other session, this one too when somebody
else signed the person out first; the notice of a removed
address says how many still sign in, and one that was added is told to **every** address.
For somebody who writes to you having lost a device, `(auth/remove-passkeys! ceremony
subject request)` does what the button does: **`auth/revoke!` alone does not remove them.**

**Before you turn them on:**

- `:base-url` is what they are made for. **Changing the domain leaves every passkey
  useless**, and its owner signs in by link and adds another. With passkeys on, a
  `:base-url` no browser would make one for is refused at construction: an IP address, or
  plain `http` anywhere but `localhost`.
- The button is hidden until the script finds a browser that has passkeys, so without
  JavaScript the page is the one it was. Under a CSP of your own, `connect-src 'self'` (or
  the `default-src` that covers it) lets the script ask for its challenge.
- Asking for a challenge goes through the same `:rate-limit` as asking for a link, counted
  apart. A person who cancels has asked for one, and an office behind one address shares
  the allowance: five in fifteen minutes, the plugin's default, is little for many people.
- **A sign-in view of your own** draws the button with `(auth-web/passkey-button request
  state)`, and may read `:passkey-failed?`. An addresses page of your own draws the section
  with `(auth-web/passkeys-section request state)`; its state also carries
  `:passkey-added?`, `:passkeys-removed?` and `:passkey-failed?`. Without them your view is
  what it was, and nobody is offered one.
- **A `:notify!` of your own words** has two more kinds, `:passkey-added` and
  `:passkeys-removed`, and `:ab/passkeys`, how many there are, on the first and on
  `:detached`. `auth-web/mail` writes them all.
- **A bare Ring host** mounts `:passkey-challenge`, `:passkey-sign-in`,
  `:passkeys-challenge`, `:passkeys-add` and `:passkeys-remove` of `auth/handlers`, all
  POST, behind its own CSRF, and serves the script and the markup of `passkey-button`.
- **A store of your own** implements `store/Passkeys`; `auth-jdbc/store` and the in-memory
  one have it, and migrations 012-014 bring its tables.
- A WARN that a counter "did not move on" may mean a passkey was copied. It is not refused:
  whoever copied it could lock its owner out. Remove theirs and tell them.

In a host's tests, `testing/authenticator` is a device: `make-passkey` and
`sign-with-passkey` answer what the script would post. They prove your wiring, not the
verification, which this library's own suite checks against the W3C's vectors and answers
captured from Chrome, Safari and Firefox.

## Addresses, accounts and tokens

**One mailbox, one account** (since 0.17.0). The default `normalise` trims, applies NFC,
lower-cases under `Locale/ROOT`, and writes each `xn--` label of the domain in Unicode,
so `ana@ñandú.es` typed composed, typed decomposed, or typed as `ana@xn--and-6ma2c.es`
is one account — they are one mailbox, which sendmail-base delivers all three to. The
rule behind it: two spellings merge only if every delivery of either reaches the same
mailbox. So never NFKC or full case folding (`ß`/`ss` and `ﬁ`/`fi` may be different
mailboxes, and merging them would hand one person's account to another), never the ASCII
form (IDNA2003 rewrites `faß.de` into another domain), and never the local part. Rows
stored under an older spelling are reached by nobody — their owner would be given a new,
empty account — so `(auth-jdbc/check-identifiers! ds ceremony)` at boot refuses to start
while any is left, naming each table, the count and the subjects, never an address. Bring
each through `(auth/normalise ceremony id)` by hand, deciding yourself where two become
one; and re-store the addresses your own tables keep the same way.

**Tokens of your own.** `dev.arkaitz.auth-base.token/mint` and `well-formed?` — 32 random
bytes, URL-safe, minted per call — are the ones the ceremony uses, and serve a host's own
bearer tokens: a calendar feed, an API key. Keep a hash of it, never the token:
`(token/hash t)` is its SHA-256 as 64 lower-case hex digits (since 0.16.0), and the
table keeps that. An API reads the presented one with `(auth/bearer-token request)` —
nil unless `Authorization` holds exactly one `Bearer` token — and answers a miss with
`(auth/unauthorized ceremony "Bearer realm=\"api\"")`. Its own limits answer
`Retry-After` with `(auth/retry-after-seconds retry-after-ms)`, the same rounding the
sign-in's 429 uses.

## The store port

```clojure
(require '[dev.arkaitz.auth-base.store :as store])

(defprotocol Store
  (put-challenge!   [store token identifier expires-at])
  (take-challenge!  [store token])    ; => {:ab/identifier id :ab/expires-at ms}, or nil
  (subject-for      [store identifier])
  (generation       [store subject])
  (bump-generation! [store subject]))
```

`store/Challenges` is required too, and `store/Identifiers`, `store/AttachAt`,
`store/Peek` and `store/Passkeys` are optional; their docstrings say what each buys. `Peek`
is one read, `(challenge-identifier store token)`, and without it a "sign out everywhere"
that lands in the middle of a redemption does not end the session being born. `AttachAt`
(since 0.23.0) is one write, `(attach-identifier-at! store subject generation identifier)`,
which attaches an address only while the subject is at that generation; without it, one
being added at the moment of a "sign out everywhere" can still go in.

**`bump-generation!` moves the generation by exactly one**, and answers where it moved to.
Over a store that moves it by more, removing an address signs out the browser that asked.

**`take-challenge!` must be atomic.** "Redeemed at most once" is the whole security of
a secret that travels by email, and an implementation that reads and then deletes has a
window in which two readers both see the row. A test that does not run two callers
concurrently has not tested it. The one that ships uses a single `swap-vals!`.

It returns the row and not the identifier alone because the port carries no clock:
expiry is the ceremony's policy. It consumes an expired challenge too, so a spent link
cannot be retried.

`subject-for` must not create. An account comes into being by your act, never as a side
effect of somebody typing an address — and **`:on-unknown` is where you perform that
act**: the ceremony asks it at redemption, once the token has vouched for the address,
and nowhere else. What it returns must be `=` to what `subject-for` answers for that
identifier afterwards and to what you pass `revoke!`. Return the row you just wrote,
not the row plus a flag saying it was new: the session freezes this value and re-reads
its revocation generation on every request, so a value the store will never answer with
would be a session no revocation can end. **The ceremony checks it**: after your hook
answers, it asks `subject-for` once more for the same identifier and refuses — by name,
echoing neither the address nor the subject — a hook whose answer the store does not give
back. That read happens at registration only; an ordinary sign-in never pays it.
So `subject-for` must see your hook's write the moment the hook returns — read your own
writes: a lagging replica, a cached negative answer, or a registration still uncommitted
in a transaction of yours would have every new account refused.

### A store over JDBC

`dev.arkaitz.auth-base.jdbc` is that port over a relational database, for a host that
wants one — plus the account half every host wrote for itself. **It is optional**: it
needs `next.jdbc`, which this library does not declare, so a host that keeps its own
store never loads it (tested with next.jdbc 1.3.1048, on H2 and SQLite).

```clojure
(require '[dev.arkaitz.auth-base.jdbc :as auth-jdbc])

(def ds (auth-jdbc/check! (:datasource db)))  ; at boot: the tables are as this version reads them; returns ds
(def ceremony
  (auth/ceremony {:store      (auth-jdbc/store ds)
                  :on-unknown #(auth-jdbc/register! ds %)   ; leave it out and nobody new gets in
                  …}))
(auth-jdbc/check-identifiers! ds ceremony)    ; at boot too: every stored identifier in its normal form
(auth-jdbc/identifier-for ds subject)         ; the address an account belongs to
(auth-jdbc/reclaim-expired! ds (System/currentTimeMillis))
(auth-jdbc/latest-challenge-token ds "ada@example.com")  ; in a host's tests: the link's token
```

`ds` is a `javax.sql.DataSource` you opened — from db-base, `(:datasource db)` — and
never a handle or a map, which is refused by name. Every host of this store builds the
same ceremony: `:store` and `:on-unknown` over **one** `ds`, so that the subject
`register!` answers is the one `subject-for` reads back — the ceremony checks that, and
a hook over another pool would see it refuse every new account. The rest is yours:
`:deliver!`, `:link` and `:ttl-ms` belong to your mail and your site, not to the
storage, which is why no constructor here bundles them. **Keep `:on-unknown`**: this store
creates no account on its own, so without the hook an address it has never seen is
answered as a link that does not work, every time, and nothing is logged — the whole
sign-up path is closed and the sign-in path looks healthy.

**Its tables ship as migrations** (since 0.10.0), one statement per file under the
classpath prefix `dev/arkaitz/auth_base/migrations`, and db-base 0.4.0 runs them before
yours, under a history of their own:

```clojure
{:dev.arkaitz.db-base/database
 {…
  :libraries [{:dir "dev/arkaitz/auth_base/migrations"
               :table "auth_base_migrations"
               :lock-wait-ms 5000}]}}
```

A later version's schema change is a new file there, applied at your next boot: nothing to
copy. A host on another migration tool runs the same files, or `auth-jdbc/ddl`, the same
statements as data; `check!` still refuses a boot whose tables lost a table or a column
(it reads names, not keys — the keys are what make registration and revocation exact).
Your own tables refer to `account(subject)`, which exists before your migrations run.

Every statement is portable: `take-challenge!` reads and then deletes, and **the delete's
count decides** who redeemed the link; a revocation moves its generation by
compare-and-set. `register!` answers the subject as a string, a UUID's spelling — what
`:wb/subject` then carries and what `revoke!` takes, so a host's own tables keep it in a
`VARCHAR(36)`. A bootstrap identity has no account, and its revocation generation is kept
under a version-3 UUID derived from its identifier (since 0.11.0), which no subject
`register!` mints can equal; any other subject that is not a string is refused by its
class. It stores the identifier as given — pass it through
`auth/normalise` when it did not come from the ceremony — and is not for use inside a
transaction you opened. An address longer than 320 characters is refused by the engine
— SQLite, which ignores declared widths, excepted — and reaches your error handling as
the engine's exception.

## The bootstrap

The identities that exist before any data does are listed **by address, as data you
pass in** — never as a file this module goes looking for, because a library that knows
a file name can look for it, and then the directory a process started from decides who
is an administrator.

On redemption, **the absence of a record is the signal**: no record, consult the list,
and if listed they enter with **no row created anywhere** — until one is revoked, which
keeps its generation like any subject's. Not "the table is empty",
which works once for the first administrator and never again. Such a subject is
`{:ab/identifier "…" :ab/bootstrap? true}` — it says what it is, so an audit trail has
something to name when there is no local identity at all.

## Configuration keys

`auth/ceremony` — every other key is refused, naming itself:

| key | meaning |
|---|---|
| `:store` | an implementation of the port (required) |
| `:deliver!` | `(fn [identifier link])` (required, or the next); in development, `dev.arkaitz.auth-base.console/deliver!` prints the link — never in production, where it would put a credential in the logs |
| `:deliver-with-request!` | `(fn [identifier link request])`, in place of `:deliver!` (since 0.7.0): the request that asked for the link, so the message speaks its language (`:wb/locale`, `:wb/tr`). Take what you need from it; do not log or keep it, since it carries the cookie and the session |
| `:link` | `{:base-url "https://host" :redeem-path "/entrar"}` (required), and `:attach-path` for a second identifier (since 0.13.0) |
| `:notify!` | `(fn [identifier message request])`, the attach link and the notices to the main address (since 0.13.0); needed for a second identifier and for passkeys |
| `:passkeys` | `{:name "Shop"}`, the name a device shows: people may add passkeys and sign in with them (since 0.22.0; default none). Needs `:notify!`, a store with `Passkeys`, a `:base-url` a browser makes them for, and the handlers' `:identifiers-path` |
| `:ttl-ms` | how long a challenge lives (default 15 minutes) |
| `:clock` | `(fn [])` → epoch milliseconds (default the system clock) |
| `:bootstrap` | identifiers that hold no record and may still enter |
| `:normalise` | `(fn [identifier])` → canonical form (default trim, NFC, lower-case, `xn--` domain labels in Unicode — so `deliver!` receives the Unicode domain, which sendmail-base encodes; since 0.17.0); `(auth/normalise ceremony id)` applies it, for an address the host stores itself |
| `:on-unknown` | `(fn [identifier])` → a subject, or nil. How you answer a redemption by somebody you have no record of — `#(auth-jdbc/register! ds %)` with the JDBC store. Absent, there is no answer and the redemption fails: nobody new can ever sign in. Since 0.4.0 its answer must be `=` to what `subject-for` then answers, or the redemption is refused |

`auth/handlers` and `auth/routes` — likewise:

| key | meaning |
|---|---|
| `:view` | `(fn [request state])` → a `:body` (required), handed the five sign-in states only — `{}`, `:sent?`, `:spent?`, `:limited?`, `:confirm?` (since 0.19.0); every state carries `:action` and `:field` |
| `:identifiers-view` | `(fn [request state])` → a `:body`, handed the addresses page's three states — `:identifiers?` (with `:limited?` when adding is refused), `:attach-confirm?`, `:attach-elsewhere?` (since 0.19.0); required under `:identifiers-path`, and the plugin defaults it to `auth-web/view` |
| `:login-path` | where the form lives (required) |
| `:logout-path` | where the logout POST goes (default `/logout`) |
| `:revoke-path` | a POST that signs the subject out everywhere, landing on `:after-logout` (since 0.9.0; default none). From a session already over it signs out nobody and lands on the sign-in page, whose state carries `:already-signed-out? true` (since 0.24.0) |
| `:on-logout` | `(fn [request])`, before a logout ends the session (since 0.9.0); an exception it throws is logged and the session ended all the same (since 0.10.0) |
| `:on-revoke` | `(fn [request subject])`, after `revoke!` and before this session ends (since 0.9.0), on the `:revoke-path` POST only — never on a `revoke!` you call yourself; `subject` may be a bootstrap identity's map, see `auth/account?`; an exception it throws is logged and the session ended all the same (since 0.11.0) |
| `:after-login` | where a redeemed link lands (default `/`) — except the first sign-in, the one that registers an account under an `:identifiers-path`, which lands on that page with `?ab=welcome` unless `:welcome?` says otherwise; the next sign-in lands here |
| `:after-logout` | where a logout lands (default `:login-path`) |
| `:field` | the form field holding the identifier (default `identifier`) |
| `:rate-limit` | `{:limit n :window-ms n}`, a `(fn [key] boolean-or-decision)`, or absent — see below for what a refusal answers; the map also takes `:max-keys`, how many sources it tracks at once (10000), dropping the oldest window when full |
| `:identifiers-path` | the page where a subject sees, adds and removes its addresses (since 0.13.0; default none); needs the ceremony's `:notify!`, `:link :attach-path` and a store with `Identifiers`, refused at construction without them |
| `:recent-ms` | how recent the sign-in must be to add or remove an address (default fifteen minutes) |
| `:welcome?` | `(fn [return-to])`, asked once a sign-in has registered an account: falsy skips the `?ab=welcome` landing and goes straight to `return-to`, the local path it was going to or nil (since 0.18.0; default always welcome). Advice, not a control: an exception it throws is logged and welcomes |
| `:keep-session` | a set of keys of the session the redemption arrives with that the signed-in session keeps (since 0.7.0) — `#{:locale}` for a language chosen before signing in. The id still rotates and everything else is dropped; `:ab/` keys and the CSRF token are refused. What is kept was written before anyone signed in, possibly by whoever planted the session: check it where you use it, and keep nothing that grants authority |

The rate limit is keyed by `:remote-addr` — the **source**, never the address. Counting
per address would answer differently for one somebody had just asked about, and would
let anyone spend a known user's allowance and lock them out of their own login. The key
is the address canonicalised (since 0.8.0): an IPv4 address written as IPv6 is its IPv4,
and an IPv6 address counts by its /64, the smallest block a subscriber is handed —
otherwise `::1` and `0:0:0:0:0:0:0:1` were two sources, and one host had 2^64. Many are
handed a /56 or a /48, which still count as 256 or 65 536 sources: the key bounds that
abuse and does not end it. Behind a proxy
`:remote-addr` is the proxy's address unless your stack is told which entry of
`X-Forwarded-For` to trust — web-base's `:security {:proxy-hops n}`, one per proxy you
run.

**The window is kept per process.** Behind N instances a source gets N times the limit,
and `:max-keys` counts per instance; a restart forgets every window. To share it, the JDBC
store has one over its database (since 0.12.0):

```clojure
:rate-limit (auth-jdbc/rate-limiter ds {:scope "sign-in" :limit 5 :window-ms (* 15 60 1000)})
```

`:scope` names the limit, and is required (since 0.14.0): every limiter over one database
counts in the same table, so a limit of your own — invitations, say — keyed by the same
source would otherwise share the sign-in's count in silence. Two limiters with one scope
are one limit, as two instances of a host want. Count your own by
`(auth/source-key (:remote-addr request))`, the key the sign-in counts by: one spelling
per address, and an IPv6 address by its /64.

A call decides and counts at once, so a limiter limits **attempts**: ask only once the
attempt is one you mean to count, after anything you can refuse for free, or a person
refused for your own reasons spends the limit too. A limit on **outcomes** ("five orders an
hour") is not this: count your own table of them in the transaction that adds one, under a
lock that serialises that person's acts.

The same fixed window, counted in `login_attempt` (migration 005), so every instance sees
one count and a restart forgets nothing. Two instances racing for the last attempt let
one through: the count moves by compare-and-set. A refused attempt writes nothing, so a
flood costs one read per request. The table holds each source's SHA-256: not the address
in the clear, but not anonymous either — IPv4 has 2^32 addresses, and a reader of the table
can hash them all — so treat it as the access log it amounts to. Each source costs a row
until `(auth-jdbc/reclaim-expired-attempts! ds now)` gives the closed windows back: call it
on a schedule beside `reclaim-expired!`, or the table grows with every source that ever
tried. The limiter takes its own `:clock`; a host's tests that move time pass theirs. A limiter of your own may still answer a decision built with
`auth/fixed-window-decider`'s shape, below.

A refused request is a `429` with `Cache-Control: no-store` whose body is your `:view`
in its `{:limited? true}` state — or, for an address being added, `:identifiers-view` in
`{:identifiers? true :limited? true …}` — the page the person was on, and a reason — and not an
empty body a browser replaces with its own error page. Under the map it also
carries `Retry-After`: the whole seconds until that source's window reopens, rounded
up, so a client that waits exactly that long gets in. Under your own
`(fn [key] boolean)` it carries none — your function says whether, not when, and a
number made up here would send an obedient client straight back into the refusal. Your
function may answer a decision instead (since 0.8.0), `{:allowed? false :retry-after-ms
n}` — what `auth/fixed-window-decider` answers, for a limiter of your own built over it —
and then the header is its `n`; a map without a boolean `:allowed?` is refused.

An API beside the pages answers a missing or dead credential with
`(auth/unauthorized ceremony "Bearer realm=\"api\"")`: the 401 with the challenge you
name, where the one-argument form names this module's session scheme.

**Tests.** `dev.arkaitz.auth-base.testing` (since 0.8.0) holds what every host wrote for
itself: a `clock` the test moves with `advance!`, a `mailbox` with `deliver-into` as
`:deliver!` and `token-of`/`last-link` to read what was sent, the `recording` store that
shows what the ceremony asked — an address being added is `:attach-identifier-at!` over a
store with `Peek` and `AttachAt`, which the shipped ones have, and that is the name to forbid (since
0.23.0) — and `view-states`, the five states to render your view
with. Since 0.9.0 it walks the pages as a person does, over web-base's test browser:
`(abt/sign-in browser "ada@x.test" (abt/mailbox-reader ceremony box))` — login page,
form, link opened, its button pressed — throwing, with the identifier and where the
form landed, if no link can be read or the link signs nobody in; then `open-link` and
`(abt/sign-out b {:everywhere? true :revoke-path "…"})`. `view-states` holds the states and
not what one may carry besides: under a `:revoke-path`, render the form with
`:already-signed-out? true` as well. Over the JDBC store read the
token with `#(auth-jdbc/latest-challenge-token ds (auth/normalise ceremony %))`. It is
for tests; nothing on a request path needs it.

## The two proofs

```
clojure -M:harness [port]    # ring only, no framework, HTML written by hand
clojure -M:demo    [port]    # the same ceremony as a web-base plugin
```

Both print the link they would have emailed. `harness/` is the acceptance test of SPEC
§13 — **if it needs anything auth-base does not provide, the seam is in the wrong
place** — and it names web-base nowhere, which one of its tests asserts by reading its
own `ns` form. `demo/` is the plugin's acceptance test: the standard pages in a host's
shell, in Spanish, with two sentences of its own over the dictionary.

Two defects in this module's own surface were found by the harness rather than by any
test, and both are recorded in SPEC §17: a middleware whose arguments were the wrong
way round returned nil from every request without throwing, and a configuration key
passed to the wrong function was silently ignored. The second is why every key is now
refused by name.

## Development

```
clojure -M:test                       # the whole suite, both proofs included
clojure -M:test -n <namespace>        # one namespace (several -n allowed)
clojure -T:build jar                  # target/auth-base-0.18.0.jar
clojure -T:build install              # into ~/.m2
CLOJARS_USERNAME=… CLOJARS_PASSWORD=<deploy token> clojure -T:build deploy
```

Every test was written under a contract that named the invariant before the body, and
watched go red by a named mutation of the code it covers — 90-odd mutants, all killed.
The store, the ceremony, the session and the handlers went through an adversarial
review panel of mixed models, and the panel's own remediations through a second one.
The rules are in `CLAUDE.md`.

## License

MIT. See `LICENSE`.
