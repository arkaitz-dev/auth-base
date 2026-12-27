(ns dev.arkaitz.auth-base.jdbc
  "The `Store` port over a relational database, for a host that wants one, and the
  account half every host of this library wrote for itself: `register!`,
  `subject-for`, `identifier-for`.

  **Optional, and loaded only by a host that requires it.** It needs `next.jdbc`,
  which this library does not declare: a host that keeps its own store never loads
  this namespace and never receives a database library, as db-base's session store
  treats ring. It was tested against next.jdbc 1.3.1048, H2 2.5.250 and SQLite
  (xerial 3.53.4.0).

  **It opens nothing.** It takes the `javax.sql.DataSource` the host already has — from
  db-base, `(:datasource db)` — and never a connection map, a URL or a handle of
  another library's. So the library is still not a database: it is three tables'
  worth of statements over a pool somebody else opened, and those of what the host turns
  on: the shared rate limit, attach links, passkeys.

  **It runs no migration either, and ships them.** Its tables are migration files under
  the classpath prefix `dev/arkaitz/auth_base/migrations`, which db-base runs under a
  history of their own when the host names the prefix in `:libraries` (since 0.10.0);
  `ddl` is the same statements as data, for a host on another tool. `check!` tells a boot
  whose tables have drifted from this version before the first person tries to sign in.

  **Every statement is portable**, because the library cannot know the engine: no
  `RETURNING`, no upsert. The single use of a magic link rests on a `DELETE` whose
  count says who won, not on a read; a revocation moves its generation by
  compare-and-set.

  **No statement carries a deadline of its own.** A write waiting on a row lock a host
  transaction holds waits as long as the host's pool and driver let it: those bounds
  are the host's, set where the pool is opened."
  (:require [clojure.string :as str]
            [dev.arkaitz.auth-base.ceremony :as ceremony]
            [dev.arkaitz.auth-base.passkey :as passkey]
            [dev.arkaitz.auth-base.store :as store]
            [dev.arkaitz.auth-base.token :as token]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs])
  (:import [java.nio.charset StandardCharsets]
           [java.sql SQLException]
           [java.util UUID]
           [javax.sql DataSource]))

(def ddl
  "The three tables, the index a revocation reads them by, the shared rate limit's
  table with the index its reclaim reads it by, and the second identifier's (SPEC §18):
  every identifier with the index by subject and the backfill of the primaries, and the
  attach links with theirs; and the passkeys' two (SPEC §19) — as one statement each —
  the statements of the migration files this library ships, in their order, which a test
  holds them to. Names are fixed: the host's tables refer to `account(subject)` by
  foreign key."
  ["CREATE TABLE account (subject VARCHAR(36) NOT NULL PRIMARY KEY, identifier VARCHAR(320) NOT NULL UNIQUE, created_at BIGINT NOT NULL)"
   "CREATE TABLE account_generation (subject VARCHAR(36) NOT NULL PRIMARY KEY, generation BIGINT NOT NULL)"
   "CREATE TABLE login_challenge (token VARCHAR(43) NOT NULL PRIMARY KEY, identifier VARCHAR(320) NOT NULL, expires_at BIGINT NOT NULL)"
   "CREATE INDEX login_challenge_identifier ON login_challenge (identifier)"
   "CREATE TABLE login_attempt (source VARCHAR(64) NOT NULL PRIMARY KEY, attempts BIGINT NOT NULL, expires_at BIGINT NOT NULL)"
   "CREATE INDEX login_attempt_expires_at ON login_attempt (expires_at)"
   "CREATE TABLE account_identifier (identifier VARCHAR(320) NOT NULL PRIMARY KEY, subject VARCHAR(36) NOT NULL, created_at BIGINT NOT NULL)"
   "CREATE INDEX account_identifier_subject ON account_identifier (subject)"
   "INSERT INTO account_identifier (identifier, subject, created_at) SELECT identifier, subject, created_at FROM account"
   "CREATE TABLE identifier_challenge (token VARCHAR(43) NOT NULL PRIMARY KEY, subject VARCHAR(36) NOT NULL, generation BIGINT NOT NULL, identifier VARCHAR(320) NOT NULL, expires_at BIGINT NOT NULL)"
   "CREATE INDEX identifier_challenge_subject ON identifier_challenge (subject)"
   "CREATE TABLE passkey (credential_key VARCHAR(43) NOT NULL PRIMARY KEY, credential_id VARCHAR(1364) NOT NULL, subject VARCHAR(36) NOT NULL, public_key VARCHAR(1024) NOT NULL, algorithm INTEGER NOT NULL, sign_count BIGINT NOT NULL, backup_eligible SMALLINT NOT NULL, backed_up SMALLINT NOT NULL, created_at BIGINT NOT NULL)"
   "CREATE INDEX passkey_subject ON passkey (subject)"
   "CREATE TABLE passkey_challenge (challenge VARCHAR(43) NOT NULL PRIMARY KEY, subject VARCHAR(36), generation BIGINT, expires_at BIGINT NOT NULL)"])

(def ^:private as-maps {:builder-fn rs/as-unqualified-lower-maps})

(defn- one [^DataSource ds sql & params]
  (jdbc/execute-one! ds (into [sql] params) as-maps))

(defn- changed [result] (or (some-> result vals first) 0))

(defn- datasource!
  "`ds`, refused unless it is a `javax.sql.DataSource`: a db-base handle or a
  connection map passed by mistake would otherwise fail later, somewhere else."
  [ds]
  (when-not (instance? DataSource ds)
    (throw (ex-info (str "auth-base jdbc: takes a javax.sql.DataSource — from db-base, (:datasource db) —"
                         " not " (if (map? ds) "a map" (some-> ds class .getName)))
                    {:datasource-type (some-> ds class .getName) :config-key [:datasource]})))
  ds)

(defn- check-tables!
  "`ds`, refused unless every `[table select]` of `tables` can be read. `caller` names the
  function in the message."
  [ds caller tables]
  (let [ds (datasource! ds)]
    (doseq [[table sql] tables]
      (try (jdbc/execute! ds [sql])
           (catch SQLException e
             (throw (ex-info (str "auth-base jdbc: " caller " could not read table " table " as this version does —"
                                  " the table or one of its columns is missing; copy auth-jdbc/ddl whole, one"
                                  " statement per migration or separated by --;;")
                             {:table table :config-key [:datasource]}
                             e)))))
    ds))

(defn check!
  "Selects every column this namespace uses from each of its tables, asking for
  no rows, and returns `ds`. For the host's boot: a copied migration that lost or
  renamed a table or a column fails there, not at a login, as an `ex-info` naming the
  table and saying what to do, with the engine's refusal — which names the column — as
  its cause. **Names only**: a copy that dropped a key or the uniqueness of
  `identifier` passes, and those are what make registration and revocation exact —
  copy `ddl` whole. The passkeys' tables are `check-passkeys!`'s: a host that does not
  use them may lack them."
  [ds]
  (check-tables! ds "check!"
                 [["account" "SELECT subject, identifier, created_at FROM account WHERE 1 = 0"]
                  ["account_generation" "SELECT subject, generation FROM account_generation WHERE 1 = 0"]
                  ["login_challenge" "SELECT token, identifier, expires_at FROM login_challenge WHERE 1 = 0"]
                  ["account_identifier" "SELECT identifier, subject, created_at FROM account_identifier WHERE 1 = 0"]
                  ["identifier_challenge" "SELECT token, subject, generation, identifier, expires_at FROM identifier_challenge WHERE 1 = 0"]]))

(defn check-passkeys!
  "`check!` for the two tables passkeys need (since 0.22.0): for the boot of a host whose
  ceremony has `:passkeys`."
  [ds]
  (check-tables! ds "check-passkeys!"
                 [["passkey" (str "SELECT credential_key, credential_id, subject, public_key, algorithm, sign_count,"
                                  " backup_eligible, backed_up, created_at FROM passkey WHERE 1 = 0")]
                  ["passkey_challenge" "SELECT challenge, subject, generation, expires_at FROM passkey_challenge WHERE 1 = 0"]]))

(defn check-identifiers!
  "Refuses a boot whose stored identifiers are not all in `ceremony`'s normal form, and
  returns `ds` otherwise (since 0.17.0). For the host's boot, after `check!`: an
  identifier stored under another spelling — the normal form changed (0.17.0 added NFC
  and a Unicode domain), or the host's `:normalise` did — is one no sign-in reaches, so
  its owner would be given a new, empty account without a word. It reads every
  identifier of `account` and `account_identifier`, once per boot, and writes nothing:
  which spelling a row should take, and what to do when two rows become one, are the
  operator's to decide. The refusal names each table, how many rows and their subjects,
  never an identifier — a person's address is not a log line; a host `:normalise` that
  throws on a stored row is refused naming the table, the subject and the exception's
  class, without its message, which might quote the address. Challenge rows are not
  read: they live minutes, and both redemptions normalise what they hold."
  [ds ceremony]
  (let [ds    (datasource! ds)
        found (vec (for [table ["account" "account_identifier"]
                         :let [rows (try (jdbc/execute! ds [(str "SELECT identifier, subject FROM " table)] as-maps)
                                         (catch SQLException e
                                           (throw (ex-info (str "auth-base jdbc: check-identifiers! could not read table "
                                                                table " — run check! first")
                                                           {:table table :config-key [:datasource]}
                                                           e))))
                               stale (filter (fn [{:keys [identifier subject]}]
                                               (not= identifier
                                                     (try (ceremony/normalise ceremony identifier)
                                                          ;; The host's own rule; its message may quote what it
                                                          ;; was given, so it is named and not kept as a cause.
                                                          (catch Exception e
                                                            (throw (ex-info (str "auth-base jdbc: the ceremony's :normalise threw on an"
                                                                                 " identifier stored in " table)
                                                                            {:table table :subject subject
                                                                             :exception (.getName (class e))
                                                                             :config-key [:normalise]}))))))
                                             rows)]
                         :when (seq stale)]
                     {:table table :rows (count stale) :subjects (vec (sort (distinct (map :subject stale))))}))]
    (when (seq found)
      (throw (ex-info (str "auth-base jdbc: stored identifiers are not in this ceremony's normal form — "
                           (str/join ", " (map #(str (:rows %) " in " (:table %)) found))
                           "; re-store each through auth/normalise, deciding by hand where two become one")
                      {:not-normal found})))
    ds))

;; --- accounts -------------------------------------------------------------------

(defn- subject-key
  "What a statement keyed by subject binds for `subject`. An account's subject is the
  UUID text `register!` minted, as it is. A bootstrap identity (SPEC §12) has no
  account, and the ceremony hands it over as a map, which no column can hold: bound as
  it was, H2 refused it, SQLite stored its printed form and PostgreSQL cannot type it.
  It is keyed instead by the name-based UUID of its identifier, as the ceremony spelt it
  (normalised) — 36 characters, as the
  column is, and of version 3, which no UUID `register!` mints (version 4) can equal.
  **The derivation is a stored key**: changing the prefix would orphan every
  generation already moved under it, so a revoked session would read 0 again.

  Anything else is refused by its class, never its value: no statement of this store
  can find it, and binding it would leave what happens to the engine."
  [subject]
  (cond
    (string? subject) subject
    (and (map? subject) (true? (:ab/bootstrap? subject)) (string? (:ab/identifier subject)))
    (str (UUID/nameUUIDFromBytes (.getBytes (str "auth-base bootstrap " (:ab/identifier subject))
                                            StandardCharsets/UTF_8)))
    :else
    (throw (ex-info (str "auth-base jdbc: a subject is the text register! returned or a bootstrap identity,"
                         " not " (if (nil? subject) "nil" (.getName (class subject))))
                    {:subject-type (some-> subject class .getName)}))))

(defn subject-for
  "The subject behind an identifier — the primary or one attached since — or nil. It
  creates nothing, ever — the port says so (auth-base SPEC §15)."
  [ds identifier]
  (:subject (one (datasource! ds) "SELECT subject FROM account_identifier WHERE identifier = ?" identifier)))

(defn identifier-for
  "The identifier an account was registered under — its primary — or nil. An address
  attached since is not it: a host that matches something against a person asks
  `auth/identifiers-of`, every address the subject signs in with (SPEC §18)."
  [ds subject]
  (:identifier (one (datasource! ds) "SELECT identifier FROM account WHERE subject = ?" (subject-key subject))))

(defn- heal!
  "An account a version before 0.13.0 registered after the backfill ran — a rolling
  deploy — has its `account` row and no `account_identifier` one, so `subject-for`
  cannot see it. Copies it across, and answers the subject `subject-for` then gives:
  the primary key still decides, so an address attached elsewhere meanwhile stays
  where it is. Nil when there is no such account."
  [ds identifier]
  (when-let [{:keys [subject created_at]} (one ds "SELECT subject, created_at FROM account WHERE identifier = ?" identifier)]
    (try (one ds "INSERT INTO account_identifier (identifier, subject, created_at) VALUES (?, ?, ?)"
              identifier subject created_at)
         (catch SQLException e
           ;; Refused by the key: somebody holds the address now, and the read below says who.
           (when-not (subject-for ds identifier) (throw e))))
    (subject-for ds identifier)))

(defn register!
  "The subject for `identifier`, creating the account when there is none. Safe to call
  concurrently for one identifier: the primary key of `account_identifier` decides, and
  a refused insert is answered by reading who holds the address. A refusal with nobody
  there to read — anything else the engine objected to — is rethrown as it came.

  Writes the account and its primary into `account_identifier` in one transaction
  (since 0.13.0). An account an earlier version registered during a rolling deploy is
  copied across rather than refused.

  Stores `identifier` **as given**: pass it through `auth/normalise` first, or it will
  not be the account the ceremony asks for. What it returns is what `subject-for`
  answers from then on, which `:on-unknown` requires. Not for use inside a transaction
  the host opened: on PostgreSQL a refused insert aborts it, and the read that settles
  the race has nothing left to read through."
  [ds identifier]
  (let [ds (datasource! ds)]
    (or (subject-for ds identifier)
        (let [minted (str (random-uuid))
              now    (System/currentTimeMillis)]
          (try
            ;; The refusal is caught outside the transaction: on PostgreSQL a refused
            ;; statement aborts it, and the read that settles the race needs a live one.
            (jdbc/with-transaction [tx ds]
              (one tx "INSERT INTO account (subject, identifier, created_at) VALUES (?, ?, ?)" minted identifier now)
              (one tx "INSERT INTO account_identifier (identifier, subject, created_at) VALUES (?, ?, ?)" identifier minted now))
            minted
            (catch SQLException e
              (or (subject-for ds identifier) (heal! ds identifier) (throw e))))))))

;; --- revocation -------------------------------------------------------------------

(defn generation
  "The subject's revocation generation; 0 for a subject never revoked, row or not."
  [ds subject]
  (long (or (:generation (one (datasource! ds) "SELECT generation FROM account_generation WHERE subject = ?"
                              (subject-key subject)))
            0)))

(defn- generation-row!
  "Gives a subject never revoked the row that says so, at 0, for a statement that needs one
  to hold on to."
  [ds subject]
  (let [row? #(some? (one ds "SELECT generation FROM account_generation WHERE subject = ?" subject))]
    (when-not (row?)
      (try (one ds "INSERT INTO account_generation (subject, generation) VALUES (?, 0)" subject)
           (catch SQLException e (when-not (row?) (throw e)))))))

(def ^:private bump-attempts
  "A bound on compare-and-set retries, so a generation contended without end is an
  error and never a thread spinning for ever."
  100)

(defn bump-generation!
  "Moves the subject's generation on and returns the new value, exactly: read it,
  change it only if it is still what was read, and try again when it was not. A
  subject with no row gets one at 1, and a concurrent first revocation that inserted
  first is answered by trying again."
  [ds subject]
  (let [ds      (datasource! ds)
        subject (subject-key subject)]
    (loop [attempt 1]
      (when (< bump-attempts attempt)
        (throw (ex-info (str "auth-base jdbc: the generation of a subject changed under " bump-attempts
                             " attempts to move it")
                        {:attempts bump-attempts})))
      (let [current (:generation (one ds "SELECT generation FROM account_generation WHERE subject = ?" subject))
            moved   (if current
                      (when (= 1 (changed (one ds "UPDATE account_generation SET generation = ?
                                                   WHERE subject = ? AND generation = ?"
                                               (inc (long current)) subject current)))
                        (inc (long current)))
                      (try (one ds "INSERT INTO account_generation (subject, generation) VALUES (?, 1)" subject)
                           1
                           (catch SQLException e
                             (when-not (:generation (one ds "SELECT generation FROM account_generation WHERE subject = ?"
                                                         subject))
                               (throw e))
                             nil)))]
        (if moved (long moved) (recur (inc attempt)))))))

;; --- the store --------------------------------------------------------------------

(defn- attachable
  "A subject an address or a passkey can be attached to: an account's, the text `register!`
  minted. A bootstrap identity has no account to attach to (SPEC §12, §18), and anything else
  no statement here can find; both are refused by their class, never their value."
  [subject]
  (when-not (string? subject)
    (throw (ex-info "auth-base jdbc: only an account's subject can have identifiers or passkeys attached"
                    {:subject-type (some-> subject class .getName)})))
  subject)

(defn- at-generation!
  "Answers `(write! tx)`, run in a transaction that holds the row of `subject`'s
  generation, or nil, running nothing, when the subject is not at `generation`. What is
  written outlives a revocation, so one that has already moved the row stops it, and one
  that has not waits until it is written.

  When the engine refuses `write!`, answers `(refused e)`, called once the transaction is
  over: PostgreSQL has aborted it by then, and why is still to be read. Any other failure
  is thrown, since the generation it stopped was never confirmed or never committed."
  [ds subject generation write! refused]
  (generation-row! ds subject)
  (let [refusal (volatile! nil)]
    (try
      (jdbc/with-transaction [tx ds]
        ;; Changes nothing and holds the row.
        (when (= 1 (changed (one tx "UPDATE account_generation SET generation = generation WHERE subject = ? AND generation = ?"
                                 subject generation)))
          (try (write! tx)
               (catch SQLException e (vreset! refusal e) (throw e)))))
      (catch SQLException e
        (if (identical? e @refusal) (refused e) (throw e))))))

(def ^:private attach-sql
  "INSERT INTO account_identifier (identifier, subject, created_at) VALUES (?, ?, ?)")

(defn- held-by
  "Whether `identifier` is `subject`'s, asked after the primary key refused to write it
  with `refusal` — thrown when nobody holds it, since then the key was not the reason."
  [ds subject identifier refusal]
  (let [holder (subject-for ds identifier)]
    (when (nil? holder) (throw refusal))
    (= subject holder)))

(defn- credential-key
  "What the table of passkeys is keyed by: the id's SHA-256, since the id itself can be
  longer than an index may hold."
  [^String credential-id]
  (passkey/encode (passkey/sha-256 (.getBytes credential-id StandardCharsets/US_ASCII))))

(def ^:private passkey-columns
  "credential_id, subject, public_key, algorithm, sign_count, backup_eligible, backed_up, created_at")

(defn- ->passkey [{:keys [credential_id subject public_key algorithm sign_count backup_eligible backed_up created_at]}]
  {:ab/credential-id    credential_id
   :ab/subject          subject
   :ab/public-key       public_key
   :ab/algorithm        (long algorithm)
   :ab/sign-count       sign_count
   :ab/backup-eligible? (= 1 (long backup_eligible))
   :ab/backed-up?       (= 1 (long backed_up))
   :ab/created-at       created_at})

(defn- held-passkey [ds credential-id]
  (some-> (one ds (str "SELECT " passkey-columns " FROM passkey WHERE credential_key = ?") (credential-key credential-id))
          ->passkey))

(defrecord JdbcStore [ds]
  store/Store

  (put-challenge! [this token identifier expires-at]
    (when-not (number? expires-at)
      (throw (ex-info "auth-base jdbc: a challenge's expiry must be a number of epoch milliseconds"
                      ;; Never the token: it is the secret, and an exception's data is
                      ;; the likeliest thing in a host to be logged.
                      {:expires-at expires-at :token-present? (some? token)})))
    (one ds "INSERT INTO login_challenge (token, identifier, expires_at) VALUES (?, ?, ?)"
         token identifier expires-at)
    this)

  (take-challenge! [_ token]
    ;; **The DELETE decides, not the read.** Two callers can both read the row; only
    ;; the one whose DELETE reports a row removed it, and only that one is handed it.
    ;; A read that decided — the row is there, so it is mine — would hand one link to
    ;; two people, and single use is the whole security of a link sent by email.
    ;;
    ;; No expiry predicate, deliberately: an expired challenge is consumed by the
    ;; attempt that found it expired, and the ceremony judges the expiry.
    (when-let [row (one ds "SELECT identifier, expires_at FROM login_challenge WHERE token = ?" token)]
      (when (= 1 (changed (one ds "DELETE FROM login_challenge WHERE token = ?" token)))
        {:ab/identifier (:identifier row)
         :ab/expires-at (:expires_at row)})))

  (subject-for [_ identifier] (subject-for ds identifier))
  (generation [_ subject] (generation ds subject))
  (bump-generation! [_ subject] (bump-generation! ds subject))

  store/Peek
  (challenge-identifier [_ token]
    (:identifier (one ds "SELECT identifier FROM login_challenge WHERE token = ?" token)))

  store/Challenges
  (identifiers-of [_ subject]
    ;; The primary is read from `account` too: an account an earlier version registered
    ;; during a rolling deploy has no `account_identifier` row until it signs in again,
    ;; and revocation must still drop its links.
    (mapv :identifier (jdbc/execute! ds [(str "SELECT identifier FROM account_identifier WHERE subject = ?"
                                              " UNION SELECT identifier FROM account WHERE subject = ? ORDER BY identifier")
                                         (subject-key subject) (subject-key subject)]
                                     as-maps)))

  ;; A DELETE per identifier, each deciding against a concurrent take the way
  ;; take-challenge!'s own DELETE does: whichever removes the row has it.
  (drop-challenges! [_ identifiers]
    (reduce + 0 (map #(changed (one ds "DELETE FROM login_challenge WHERE identifier = ?" %)) (distinct identifiers))))

  store/Identifiers
  ;; The primary key decides: an INSERT refused because the address is held is
  ;; answered by reading who holds it, never by a read made before.
  (attach-identifier! [_ subject identifier]
    (let [subject (attachable subject)]
      (try (one ds attach-sql identifier subject (System/currentTimeMillis))
           true
           (catch SQLException e (held-by ds subject identifier e)))))

  ;; One statement, so the primary cannot be removed between a check and a delete.
  (detach-identifier! [_ subject identifier]
    (let [subject (attachable subject)]
      (= 1 (changed (one ds (str "DELETE FROM account_identifier WHERE identifier = ? AND subject = ?"
                                 " AND identifier NOT IN (SELECT identifier FROM account WHERE subject = ?)")
                         identifier subject subject)))))

  (primary-of [_ subject]
    (when (string? subject) (identifier-for ds subject)))

  (put-attach-challenge! [this token subject generation identifier expires-at]
    (when-not (number? expires-at)
      (throw (ex-info "auth-base jdbc: a challenge's expiry must be a number of epoch milliseconds"
                      {:expires-at expires-at :token-present? (some? token)})))
    (one ds (str "INSERT INTO identifier_challenge (token, subject, generation, identifier, expires_at)"
                 " VALUES (?, ?, ?, ?, ?)")
         token (attachable subject) generation identifier expires-at)
    this)

  ;; The DELETE decides, keyed on all three: a token presented by another subject, or
  ;; at another generation, removes nothing and is not spent.
  (take-attach-challenge! [_ token subject generation]
    (when (string? subject)
      ;; The read only fetches what the DELETE will have decided about; it filters
      ;; nothing, so the DELETE's own predicates are the whole of the check.
      (when-let [row (one ds "SELECT identifier, expires_at FROM identifier_challenge WHERE token = ?" token)]
        (when (= 1 (changed (one ds "DELETE FROM identifier_challenge WHERE token = ? AND subject = ? AND generation = ?"
                                 token subject generation)))
          {:ab/identifier (:identifier row)
           :ab/expires-at (:expires_at row)}))))

  (drop-attach-challenges! [_ subject]
    (if (string? subject)
      (changed (one ds "DELETE FROM identifier_challenge WHERE subject = ?" subject))
      0))

  store/AttachAt
  (attach-identifier-at! [_ subject generation identifier]
    (let [subject (attachable subject)]
      (at-generation! ds subject generation
                      (fn [tx]
                        (one tx attach-sql identifier subject (System/currentTimeMillis))
                        :attached)
                      (fn [e] (if (held-by ds subject identifier e) :attached :taken)))))

  store/Passkeys
  (put-passkey-challenge! [this challenge subject generation expires-at]
    (when-not (number? expires-at)
      (throw (ex-info "auth-base jdbc: a challenge's expiry must be a number of epoch milliseconds"
                      {:expires-at expires-at :token-present? (some? challenge)})))
    (one ds "INSERT INTO passkey_challenge (challenge, subject, generation, expires_at) VALUES (?, ?, ?, ?)"
         challenge (some-> subject attachable) generation expires-at)
    this)

  ;; As take-attach-challenge!: the read fetches, the DELETE decides.
  (take-passkey-challenge! [_ challenge subject generation]
    (when-let [row (one ds "SELECT expires_at FROM passkey_challenge WHERE challenge = ?" challenge)]
      (when (= 1 (changed (if (= [nil nil] [subject generation])
                            (one ds "DELETE FROM passkey_challenge WHERE challenge = ? AND subject IS NULL AND generation IS NULL"
                                 challenge)
                            (one ds "DELETE FROM passkey_challenge WHERE challenge = ? AND subject = ? AND generation = ?"
                                 challenge subject generation))))
        {:ab/expires-at (:expires_at row)})))

  (add-passkey! [_ subject generation passkey]
    (let [subject (attachable subject)
          {:ab/keys [credential-id public-key algorithm sign-count backup-eligible? backed-up? created-at]} passkey]
      ;; A removal waits for it too, and so finds the passkey written here.
      (boolean
       (at-generation! ds subject generation
                       (fn [tx]
                         (one tx (str "INSERT INTO passkey (credential_key, " passkey-columns ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
                              (credential-key credential-id) credential-id subject public-key algorithm sign-count
                              (if backup-eligible? 1 0) (if backed-up? 1 0) created-at)
                         true)
                       ;; The key refused an id that is taken.
                       (fn [e]
                         (when-not (held-passkey ds credential-id) (throw e))
                         false)))))

  (passkey-by-id [_ credential-id]
    (held-passkey ds credential-id))

  (passkeys-of [_ subject]
    (mapv ->passkey (jdbc/execute! ds [(str "SELECT " passkey-columns " FROM passkey WHERE subject = ?"
                                            " ORDER BY created_at, credential_id") subject]
                                   as-maps)))

  (use-passkey! [_ subject credential-id sign-count backed-up?]
    (= 1 (changed (one ds "UPDATE passkey SET sign_count = ?, backed_up = ? WHERE credential_key = ? AND subject = ?"
                       sign-count (if backed-up? 1 0) (credential-key credential-id) subject))))

  (remove-passkeys! [_ subject]
    (let [subject (attachable subject)]
      (generation-row! ds subject)
      (jdbc/with-transaction [tx ds]
        ;; The generation first: it holds the row a passkey being added holds too.
        (one tx "UPDATE account_generation SET generation = generation + 1 WHERE subject = ?" subject)
        {:ab/removed    (changed (one tx "DELETE FROM passkey WHERE subject = ?" subject))
         :ab/generation (long (:generation (one tx "SELECT generation FROM account_generation WHERE subject = ?" subject)))}))))

(defn store
  "auth-base's `Store` over `ds`, a `javax.sql.DataSource` whose database has the
  tables of `ddl`. The ceremony takes it as `:store`. Its updates are judged by the rows they
  match, as JDBC counts them: under MySQL's `useAffectedRows=true`, which counts the changed
  ones, no passkey or address could be added."
  [ds]
  (->JdbcStore (datasource! ds)))

(defn latest-challenge-token
  "The token of the challenge most recently issued for `identifier` — as the ceremony
  stored it, normalised — or nil. **For a host's tests**, which cannot read the link
  from a mailbox: every host of this store had written this query by hand. Two
  challenges issued in the same millisecond share an expiry and cannot be told apart
  by it; between them the answer is the greater token, which is arbitrary."
  [ds identifier]
  (:token (one (datasource! ds)
               "SELECT token FROM login_challenge WHERE identifier = ? ORDER BY expires_at DESC, token DESC"
               identifier)))

(defn- reclaim-passkey-challenges!
  "The expired passkey challenges removed, or 0 when their table cannot be read, since a
  host that does not use passkeys may lack it."
  [ds now]
  (try
    (changed (one ds "DELETE FROM passkey_challenge WHERE expires_at <= ?" now))
    (catch SQLException e
      ;; A table that can be read was refused for another reason. A database that is not
      ;; there at all refuses the caller's next statement, and says so.
      (when (try (one ds "SELECT challenge FROM passkey_challenge WHERE 1 = 0") true
                 (catch SQLException _ false))
        (throw e))
      0)))

(defn reclaim-expired!
  "Deletes challenges whose expiry is at or before `now`, and returns how many. The
  operator's to call: an expired challenge is already unusable — the ceremony refuses
  it and consumes it on sight — so this is about disk, and a timer would be a
  lifecycle nobody asked for.

  A `now` that is not a number is refused: compared with nil the predicate is never
  true, so the call would delete nothing and answer 0 for ever, which reads exactly
  like a table with nothing expired."
  [ds now]
  (let [ds (datasource! ds)]
    ;; An integer, not any number: ##NaN is a number, and `expires_at <= NaN` deletes
    ;; nothing and answers 0, the silent shape this refusal exists to end.
    (when-not (integer? now)
      (throw (ex-info "auth-base jdbc: reclaim-expired! takes now as an integer of epoch milliseconds"
                      {:now now})))
    (+ (reclaim-passkey-challenges! ds now)
       (changed (one ds "DELETE FROM login_challenge WHERE expires_at <= ?" now))
       (changed (one ds "DELETE FROM identifier_challenge WHERE expires_at <= ?" now)))))

;; --- a rate limit every instance shares ---------------------------------------------

(def ^:private attempt-retries
  "A bound on compare-and-set retries, so a window contended without end is an error
  and never a thread spinning for ever."
  100)

(defn- bucket
  "What the table keys `key` by: its SHA-256, hex — one width whatever the key, an
  address or an IPv6 /64. The address is not stored in the clear, but it is not hidden
  from a reader of the table either: IPv4 has 2^32 addresses, and hashing them all takes
  minutes. Treat the table as the access log it amounts to."
  [key]
  (token/hash (str key)))

(defn rate-limiter
  "A rate limit over `ds` that every instance of a host shares, for the handlers'
  `:rate-limit`: `(fn [key] {:allowed? bool :retry-after-ms n-or-nil})`, a fixed window of
  `:window-ms` letting `:limit` attempts through per key, as `rate-limit/fixed-window`
  does in one process (SPEC §11). `:clock` defaults to the system's.

  `:scope` is required (since 0.14.0): a name of this limit, which every key it counts is
  stored under. Every limiter over one database writes the same table, so two limits
  that count the same key — the sign-in's and a host's own, both by source address —
  would share one count, in silence, without it. Give each its own name; two limiters
  given the same `:scope` are one limit, which is what two instances of a host want.

  Its table, `login_attempt`, comes with the migrations (005) and is checked when this is
  called, so a database without it fails the boot, not a sign-in. The count is moved by
  compare-and-set, so two instances racing for the last attempt let one through, never
  both; a refused attempt writes nothing, so a flood costs one read per request. A window
  contended past a hundred compare-and-sets throws — out of the handlers, to the host's
  own error handling, typically a 500 — and never lets the attempt through. Each source costs a row until `reclaim-expired-attempts!` gives
  the closed windows back — call it on a schedule, as the template's sweeper does, or the
  table grows with every source that ever tried. The source is stored as its SHA-256:
  not in the clear, and not anonymous (`bucket`). `:clock` is the limiter's own: the
  ceremony's is not handed to a function the way it is to a `:rate-limit` map, so a test
  that moves time passes its clock here too.

  A call decides and counts at once: it limits attempts, never outcomes. A host limiting
  its own act asks only once the attempt is one it means to count — after what it can
  refuse for free, such as a form that no longer matches the page — or a person refused
  for the host's own reasons spends the limit too. A limit on outcomes (\"five orders an
  hour\") is a count over the host's own table of them, taken in the transaction that
  adds one, under a lock that serialises the person's acts; asking here first and
  counting later would let a person's parallel requests all pass the check."
  [ds {:keys [scope limit window-ms clock]}]
  (let [ds (datasource! ds)]
    ;; A control character in the name could spell the separator below, and with it a
    ;; key of another scope; a lone surrogate is encoded as `?`, which would make two
    ;; names one.
    (when-not (and (string? scope) (re-find #"\S" scope) (not (re-find #"[\p{Cc}\p{Cs}]" scope)))
      (throw (ex-info "auth-base jdbc: the rate limit's :scope must name it: a non-blank string with no control characters"
                      {:config-key [:rate-limit :scope]})))
    (when-not (pos-int? limit)
      (throw (ex-info "auth-base jdbc: the rate limit's :limit must be a positive integer" {:config-key [:rate-limit :limit]})))
    (when-not (pos-int? window-ms)
      (throw (ex-info "auth-base jdbc: the rate limit's :window-ms must be a positive number of milliseconds"
                      {:config-key [:rate-limit :window-ms]})))
    (when-not (or (nil? clock) (ifn? clock))
      (throw (ex-info "auth-base jdbc: the rate limit's :clock must be a function of no arguments" {:config-key [:rate-limit :clock]})))
    (try (jdbc/execute! ds ["SELECT source, attempts, expires_at FROM login_attempt WHERE 1 = 0"])
         (catch SQLException e
           (throw (ex-info "auth-base jdbc: the rate limit could not read table login_attempt — migration 005 has not run"
                           {:table "login_attempt" :config-key [:datasource]} e))))
    (let [clock (or clock #(System/currentTimeMillis))]
      (fn decide [key]
        (let [source (bucket (str scope "\u0000" key))]
          (loop [attempt 1]
            (when (< attempt-retries attempt)
              (throw (ex-info (str "auth-base jdbc: a rate-limit window changed under " attempt-retries " attempts to count")
                              {:attempts attempt-retries})))
            (let [now     (long (clock))
                  row     (one ds "SELECT attempts, expires_at FROM login_attempt WHERE source = ?" source)
                  opened  (+ now window-ms)
                  counted (cond
                            (nil? row)
                            (try (one ds "INSERT INTO login_attempt (source, attempts, expires_at) VALUES (?, 1, ?)" source opened)
                                 :allowed
                                 ;; Another instance opened the window first, and its row is
                                 ;; there to read again; with no row the engine refused for
                                 ;; another reason, which is rethrown, not retried.
                                 (catch SQLException e
                                   (when-not (one ds "SELECT attempts FROM login_attempt WHERE source = ?" source)
                                     (throw e))
                                   nil))

                            (<= (:expires_at row) now)
                            (when (= 1 (changed (one ds "UPDATE login_attempt SET attempts = 1, expires_at = ?
                                                         WHERE source = ? AND expires_at = ?"
                                                     opened source (:expires_at row))))
                              :allowed)

                            (< (:attempts row) limit)
                            (when (= 1 (changed (one ds "UPDATE login_attempt SET attempts = ?
                                                         WHERE source = ? AND expires_at = ? AND attempts = ?"
                                                     (inc (:attempts row)) source (:expires_at row) (:attempts row))))
                              :allowed)

                            :else
                            {:allowed? false :retry-after-ms (- (:expires_at row) now)})]
              (cond (= :allowed counted) {:allowed? true :retry-after-ms nil}
                    (map? counted)       counted
                    :else                (recur (inc attempt))))))))))

(defn reclaim-expired-attempts!
  "Deletes rate-limit windows that closed at or before `now`, and returns how many: a
  closed window counts nothing, so this is about disk. The operator's to call, beside
  `reclaim-expired!`. A `now` that is not an integer is refused, for the reason that one
  gives."
  [ds now]
  (let [ds (datasource! ds)]
    (when-not (integer? now)
      (throw (ex-info "auth-base jdbc: reclaim-expired-attempts! takes now as an integer of epoch milliseconds"
                      {:now now})))
    (changed (one ds "DELETE FROM login_attempt WHERE expires_at <= ?" now))))
