(ns oauth2-pkce.app
  "The web server: / shows who is signed in, /login starts a sign-in, and
  /callback finishes it. A sign-in in progress lives in the server-side
  session, so the verifier never reaches the browser, and the browser holds
  only an HttpOnly session cookie."
  (:require [clojure.string :as s]
            [oauth2-pkce.flow :as flow]
            [oauth2-pkce.page :as page]
            [oauth2-pkce.provider :as provider]
            [ring.middleware.params :refer [wrap-params]]
            [ring.middleware.session :refer [wrap-session]]
            [ring.middleware.session.memory :refer [memory-store]]
            [ring.util.response :as response]))

;; ---------------------------------------------------------------------------
;; Constants

(def REASONS
  {:not-started "This browser has no sign-in waiting to finish."
   :wrong-state "The sign-in came back with a state this browser did not send."
   :no-code "The provider sent no code."})

;; ---------------------------------------------------------------------------
;; Responses

(defn- no-store [response]
  (response/header response "Cache-Control" "no-store"))

(defn- html [status body]
  (-> (response/response body)
    (response/status status)
    (response/content-type "text/html; charset=utf-8")
    no-store))

(defn- failed [status message]
  (assoc (html status (page/failure message)) :session nil))

(defn- reason-text [{:keys [reason error]}]
  (if (= :refused reason)
    (str "The provider said: " error ".")
    (REASONS reason)))

;; ---------------------------------------------------------------------------
;; Pages

(defn- home [request]
  (html 200 (page/home (get-in request [:session :email]))))

(defn- login [{:keys [provider client]}]
  (let [pending (flow/pending!)]
    (-> (response/redirect (flow/authorization-url provider client pending))
      no-store
      (assoc :session {:pending pending}))))

(defn- signed-in [email]
  (assoc (response/redirect "/") :session (vary-meta {:email email} assoc :recreate true)))

(defn- redeem [{:keys [provider client]} pending code]
  (try
    (signed-in (provider/email! provider (provider/access-token! provider client pending code)))
    (catch clojure.lang.ExceptionInfo e
      (failed 502 (ex-message e)))
    (catch java.io.IOException _
      (failed 502 "The provider could not be reached."))))

(defn- callback [deps {:keys [session query-params]}]
  (let [pending (:pending session)]
    (if-let [problem (flow/callback-error pending query-params)]
      (failed 400 (reason-text problem))
      (redeem deps pending (get query-params "code")))))

(defn- route [deps {:keys [request-method uri] :as request}]
  (case [request-method uri]
    [:get "/"] (home request)
    [:get "/login"] (login deps)
    [:get "/callback"] (callback deps request)
    (html 404 (page/failure "There is no such page."))))

;; ---------------------------------------------------------------------------
;; The handler

(defn- secure? [{:keys [client]}]
  (s/starts-with? (:redirect-uri client) "https://"))

(defn handler
  "The server for a provider and a client, with its own session store."
  [deps]
  (-> (partial route deps)
    (wrap-session
      {:store (memory-store)
       :cookie-attrs {:http-only true :same-site :lax :secure (secure? deps)}})
    wrap-params))
