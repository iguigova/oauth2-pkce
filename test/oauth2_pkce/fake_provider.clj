(ns oauth2-pkce.fake-provider
  "An authorization server for the tests, on a free port of 127.0.0.1. It
  grants a code once for a registered client and redirect URI, and gives a
  token for it only to the verifier whose challenge it recorded."
  (:require [clojure.data.json :as json]
            [oauth2-pkce.pkce :as pkce]
            [ring.adapter.jetty :as jetty]
            [ring.middleware.params :refer [wrap-params]]
            [ring.util.codec :as codec]))

(def CLIENT_ID "client-1")
(def CLIENT_SECRET "secret-1")
(def ACCESS_TOKEN "access-token-1")
(def USER {:email "ada@example.com" :email_verified true})

(defn- reply [status body]
  {:status status
   :headers {"Content-Type" "application/json"}
   :body (json/write-str body)})

(defn- authorize [codes redirect-uri {:strs [client_id redirect_uri response_type state
                                             code_challenge code_challenge_method]}]
  (if (and (= CLIENT_ID client_id) (= redirect-uri redirect_uri) (= "code" response_type)
           (= "S256" code_challenge_method) (some? code_challenge))
    (let [code (pkce/random-token!)]
      (swap! codes assoc code code_challenge)
      {:status 302
       :headers {"Location" (str redirect_uri "?" (codec/form-encode {:code code :state state}))}})
    (reply 400 {:error "invalid_request"})))

(defn- redeem! [codes code]
  (let [[before _] (swap-vals! codes dissoc code)]
    (get before code)))

(defn- token [codes redirect-uri {:strs [grant_type code redirect_uri client_id
                                         client_secret code_verifier]}]
  (let [challenge (redeem! codes code)]
    (cond
      (not (and (= CLIENT_ID client_id) (= CLIENT_SECRET client_secret)))
      (reply 401 {:error "invalid_client"})
      (not (and (= "authorization_code" grant_type) (= redirect-uri redirect_uri)
                challenge (= challenge (pkce/challenge (str code_verifier)))))
      (reply 400 {:error "invalid_grant"})
      :else
      (reply 200 {:access_token ACCESS_TOKEN :token_type "Bearer" :expires_in 3600}))))

(defn- userinfo [user {:strs [authorization]}]
  (if (= (str "Bearer " ACCESS_TOKEN) authorization)
    (reply 200 user)
    (reply 401 {:error "invalid_token"})))

(defn- route [codes redirect-uri overrides {:keys [uri params headers]}]
  (or ((get overrides uri (constantly nil)))
      (case uri
        "/authorize" (authorize codes redirect-uri params)
        "/token" (token codes redirect-uri params)
        "/userinfo" (userinfo (get overrides :user USER) headers)
        (reply 404 {:error "not_found"}))))

(defn start!
  "A running provider that redirects back to redirect-uri. overrides maps a
  path to a function of no arguments whose response replaces the provider's,
  and :user to the userinfo it returns."
  ([redirect-uri] (start! redirect-uri {}))
  ([redirect-uri overrides]
   (let [codes (atom {})
         handler (wrap-params (partial route codes redirect-uri overrides))
         server (jetty/run-jetty handler {:host "127.0.0.1" :port 0 :join? false})
         port (.getLocalPort (first (.getConnectors server)))
         base (str "http://127.0.0.1:" port)]
     {:server server
      :codes codes
      :provider {:authorization-endpoint (str base "/authorize")
                 :token-endpoint (str base "/token")
                 :userinfo-endpoint (str base "/userinfo")}})))

(defn stop! [{:keys [server]}]
  (.stop server))
