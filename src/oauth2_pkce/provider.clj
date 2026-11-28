(ns oauth2-pkce.provider
  "The two calls the server makes to the provider itself: the code for a
  token, then the token for the user's email. Neither passes through the
  browser."
  (:require [clojure.data.json :as json]
            [clojure.string :as s]
            [oauth2-pkce.flow :as flow]
            [ring.util.codec :as codec])
  (:import (java.net URI)
           (java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers
                          HttpResponse$BodyHandlers)
           (java.time Duration)))

(def TIMEOUT (Duration/ofSeconds 10))

(def ^:private client
  (-> (HttpClient/newBuilder) (.connectTimeout TIMEOUT) (.build)))

(defn- content-type [response]
  (.orElse (.firstValue (.headers response) "content-type") ""))

(defn- json-body [response]
  (when (s/includes? (content-type response) "json")
    (json/read-str (.body response) :key-fn keyword)))

(defn- send! [request]
  (let [response (.send client request (HttpResponse$BodyHandlers/ofString))]
    {:status (.statusCode response)
     :body (json-body response)}))

(defn- refused [what {:keys [status body]}]
  (ex-info
    (str "The provider refused the " what ": " (or (:error body) status) ".")
    {:status status :error (:error body)}))

(defn- answer [what response]
  (if (= 200 (:status response))
    (:body response)
    (throw (refused what response))))

(defn- post-form [address form]
  (-> (HttpRequest/newBuilder (URI. address))
    (.timeout TIMEOUT)
    (.header "Content-Type" "application/x-www-form-urlencoded")
    (.header "Accept" "application/json")
    (.POST (HttpRequest$BodyPublishers/ofString (codec/form-encode form)))
    (.build)))

(defn- get-with-token [address token]
  (-> (HttpRequest/newBuilder (URI. address))
    (.timeout TIMEOUT)
    (.header "Authorization" (str "Bearer " token))
    (.header "Accept" "application/json")
    (.GET)
    (.build)))

(defn- bearer [{:keys [access_token token_type] :as token}]
  (if (and access_token (= "bearer" (s/lower-case (str token_type))))
    access_token
    (throw (ex-info "The provider sent no bearer token." {:keys (keys token)}))))

(defn access-token!
  "The access token the provider grants for a code and its verifier."
  [provider client pending code]
  (->> (flow/token-request client pending code)
    (post-form (:token-endpoint provider))
    send!
    (answer "code")
    bearer))

(defn- verified [{:keys [email email_verified] :as user}]
  (if (and email (true? email_verified))
    user
    (throw (ex-info "The provider has no verified email for this account." {}))))

(defn email!
  "The verified email of the account a token belongs to."
  [provider token]
  (->> (get-with-token (:userinfo-endpoint provider) token)
    send!
    (answer "token")
    verified
    :email))
