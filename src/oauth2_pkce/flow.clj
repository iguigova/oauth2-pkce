(ns oauth2-pkce.flow
  "The authorization code grant, RFC 6749 section 4.1, as data: the request
  that sends the browser to the provider, the check of the request it comes
  back with, and the request that trades the code for a token.

  A provider is :authorization-endpoint, :token-endpoint and
  :userinfo-endpoint. A client is :client-id, :client-secret and
  :redirect-uri. A pending sign-in, kept in the browser's session, is the
  :state and the :verifier made for it."
  (:require [oauth2-pkce.pkce :as pkce]
            [ring.util.codec :as codec]))

(def SCOPE "openid email")

(def GOOGLE
  {:authorization-endpoint "https://accounts.google.com/o/oauth2/v2/auth"
   :token-endpoint "https://oauth2.googleapis.com/token"
   :userinfo-endpoint "https://openidconnect.googleapis.com/v1/userinfo"})

(defn pending!
  "A new sign-in: a state for the browser to carry, and a verifier that never
  leaves the server."
  []
  {:state (pkce/random-token!) :verifier (pkce/random-token!)})

(defn authorization-url
  "Where to send the browser to sign in."
  [provider {:keys [client-id redirect-uri]} {:keys [state verifier]}]
  (str (:authorization-endpoint provider) "?"
       (codec/form-encode
         {:response_type "code"
          :client_id client-id
          :redirect_uri redirect-uri
          :scope SCOPE
          :state state
          :code_challenge (pkce/challenge verifier)
          :code_challenge_method "S256"})))

(defn callback-error
  "Why a callback cannot be redeemed, or nil when it can. The state must be
  the pending one, so a callback this browser did not start is refused."
  [pending {:strs [state code error]}]
  (cond
    (some? error) {:reason :refused :error error}
    (nil? pending) {:reason :not-started}
    (not (pkce/same? (:state pending) state)) {:reason :wrong-state}
    (nil? code) {:reason :no-code}))

(defn token-request
  "The form that trades a code for a token: the code, the verifier it was
  granted for, and the client's credentials."
  [{:keys [client-id client-secret redirect-uri]} {:keys [verifier]} code]
  {"grant_type" "authorization_code"
   "code" code
   "redirect_uri" redirect-uri
   "client_id" client-id
   "client_secret" client-secret
   "code_verifier" verifier})
