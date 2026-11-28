(ns oauth2-pkce.app-test
  "The whole sign-in against the fake provider: the browser's part is played
  by following each redirect by hand, carrying the session cookie."
  (:require [clojure.string :as s]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [oauth2-pkce.app :as app]
            [oauth2-pkce.fake-provider :as fake]
            [ring.mock.request :as mock])
  (:import (java.net URI)
           (java.net.http HttpClient HttpRequest HttpResponse$BodyHandlers)))

(def REDIRECT_URI "http://localhost:8080/callback")

(def CLIENT
  {:client-id fake/CLIENT_ID
   :client-secret fake/CLIENT_SECRET
   :redirect-uri REDIRECT_URI})

(def ^:dynamic *provider* nil)

(defn- with-provider [overrides f]
  (let [running (fake/start! REDIRECT_URI overrides)]
    (try
      (binding [*provider* running] (f))
      (finally (fake/stop! running)))))

(use-fixtures :each (partial with-provider {}))

;; ---------------------------------------------------------------------------
;; The browser

(defn- server []
  (app/handler {:provider (:provider *provider*) :client CLIENT}))

(defn- cookie [response]
  (some-> (get-in response [:headers "Set-Cookie"]) first (s/split #";") first))

(defn- visit [handler path session]
  (handler (cond-> (mock/request :get path) session (mock/header "cookie" session))))

(defn- location [response]
  (get-in response [:headers "Location"]))

(defn- provider-redirect [url]
  (let [response (.send (HttpClient/newHttpClient)
                        (.build (HttpRequest/newBuilder (URI. url)))
                        (HttpResponse$BodyHandlers/discarding))]
    (.orElse (.firstValue (.headers response) "location") nil)))

(defn- local [url]
  (let [uri (URI. url)]
    (str (.getRawPath uri) "?" (.getRawQuery uri))))

(defn- sign-in
  "The login response, the callback the provider sent the browser to, and
  the callback's response."
  [handler]
  (let [login (visit handler "/login" nil)
        back (local (provider-redirect (location login)))]
    {:login login
     :back back
     :callback (visit handler back (cookie login))}))

(defn- query-param [url param]
  (second (re-find (re-pattern (str "[?&]" param "=([^&]*)")) url)))

;; ---------------------------------------------------------------------------
;; A sign-in

(deftest sign-in-test
  (let [handler (server)
        {:keys [login callback]} (sign-in handler)]
    (testing "login sends the browser to the provider, uncached"
      (is (= 302 (:status login)))
      (is (s/starts-with? (location login) (get-in *provider* [:provider :authorization-endpoint])))
      (is (= "no-store" (get-in login [:headers "Cache-Control"]))))
    (testing "the callback signs in and sends the browser home with a new session"
      (is (= 302 (:status callback)))
      (is (= "/" (location callback)))
      (is (some? (cookie callback)))
      (is (not= (cookie login) (cookie callback))))
    (testing "home shows the email, and never the token"
      (let [body (:body (visit handler "/" (cookie callback)))]
        (is (s/includes? body "Signed in as <strong>ada@example.com</strong>."))
        (is (not (s/includes? body fake/ACCESS_TOKEN)))))
    (testing "the session the sign-in started in is gone"
      (is (s/includes? (:body (visit handler "/" (cookie login))) "Sign in with Google")))))

(deftest cookie-test
  (testing "HttpOnly and SameSite=Lax, and Secure only behind https"
    (let [plain (first (get-in (visit (server) "/login" nil) [:headers "Set-Cookie"]))
          https (app/handler {:provider (:provider *provider*)
                              :client (assoc CLIENT :redirect-uri "https://example.com/callback")})
          secure (first (get-in (visit https "/login" nil) [:headers "Set-Cookie"]))]
      (is (s/includes? plain "HttpOnly"))
      (is (s/includes? plain "SameSite=Lax"))
      (is (not (s/includes? plain "Secure")))
      (is (s/includes? secure "Secure")))))

(deftest home-test
  (let [response (visit (server) "/" nil)]
    (is (= 200 (:status response)))
    (is (= "text/html; charset=utf-8" (get-in response [:headers "Content-Type"])))
    (is (s/includes? (:body response) "Sign in with Google"))))

(deftest not-found-test
  (let [response (visit (server) "/nowhere" nil)]
    (is (= 404 (:status response)))
    (is (s/includes? (:body response) "There is no such page."))))

;; ---------------------------------------------------------------------------
;; Callbacks that are refused

(defn- refused [response]
  [(:status response) (second (re-find #"<p>([^<]*)</p>" (:body response)))])

(deftest replay-test
  (testing "a callback already redeemed is refused"
    (let [handler (server)
          {:keys [login back]} (sign-in handler)]
      (is (= [400 "This browser has no sign-in waiting to finish."]
             (refused (visit handler back (cookie login))))))))

(deftest wrong-state-test
  (let [handler (server)
        login (visit handler "/login" nil)
        back (local (provider-redirect (location login)))
        forged (s/replace back #"state=[^&]*" "state=forged")]
    (testing "a state this browser did not send is refused"
      (is (= [400 "The sign-in came back with a state this browser did not send."]
             (refused (visit handler forged (cookie login))))))
    (testing "and the sign-in it interrupted cannot be finished afterwards"
      (is (= [400 "This browser has no sign-in waiting to finish."]
             (refused (visit handler back (cookie login))))))))

(deftest no-session-test
  (is (= [400 "This browser has no sign-in waiting to finish."]
         (refused (visit (server) "/callback?code=c&state=s" nil)))))

(deftest provider-error-test
  (let [handler (server)
        login (visit handler "/login" nil)
        state (query-param (location login) "state")]
    (is (= [400 "The provider said: access_denied."]
           (refused (visit handler (str "/callback?error=access_denied&state=" state) (cookie login)))))))

(deftest no-code-test
  (let [handler (server)
        login (visit handler "/login" nil)
        state (query-param (location login) "state")]
    (is (= [400 "The provider sent no code."]
           (refused (visit handler (str "/callback?state=" state) (cookie login)))))))

(deftest stolen-code-test
  (testing "a code granted to another sign-in is worthless without its verifier"
    (let [handler (server)
          victim (local (provider-redirect (location (visit handler "/login" nil))))
          attacker (visit handler "/login" nil)
          state (query-param (location attacker) "state")
          code (query-param victim "code")]
      (is (= [502 "The provider refused the code: invalid_grant."]
             (refused (visit handler (str "/callback?code=" code "&state=" state) (cookie attacker))))))))

;; ---------------------------------------------------------------------------
;; Providers that misbehave

(defn- sign-in-with [overrides]
  (with-provider overrides (fn [] (refused (:callback (sign-in (server)))))))

(defn- json-reply [status body]
  (constantly {:status status :headers {"Content-Type" "application/json"} :body body}))

(deftest token-failure-test
  (testing "a refusal with no JSON is named by its status"
    (is (= [502 "The provider refused the code: 503."]
           (sign-in-with {"/token" (constantly {:status 503 :headers {"Content-Type" "text/html"} :body "<p>down</p>"})}))))
  (testing "a token response with no access token"
    (is (= [502 "The provider sent no bearer token."]
           (sign-in-with {"/token" (json-reply 200 "{\"token_type\":\"Bearer\"}")}))))
  (testing "a token of another type"
    (is (= [502 "The provider sent no bearer token."]
           (sign-in-with {"/token" (json-reply 200 "{\"access_token\":\"t\",\"token_type\":\"mac\"}")})))))

(deftest userinfo-failure-test
  (testing "a token the userinfo endpoint refuses"
    (is (= [502 "The provider refused the token: invalid_token."]
           (sign-in-with {"/userinfo" (json-reply 401 "{\"error\":\"invalid_token\"}")}))))
  (testing "an email the provider has not verified"
    (is (= [502 "The provider has no verified email for this account."]
           (sign-in-with {:user {:email "ada@example.com" :email_verified false}}))))
  (testing "no email at all"
    (is (= [502 "The provider has no verified email for this account."]
           (sign-in-with {:user {:email_verified true}})))))

(deftest escaped-email-test
  (with-provider {:user {:email "<b>@example.com" :email_verified true}}
    (fn []
      (let [handler (server)
            {:keys [callback]} (sign-in handler)]
        (is (s/includes? (:body (visit handler "/" (cookie callback)))
                         "Signed in as <strong>&lt;b&gt;@example.com</strong>."))))))

(deftest unreachable-provider-test
  (testing "a provider that stops answering mid sign-in"
    (let [handler (server)
          login (visit handler "/login" nil)
          back (local (provider-redirect (location login)))]
      (fake/stop! *provider*)
      (is (= [502 "The provider could not be reached."]
             (refused (visit handler back (cookie login))))))))
