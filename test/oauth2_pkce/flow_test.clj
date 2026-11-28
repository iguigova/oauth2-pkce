(ns oauth2-pkce.flow-test
  (:require [clojure.string :as s]
            [clojure.test :refer [deftest is testing]]
            [oauth2-pkce.flow :as flow]
            [oauth2-pkce.pkce :as pkce]
            [ring.util.codec :as codec]))

(def CLIENT
  {:client-id "client-1"
   :client-secret "secret-1"
   :redirect-uri "http://localhost:8080/callback"})

(def PENDING
  {:state "state-1"
   :verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"})

(deftest pending-test
  (let [pending (flow/pending!)]
    (is (= #{:state :verifier} (set (keys pending))))
    (is (not= (:state pending) (:verifier pending)))))

(deftest authorization-url-test
  (let [[endpoint query] (s/split (flow/authorization-url flow/GOOGLE CLIENT PENDING) #"\?" 2)]
    (is (= "https://accounts.google.com/o/oauth2/v2/auth" endpoint))
    (testing "the code flow, the client, the state and the S256 challenge, and no verifier"
      (is (= {"response_type" "code"
              "client_id" "client-1"
              "redirect_uri" "http://localhost:8080/callback"
              "scope" "openid email"
              "state" "state-1"
              "code_challenge" "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
              "code_challenge_method" "S256"}
             (codec/form-decode query))))))

(deftest callback-error-test
  (testing "a callback for the pending sign-in can be redeemed"
    (is (nil? (flow/callback-error PENDING {"state" "state-1" "code" "c"}))))
  (testing "the provider's refusal is passed on"
    (is (= {:reason :refused :error "access_denied"}
           (flow/callback-error PENDING {"state" "state-1" "error" "access_denied"}))))
  (testing "no sign-in waiting"
    (is (= {:reason :not-started} (flow/callback-error nil {"state" "state-1" "code" "c"}))))
  (testing "a state this browser did not send"
    (is (= {:reason :wrong-state} (flow/callback-error PENDING {"state" "state-2" "code" "c"})))
    (is (= {:reason :wrong-state} (flow/callback-error PENDING {"code" "c"}))))
  (testing "no code"
    (is (= {:reason :no-code} (flow/callback-error PENDING {"state" "state-1"})))))

(deftest token-request-test
  (is (= {"grant_type" "authorization_code"
          "code" "code-1"
          "redirect_uri" "http://localhost:8080/callback"
          "client_id" "client-1"
          "client_secret" "secret-1"
          "code_verifier" (:verifier PENDING)}
         (flow/token-request CLIENT PENDING "code-1")))
  (testing "the verifier is the one whose challenge was sent"
    (is (= (pkce/challenge (get (flow/token-request CLIENT PENDING "code-1") "code_verifier"))
           (get (codec/form-decode
                  (second (s/split (flow/authorization-url flow/GOOGLE CLIENT PENDING) #"\?" 2)))
                "code_challenge")))))
