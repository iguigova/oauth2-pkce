(ns oauth2-pkce.pkce-test
  (:require [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [oauth2-pkce.pkce :as pkce]))

(def UNRESERVED #"[A-Za-z0-9_-]{43}")

(deftest challenge-test
  (testing "the example of RFC 7636, Appendix B"
    (is (= "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
           (pkce/challenge "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")))))

(deftest random-token-test
  (testing "43 unreserved characters, a fresh value each time"
    (let [tokens (repeatedly 100 pkce/random-token!)]
      (is (every? (partial re-matches UNRESERVED) tokens))
      (is (= 100 (count (set tokens)))))))

(deftest same-test
  (is (pkce/same? "abc" "abc"))
  (is (not (pkce/same? "abc" "abd")))
  (is (not (pkce/same? "abc" "abcd")))
  (is (not (pkce/same? "abc" nil))))

(defspec a-secret-equals-only-itself 200
  (prop/for-all [a gen/string-alphanumeric b gen/string-alphanumeric]
    (= (= a b) (pkce/same? a b))))
