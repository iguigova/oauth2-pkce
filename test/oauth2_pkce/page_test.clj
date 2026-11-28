(ns oauth2-pkce.page-test
  (:require [clojure.string :as s]
            [clojure.test :refer [deftest is testing]]
            [oauth2-pkce.page :as page]))

(deftest escape-test
  (is (= "&lt;a href=&quot;x&quot;&gt;Tom &amp; Jerry&#39;s&lt;/a&gt;"
         (page/escape "<a href=\"x\">Tom & Jerry's</a>")))
  (is (= "" (page/escape nil))))

(deftest home-test
  (testing "signed out, the way to sign in"
    (is (s/includes? (page/home nil) "<a href=\"/login\">Sign in with Google</a>"))
    (is (not (s/includes? (page/home nil) "Signed in as"))))
  (testing "signed in, the email, escaped"
    (let [body (page/home "<b>@example.com")]
      (is (s/includes? body "Signed in as <strong>&lt;b&gt;@example.com</strong>."))
      (is (s/includes? body "Sign in again")))))

(deftest failure-test
  (let [body (page/failure "The provider said: <x>.")]
    (is (s/includes? body "<h1>Sign-in failed</h1>"))
    (is (s/includes? body "<p>The provider said: &lt;x&gt;.</p>"))
    (is (s/starts-with? body "<!doctype html>"))))
