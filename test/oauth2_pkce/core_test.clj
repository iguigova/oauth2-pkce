(ns oauth2-pkce.core-test
  (:require [clojure.test :refer [deftest is testing]]
            [oauth2-pkce.core :as core]
            [oauth2-pkce.flow :as flow])
  (:import (java.net URI)
           (java.net.http HttpClient HttpRequest HttpResponse$BodyHandlers)))

(def ENV {"OAUTH2_CLIENT_ID" "client-1" "OAUTH2_CLIENT_SECRET" "secret-1"})

(deftest config-test
  (testing "Google, port 8080 and a localhost callback by default"
    (is (= {:port 8080
            :provider flow/GOOGLE
            :client {:client-id "client-1"
                     :client-secret "secret-1"
                     :redirect-uri "http://localhost:8080/callback"}}
           (core/config ENV))))
  (testing "the port and the redirect URI can be set"
    (is (= [9000 "https://example.com/callback"]
           ((juxt :port (comp :redirect-uri :client))
            (core/config (assoc ENV "PORT" "9000" "OAUTH2_REDIRECT_URI" "https://example.com/callback"))))))
  (testing "a missing credential is named"
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"^OAUTH2_CLIENT_ID is not set\.$"
          (core/config (dissoc ENV "OAUTH2_CLIENT_ID"))))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"^OAUTH2_CLIENT_SECRET is not set\.$"
          (core/config (dissoc ENV "OAUTH2_CLIENT_SECRET"))))))

(defn- status [url]
  (.statusCode (.send (HttpClient/newHttpClient)
                      (.build (HttpRequest/newBuilder (URI. url)))
                      (HttpResponse$BodyHandlers/discarding))))

(deftest start-test
  (testing "the server answers on 127.0.0.1"
    (let [server (core/start! (core/config (assoc ENV "PORT" "0")))
          port (.getLocalPort (first (.getConnectors server)))]
      (try
        (is (= "127.0.0.1" (.getHost (first (.getConnectors server)))))
        (is (= 200 (status (str "http://127.0.0.1:" port "/"))))
        (finally (.stop server))))))

(deftest main-test
  (testing "main starts the server from the environment"
    (with-redefs [core/config (fn [env] {:read (instance? java.util.Map env)})
                  core/start! identity]
      (is (= {:read true} (core/-main))))))
