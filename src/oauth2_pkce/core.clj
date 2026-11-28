(ns oauth2-pkce.core
  "Sign in with Google from the command line: reads the client from the
  environment and serves on 127.0.0.1."
  (:require [oauth2-pkce.app :as app]
            [oauth2-pkce.flow :as flow]
            [ring.adapter.jetty :as jetty])
  (:gen-class))

(def DEFAULT_PORT "8080")

(defn- required [env variable]
  (or (get env variable)
      (throw (ex-info (str variable " is not set.") {:variable variable}))))

(defn config
  "The server's settings from environment variables. The client id and secret
  are required; the port and the redirect URI have defaults."
  [env]
  (let [port (Long/parseLong (get env "PORT" DEFAULT_PORT))]
    {:port port
     :provider flow/GOOGLE
     :client {:client-id (required env "OAUTH2_CLIENT_ID")
              :client-secret (required env "OAUTH2_CLIENT_SECRET")
              :redirect-uri (get env "OAUTH2_REDIRECT_URI"
                              (str "http://localhost:" port "/callback"))}}))

(defn start!
  "The running server, on 127.0.0.1 only."
  [{:keys [port] :as settings}]
  (jetty/run-jetty (app/handler settings) {:host "127.0.0.1" :port port :join? false}))

(defn -main [& _]
  (start! (config (System/getenv))))
