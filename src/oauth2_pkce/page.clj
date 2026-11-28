(ns oauth2-pkce.page
  "The server's two pages, as HTML text with every value escaped."
  (:require [clojure.string :as s]))

(def ESCAPES {\& "&amp;" \< "&lt;" \> "&gt;" \" "&quot;" \' "&#39;"})

(defn escape [text]
  (s/escape (str text) ESCAPES))

(defn- layout [title & body]
  (str "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
       "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
       "<title>" (escape title) "</title>\n</head>\n<body>\n<main>\n"
       "<h1>" (escape title) "</h1>\n"
       (apply str body)
       "</main>\n</body>\n</html>\n"))

(defn home
  "The front page: who is signed in, if anyone, and the way to sign in."
  [email]
  (layout
    "oauth2-pkce"
    (if email
      (str "<p>Signed in as <strong>" (escape email) "</strong>.</p>\n"
           "<p><a href=\"/login\">Sign in again</a></p>\n")
      "<p><a href=\"/login\">Sign in with Google</a></p>\n")))

(defn failure
  "Why a sign-in did not complete."
  [message]
  (layout
    "Sign-in failed"
    "<p>" (escape message) "</p>\n"
    "<p><a href=\"/login\">Try again</a></p>\n"))
