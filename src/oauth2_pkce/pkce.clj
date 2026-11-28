(ns oauth2-pkce.pkce
  "Proof Key for Code Exchange, RFC 7636: a secret the client keeps, and the
  hash of it the authorization server records with the code it grants."
  (:import (java.security MessageDigest SecureRandom)
           (java.util Base64)))

(def RANDOM_BYTES 32)

(def ^:private random (SecureRandom.))

(defn- base64url [bytes]
  (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) bytes))

(defn random-token!
  "32 bytes from a cryptographic random source, base64url without padding:
  43 characters, all of them unreserved in a URL. A code verifier and a state
  value are each one."
  []
  (let [bytes (byte-array RANDOM_BYTES)]
    (.nextBytes random bytes)
    (base64url bytes)))

(defn challenge
  "The S256 code challenge for a verifier: base64url of its SHA-256."
  [verifier]
  (base64url (.digest (MessageDigest/getInstance "SHA-256") (.getBytes verifier "US-ASCII"))))

(defn same?
  "Whether two secrets are equal, in time that does not depend on where they
  differ."
  [a b]
  (MessageDigest/isEqual (.getBytes (str a) "UTF-8") (.getBytes (str b) "UTF-8")))
